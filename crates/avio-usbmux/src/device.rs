use std::{io, thread, time::Duration};

use nusb::{
    Endpoint, MaybeFuture,
    transfer::{Buffer, Bulk as BulkType, ControlIn, ControlOut, ControlType, In, Out, Recipient},
};

use crate::Bulk;

pub const APPLE_VENDOR: u16 = 0x05ac;
/// An iPhone in device mode.
pub const IPHONE_PRODUCT: u16 = 0x12a8;
/// The configuration that carries USBMUX and CDC-NCM.
pub const NCM_CONFIGURATION: u8 = 5;
const MUX_INTERFACE: u8 = 1;
const BULK_OUT: u8 = 0x04;
const BULK_IN: u8 = 0x85;
/// Vendor request that asks the phone to add the extended function `NCM Control` (selector 3).
const SELECT_FUNCTION: u8 = 0x52;
const FUNCTION_NCM: u16 = 3;
const SET_CURRENT: u8 = 0x40;
const CDC_DATA_CLASS: u8 = 0x0a;

fn other(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn find_phone() -> io::Result<nusb::DeviceInfo> {
    nusb::list_devices()
        .wait()
        .map_err(io::Error::from)?
        .find(|d| d.vendor_id() == APPLE_VENDOR && d.product_id() == IPHONE_PRODUCT)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no iPhone (05ac:12a8) on the USB bus"))
}

fn ncm_data_interface(device: &nusb::Device) -> io::Result<u8> {
    device
        .configurations()
        .find(|c| c.configuration_value() == NCM_CONFIGURATION)
        .and_then(|c| c.interface_alt_settings().find(|a| a.class() == CDC_DATA_CLASS).map(|a| a.interface_number()))
        .ok_or_else(|| other("configuration 5 has no CDC data interface"))
}

fn has_ncm_configuration(device: &nusb::Device) -> bool {
    device.configurations().any(|c| c.configuration_value() == NCM_CONFIGURATION)
}

/// Whether an iPhone in device mode is on the USB bus.
pub fn phone_present() -> bool {
    find_phone().is_ok()
}

/// The phone's mux interface on bulk endpoints `0x04` (OUT) and `0x85` (IN).
pub struct NusbBulk {
    out: Endpoint<BulkType, Out>,
    input: Endpoint<BulkType, In>,
    ncm_interface: u8,
    // Keeps the interface claimed.
    _interface: nusb::Interface,
    _device: nusb::Device,
}

impl NusbBulk {
    /// Opens the phone, makes sure configuration 5 is active (asking for the NCM function if the phone
    /// does not list it yet) and claims the mux interface.
    pub fn open() -> io::Result<Self> {
        let mut device = find_phone()?.open().wait().map_err(io::Error::from)?;
        if !has_ncm_configuration(&device) {
            // `c0 52 00 00 03 00 01 00`; the phone re-enumerates with the extra configuration.
            device
                .control_in(
                    ControlIn {
                        control_type: ControlType::Vendor,
                        recipient: Recipient::Device,
                        request: SELECT_FUNCTION,
                        value: 0,
                        index: FUNCTION_NCM,
                        length: 1,
                    },
                    Duration::from_secs(3),
                )
                .wait()
                .map_err(|e| other(format!("selecting the NCM function: {e}")))?;
            device = Self::wait_for_ncm_configuration()?;
        }
        if device.active_configuration().map(|c| c.configuration_value()).ok() != Some(NCM_CONFIGURATION) {
            device.set_configuration(NCM_CONFIGURATION).wait().map_err(io::Error::from)?;
            thread::sleep(Duration::from_millis(250));
        }
        let interface = device.detach_and_claim_interface(MUX_INTERFACE).wait().map_err(io::Error::from)?;
        let out = interface.endpoint::<BulkType, Out>(BULK_OUT).map_err(io::Error::from)?;
        let input = interface.endpoint::<BulkType, In>(BULK_IN).map_err(io::Error::from)?;
        let ncm_interface = ncm_data_interface(&device)?;
        Ok(Self { out, input, ncm_interface, _interface: interface, _device: device })
    }

    /// Asks the phone for charge current: Apple's vendor request `0x40` with the current in mA as value and
    /// index (what the Linux `apple-mfi-fastcharge` driver sends; 0 is trickle, 2500 the most it takes).
    pub fn request_charge_current(&self, milliamps: u16) -> io::Result<()> {
        self._device
            .control_out(
                ControlOut {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: SET_CURRENT,
                    value: milliamps,
                    index: milliamps,
                    data: &[],
                },
                Duration::from_secs(2),
            )
            .wait()
            .map_err(|e| other(format!("charge current request: {e}")))
    }

    /// The CDC data interface of the NCM function in configuration 5: the number the accessory
    /// declares in its identification.
    pub fn ncm_interface(&self) -> u8 {
        self.ncm_interface
    }

    fn wait_for_ncm_configuration() -> io::Result<nusb::Device> {
        for _ in 0..50 {
            thread::sleep(Duration::from_millis(100));
            if let Ok(info) = find_phone()
                && let Ok(device) = info.open().wait()
                && has_ncm_configuration(&device)
            {
                return Ok(device);
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "the phone never listed the NCM configuration"))
    }
}

impl Bulk for NusbBulk {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let mut buffer = Buffer::new(data.len());
        buffer.extend_from_slice(data);
        let done = self.out.transfer_blocking(buffer, Duration::from_secs(3));
        done.status.map_err(|e| io::Error::other(e.to_string()))?;
        if done.actual_len != data.len() {
            return Err(other("short usbmux write"));
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let packet = self.input.max_packet_size();
        let len = (buf.len() / packet * packet).max(packet);
        let done = self.input.transfer_blocking(Buffer::new(len), timeout);
        match done.status {
            Ok(()) => {
                let n = done.actual_len.min(buf.len());
                buf[..n].copy_from_slice(&done.buffer[..n]);
                Ok(n)
            }
            // A transfer cancelled at the deadline can still have caught a packet.
            Err(nusb::transfer::TransferError::Cancelled) if done.actual_len > 0 => {
                let n = done.actual_len.min(buf.len());
                buf[..n].copy_from_slice(&done.buffer[..n]);
                Ok(n)
            }
            Err(nusb::transfer::TransferError::Cancelled) => Err(io::Error::new(io::ErrorKind::TimedOut, "usbmux read timeout")),
            Err(e) => Err(io::Error::other(e.to_string())),
        }
    }
}
