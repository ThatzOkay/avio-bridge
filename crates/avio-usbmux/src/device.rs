use std::{io, thread, time::{Duration, Instant}};

use nusb::{
    Endpoint, MaybeFuture,
    transfer::{Buffer, Bulk as BulkType, ControlIn, ControlOut, ControlType, In, Out, Recipient},
};

use crate::Bulk;

pub const APPLE_VENDOR: u16 = 0x05ac;
/// An iPhone in device mode.
pub const IPHONE_PRODUCT: u16 = 0x12a8;
/// The configuration that carries USBMUX and CDC-NCM; every iOS version that has the NCM function offers it.
pub const NCM_CONFIGURATION: u8 = 5;
/// The configuration LIVI uses for CarPlay: config 4 (the phone's own) plus two NCM functions. The phone lists
/// it after function selector 4; older iOS stalls that request.
pub const CARPLAY_CONFIGURATION: u8 = 6;
/// The phone's own configuration, with PTP and USBMUX; the one it is left in.
const DEFAULT_CONFIGURATION: u8 = 4;
const MUX_INTERFACE: u8 = 1;
const BULK_OUT: u8 = 0x04;
const BULK_IN: u8 = 0x85;
/// Vendor request that asks the phone to add an extended function: selector 3 adds `NCM Control`
/// (configuration 5), selector 4 the CarPlay functions (configurations 5 and 6).
const SELECT_FUNCTION: u8 = 0x52;
const FUNCTION_NCM: u16 = 3;
const FUNCTION_CARPLAY: u16 = 4;
/// A phone that takes selector 4 answers it within a millisecond; one that does not stalls at once.
const CARPLAY_SELECT_TIMEOUT: Duration = Duration::from_millis(250);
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

fn ncm_data_interface(device: &nusb::Device, configuration: u8) -> io::Result<u8> {
    device
        .configurations()
        .find(|c| c.configuration_value() == configuration)
        .and_then(|c| c.interface_alt_settings().find(|a| a.class() == CDC_DATA_CLASS).map(|a| a.interface_number()))
        .ok_or_else(|| other(format!("configuration {configuration} has no CDC data interface")))
}

fn has_configuration(device: &nusb::Device, configuration: u8) -> bool {
    device.configurations().any(|c| c.configuration_value() == configuration)
}

/// Asks the phone for the extended function `selector`; the reply is a single status byte.
fn select_function(device: &nusb::Device, selector: u16, timeout: Duration) -> Result<(), nusb::transfer::TransferError> {
    // `c0 52 00 00 <selector> 00 01 00`
    device
        .control_in(
            ControlIn {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: SELECT_FUNCTION,
                value: 0,
                index: selector,
                length: 1,
            },
            timeout,
        )
        .wait()
        .map(drop)
}

/// Whether an iPhone in device mode is on the USB bus.
pub fn phone_present() -> bool {
    find_phone().is_ok()
}

/// The phone's mux interface on bulk endpoints `0x04` (OUT) and `0x85` (IN).
pub struct NusbBulk {
    // Dropped before the phone goes back to its default configuration, which needs the interface released.
    claimed: Option<Claimed>,
    ncm_interface: u8,
    configuration: u8,
    device: nusb::Device,
}

struct Claimed {
    out: Endpoint<BulkType, Out>,
    input: Endpoint<BulkType, In>,
    // Keeps the interface claimed.
    _interface: nusb::Interface,
}

impl Drop for NusbBulk {
    /// Puts the phone back in its own configuration 4, as a car head unit does when it lets go of the phone.
    fn drop(&mut self) {
        self.claimed = None;
        if self.configuration != DEFAULT_CONFIGURATION {
            match self.device.set_configuration(DEFAULT_CONFIGURATION).wait() {
                Ok(()) => eprintln!("usbmux: phone back in configuration {DEFAULT_CONFIGURATION}"),
                Err(e) => eprintln!("usbmux: could not restore configuration {DEFAULT_CONFIGURATION}: {e}"),
            }
        }
    }
}

impl NusbBulk {
    /// Opens the phone, makes sure the CarPlay configuration 6 is active (asking for selector 4, which iOS 17 and
    /// later take) or else configuration 5 (asking for the NCM function if the phone does not list it yet), and
    /// claims the mux interface.
    pub fn open() -> io::Result<Self> {
        let mut device = find_phone()?.open().wait().map_err(io::Error::from)?;
        let mut configuration = NCM_CONFIGURATION;
        if has_configuration(&device, CARPLAY_CONFIGURATION) {
            configuration = CARPLAY_CONFIGURATION;
        } else {
            let started = Instant::now();
            let answer = select_function(&device, FUNCTION_CARPLAY, CARPLAY_SELECT_TIMEOUT);
            let took = started.elapsed();
            match answer {
                Ok(()) => {
                    eprintln!("usbmux: selector {FUNCTION_CARPLAY} accepted in {took:?}");
                    match Self::wait_for_configuration(CARPLAY_CONFIGURATION) {
                        Ok(reopened) => {
                            device = reopened;
                            configuration = CARPLAY_CONFIGURATION;
                        }
                        Err(e) => eprintln!("usbmux: {e}, using configuration {NCM_CONFIGURATION}"),
                    }
                }
                Err(e) => eprintln!("usbmux: selector {FUNCTION_CARPLAY} refused after {took:?} ({e}), using configuration {NCM_CONFIGURATION}"),
            }
        }
        if configuration == NCM_CONFIGURATION && !has_configuration(&device, NCM_CONFIGURATION) {
            select_function(&device, FUNCTION_NCM, Duration::from_secs(3))
                .map_err(|e| other(format!("selecting the NCM function: {e}")))?;
            device = Self::wait_for_configuration(NCM_CONFIGURATION)?;
        }
        if device.active_configuration().map(|c| c.configuration_value()).ok() != Some(configuration) {
            device.set_configuration(configuration).wait().map_err(io::Error::from)?;
            thread::sleep(Duration::from_millis(250));
        }
        let interface = device.detach_and_claim_interface(MUX_INTERFACE).wait().map_err(io::Error::from)?;
        let out = interface.endpoint::<BulkType, Out>(BULK_OUT).map_err(io::Error::from)?;
        let input = interface.endpoint::<BulkType, In>(BULK_IN).map_err(io::Error::from)?;
        let ncm_interface = ncm_data_interface(&device, configuration)?;
        Ok(Self { claimed: Some(Claimed { out, input, _interface: interface }), ncm_interface, configuration, device })
    }

    /// Asks the phone for charge current: Apple's vendor request `0x40` with the current in mA as value and
    /// index (what the Linux `apple-mfi-fastcharge` driver sends; 0 is trickle, 2500 the most it takes).
    pub fn request_charge_current(&self, milliamps: u16) -> io::Result<()> {
        self.device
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

    /// The CDC data interface of the NCM function in the active configuration: the number the accessory
    /// declares in its identification.
    pub fn ncm_interface(&self) -> u8 {
        self.ncm_interface
    }

    /// The configuration the phone runs in: [`CARPLAY_CONFIGURATION`] or [`NCM_CONFIGURATION`].
    pub fn configuration(&self) -> u8 {
        self.configuration
    }

    fn wait_for_configuration(configuration: u8) -> io::Result<nusb::Device> {
        for _ in 0..50 {
            thread::sleep(Duration::from_millis(100));
            if let Ok(info) = find_phone()
                && let Ok(device) = info.open().wait()
                && has_configuration(&device, configuration)
            {
                return Ok(device);
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, format!("the phone never listed configuration {configuration}")))
    }
}

impl Bulk for NusbBulk {
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let mut buffer = Buffer::new(data.len());
        buffer.extend_from_slice(data);
        let out = &mut self.claimed.as_mut().ok_or_else(|| other("the phone is closed"))?.out;
        let done = out.transfer_blocking(buffer, Duration::from_secs(3));
        done.status.map_err(|e| io::Error::other(e.to_string()))?;
        if done.actual_len != data.len() {
            return Err(other("short usbmux write"));
        }
        Ok(())
    }

    fn read(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        let input = &mut self.claimed.as_mut().ok_or_else(|| other("the phone is closed"))?.input;
        let packet = input.max_packet_size();
        let len = (buf.len() / packet * packet).max(packet);
        let done = input.transfer_blocking(Buffer::new(len), timeout);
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
