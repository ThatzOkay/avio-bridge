//! Finds an iPhone on the USB host port, asks it for its CarPlay USB configurations (vendor
//! request 0x52, as a car head unit does) and lists the configurations it has afterwards.
//! Nothing is claimed or written besides that request. Replug the phone to undo it.

use std::{thread::sleep, time::Duration};

use avio_bridge_carplay::APPLE_VID;
use nusb::{
    MaybeFuture,
    transfer::{ControlIn, ControlType, Recipient},
};

fn list() -> Result<Option<nusb::DeviceInfo>, Box<dyn std::error::Error>> {
    Ok(nusb::list_devices().wait()?.find(|d| d.vendor_id() == APPLE_VID))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let info = list()?.ok_or("no Apple device on the bus")?;
    println!("{:04x}:{:04x} {:?} serial {:?}", info.vendor_id(), info.product_id(), info.product_string(), info.serial_number());
    let device = info.open().wait()?;
    println!("configurations before: {}", device.configurations().count());
    let mut answer = Err(nusb::transfer::TransferError::Stall);
    for attempt in 1..=15 {
        answer = device
            .control_in(
                ControlIn {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: 0x52,
                    value: 0,
                    index: 4,
                    length: 1,
                },
                Duration::from_secs(1),
            )
            .wait();
        println!("request 0x52, try {attempt}: {answer:02x?}");
        if answer.is_ok() {
            break;
        }
        sleep(Duration::from_secs(2));
    }
    let _ = answer;
    drop(device);
    for _ in 0..10 {
        sleep(Duration::from_millis(500));
        if let Some(info) = list()? {
            let device = info.open().wait()?;
            for c in device.configurations() {
                println!("config {}", c.configuration_value());
                for i in c.interface_alt_settings() {
                    println!("  if {} alt {} class {:02x}/{:02x}/{:02x}", i.interface_number(), i.alternate_setting(), i.class(), i.subclass(), i.protocol());
                }
            }
            return Ok(());
        }
    }
    Err("the phone did not come back".into())
}
