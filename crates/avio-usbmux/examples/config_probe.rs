//! Hardware check: lists the USB configurations of an attached Apple device, asks it for an extended
//! function (vendor request 0x52, index = the selector given on the command line) and lists them again.
//! `cargo run -p avio-usbmux --example config_probe -- 3`

use std::{thread, time::Duration};

use nusb::{
    MaybeFuture,
    transfer::{ControlIn, ControlType, Recipient},
};

const APPLE_VENDOR: u16 = 0x05ac;

fn find() -> Option<nusb::DeviceInfo> {
    nusb::list_devices().wait().ok()?.find(|d| d.vendor_id() == APPLE_VENDOR)
}

fn dump(device: &nusb::Device) {
    let active = device.active_configuration().map(|c| c.configuration_value()).ok();
    for config in device.configurations() {
        let marker = if Some(config.configuration_value()) == active { " (active)" } else { "" };
        println!("  configuration {}{marker}", config.configuration_value());
        for alt in config.interface_alt_settings() {
            println!(
                "    interface {} alt {}: class {:02x} subclass {:02x} protocol {:02x}",
                alt.interface_number(),
                alt.alternate_setting(),
                alt.class(),
                alt.subclass(),
                alt.protocol()
            );
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let selector: u16 = std::env::args().nth(1).ok_or("usage: config_probe <selector>")?.parse()?;
    let info = find().ok_or("no Apple device on the USB bus")?;
    println!("{:04x}:{:04x} {}", info.vendor_id(), info.product_id(), info.product_string().unwrap_or("?"));
    let device = info.open().wait()?;
    println!("before:");
    dump(&device);

    println!("selector {selector}: c0 52 00 00 {:02x} {:02x} 01 00", selector & 0xff, selector >> 8);
    let result = device
        .control_in(
            ControlIn {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: 0x52,
                value: 0,
                index: selector,
                length: 1,
            },
            Duration::from_secs(3),
        )
        .wait();
    match &result {
        Ok(data) => println!("accepted, reply {data:02x?}"),
        Err(e) => println!("rejected: {e}"),
    }
    drop(device);

    thread::sleep(Duration::from_secs(3));
    let info = find().ok_or("device gone after the request")?;
    let device = info.open().wait()?;
    println!("after:");
    dump(&device);
    Ok(())
}
