//! Hardware check: opens the phone's mux interface, connects to Lockdown and prints what the
//! phone tells an unpaired host.

use std::time::Duration;

use avio_usbmux::{
    Mux, NusbBulk,
    lockdown::{self, MuxStream, PORT},
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bulk = NusbBulk::open()?;
    println!("mux interface open");
    let mut mux = Mux::start(bulk)?;
    println!("usbmux started");
    let id = mux.connect(PORT, Duration::from_secs(3))?;
    println!("connected to lockdown");
    let mut stream = MuxStream { mux: &mut mux, id };
    println!("QueryType: {}", lockdown::query_type(&mut stream)?);
    let version = lockdown::product_version(&mut stream)?;
    println!("ProductVersion: {version} (usbmux route: {})", lockdown::uses_usbmux(&version));
    Ok(())
}
