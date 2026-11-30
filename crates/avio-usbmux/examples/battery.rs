//! Hardware check: what the phone says about charging, over a paired Lockdown session.
//! Usage: battery <pair-record-dir> [charge-current-mA]

use std::time::Duration;

use avio_usbmux::{
    Mux, NusbBulk,
    lockdown::{self, MuxStream, PORT},
    pair::PairRecord,
    tls::TlsStream,
};
use plist::Value;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args().nth(1).ok_or("usage: battery <pair-record-dir>")?;
    let record = PairRecord::load(std::path::Path::new(&dir))?;
    let bulk = NusbBulk::open()?;
    if let Some(ma) = std::env::args().nth(2).and_then(|a| a.parse::<u16>().ok()) {
        bulk.request_charge_current(ma)?;
        println!("asked for {ma} mA");
        std::thread::sleep(Duration::from_secs(2));
    }
    let mut mux = Mux::start(bulk)?;
    let id = mux.connect(PORT, Duration::from_secs(3))?;
    let mut plain = MuxStream { mux: &mut mux, id };
    lockdown::start_session(&mut plain, &record.host_id, &record.system_buid)?;
    let mut tls = TlsStream::connect(plain, &record.identity)?;
    for domain in ["com.apple.mobile.battery"] {
        let reply = lockdown::exchange(&mut tls, "GetValue", [("Domain", Value::from(domain))])?;
        println!("{domain}: {:?}", reply.get("Value"));
    }
    for key in ["ProductType", "ProductVersion"] {
        println!("{key}: {:?}", lockdown::get_value(&mut tls, key)?);
    }
    Ok(())
}
