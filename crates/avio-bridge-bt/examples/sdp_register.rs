//! Registers an iAP2-style record for 60 s so `sdptool browse local` can show it.
use avio_bridge_bt::sdp;

fn main() -> std::io::Result<()> {
    let uuid = sdp::parse_uuid(&std::env::args().nth(1).unwrap_or_else(|| "00000000-deca-fade-deca-deafdecacaff".into())).expect("uuid");
    let channel: u8 = std::env::args().nth(2).map_or(3, |c| c.parse().expect("channel"));
    let registration = sdp::register(&sdp::Record { uuid, channel, name: "Avio test" })?;
    println!("registered, handle {:#010x}; keeping it for 60 s", registration.handle);
    std::thread::sleep(std::time::Duration::from_secs(60));
    Ok(())
}
