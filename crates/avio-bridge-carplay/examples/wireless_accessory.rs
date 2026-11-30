//! Runs the wireless CarPlay accessory on the dongle: SDP records for the iAP (channel 3) and
//! CarPlay (channel 5) services, and one iAP2 session per phone that connects to the iAP channel.
//! `wireless_accessory [NAME]`

use std::{thread, time::Instant};

use avio_bridge_bt::{rfcomm::Listener, sdp};
use avio_bridge_carplay::{accessory, mfi::ChipAuth, session};

const IAP_UUID: &str = "00000000-deca-fade-deca-deafdecacaff";
const CARPLAY_UUID: &str = "ec884348-cd41-40a2-9727-575d50bf1fd3";
const IAP_CHANNEL: u8 = 3;
const CARPLAY_CHANNEL: u8 = 5;

fn main() -> std::io::Result<()> {
    let name = std::env::args().nth(1).unwrap_or_else(|| "Avio".into());
    let acc = accessory::discover(&name)?;
    println!("{acc:?}");
    let started = Instant::now();
    let log = move |line: &str| println!("[{:>7.2}s] {line}", started.elapsed().as_secs_f32());

    let services = [(IAP_UUID, IAP_CHANNEL, "Wireless iAP"), (CARPLAY_UUID, CARPLAY_CHANNEL, "Wireless CarPlay")];
    let mut records = Vec::new();
    for (uuid, channel, name) in services {
        let uuid = sdp::parse_uuid(uuid).expect("uuid");
        records.push(sdp::register(&sdp::Record { uuid, channel, name })?);
    }

    let carplay = Listener::bind(CARPLAY_CHANNEL)?;
    thread::spawn(move || {
        while let Ok((fd, peer)) = carplay.accept() {
            println!("CarPlay channel: connection from {peer}");
            std::mem::forget(fd);
        }
    });

    // What the phone does on the AirPlay port after CarPlayStartSession: log it, answer nothing.
    let airplay = std::net::TcpListener::bind(("::", acc.port as u16))?;
    thread::spawn(move || {
        while let Ok((mut stream, peer)) = airplay.accept() {
            log(&format!("AirPlay port: connection from {peer}"));
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = std::io::Read::read(&mut stream, &mut buf) {
                    log(&format!("AirPlay {peer}: {n} bytes {:?}", String::from_utf8_lossy(&buf[..n.min(400)])));
                }
                log(&format!("AirPlay {peer}: closed"));
            });
        }
    });

    let iap = Listener::bind(IAP_CHANNEL)?;
    loop {
        let (fd, peer) = iap.accept()?;
        log(&format!("iAP connection from {peer}"));
        let acc = acc.clone();
        thread::spawn(move || {
            let result = session::run_wireless(fd, &acc, &mut ChipAuth, &log, &|| ());
            log(&format!("session ended: {result:?}"));
        });
    }
}
