//! Offers an RFCOMM service (SDP record plus listener) and logs what connecting phones send.
//! `rfcomm_listen UUID CHANNEL [NAME]`

use std::{io::Read, os::fd::AsRawFd, time::Instant};

use avio_bridge_bt::{rfcomm::Listener, sdp};

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let uuid = sdp::parse_uuid(&args.next().expect("uuid")).expect("uuid");
    let channel: u8 = args.next().expect("channel").parse().expect("channel");
    let name = args.next().unwrap_or_else(|| "Avio".into());
    let listener = Listener::bind(channel)?;
    let registration = sdp::register(&sdp::Record { uuid, channel, name: &name })?;
    println!("listening on channel {channel}, record {:#010x}", registration.handle);
    let started = Instant::now();
    loop {
        let (fd, peer) = listener.accept()?;
        println!("[{:>6.1}s] connection from {peer}", started.elapsed().as_secs_f32());
        std::thread::spawn(move || {
            let mut file = std::fs::File::from(fd);
            let mut buf = [0u8; 4096];
            loop {
                match file.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => println!("[{peer}] {n} bytes {:02x?}", &buf[..n.min(48)]),
                }
            }
            println!("[{peer}] closed (fd {})", file.as_raw_fd());
        });
    }
}
