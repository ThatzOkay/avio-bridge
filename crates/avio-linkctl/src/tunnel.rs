//! `data`: an Android Auto version request through the tunnel.

use std::{io::{Read, Write}, process::exit, time::Duration};

use avio_link_proto::{client::Connection, commands::android::PhoneState};

use crate::util::fail;

/// What Avio does: open a session, then talk Android Auto through the tunnel.
pub fn data(mut dongle: Connection) {
    let state = dongle.open_android().unwrap_or_else(|e| fail("open", e));
    println!("session: {state:?}");
    if state != PhoneState::Armed {
        fail("open", "no phone on the dongle");
    }
    let (mut rx, mut tx) = dongle.into_data().unwrap_or_else(|e| fail("data", e));

    // VERSION_REQUEST: channel 0, flags 0x03, length 6, message type 1, version 1.7.
    let request = [0x00, 0x03, 0x00, 0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x07];
    tx.write_all(&request).unwrap_or_else(|e| fail("write", e));
    println!("sent    {request:02x?}");

    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        match rx.read(&mut buf) {
            Ok(n) if n > 0 => println!("phone   {:02x?}", &buf[..n]),
            Ok(_) => println!("dongle closed the connection"),
            Err(e) => println!("read: {e}"),
        }
    });
    std::thread::sleep(Duration::from_secs(5));
    if !reader.is_finished() {
        println!("no answer within 5 s");
    }
    exit(0);
}
