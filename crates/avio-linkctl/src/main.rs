//! Host-side client for an avio-link dongle (stands in for Avio while testing).
//!
//! `avio-linkctl [--addr 10.10.10.1:42069] [--key FILE] <command>`
//!
//! `pair`      give an unpaired dongle the key (a fresh one is generated if the file is missing)
//! System:     `kernel`, `firmware`, `uptime`, `reboot`
//! Android:    `phone` (state of the phone side), `reset` (fresh session),
//!             `data` (opens a session, sends an Android Auto version request through the
//!             tunnel and prints what the phone answers)
//! CarPlay:    `carplay` (starts a wireless session and prints the phone's connections and what
//!             it sends through the tunnel until interrupted; answers nothing)
//! Apple:      `mfi-cert` (the MFi chip's certificate, hex), `mfi-sign [CHALLENGE_HEX]` (a
//!             signature over the challenge, default 20 bytes `00 01 .. 13`, hex)
//!
//! The key defaults to `$XDG_CONFIG_HOME/avio-link/key` (or `~/.config/avio-link/key`). Every
//! command except `pair` authenticates first, as Avio does when the dongle is plugged in.

use std::{
    io::{ErrorKind, Read, Write},
    path::PathBuf,
    process::exit,
    time::Duration,
};

use avio_link_proto::{
    auth::Key,
    client::{Connection, Init},
    commands::android::{self, AndroidCommand, PhoneState},
    commands::mfi::{self, MfiCommand},
    commands::system::{self, SystemCommand},
};

const DEFAULT_ADDR: &str = "10.10.10.1:42069";

fn usage() -> ! {
    eprintln!("usage: avio-linkctl [--addr {DEFAULT_ADDR}] [--key FILE] pair|kernel|firmware|uptime|reboot|phone|reset|data|carplay|mfi-cert|mfi-sign [CHALLENGE_HEX]");
    exit(2);
}

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("{what}: {e}");
    exit(1);
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

fn default_key_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("avio-link/key")
}

fn main() {
    let mut addr = DEFAULT_ADDR.to_string();
    let mut key_file = default_key_file();
    let mut command = None;
    let mut challenge = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--addr" => addr = args.next().unwrap_or_else(|| usage()),
            "--key" => key_file = args.next().unwrap_or_else(|| usage()).into(),
            _ if command.is_none() => command = Some(a),
            _ if challenge.is_none() && command.as_deref() == Some("mfi-sign") => challenge = Some(a),
            _ => usage(),
        }
    }
    let command = command.unwrap_or_else(|| usage());

    let (cmd_type, cmd) = match command.as_str() {
        "pair" => (0, 0),
        "kernel" => (system::COMMAND_TYPE, SystemCommand::KernelVersion as u8),
        "firmware" => (system::COMMAND_TYPE, SystemCommand::FirmwareVersion as u8),
        "uptime" => (system::COMMAND_TYPE, SystemCommand::Uptime as u8),
        "reboot" => (system::COMMAND_TYPE, SystemCommand::Reboot as u8),
        "phone" => (android::COMMAND_TYPE, AndroidCommand::PhoneState as u8),
        "reset" => (android::COMMAND_TYPE, AndroidCommand::ResetSession as u8),
        "data" | "carplay" => (0, 0),
        "mfi-cert" => (mfi::COMMAND_TYPE, MfiCommand::Certificate as u8),
        "mfi-sign" => (mfi::COMMAND_TYPE, MfiCommand::Sign as u8),
        _ => usage(),
    };
    let payload = match (command.as_str(), challenge) {
        ("mfi-sign", Some(hex)) => from_hex(&hex).unwrap_or_else(|| fail("challenge", "not hex")),
        ("mfi-sign", None) => (0..20).collect(),
        _ => Vec::new(),
    };

    let key = match Key::load(&key_file) {
        Ok(key) => key,
        Err(e) if e.kind() == ErrorKind::NotFound && command == "pair" => {
            let key = Key::generate().unwrap_or_else(|e| fail("generate key", e));
            key.save(&key_file).unwrap_or_else(|e| fail(&format!("write {}", key_file.display()), e));
            eprintln!("new key in {}", key_file.display());
            key
        }
        Err(e) => fail(&format!("key {}", key_file.display()), e),
    };

    let mut dongle = Connection::connect(&addr).unwrap_or_else(|e| fail(&format!("connect {addr}"), e));
    let init = dongle.init(&key).unwrap_or_else(|e| fail("init", e));

    if command == "pair" {
        if init == Init::Authenticated {
            println!("already paired with this key");
            return;
        }
        dongle.pair(&key).unwrap_or_else(|e| fail("pair", e));
        println!("paired");
        return;
    }
    if init == Init::Unpaired {
        fail("dongle", "not paired yet, run `avio-linkctl pair` first");
    }

    if command == "data" {
        return data(dongle);
    }
    if command == "carplay" {
        return carplay(dongle);
    }

    // A command that is unknown or fails on the dongle gets no answer, so a timeout says so.
    dongle.set_timeout(Duration::from_secs(5)).ok();
    let reply = dongle.request(cmd_type, cmd, &payload).unwrap_or_else(|e| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => fail("request", "no answer (command unknown or failed on the dongle)"),
        _ => fail("request", e),
    });

    match command.as_str() {
        "uptime" => match <[u8; 4]>::try_from(&reply.payload[..]) {
            Ok(b) => println!("{:.0} s", f32::from_le_bytes(b)),
            Err(_) => println!("unexpected payload {:02x?}", &reply.payload[..]),
        },
        "reboot" => println!("rebooting"),
        "phone" => println!("{:?}", reply.payload.first().copied().map_or(PhoneState::None, PhoneState::from_u8)),
        "reset" => println!("ok"),
        "mfi-cert" | "mfi-sign" => println!("{}", to_hex(&reply.payload)),
        _ => println!("{}", String::from_utf8_lossy(&reply.payload)),
    }
}

/// What Avio does: open a session, then talk Android Auto through the tunnel.
fn data(mut dongle: Connection) {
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

/// What Avio does for wireless CarPlay: open a session and take the phone's connections.
fn carplay(mut dongle: Connection) {
    let state = dongle.open_carplay().unwrap_or_else(|e| fail("open", e));
    println!("session: {state:?}; connect the phone over Bluetooth");
    dongle.set_timeout(Duration::from_secs(3600)).ok();
    loop {
        let frame = dongle.recv_stream().unwrap_or_else(|e| fail("stream", e));
        let text = String::from_utf8_lossy(&frame.bytes[..frame.bytes.len().min(300)]);
        println!("stream {} {:?} {} bytes {text:?}", frame.id, frame.kind, frame.bytes.len());
    }
}
