//! Host-side client for an avio-link dongle (stands in for Avio while testing).
//!
//! `avio-linkctl [--addr 10.10.10.1:42069] [--key FILE] <command>`
//!
//! `pair`      give an unpaired dongle the key (a fresh one is generated if the file is missing)
//! `unpair`    make the dongle forget the key, so it can be paired again
//! System:     `kernel`, `firmware`, `build`, `uptime`, `reboot`
//! Phone:      `phone` (state, kind and connection of the phone, Android or iPhone), `watch`
//!             (the same, printed again on every change until interrupted)
//! Android:    `reset` (fresh session),
//!             `data` (opens a session, sends an Android Auto version request through the
//!             tunnel and prints what the phone answers)
//! CarPlay:    `carplay` (starts a wireless session and prints the phone's connections and what
//!             it sends through the tunnel until interrupted; answers nothing)
//! Apple:      `mfi-cert` (the MFi chip's certificate, hex), `mfi-sign [CHALLENGE_HEX]` (a
//!             signature over the challenge, default 20 bytes `00 01 .. 13`, hex)
//!
//! The key defaults to `$XDG_CONFIG_HOME/avio-link/key` (or `~/.config/avio-link/key`). Every
//! command except `pair` authenticates first, as Avio does when the dongle is plugged in.


mod tunnel;
mod carplay;
mod util;

use std::{io::ErrorKind, time::Duration};

use avio_link_proto::{
    auth::Key,
    client::{Connection, Init},
    commands::android::{self, AndroidCommand},
    commands::status::PhoneInfo,
    commands::mfi::{self, MfiCommand},
    commands::system::{self, SystemCommand},
};

use util::{DEFAULT_ADDR, default_key_file, fail, from_hex, to_hex, usage};

fn main() {
    let mut addr = DEFAULT_ADDR.to_string();
    let mut key_file = default_key_file();
    let mut command = None;
    let mut challenge = None;
    let mut image_file = std::path::PathBuf::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--addr" => addr = args.next().unwrap_or_else(|| usage()),
            "--key" => key_file = args.next().unwrap_or_else(|| usage()).into(),
            _ if command.is_none() => command = Some(a),
            _ if challenge.is_none() && command.as_deref() == Some("mfi-sign") => challenge = Some(a),
            _ if image_file.as_os_str().is_empty() && command.as_deref() == Some("update-bridge") => image_file = a.into(),
            _ => usage(),
        }
    }
    let command = command.unwrap_or_else(|| usage());
    if command == "update-bridge" && image_file.as_os_str().is_empty() {
        usage();
    }

    let (cmd_type, cmd) = match command.as_str() {
        "pair" => (0, 0),
        "kernel" => (system::COMMAND_TYPE, SystemCommand::KernelVersion as u8),
        "firmware" => (system::COMMAND_TYPE, SystemCommand::FirmwareVersion as u8),
        "build" => (system::COMMAND_TYPE, SystemCommand::BuildInfo as u8),
        "uptime" => (system::COMMAND_TYPE, SystemCommand::Uptime as u8),
        "reboot" => (system::COMMAND_TYPE, SystemCommand::Reboot as u8),
        "disconnect" => (system::COMMAND_TYPE, SystemCommand::DisconnectPhones as u8),
        "phone" => (android::COMMAND_TYPE, AndroidCommand::PhoneState as u8),
        "reset" => (android::COMMAND_TYPE, AndroidCommand::ResetSession as u8),
        "data" | "carplay" | "watch" | "unpair" | "update-bridge" => (0, 0),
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

    if command == "unpair" {
        dongle.unpair().unwrap_or_else(|e| fail("unpair", e));
        println!("unpaired");
        return;
    }
    if command == "update-bridge" {
        let image = std::fs::read(&image_file).unwrap_or_else(|e| fail(&format!("read {}", image_file.display()), e));
        let mut last = 0;
        dongle
            .update_bridge(&image, |sent| {
                if sent * 10 / image.len() > last {
                    last = sent * 10 / image.len();
                    eprintln!("{} %", last * 10);
                }
            })
            .unwrap_or_else(|e| fail("update-bridge", e));
        println!("installed, the bridge restarts now");
        return;
    }
    if command == "data" {
        return tunnel::data(dongle);
    }
    if command == "watch" {
        return watch(dongle, &addr, &key);
    }
    if command == "carplay" {
        return carplay::carplay(dongle);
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
        "phone" => print_phone(PhoneInfo::decode(&reply.payload)),
        "reset" => println!("ok"),
        "mfi-cert" | "mfi-sign" => println!("{}", to_hex(&reply.payload)),
        _ => println!("{}", String::from_utf8_lossy(&reply.payload)),
    }
}

fn print_phone(info: PhoneInfo) {
    println!("{:?}, {:?}, {:?}", info.state, info.kind, info.transport);
}

/// Prints the phone info now and on every change, on a connection of its own. When the connection
/// drops (the bridge restarts, the cable is replugged) it connects again and goes on.
fn watch(mut dongle: Connection, addr: &str, key: &Key) {
    let mut shown = None;
    loop {
        let error = watch_connection(&mut dongle, &mut shown);
        eprintln!("watch: {error}, reconnecting");
        dongle = loop {
            std::thread::sleep(Duration::from_secs(2));
            let connected = Connection::connect(addr).and_then(|mut c| match c.init(key)? {
                Init::Authenticated => Ok(c),
                Init::Unpaired => Err(std::io::Error::other("the dongle is not paired")),
            });
            if let Ok(c) = connected {
                break c;
            }
        };
    }
}

/// Prints the changes until the connection fails, and returns the error.
fn watch_connection(dongle: &mut Connection, shown: &mut Option<PhoneInfo>) -> std::io::Error {
    let mut show = |info: PhoneInfo| {
        if *shown != Some(info) {
            *shown = Some(info);
            print_phone(info);
        }
    };
    match dongle.watch_phone_info() {
        Ok(info) => show(info),
        Err(e) => return e,
    }
    loop {
        match dongle.next_phone_info() {
            Ok(info) => show(info),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(e) => return e,
        }
    }
}
