//! Host-side probe for an avio-link dongle (stands in for Avio while testing).
//!
//! `avio-linkctl [--dev /dev/hidrawN] probe`    send Hello, print what the dongle says for 4 s
//! `avio-linkctl [--dev /dev/hidrawN] info`     ask for the firmware version
//! `avio-linkctl [--dev /dev/hidrawN] session`  send SessionStart, wait for Ready
//!
//! Without `--dev` it looks for a hidraw device whose name contains "Avio Link".

use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    time::{Duration, Instant},
};

use avio_link_proto::{Message, PROTO_VERSION, REPORT_LEN, caps};

const O_NONBLOCK: i32 = 0o4000;

fn find_dev() -> Option<String> {
    for e in fs::read_dir("/sys/class/hidraw").ok()?.flatten() {
        let uevent = fs::read_to_string(e.path().join("device/uevent")).unwrap_or_default();
        if uevent.lines().any(|l| l.starts_with("HID_NAME=") && l.contains("Avio Link")) {
            return Some(format!("/dev/{}", e.file_name().to_string_lossy()));
        }
    }
    None
}

fn main() {
    let mut dev = None;
    let mut cmd = "probe".to_string();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if a == "--dev" {
            dev = args.next();
        } else {
            cmd = a;
        }
    }
    let dev = dev.or_else(find_dev).unwrap_or_else(|| {
        eprintln!("no avio-link dongle found (HID name containing \"Avio Link\"); pass --dev");
        std::process::exit(1);
    });
    let mut f = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open(&dev).unwrap_or_else(|e| {
        eprintln!("open {dev}: {e}");
        std::process::exit(1);
    });
    println!("using {dev}");

    let mut seq = 0u8;
    let mut send = |f: &mut fs::File, m: Message| {
        f.write_all(&m.encode(seq)).expect("hid write");
        seq = seq.wrapping_add(1);
    };
    send(&mut f, Message::Hello { proto: PROTO_VERSION, caps: caps::SETTINGS | caps::ANDROID_AUTO, name: "Avio".into() });
    if cmd == "session" {
        send(&mut f, Message::SessionStart);
    }
    if cmd == "info" {
        send(&mut f, Message::GetInfo);
    }
    let until = Instant::now() + Duration::from_secs(if cmd == "session" { 10 } else { 4 });
    let mut buf = [0u8; REPORT_LEN];
    while Instant::now() < until {
        match f.read(&mut buf) {
            Ok(n) if n > 0 => match Message::decode(&buf[..n]) {
                Some((s, m)) => {
                    println!("#{s} {m:?}");
                    if cmd == "info" && matches!(m, Message::Info { .. }) {
                        return;
                    }
                    if cmd == "session" && m == Message::Ready {
                        println!("session ready");
                        return;
                    }
                }
                None => println!("unknown report {:02x?}", &buf[..8]),
            },
            _ => std::thread::sleep(Duration::from_millis(20)),
        }
    }
    if cmd == "session" {
        eprintln!("no Ready within 10 s");
        std::process::exit(1);
    }
}
