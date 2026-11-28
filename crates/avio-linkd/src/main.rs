//! Dongle-side control daemon: answers the host over the HID gadget function.
//!
//! - sends `Hello` when the host attaches and whenever the host sends one (identity),
//! - sends `Status` once a second while the USB-C gadget is `configured` (presence),
//! - on `SessionStart` runs `<hooks>/session-start` (reset and re-arm the phone side)
//!   and then answers `Ready`; on `SessionEnd`, or when the cable goes away during a
//!   session, runs `<hooks>/session-end`.
//!
//! Phone state is read from `/tmp/avio-link/phone-state` (`0` none, `1` armed, `2` live),
//! written by the relay (`avio-bridge`).

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc::{self, RecvTimeoutError},
    thread,
    time::{Duration, Instant},
};

use avio_link_proto::{Message, PhoneState, PROTO_VERSION, REPORT_LEN, caps};

const O_NONBLOCK: i32 = 0o4000;
const PHONE_STATE: &str = "/tmp/avio-link/phone-state";

struct Config {
    hid: PathBuf,
    hooks: PathBuf,
    name: String,
}

fn config() -> Config {
    let mut hid = PathBuf::from("/dev/hidg0");
    let mut hooks = PathBuf::from("/etc/avio-link/hooks");
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--hid" => hid = args.next().expect("--hid needs a path").into(),
            "--hooks" => hooks = args.next().expect("--hooks needs a path").into(),
            _ => {
                eprintln!("usage: avio-linkd [--hid /dev/hidg0] [--hooks /etc/avio-link/hooks]");
                std::process::exit(2);
            }
        }
    }
    let name = fs::read_to_string("/etc/avio-link/name")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Avio Link".into());
    Config { hid, hooks, name }
}

/// True when any USB device controller (the USB-C gadget port; the other port is a host)
/// reports `configured`, i.e. the head unit has enumerated us.
fn host_attached() -> bool {
    let Ok(dir) = fs::read_dir("/sys/class/udc") else { return false };
    dir.flatten().any(|e| fs::read_to_string(e.path().join("state")).is_ok_and(|s| s.trim() == "configured"))
}

fn uptime_s() -> u32 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split('.').next()?.parse().ok())
        .unwrap_or(0)
}

/// Wi-Fi clients: completed ARP entries on wlan0 (flag 0x2).
fn wifi_clients() -> u8 {
    let Ok(s) = fs::read_to_string("/proc/net/arp") else { return 0 };
    let n = s
        .lines()
        .skip(1)
        .filter(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() >= 6 && f[5] == "wlan0" && f[2] == "0x2"
        })
        .count();
    n.min(255) as u8
}

fn phone_state() -> PhoneState {
    fs::read_to_string(PHONE_STATE)
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .map(PhoneState::from_u8)
        .unwrap_or(PhoneState::None)
}

/// Firmware version: `/etc/avio-link/version` (written by the image build), else the
/// crate version.
fn fw_version() -> String {
    fs::read_to_string("/etc/avio-link/version")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string())
}

fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn run_hook(dir: &Path, name: &str) {
    let p = dir.join(name);
    if !p.exists() {
        return;
    }
    match Command::new(&p).status() {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("hook {name}: {s}"),
        Err(e) => eprintln!("hook {name}: {e}"),
    }
}

struct Out {
    f: File,
    seq: u8,
    busy: bool,
}

impl Out {
    /// Non-blocking send. `patient` retries for up to 500 ms, otherwise a busy IN
    /// endpoint just drops the report (used for periodic status).
    fn send(&mut self, m: &Message, patient: bool) {
        let r = m.encode(self.seq);
        self.seq = self.seq.wrapping_add(1);
        let t = Instant::now();
        loop {
            match self.f.write(&r) {
                Ok(_) => {
                    if self.busy {
                        eprintln!("hid: host is reading again");
                        self.busy = false;
                    }
                    return;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !patient || t.elapsed() > Duration::from_millis(500) {
                        // The host only polls the IN endpoint while something has the
                        // hidraw node open; log the change once, not every report.
                        if !self.busy {
                            eprintln!("hid: host is not reading, dropping reports");
                            self.busy = true;
                        }
                        return;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => {
                    eprintln!("hid write: {e}");
                    return;
                }
            }
        }
    }
}

fn main() {
    let cfg = config();
    let mut rd = OpenOptions::new().read(true).open(&cfg.hid).unwrap_or_else(|e| {
        eprintln!("open {}: {e}", cfg.hid.display());
        std::process::exit(1);
    });
    let wr = OpenOptions::new().write(true).custom_flags(O_NONBLOCK).open(&cfg.hid).unwrap_or_else(|e| {
        eprintln!("open {} for write: {e}", cfg.hid.display());
        std::process::exit(1);
    });
    let mut out = Out { f: wr, seq: 0, busy: false };

    let (tx, rx) = mpsc::channel::<Message>();
    thread::spawn(move || {
        let mut buf = [0u8; REPORT_LEN];
        loop {
            match rd.read(&mut buf) {
                Ok(n) if n > 0 => {
                    if let Some((_, m)) = Message::decode(&buf[..n]) {
                        if tx.send(m).is_err() {
                            return;
                        }
                    }
                }
                Ok(_) => thread::sleep(Duration::from_millis(100)),
                Err(e) => {
                    eprintln!("hid read: {e}");
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
    });

    let hello = Message::Hello {
        proto: PROTO_VERSION,
        caps: caps::SETTINGS | caps::ANDROID_AUTO,
        name: cfg.name.clone(),
    };
    let mut attached = false;
    let mut in_session = false;
    let mut next_status = Instant::now();
    eprintln!("avio-linkd up on {} as {:?}", cfg.hid.display(), cfg.name);

    loop {
        let wait = next_status.saturating_duration_since(Instant::now()).max(Duration::from_millis(10));
        match rx.recv_timeout(wait) {
            Ok(Message::Hello { .. }) => out.send(&hello, true),
            Ok(Message::GetInfo) => out.send(&Message::Info { fw: fw_version(), kernel: kernel_release() }, true),
            Ok(Message::SessionStart) => {
                run_hook(&cfg.hooks, "session-start");
                in_session = true;
                out.send(&Message::Ready, true);
            }
            Ok(Message::SessionEnd) => {
                run_hook(&cfg.hooks, "session-end");
                in_session = false;
            }
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        if Instant::now() >= next_status {
            next_status = Instant::now() + Duration::from_secs(1);
            let now_attached = host_attached();
            if now_attached && !attached {
                out.send(&hello, true);
            }
            if !now_attached && attached && in_session {
                eprintln!("host went away during a session");
                run_hook(&cfg.hooks, "session-end");
                in_session = false;
            }
            attached = now_attached;
            if attached {
                out.send(
                    &Message::Status { phone: phone_state(), wifi_clients: wifi_clients(), uptime_s: uptime_s() },
                    false,
                );
            }
        }
    }
}
