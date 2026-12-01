//! Which Bluetooth daemon the rootfs has. The stock-derived rootfs ships BlueZ 4 (`hcid`, a private
//! SDP socket, `org.bluez.Agent`); the Buildroot image ships BlueZ 5 (`bluetoothd`, `Profile1`,
//! `Agent1`). The bridge picks one when it first needs to know and keeps it.

use std::{path::Path, sync::OnceLock};

/// `hcid` is the BlueZ 4 daemon; the BlueZ 5 userland has no such binary.
const HCID: &str = "/usr/sbin/hcid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Bluez4,
    Bluez5,
}

/// `BLUEZ=4` or `BLUEZ=5` in the environment overrides the detection (for tests on a PC).
pub fn current() -> Backend {
    static BACKEND: OnceLock<Backend> = OnceLock::new();
    *BACKEND.get_or_init(|| {
        let chosen = detect(std::env::var("BLUEZ").ok().as_deref(), Path::new(HCID).exists());
        eprintln!("bt: using BlueZ {}", if chosen == Backend::Bluez4 { 4 } else { 5 });
        chosen
    })
}

fn detect(forced: Option<&str>, hcid_present: bool) -> Backend {
    match forced {
        Some("4") => Backend::Bluez4,
        Some("5") => Backend::Bluez5,
        _ if hcid_present => Backend::Bluez4,
        _ => Backend::Bluez5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_daemon_the_rootfs_has() {
        assert_eq!(detect(None, true), Backend::Bluez4);
        assert_eq!(detect(None, false), Backend::Bluez5);
        assert_eq!(detect(Some("5"), true), Backend::Bluez5);
        assert_eq!(detect(Some("4"), false), Backend::Bluez4);
        assert_eq!(detect(Some("x"), false), Backend::Bluez5);
    }
}
