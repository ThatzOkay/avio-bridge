//! Small helpers shared by the commands.

use std::{path::PathBuf, process::exit};

pub const DEFAULT_ADDR: &str = "10.10.10.1:42069";

pub fn usage() -> ! {
    eprintln!("usage: avio-linkctl [--addr {DEFAULT_ADDR}] [--key FILE] pair|unpair|kernel|firmware|build|uptime|reboot|disconnect|phone|reset|data|carplay|mfi-cert|mfi-sign [CHALLENGE_HEX]|update-bridge FILE");
    exit(2);
}

pub fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("{what}: {e}");
    exit(1);
}

pub fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

pub fn default_key_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("avio-link/key")
}
