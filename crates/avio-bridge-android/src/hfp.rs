// The hands-free exchange follows LIVI's `livi-hfp` (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! A minimal Hands-Free unit. Android Auto starts its wireless service when a car kit has connected to the
//! phone's Hands-Free Gateway has connected to a car kit: the dongle offers a Hands-Free service, accepts the
//! phone's connection to it and finishes the service-level connection.

use std::{
    fs::File,
    io::{self, Read, Write},
};

/// What this unit supports: echo cancelling, voice recognition and call waiting.
const HF_FEATURES: u32 = (1 << 2) | (1 << 3) | (1 << 4);

/// The commands of the service-level connection, one answer at a time.
#[derive(Default)]
pub struct Slc {
    ag_features: u32,
    sent_cind_test: bool,
    sent_cind_read: bool,
    sent_cmer: bool,
    established: bool,
}

impl Slc {
    pub fn established(&self) -> bool {
        self.established
    }

    pub fn hello() -> String {
        format!("AT+BRSF={HF_FEATURES}\r")
    }

    /// The reply to one line from the phone: the next command, if the exchange has one.
    pub fn on_line(&mut self, line: &str) -> Option<String> {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("+BRSF:") {
            self.ag_features = v.trim().parse().unwrap_or(self.ag_features);
            return None;
        }
        if line != "OK" || self.established {
            return None;
        }
        if self.ag_features > 0 && !self.sent_cind_test {
            self.sent_cind_test = true;
            return Some("AT+CIND=?\r".into());
        }
        if self.sent_cind_test && !self.sent_cind_read {
            self.sent_cind_read = true;
            return Some("AT+CIND?\r".into());
        }
        if self.sent_cind_read && !self.sent_cmer {
            self.sent_cmer = true;
            return Some("AT+CMER=3,0,0,1\r".into());
        }
        if self.sent_cmer {
            self.established = true;
        }
        None
    }
}

/// Runs the service-level connection on the link a phone opened to our Hands-Free service, until it ends.
pub fn serve(mut link: File, peer: &str, log: &dyn Fn(&str)) -> io::Result<()> {
    link.write_all(Slc::hello().as_bytes())?;
    let mut slc = Slc::default();
    let mut pending = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        let n = link.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        pending.extend_from_slice(&chunk[..n]);
        while let Some(end) = pending.iter().position(|b| *b == b'\r') {
            let line = String::from_utf8_lossy(&pending[..end]).into_owned();
            pending.drain(..=end);
            let was = slc.established();
            if let Some(next) = slc.on_line(&line) {
                link.write_all(next.as_bytes())?;
            }
            if slc.established() && !was {
                log(&format!("{peer}: hands-free link established"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exchange_runs_to_an_established_link() {
        let mut slc = Slc::default();
        assert_eq!(Slc::hello(), "AT+BRSF=28\r");
        assert_eq!(slc.on_line("+BRSF: 4095"), None);
        assert_eq!(slc.on_line("OK").as_deref(), Some("AT+CIND=?\r"));
        assert_eq!(slc.on_line("+CIND: (\"service\",(0,1))"), None);
        assert_eq!(slc.on_line("OK").as_deref(), Some("AT+CIND?\r"));
        assert_eq!(slc.on_line("OK").as_deref(), Some("AT+CMER=3,0,0,1\r"));
        assert!(!slc.established());
        assert_eq!(slc.on_line("OK"), None);
        assert!(slc.established());
    }
}
