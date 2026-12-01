// The framing follows LIVI's `livi-cp` event channel (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! The event channel: a second encrypted RTSP-style connection on which the phone sends events and the
//! accessory sends commands, among them the HID reports of the touchscreen.

use plist::{Dictionary, Value};

use crate::{
    control_cipher::{AuthFailed, ControlCipher},
    info::{TOUCH_CONTACTS, TOUCH_HID_UID},
    rtsp::{self, Response},
    session_keys,
    setup,
};

const PLIST: &str = "application/x-apple-binary-plist";

#[derive(Debug, PartialEq, Eq)]
pub enum EventError {
    Auth,
    TooLarge,
}

impl From<AuthFailed> for EventError {
    fn from(_: AuthFailed) -> Self {
        Self::Auth
    }
}

/// One finger on the touchscreen, in the display's pixels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    pub x: u16,
    pub y: u16,
    pub down: bool,
}

/// The input report of the touch HID device: per finger the transducer index, the touch bit and the
/// 16-bit X and Y, in the order the descriptor lists them. Fingers not given are reported lifted.
pub fn touch_report(contacts: &[Contact]) -> Vec<u8> {
    let mut report = Vec::with_capacity(TOUCH_CONTACTS * 6);
    for index in 0..TOUCH_CONTACTS {
        let c = contacts.get(index).copied().unwrap_or(Contact { x: 0, y: 0, down: false });
        report.push(index as u8);
        report.push(u8::from(c.down));
        report.extend_from_slice(&c.x.to_le_bytes());
        report.extend_from_slice(&c.y.to_le_bytes());
    }
    report
}

pub struct EventChannel {
    cipher: ControlCipher,
    sealed: Vec<u8>,
    plain: Vec<u8>,
    cseq: u32,
}

impl EventChannel {
    pub fn new(shared: &[u8]) -> Self {
        let (read, write) = session_keys::events(shared);
        Self { cipher: ControlCipher::new(read, write), sealed: Vec::new(), plain: Vec::new(), cseq: 0 }
    }

    /// Takes the phone's bytes; returns what to send back (its requests answered) and the requests.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<(Vec<u8>, Vec<rtsp::Request>), EventError> {
        self.sealed.extend_from_slice(chunk);
        self.cipher.open(&mut self.sealed, &mut self.plain)?;
        let (messages, rest) = rtsp::parse(&self.plain).map_err(|_| EventError::TooLarge)?;
        self.plain = rest;
        let mut out = Vec::new();
        let mut requests = Vec::new();
        for msg in messages {
            // The phone's answers to our commands carry a protocol where a method would be.
            if msg.method.starts_with("RTSP/") || msg.method.starts_with("HTTP/") {
                continue;
            }
            let answer = rtsp::build_response(&msg, Response { status: Some(200), ..Default::default() });
            out.extend(self.cipher.encrypt(&answer));
            requests.push(msg);
        }
        Ok((out, requests))
    }

    /// A `hidSendReport` command for the HID device `uid`, sealed for the wire.
    pub fn hid_report(&mut self, uid: u32, report: &[u8]) -> Vec<u8> {
        let mut d = Dictionary::new();
        d.insert("type".into(), Value::String("hidSendReport".into()));
        d.insert("uuid".into(), Value::String(format!("{uid:x}")));
        d.insert("hidReport".into(), Value::Data(report.to_vec()));
        self.command(d)
    }

    pub fn touch(&mut self, contacts: &[Contact]) -> Vec<u8> {
        self.hid_report(TOUCH_HID_UID, &touch_report(contacts))
    }

    fn command(&mut self, body: Dictionary) -> Vec<u8> {
        self.cseq += 1;
        let payload = setup::encode(body);
        let mut msg =
            format!("POST /command RTSP/1.0\r\nContent-Type: {PLIST}\r\nContent-Length: {}\r\nCSeq: {}\r\n\r\n", payload.len(), self.cseq)
                .into_bytes();
        msg.extend_from_slice(&payload);
        self.cipher.encrypt(&msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_lists_every_finger_and_lifts_the_missing_ones() {
        let report = touch_report(&[Contact { x: 0x0102, y: 0x0304, down: true }]);
        assert_eq!(report, [0, 1, 0x02, 0x01, 0x04, 0x03, 1, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn a_command_is_sealed_with_the_write_key_and_counts_up() {
        let shared = [7u8; 32];
        let mut ours = EventChannel::new(&shared);
        let first = ours.touch(&[]);
        let second = ours.touch(&[]);
        assert_ne!(first, second);
        assert!(first.len() > 18);
    }
}
