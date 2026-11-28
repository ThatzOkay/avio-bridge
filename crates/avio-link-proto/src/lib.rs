//! Control channel between Avio (host) and an avio-link dongle, carried as 64-byte
//! vendor-defined HID reports (usage page 0xFF00, no report id).
//!
//! Report layout: `[0]` type, `[1]` sequence number (per sender), `[2..]` payload,
//! zero padded to [`REPORT_LEN`].

pub const REPORT_LEN: usize = 64;
pub const MAGIC: [u8; 4] = *b"AVLK";
pub const PROTO_VERSION: u8 = 1;

/// Capability bits in `Hello::caps`.
pub mod caps {
    pub const SETTINGS: u16 = 1 << 0;
    pub const ANDROID_AUTO: u16 = 1 << 1;
    pub const CARPLAY: u16 = 1 << 2;
}

pub mod kind {
    pub const HELLO: u8 = 0x01;
    pub const STATUS: u8 = 0x02;
    pub const SESSION_START: u8 = 0x03;
    pub const READY: u8 = 0x04;
    pub const SESSION_END: u8 = 0x05;
    pub const GET_INFO: u8 = 0x06;
    pub const INFO: u8 = 0x07;
}

/// State of the phone side as seen by the dongle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhoneState {
    None = 0,
    Armed = 1,
    Live = 2,
}

impl PhoneState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Armed,
            2 => Self::Live,
            _ => Self::None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// Identity: both sides send it; the dongle answers a host `Hello` with its own and
    /// also sends one when the host attaches. `name` is the dongle's own name.
    Hello { proto: u8, caps: u16, name: String },
    /// Dongle to host, about once a second while attached.
    Status { phone: PhoneState, wifi_clients: u8, uptime_s: u32 },
    /// Host to dongle: a fresh Android Auto/CarPlay session is about to start; the dongle
    /// resets and re-arms the phone side, then answers `Ready`.
    SessionStart,
    Ready,
    /// Host to dongle: the host session ended; the dongle resets the phone side.
    SessionEnd,
    /// Host to dongle: ask for the firmware version.
    GetInfo,
    /// Dongle to host: avio-link firmware version (e.g. `0.1.0+abc1234`) and kernel release.
    Info { fw: String, kernel: String },
}

pub type Report = [u8; REPORT_LEN];

impl Message {
    pub fn encode(&self, seq: u8) -> Report {
        let mut r = [0u8; REPORT_LEN];
        r[1] = seq;
        match self {
            Message::Hello { proto, caps, name } => {
                r[0] = kind::HELLO;
                r[2..6].copy_from_slice(&MAGIC);
                r[6] = *proto;
                r[7..9].copy_from_slice(&caps.to_le_bytes());
                let n = name.as_bytes();
                let n = &n[..n.len().min(REPORT_LEN - 10)];
                r[9] = n.len() as u8;
                r[10..10 + n.len()].copy_from_slice(n);
            }
            Message::Status { phone, wifi_clients, uptime_s } => {
                r[0] = kind::STATUS;
                r[2] = *phone as u8;
                r[3] = *wifi_clients;
                r[4..8].copy_from_slice(&uptime_s.to_le_bytes());
            }
            Message::SessionStart => r[0] = kind::SESSION_START,
            Message::Ready => r[0] = kind::READY,
            Message::SessionEnd => r[0] = kind::SESSION_END,
            Message::GetInfo => r[0] = kind::GET_INFO,
            Message::Info { fw, kernel } => {
                r[0] = kind::INFO;
                let fw = &fw.as_bytes()[..fw.len().min(30)];
                let kernel = &kernel.as_bytes()[..kernel.len().min(28)];
                r[2] = fw.len() as u8;
                r[3..3 + fw.len()].copy_from_slice(fw);
                let k = 3 + fw.len();
                r[k] = kernel.len() as u8;
                r[k + 1..k + 1 + kernel.len()].copy_from_slice(kernel);
            }
        }
        r
    }

    /// Returns the sequence number and message, or `None` for unknown or malformed reports.
    pub fn decode(r: &[u8]) -> Option<(u8, Message)> {
        if r.len() < 2 {
            return None;
        }
        let seq = r[1];
        let msg = match r[0] {
            kind::HELLO => {
                if r.len() < 10 || r[2..6] != MAGIC {
                    return None;
                }
                let n = r[9] as usize;
                let name = String::from_utf8_lossy(r.get(10..10 + n)?).into_owned();
                Message::Hello { proto: r[6], caps: u16::from_le_bytes([r[7], r[8]]), name }
            }
            kind::STATUS => {
                if r.len() < 8 {
                    return None;
                }
                Message::Status {
                    phone: PhoneState::from_u8(r[2]),
                    wifi_clients: r[3],
                    uptime_s: u32::from_le_bytes([r[4], r[5], r[6], r[7]]),
                }
            }
            kind::SESSION_START => Message::SessionStart,
            kind::READY => Message::Ready,
            kind::SESSION_END => Message::SessionEnd,
            kind::GET_INFO => Message::GetInfo,
            kind::INFO => {
                let n = *r.get(2)? as usize;
                let fw = String::from_utf8_lossy(r.get(3..3 + n)?).into_owned();
                let kn = *r.get(3 + n)? as usize;
                let kernel = String::from_utf8_lossy(r.get(4 + n..4 + n + kn)?).into_owned();
                Message::Info { fw, kernel }
            }
            _ => return None,
        };
        Some((seq, msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let msgs = [
            Message::Hello { proto: PROTO_VERSION, caps: caps::SETTINGS | caps::ANDROID_AUTO, name: "Avio Link".into() },
            Message::Status { phone: PhoneState::Live, wifi_clients: 2, uptime_s: 123_456 },
            Message::SessionStart,
            Message::Ready,
            Message::SessionEnd,
            Message::GetInfo,
            Message::Info { fw: "0.1.0+abc1234".into(), kernel: "6.18.39".into() },
        ];
        for (i, m) in msgs.iter().enumerate() {
            let r = m.encode(i as u8);
            assert_eq!(r.len(), REPORT_LEN);
            assert_eq!(Message::decode(&r), Some((i as u8, m.clone())));
        }
    }

    #[test]
    fn rejects_bad_magic_and_unknown() {
        let mut r = Message::Hello { proto: 1, caps: 0, name: String::new() }.encode(0);
        r[2] = b'X';
        assert_eq!(Message::decode(&r), None);
        assert_eq!(Message::decode(&[0xee, 0]), None);
        assert_eq!(Message::decode(&[]), None);
    }
}
