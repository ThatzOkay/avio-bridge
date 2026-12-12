use heapless::{CapacityError, Vec};

use crate::shared::{CRC_SIZE, HEADER_SIZE, MAX_PACKET_SIZE, MAX_PAYLOAD_SIZE};


pub mod auth;
pub mod client;
pub mod commands;
pub mod service;
pub mod shared;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub proto_version: u8,
    pub cmd_type: u8,
    pub cmd: u8,
    pub sec: u8,
    pub payload: Vec<u8, MAX_PAYLOAD_SIZE>,
}

pub fn encode(message: &Message) -> Result<Vec<u8, MAX_PACKET_SIZE>, CapacityError> {
    let mut buf = Vec::new();

    buf.extend_from_slice(&shared::MAGIC)?;
    buf.extend_from_slice(&[
        message.proto_version,
        message.cmd_type,
        message.cmd,
        message.sec,
    ])?;
    buf.extend_from_slice(&(message.payload.len() as u16).to_le_bytes())?;
    buf.extend_from_slice(&message.payload)?;

    let crc32 = crc32fast::hash(&buf);

    buf.extend_from_slice(&crc32.to_le_bytes())?;

    Ok(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer bytes than the header (or the whole frame) needs.
    Truncated,
    BadMagic,
    UnsupportedVersion(u8),
    /// The declared payload is bigger than `MAX_PAYLOAD_SIZE`.
    TooLarge,
    BadCrc,
}

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated frame"),
            Self::BadMagic => write!(f, "bad magic"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported protocol version {v}"),
            Self::TooLarge => write!(f, "payload too large"),
            Self::BadCrc => write!(f, "crc mismatch"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// Validates a frame header and returns the payload length it announces. A stream reader
/// uses it to know how much is left to read: `payload length + CRC_SIZE` more bytes.
pub fn payload_len(header: &[u8]) -> Result<usize, DecodeError> {
    let header = header.get(..HEADER_SIZE).ok_or(DecodeError::Truncated)?;

    if header[..4] != shared::MAGIC {
        return Err(DecodeError::BadMagic);
    }
    if header[4] != shared::PROTO_VERSION {
        return Err(DecodeError::UnsupportedVersion(header[4]));
    }

    let len = u16::from_le_bytes([header[8], header[9]]) as usize;
    if len > MAX_PAYLOAD_SIZE {
        return Err(DecodeError::TooLarge);
    }

    Ok(len)
}

/// Decodes one complete frame; bytes after the frame are ignored.
pub fn decode(buf: &[u8]) -> Result<Message, DecodeError> {
    let len = payload_len(buf)?;

    let payload_end = HEADER_SIZE + len;
    let frame = buf.get(..payload_end + CRC_SIZE).ok_or(DecodeError::Truncated)?;

    let (body, crc) = frame.split_at(payload_end);
    if crc32fast::hash(body) != u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]) {
        return Err(DecodeError::BadCrc);
    }

    Ok(Message {
        proto_version: body[4],
        cmd_type: body[5],
        cmd: body[6],
        sec: body[7],
        // Cannot fail: len <= MAX_PAYLOAD_SIZE <= MAX_PACKET_SIZE.
        payload: Vec::from_slice(&body[HEADER_SIZE..]).map_err(|_| DecodeError::TooLarge)?,
    })
}

/// Runs the command a message asks for and builds the answer; `None` for an unknown service
/// or command, or when the command fails.
pub fn run_command(message: &Message) -> Option<Message> {
    let payload = match message.cmd_type {
        commands::system::COMMAND_TYPE => {
            commands::system::run_command(commands::system::SystemCommand::try_from(message.cmd).ok()?, &message.payload)?
        }
        commands::android::COMMAND_TYPE => {
            commands::android::run_command(commands::android::AndroidCommand::try_from(message.cmd).ok()?)?
        }
        _ => return None,
    };

    Some(Message {
        proto_version: message.proto_version,
        cmd_type: message.cmd_type,
        cmd: message.cmd,
        sec: message.sec,
        payload: Vec::from_slice(&payload).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(payload: &[u8]) -> Message {
        Message {
            proto_version: shared::PROTO_VERSION,
            cmd_type: 0x00,
            cmd: 0x02,
            sec: 0,
            payload: Vec::from_slice(payload).unwrap(),
        }
    }

    #[test]
    fn roundtrip() {
        for payload in [&b""[..], b"1.2.3"] {
            let frame = encode(&message(payload)).unwrap();
            let m = decode(&frame).unwrap();
            assert_eq!((m.cmd_type, m.cmd, m.sec), (0x00, 0x02, 0));
            assert_eq!(&m.payload[..], payload);
        }
    }

    #[test]
    fn truncated_frames_do_not_panic() {
        let frame = encode(&message(b"hello")).unwrap();
        for n in 0..frame.len() {
            assert!(decode(&frame[..n]).is_err(), "{n} bytes decoded");
        }
    }

    #[test]
    fn rejects_corruption() {
        let mut frame = encode(&message(b"hello")).unwrap();
        let last = frame.len() - 1;
        frame[last] ^= 1;
        assert_eq!(decode(&frame).err(), Some(DecodeError::BadCrc));

        let mut frame = encode(&message(b"")).unwrap();
        frame[0] = b'X';
        assert_eq!(decode(&frame).err(), Some(DecodeError::BadMagic));

        let mut frame = encode(&message(b"")).unwrap();
        frame[4] = 9;
        assert_eq!(decode(&frame).err(), Some(DecodeError::UnsupportedVersion(9)));

        let mut frame = encode(&message(b"")).unwrap();
        frame[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(decode(&frame).err(), Some(DecodeError::TooLarge));
    }
}
