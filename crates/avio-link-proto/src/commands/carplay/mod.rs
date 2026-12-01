//! Wireless CarPlay on the dongle (`avio-bridge-carplay`): the dongle runs the Bluetooth and
//! iAP2 side and the Wi-Fi access point; Avio runs the AirPlay stack. Once the phone is told to
//! start CarPlay it connects to the dongle's Wi-Fi address, and every TCP connection it makes
//! is tunnelled to Avio as [`CarplayCommand::Stream`] frames over the authenticated control
//! connection, the way Android Auto's bytes travel as `Data` frames.

use crate::{auth::TAG_LEN, service::ServiceType, shared::MAX_PAYLOAD_SIZE};

pub const COMMAND_TYPE: u8 = ServiceType::Carplay as u8;

#[repr(u8)]
pub enum CarplayCommand {
    /// Answers one byte, a [`CarplayState`].
    State = 0x01,
    /// Starts a wireless session: the dongle starts accepting the phone's Bluetooth connection.
    /// Answers one byte, the [`CarplayState`]. `Stream` frames are dropped until it was sent.
    Open = 0x02,
    /// Ends the session and the streams of it; answers an empty payload.
    Close = 0x03,
    /// A frame of a tunnelled connection, in both directions; never answered. See [`Stream`].
    /// Only accepted on an authenticated connection (see [`crate::auth`]).
    Stream = 0x04,
    /// Avio to dongle: the phone's UDP timing port (2 bytes, LE) from the session SETUP. The dongle
    /// drives the clock sync against it and answers the phone's timing requests on its own timing
    /// port; never answered. Only accepted on an authenticated connection with a session open.
    Timing = 0x05,
}

impl TryFrom<u8> for CarplayCommand {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        match value {
            0x01 => Ok(Self::State),
            0x02 => Ok(Self::Open),
            0x03 => Ok(Self::Close),
            0x04 => Ok(Self::Stream),
            0x05 => Ok(Self::Timing),
            _ => Err(()),
        }
    }
}

/// How far a wireless session has come, as seen by the dongle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CarplayState {
    /// No session wanted: the dongle does not listen for the phone.
    Idle = 0,
    /// Listening for the phone's Bluetooth connection.
    Waiting = 1,
    /// A phone is connected over iAP2 and is being identified and authenticated.
    Connected = 2,
    /// The phone was told to start CarPlay; its AirPlay connections arrive as streams.
    Started = 3,
}

impl CarplayState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Waiting,
            2 => Self::Connected,
            3 => Self::Started,
            _ => Self::Idle,
        }
    }
}

/// What a [`Stream`] frame does to its connection.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    /// Dongle to Avio: the phone opened a connection to the given local port (2 bytes, LE).
    Open = 1,
    /// Bytes of the connection, in both directions.
    Data = 2,
    /// The connection ended, from either side.
    Close = 3,
}

impl TryFrom<u8> for StreamKind {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        match value {
            1 => Ok(Self::Open),
            2 => Ok(Self::Data),
            3 => Ok(Self::Close),
            _ => Err(()),
        }
    }
}

/// Stream id (2 bytes, LE) and [`StreamKind`] (1 byte) in front of the bytes.
pub const STREAM_HEADER: usize = 3;

/// Most bytes one `Data` frame carries: a frame minus its authentication tag and header.
pub const MAX_STREAM_DATA: usize = MAX_PAYLOAD_SIZE - TAG_LEN - STREAM_HEADER;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stream<'a> {
    /// Chosen by the dongle for each accepted connection; not reused while the session lives.
    pub id: u16,
    pub kind: StreamKind,
    pub bytes: &'a [u8],
}

impl Stream<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(STREAM_HEADER + self.bytes.len());
        out.extend_from_slice(&self.id.to_le_bytes());
        out.push(self.kind as u8);
        out.extend_from_slice(self.bytes);
        out
    }
}

impl<'a> Stream<'a> {
    pub fn decode(payload: &'a [u8]) -> Option<Self> {
        let (header, bytes) = payload.split_at_checked(STREAM_HEADER)?;
        Some(Self { id: u16::from_le_bytes([header[0], header[1]]), kind: StreamKind::try_from(header[2]).ok()?, bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_frames_roundtrip() {
        for (kind, bytes) in [(StreamKind::Open, &[0x58, 0x1b][..]), (StreamKind::Data, b"POST /pair-setup"), (StreamKind::Close, b"")] {
            let stream = Stream { id: 0x1234, kind, bytes };
            assert_eq!(Stream::decode(&stream.encode()), Some(stream));
        }
    }

    #[test]
    fn rejects_short_and_unknown_frames() {
        assert_eq!(Stream::decode(&[1, 0]), None);
        assert_eq!(Stream::decode(&[1, 0, 9]), None);
    }

    #[test]
    fn a_full_data_frame_fits_a_message() {
        assert!(STREAM_HEADER + MAX_STREAM_DATA + TAG_LEN <= MAX_PAYLOAD_SIZE);
    }
}
