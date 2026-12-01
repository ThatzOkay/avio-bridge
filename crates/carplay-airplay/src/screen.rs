// The packet layout follows LIVI's `livi-screen-stream` (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! The screen stream the phone sends to the data port a stream SETUP named: messages of a 128-byte
//! header (body size little-endian in the first four bytes, the opcode in the fifth) and a body. A
//! config message carries the codec's configuration record; a frame message carries one access unit,
//! sealed with ChaCha20-Poly1305 under the data-stream key (the header is the associated data and the
//! frame counter the nonce).

use crate::crypto::{ChaCha, TAG_LEN, nonce64};

pub const HEADER_LEN: usize = 128;
const OP_VIDEO_FRAME: u8 = 0;
const OP_VIDEO_CONFIG: u8 = 1;
const MAX_BODY: usize = 8 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub struct Implausible(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    H264,
    H265,
}

pub trait ScreenSink {
    /// The codec and its configuration record (`avcC` or `hvcC` contents).
    fn on_config(&mut self, codec: Codec, record: &[u8]);
    /// One access unit, length-prefixed as the configuration record says.
    fn on_frame(&mut self, access_unit: &[u8]);
}

pub struct ScreenStream<S: ScreenSink> {
    key: ChaCha,
    counter: u64,
    acc: Vec<u8>,
    sink: S,
}

/// Finds the codec and where its configuration record starts in a config body.
fn detect_codec(body: &[u8]) -> (Codec, usize) {
    let mut i = 4;
    while i + 4 <= body.len() {
        match &body[i..i + 4] {
            b"hvcC" => return (Codec::H265, i + 4),
            b"avcC" => return (Codec::H264, i + 4),
            _ => i += 1,
        }
    }
    (Codec::H264, 0)
}

impl<S: ScreenSink> ScreenStream<S> {
    pub fn new(key: [u8; 32], sink: S) -> Self {
        Self { key: ChaCha::new(&key), counter: 0, acc: Vec::new(), sink }
    }

    pub fn sink(&mut self) -> &mut S {
        &mut self.sink
    }

    /// Takes bytes from the connection; complete messages reach the sink.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), Implausible> {
        self.acc.extend_from_slice(chunk);
        let mut at = 0;
        let result = loop {
            let left = self.acc.len() - at;
            if left < HEADER_LEN {
                break Ok(());
            }
            let m = &self.acc[at..];
            let body_size = u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as usize;
            if body_size > MAX_BODY {
                break Err(Implausible(body_size));
            }
            if left < HEADER_LEN + body_size {
                break Ok(());
            }
            self.handle(at, body_size);
            at += HEADER_LEN + body_size;
        };
        self.acc.drain(..at);
        result
    }

    fn handle(&mut self, at: usize, body_size: usize) {
        let opcode = self.acc[at + 4];
        let (header, rest) = self.acc[at..].split_at_mut(HEADER_LEN);
        let body = &mut rest[..body_size];
        if opcode == OP_VIDEO_CONFIG {
            let (codec, offset) = detect_codec(body);
            self.sink.on_config(codec, &body[offset..]);
            return;
        }
        if opcode != OP_VIDEO_FRAME {
            return;
        }
        let frame: &[u8] = if body.len() >= TAG_LEN {
            let Some(plain) = self.key.open_in_place(&nonce64(self.counter), body, header) else {
                eprintln!("[screen] frame authentication failed at counter {}", self.counter);
                return;
            };
            self.counter += 1;
            plain
        } else {
            body
        };
        self.sink.on_frame(frame);
    }
}

/// Turns the phone's length-prefixed H.264 into an Annex B byte stream a parser can read.
#[derive(Default)]
pub struct AnnexB {
    length_size: usize,
}

const START_CODE: [u8; 4] = [0, 0, 0, 1];

impl AnnexB {
    /// The parameter sets of an `avcC` record as Annex B, and the converter for the frames that follow.
    pub fn from_avcc(record: &[u8]) -> Option<(Self, Vec<u8>)> {
        let length_size = usize::from(*record.get(4)? & 3) + 1;
        let mut out = Vec::new();
        let mut at = 5;
        let sps_count = usize::from(*record.get(at)? & 0x1f);
        at += 1;
        for _ in 0..sps_count {
            at = Self::take(record, at, &mut out)?;
        }
        let pps_count = usize::from(*record.get(at)?);
        at += 1;
        for _ in 0..pps_count {
            at = Self::take(record, at, &mut out)?;
        }
        Some((Self { length_size }, out))
    }

    fn take(record: &[u8], at: usize, out: &mut Vec<u8>) -> Option<usize> {
        let len = usize::from(u16::from_be_bytes([*record.get(at)?, *record.get(at + 1)?]));
        let nal = record.get(at + 2..at + 2 + len)?;
        out.extend_from_slice(&START_CODE);
        out.extend_from_slice(nal);
        Some(at + 2 + len)
    }

    /// One access unit of length-prefixed NAL units as Annex B; `None` when the lengths do not add up.
    pub fn frame(&self, access_unit: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(access_unit.len() + 16);
        let mut at = 0;
        while at < access_unit.len() {
            let prefix = access_unit.get(at..at + self.length_size)?;
            let len = prefix.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
            at += self.length_size;
            out.extend_from_slice(&START_CODE);
            out.extend_from_slice(access_unit.get(at..at + len)?);
            at += len;
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::chacha_seal;

    const KEY: [u8; 32] = [7u8; 32];

    #[derive(Default)]
    struct Seen {
        configs: Vec<(Codec, Vec<u8>)>,
        frames: Vec<Vec<u8>>,
    }

    impl ScreenSink for Seen {
        fn on_config(&mut self, codec: Codec, record: &[u8]) {
            self.configs.push((codec, record.to_vec()));
        }

        fn on_frame(&mut self, access_unit: &[u8]) {
            self.frames.push(access_unit.to_vec());
        }
    }

    fn message(opcode: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![0u8; HEADER_LEN];
        m[..4].copy_from_slice(&(body.len() as u32).to_le_bytes());
        m[4] = opcode;
        m.extend_from_slice(body);
        m
    }

    fn sealed_frame(counter: u64, plain: &[u8]) -> Vec<u8> {
        let mut header = vec![0u8; HEADER_LEN];
        header[..4].copy_from_slice(&((plain.len() + TAG_LEN) as u32).to_le_bytes());
        header[4] = OP_VIDEO_FRAME;
        let body = chacha_seal(&KEY, &nonce64(counter), plain, &header);
        let mut msg = header;
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn a_config_message_reports_codec_and_record() {
        let mut s = ScreenStream::new(KEY, Seen::default());
        let mut body = vec![0u8; 4];
        body.extend_from_slice(b"avcC");
        body.extend_from_slice(&[1, 2, 3]);
        s.push(&message(OP_VIDEO_CONFIG, &body)).unwrap();
        assert_eq!(s.sink().configs, vec![(Codec::H264, vec![1, 2, 3])]);
    }

    #[test]
    fn sealed_frames_arrive_decrypted_even_split_across_pushes() {
        let mut s = ScreenStream::new(KEY, Seen::default());
        let wire = [sealed_frame(0, b"first"), sealed_frame(1, b"second")].concat();
        let (a, b) = wire.split_at(HEADER_LEN + 3);
        s.push(a).unwrap();
        s.push(b).unwrap();
        assert_eq!(s.sink().frames, vec![b"first".to_vec(), b"second".to_vec()]);
    }

    #[test]
    fn a_frame_that_fails_authentication_is_dropped_and_the_counter_stays() {
        let mut s = ScreenStream::new(KEY, Seen::default());
        let mut bad = sealed_frame(0, b"first");
        *bad.last_mut().unwrap() ^= 0xff;
        s.push(&bad).unwrap();
        assert!(s.sink().frames.is_empty());
        s.push(&sealed_frame(0, b"again")).unwrap();
        assert_eq!(s.sink().frames, vec![b"again".to_vec()]);
    }

    #[test]
    fn an_absurd_body_size_is_refused() {
        let mut s = ScreenStream::new(KEY, Seen::default());
        let mut m = vec![0u8; HEADER_LEN];
        m[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(s.push(&m), Err(Implausible(u32::MAX as usize)));
    }

    #[test]
    fn avcc_becomes_annex_b() {
        // one SPS (2 bytes) and one PPS (1 byte), 4-byte lengths
        let record = [1, 100, 0, 31, 0xff, 0xe1, 0, 2, 0x67, 0x42, 1, 0, 1, 0x68];
        let (annexb, params) = AnnexB::from_avcc(&record).unwrap();
        assert_eq!(params, [0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68]);
        let unit = [0, 0, 0, 2, 0x65, 0x88, 0, 0, 0, 1, 0x41];
        assert_eq!(annexb.frame(&unit).unwrap(), [0, 0, 0, 1, 0x65, 0x88, 0, 0, 0, 1, 0x41]);
        assert_eq!(annexb.frame(&[0, 0, 0, 9, 1]), None);
    }
}
