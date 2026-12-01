// The packet layout follows LIVI's `livi-audio` (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! The audio streams: RTP over UDP whose payload is sealed with ChaCha20-Poly1305 under the data-stream
//! key. A packet is the 12-byte RTP header, the sealed payload, a 16-byte tag and the 8-byte
//! little-endian nonce counter; header bytes 4..12 (timestamp and source) are the associated data.

use crate::crypto::{ChaCha, nonce64};

pub const RTP_HEADER_LEN: usize = 12;
const TAG_LEN: usize = 16;
const NONCE_LEN: usize = 8;
const TAIL_LEN: usize = TAG_LEN + NONCE_LEN;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codec {
    /// Linear PCM, 16-bit big-endian as RTP L16 carries it.
    Pcm,
    Opus,
    AacLc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    pub codec: Codec,
    pub rate: u32,
    pub channels: u8,
}

const AAC_LC_44K_STEREO: u64 = 0x40_0000;
const AAC_LC_48K_STEREO: u64 = 0x80_0000;
const OPUS_16K: u64 = 0x1000_0000;
const OPUS_24K: u64 = 0x2000_0000;
const OPUS_48K: u64 = 0x4000_0000;

/// What the format bit the phone chose means; `None` for one this accessory never offered.
pub fn format_of(bits: u64) -> Option<Format> {
    let pcm = |rate, channels| Some(Format { codec: Codec::Pcm, rate, channels });
    match bits {
        0x4 => pcm(8000, 1),
        0x8 => pcm(8000, 2),
        0x10 => pcm(16000, 1),
        0x20 => pcm(16000, 2),
        0x40 => pcm(24000, 1),
        0x80 => pcm(24000, 2),
        0x100 => pcm(32000, 1),
        0x200 => pcm(32000, 2),
        0x400 => pcm(44100, 1),
        0x800 => pcm(44100, 2),
        0x4000 => pcm(48000, 1),
        0x8000 => pcm(48000, 2),
        AAC_LC_44K_STEREO => Some(Format { codec: Codec::AacLc, rate: 44100, channels: 2 }),
        AAC_LC_48K_STEREO => Some(Format { codec: Codec::AacLc, rate: 48000, channels: 2 }),
        OPUS_16K => Some(Format { codec: Codec::Opus, rate: 16000, channels: 1 }),
        OPUS_24K => Some(Format { codec: Codec::Opus, rate: 24000, channels: 1 }),
        OPUS_48K => Some(Format { codec: Codec::Opus, rate: 48000, channels: 1 }),
        _ => None,
    }
}

pub struct RtpOpener {
    key: ChaCha,
}

impl RtpOpener {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key: ChaCha::new(&key) }
    }

    /// The packet with its payload unsealed (the RTP header kept, the tail gone); `None` when it is too
    /// short or does not authenticate.
    pub fn open(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let end = packet.len();
        if end < RTP_HEADER_LEN + TAIL_LEN {
            return None;
        }
        let aad = &packet[4..RTP_HEADER_LEN];
        let body = &packet[RTP_HEADER_LEN..end - TAIL_LEN];
        let tag = &packet[end - TAIL_LEN..end - NONCE_LEN];
        let counter = u64::from_le_bytes(packet[end - NONCE_LEN..].try_into().ok()?);
        let payload = self.key.open_detached(&nonce64(counter), body, tag, aad)?;
        let mut rtp = Vec::with_capacity(RTP_HEADER_LEN + payload.len());
        rtp.extend_from_slice(&packet[..RTP_HEADER_LEN]);
        rtp.extend_from_slice(&payload);
        Some(rtp)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(key: &[u8; 32], counter: u64, plain: &[u8]) -> Vec<u8> {
        let header = [0x80, 0x64, 0, 1, 0, 0, 1, 0, 0xaa, 0xbb, 0xcc, 0xdd];
        let boxed = ChaCha::new(key).seal(&nonce64(counter), plain, &header[4..]);
        let mut packet = header.to_vec();
        packet.extend_from_slice(&boxed);
        packet.extend_from_slice(&counter.to_le_bytes());
        packet
    }

    #[test]
    fn a_sealed_packet_opens_to_its_header_and_payload() {
        let key = [3u8; 32];
        let packet = sealed(&key, 9, b"samples");
        let rtp = RtpOpener::new(key).open(&packet).unwrap();
        assert_eq!(&rtp[..RTP_HEADER_LEN], &packet[..RTP_HEADER_LEN]);
        assert_eq!(&rtp[RTP_HEADER_LEN..], b"samples");
    }

    #[test]
    fn a_wrong_key_or_a_short_packet_is_refused() {
        let packet = sealed(&[3u8; 32], 0, b"x");
        assert!(RtpOpener::new([4u8; 32]).open(&packet).is_none());
        assert!(RtpOpener::new([3u8; 32]).open(&packet[..20]).is_none());
    }

    #[test]
    fn formats_follow_the_bit_the_phone_chose() {
        assert_eq!(format_of(0x8000), Some(Format { codec: Codec::Pcm, rate: 48000, channels: 2 }));
        assert_eq!(format_of(OPUS_24K).map(|f| f.codec), Some(Codec::Opus));
        assert_eq!(format_of(0x1), None);
    }
}
