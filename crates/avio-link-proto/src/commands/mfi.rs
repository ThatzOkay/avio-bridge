//! The dongle's Apple MFi authentication chip, for the iAP2/CarPlay stack that runs in Avio.
//!
//! Avio holds the iAP2 session with the iPhone and needs two things from the chip: its
//! certificate and a signature over the challenge the phone sends. Both are plain
//! request/answer commands on an authenticated connection; the chip itself is driven by
//! `avio-bridge-carplay` (the commands are only defined here, the same way `Data` is).
//! A command that fails on the dongle (no chip, bad challenge) is not answered.

use crate::service::ServiceType;

pub const COMMAND_TYPE: u8 = ServiceType::Mfi as u8;

/// Longest challenge the chip signs.
pub const CHALLENGE_MAX: usize = 128;

#[repr(u8)]
pub enum MfiCommand {
    /// Answers the accessory certificate (DER, about 1 kB).
    Certificate = 0x01,
    /// The payload is the challenge (1..=[`CHALLENGE_MAX`] bytes); answers the signature.
    Sign = 0x02,
    /// Answers one byte, the chip's protocol major (2 signs a SHA-1 digest, 3 a SHA-256 one).
    ProtocolMajor = 0x03,
}

impl TryFrom<u8> for MfiCommand {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        match value {
            0x01 => Ok(Self::Certificate),
            0x02 => Ok(Self::Sign),
            0x03 => Ok(Self::ProtocolMajor),
            _ => Err(()),
        }
    }
}
