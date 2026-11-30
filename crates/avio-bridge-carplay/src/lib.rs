//! CarPlay side of the bridge.
//!
//! Built so far: `mfi`, the Apple MFi chip on `/dev/i2c-1`, served to Avio over the control
//! channel ([`handle_mfi`]). Avio runs the iAP2/CarPlay stack and asks the dongle for the
//! certificate and for signatures.
//!
//! Planned (see the project wiki, design and todo):
//! - `iap2`: iAP2 link over USB (usbmux/NCM) and over Bluetooth RFCOMM for wireless,
//! - the iPhone USB role switch and the NCM link to Avio.
//!
//! The MFi code is based on LIVI by Lasse Heitgres (https://github.com/f-io/LIVI).

use std::sync::Mutex;

use avio_bridge_core::Res;
use avio_link_proto::{
    Message,
    commands::mfi::{COMMAND_TYPE, MfiCommand},
};

pub mod accessory;
pub mod mfi;
pub mod service;
pub mod session;
pub mod wired;

/// Apple's USB vendor id; the Android bridge ignores these devices.
pub const APPLE_VID: u16 = 0x05ac;

/// One conversation with the chip at a time: a certificate read in the middle of a signing
/// would corrupt it.
static CHIP: Mutex<()> = Mutex::new(());

/// Answers an MFi command from Avio. `None` (no answer) for anything else and for a command
/// that fails, as for every other command of the control channel.
pub fn handle_mfi(message: &Message) -> Option<Message> {
    if message.cmd_type != COMMAND_TYPE {
        return None;
    }
    let command = MfiCommand::try_from(message.cmd).ok()?;
    let _chip = CHIP.lock().unwrap_or_else(|e| e.into_inner());
    let answer = execute(command, &message.payload).inspect_err(|e| eprintln!("mfi: {e}")).ok()?;
    Some(Message {
        proto_version: message.proto_version,
        cmd_type: message.cmd_type,
        cmd: message.cmd,
        sec: message.sec,
        payload: heapless::Vec::from_slice(&answer).ok()?,
    })
}

fn execute(command: MfiCommand, payload: &[u8]) -> Result<Vec<u8>, mfi::MfiError> {
    let mut chip = mfi::Coprocessor::open()?;
    match command {
        MfiCommand::Certificate => chip.certificate(),
        MfiCommand::Sign => chip.sign(payload),
        MfiCommand::ProtocolMajor => chip.protocol_major().map(|major| vec![major]),
    }
}

pub fn run() -> Res<()> {
    Err("the iPhone relay is not implemented yet".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(cmd_type: u8, cmd: u8) -> Message {
        Message { proto_version: 1, cmd_type, cmd, sec: 0, payload: heapless::Vec::new() }
    }

    #[test]
    fn ignores_what_is_not_an_mfi_command() {
        assert!(handle_mfi(&message(0x01, MfiCommand::Certificate as u8)).is_none());
        assert!(handle_mfi(&message(COMMAND_TYPE, 0x7f)).is_none());
    }

    #[test]
    fn rejects_a_challenge_the_chip_cannot_sign() {
        assert!(matches!(mfi::Coprocessor::check_challenge(&[]), Err(mfi::MfiError::ChallengeSize(0))));
        assert!(matches!(mfi::Coprocessor::check_challenge(&[0; 129]), Err(mfi::MfiError::ChallengeSize(129))));
        assert!(mfi::Coprocessor::check_challenge(&[0; 128]).is_ok());
    }
}
