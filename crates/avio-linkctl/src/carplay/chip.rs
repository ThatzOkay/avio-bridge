//! The MFi chip on the dongle, as the AirPlay layer's signer.

use avio_link_proto::{client::Connection, commands::mfi::{self, MfiCommand}};
use carplay_airplay::auth_setup::MfiSigner;

/// The MFi chip on the dongle, as the AirPlay layer's signer.
pub struct Chip<'a>(pub(super) &'a mut Connection);

impl Chip<'_> {
    fn ask(&mut self, cmd: MfiCommand, payload: &[u8]) -> Result<Vec<u8>, String> {
        let answer = self.0.request(mfi::COMMAND_TYPE, cmd as u8, payload).map_err(|e| e.to_string())?;
        Ok(answer.payload.to_vec())
    }
}

impl MfiSigner for Chip<'_> {
    fn certificate(&mut self) -> Result<Vec<u8>, String> {
        self.ask(MfiCommand::Certificate, &[])
    }

    fn sign(&mut self, digest: &[u8]) -> Result<Vec<u8>, String> {
        self.ask(MfiCommand::Sign, digest)
    }

    fn protocol_major(&mut self) -> Result<u8, String> {
        self.ask(MfiCommand::ProtocolMajor, &[])?.first().copied().ok_or_else(|| "empty answer".into())
    }
}
