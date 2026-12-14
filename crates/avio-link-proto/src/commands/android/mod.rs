//! Control of the Android Auto relay (`avio-bridge-android`). The relay and the control server
//! run in the same process (`avio-bridge`), so the state they share is in memory: the relay
//! publishes the phone state and takes reset requests.

use crate::{
    auth::TAG_LEN,
    commands::status::{phone_info, request_reset},
    service::ServiceType,
    shared::MAX_PAYLOAD_SIZE,
};

pub const COMMAND_TYPE: u8 = ServiceType::AndroidAuto as u8;

#[repr(u8)]
pub enum AndroidCommand {
    /// Answers a [`PhoneInfo`](crate::commands::status::PhoneInfo): the state, the kind of phone and
    /// how it is connected, from whichever relay (Android Auto or CarPlay) has a phone. A client
    /// that reads only the first byte gets the [`PhoneState`](crate::commands::status::PhoneState).
    PhoneState = 0x01,
    /// Resets the phone side for a fresh session; answers an empty payload.
    ResetSession = 0x02,
    /// Android Auto bytes, in both directions, up to [`MAX_DATA`] per frame; never answered.
    /// The dongle does not interpret them, the byte stream is the phone's own protocol.
    /// Only accepted on an authenticated connection (see [`crate::auth`]).
    Data = 0x03,
    /// Starts an Android Auto session: resets the phone, waits until the relay has armed a
    /// fresh one and starts forwarding. Answers one byte, the [`PhoneState`](crate::commands::status::PhoneState) (`None` when no
    /// phone showed up in time, `Armed` when the session is ready). Takes up to
    /// [`OPEN_TIMEOUT`], so the client needs a longer read timeout for it. `Data` frames are
    /// dropped until it has been answered.
    Open = 0x04,
    /// Pairs the dongle's Bluetooth with the phone of the session (the phone asked the head unit
    /// to, see [`BluetoothPair`]). Payload: a [`BluetoothPair`]; answers one [`PairStatus`] byte
    /// and one byte `already_paired`. Takes up to [`PAIR_TIMEOUT`], so the client needs a longer
    /// read timeout. Its own connection: the one carrying `Data` cannot send commands.
    BluetoothPair = 0x05,
    /// Answers the dongle's Bluetooth adapter address as text (`AA:BB:CC:DD:EE:FF`), or an
    /// empty payload when it has no usable Bluetooth stack. This is the car address a phone
    /// should be told about in the service discovery response.
    BluetoothAddress = 0x06,
    /// Subscribes the connection to phone state changes. Answers the current [`PhoneState`](crate::commands::status::PhoneState) (one
    /// byte), then sends an unrequested frame of the same command with the new state byte
    /// whenever it changes, so a client need not poll. Use a connection of its own.
    PhoneEvents = 0x07,
}

/// How long the dongle tries to pair before it answers [`PairStatus::Failed`].
pub const PAIR_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);

/// What the phone asked for in `BluetoothPairingRequest`: its Bluetooth address and the pairing
/// method (the Android Auto enum value, passed on unchanged).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BluetoothPair {
    /// `AA:BB:CC:DD:EE:FF`.
    pub address: String,
    pub method: i32,
}

impl BluetoothPair {
    /// Four bytes of method (little-endian), then the address as text.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.method.to_le_bytes().to_vec();
        out.extend_from_slice(self.address.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (method, address) = bytes.split_at_checked(4)?;
        let address = std::str::from_utf8(address).ok()?.trim().to_ascii_uppercase();
        let valid = address.len() == 17
            && address.split(':').count() == 6
            && address.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
        let method = i32::from_le_bytes(method.try_into().ok()?);
        valid.then_some(Self { address, method })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairStatus {
    /// Paired now, or already.
    Ok = 0,
    /// The dongle has no usable Bluetooth stack (BlueZ 4, or `bluetoothd` is down).
    Unavailable = 1,
    /// The phone did not pair in time or refused.
    Failed = 2,
}

impl PairStatus {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Ok,
            1 => Self::Unavailable,
            _ => Self::Failed,
        }
    }
}

/// How long [`AndroidCommand::Open`] waits for the phone side to be armed.
pub const OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(12);

/// Most Android Auto bytes one `Data` frame carries: a frame minus its authentication tag.
pub const MAX_DATA: usize = MAX_PAYLOAD_SIZE - TAG_LEN;

impl TryFrom<u8> for AndroidCommand {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        match value {
            0x01 => Ok(Self::PhoneState),
            0x02 => Ok(Self::ResetSession),
            0x03 => Ok(Self::Data),
            0x04 => Ok(Self::Open),
            0x07 => Ok(Self::PhoneEvents),
            _ => Err(()),
        }
    }
}

pub fn run_command(cmd: AndroidCommand) -> Option<Vec<u8>> {
    match cmd {
        AndroidCommand::PhoneState => Some(phone_info().encode().to_vec()),
        AndroidCommand::ResetSession => {
            request_reset();
            Some(Vec::new())
        }
        // Carried by the transport, which owns the connection (see `avio-link-tcp`).
        AndroidCommand::Data
        | AndroidCommand::Open
        | AndroidCommand::PhoneEvents
        | AndroidCommand::BluetoothPair
        | AndroidCommand::BluetoothAddress => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pair_request_round_trips() {
        let req = BluetoothPair { address: "AA:BB:CC:00:11:22".into(), method: 2 };
        assert_eq!(BluetoothPair::decode(&req.encode()), Some(req));
    }

    #[test]
    fn pair_request_rejects_bad_addresses() {
        for bad in ["", "AA:BB", "AA:BB:CC:00:11:2G", "AA:BB:CC:00:11:22;rm"] {
            let mut bytes = 1i32.to_le_bytes().to_vec();
            bytes.extend_from_slice(bad.as_bytes());
            assert_eq!(BluetoothPair::decode(&bytes), None, "{bad}");
        }
        assert_eq!(BluetoothPair::decode(&[1, 0]), None);
    }
}
