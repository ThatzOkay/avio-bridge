//! Control of the Android Auto relay (`avio-bridge-android`). The relay and the control server
//! run in the same process (`avio-bridge`), so the state they share is in memory: the relay
//! publishes the phone state and takes reset requests.

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use crate::{auth::TAG_LEN, service::ServiceType, shared::MAX_PAYLOAD_SIZE};

pub const COMMAND_TYPE: u8 = ServiceType::AndroidAuto as u8;

#[repr(u8)]
pub enum AndroidCommand {
    /// Answers one byte, a [`PhoneState`].
    PhoneState = 0x01,
    /// Resets the phone side for a fresh session; answers an empty payload.
    ResetSession = 0x02,
    /// Android Auto bytes, in both directions, up to [`MAX_DATA`] per frame; never answered.
    /// The dongle does not interpret them, the byte stream is the phone's own protocol.
    /// Only accepted on an authenticated connection (see [`crate::auth`]).
    Data = 0x03,
    /// Starts an Android Auto session: resets the phone, waits until the relay has armed a
    /// fresh one and starts forwarding. Answers one byte, the [`PhoneState`] (`None` when no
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
    /// Subscribes the connection to phone state changes. Answers the current [`PhoneState`] (one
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

/// State of the phone side as seen by the relay.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhoneState {
    #[default]
    None = 0,
    Armed = 1,
    Live = 2,
    /// A device that may be a phone sits on the host port, but no session wants it: it is left
    /// alone (not even opened) until Avio asks for one. A phone on USB is not verified to be an
    /// Android one; a wireless phone has connected over Bluetooth and waits for a session.
    Attached = 3,
}

impl PhoneState {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Armed,
            2 => Self::Live,
            3 => Self::Attached,
            _ => Self::None,
        }
    }
}

/// What kind of phone it is, as far as the dongle can tell before a session is open.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhoneKind {
    /// Not known: no phone, or a dongle that does not say.
    #[default]
    Unknown = 0,
    Android = 1,
    IPhone = 2,
}

impl PhoneKind {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Android,
            2 => Self::IPhone,
            _ => Self::Unknown,
        }
    }
}

/// How the phone reaches the dongle.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PhoneTransport {
    #[default]
    Unknown = 0,
    /// Plugged into the dongle's USB host port.
    Usb = 1,
    /// Over Bluetooth and Wi-Fi.
    Wireless = 2,
}

impl PhoneTransport {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Usb,
            2 => Self::Wireless,
            _ => Self::Unknown,
        }
    }
}

/// The phone side as the dongle reports it: the [`PhoneState`], and for a phone that is there,
/// what kind it is and how it is connected. On the wire (`PhoneEvents`) it is three bytes in this
/// order; the state alone, one byte, is what older dongles send, and the rest then reads as unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhoneInfo {
    pub state: PhoneState,
    pub kind: PhoneKind,
    pub transport: PhoneTransport,
}

impl PhoneInfo {
    pub fn encode(self) -> [u8; 3] {
        [self.state as u8, self.kind as u8, self.transport as u8]
    }

    pub fn decode(payload: &[u8]) -> Self {
        let byte = |i: usize| payload.get(i).copied().unwrap_or(0);
        Self {
            state: PhoneState::from_u8(byte(0)),
            kind: PhoneKind::from_u8(byte(1)),
            transport: PhoneTransport::from_u8(byte(2)),
        }
    }

    fn pack(self) -> u32 {
        u32::from_le_bytes([self.state as u8, self.kind as u8, self.transport as u8, 0])
    }

    fn unpack(v: u32) -> Self {
        let b = v.to_le_bytes();
        Self::decode(&b[..3])
    }
}

// The three parts in one word, so a reader never sees half of an update
static PHONE_INFO: AtomicU32 = AtomicU32::new(0);
static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicU64 = AtomicU64::new(0);
static SESSION_WANTED: AtomicBool = AtomicBool::new(false);

/// What the relay last published; the default (no phone) while it is not running.
pub fn phone_info() -> PhoneInfo {
    PhoneInfo::unpack(PHONE_INFO.load(Ordering::Relaxed))
}

/// Published by the relay.
pub fn set_phone_info(info: PhoneInfo) {
    PHONE_INFO.store(info.pack(), Ordering::Relaxed);
}

/// The state the relay last published; `None` while it is not running.
pub fn phone_state() -> PhoneState {
    phone_info().state
}

/// Published by the relay, without saying what kind of phone or how it is connected.
pub fn set_phone_state(state: PhoneState) {
    set_phone_info(PhoneInfo { state, ..PhoneInfo::default() });
}

/// Asks the relay for a fresh session: it resets and re-arms the phone side. Called when the
/// host starts or ends a session.
pub fn request_reset() {
    RESET_REQUESTED.store(true, Ordering::Release);
}

/// For the relay: true once per request.
pub fn take_reset_request() -> bool {
    RESET_REQUESTED.swap(false, Ordering::Acquire)
}

pub fn run_command(cmd: AndroidCommand) -> Option<Vec<u8>> {
    match cmd {
        AndroidCommand::PhoneState => Some(vec![phone_state() as u8]),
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

/// True while a reset request has not been picked up by the relay yet.
pub fn reset_pending() -> bool {
    RESET_REQUESTED.load(Ordering::Acquire)
}

/// Called by the relay each time it has armed a fresh phone session.
pub fn note_armed() {
    ARMED.fetch_add(1, Ordering::Release);
}

/// How many sessions the relay has armed so far; a larger value than before means a fresh one.
pub fn armed_count() -> u64 {
    ARMED.load(Ordering::Acquire)
}

/// Set while an Android Auto session is open: the relay arms a phone only then, so an idle
/// dongle leaves the phone alone (a phone that is switched to accessory mode and gets no
/// version request drops out again, which shows as a connect/disconnect loop).
pub fn set_session_wanted(wanted: bool) {
    SESSION_WANTED.store(wanted, Ordering::Release);
}

pub fn session_wanted() -> bool {
    SESSION_WANTED.load(Ordering::Acquire)
}

#[cfg(test)]
mod pair_tests {
    use super::*;

    #[test]
    fn phone_info_round_trips() {
        let info = PhoneInfo { state: PhoneState::Attached, kind: PhoneKind::Android, transport: PhoneTransport::Wireless };
        assert_eq!(info.encode(), [3, 1, 2]);
        assert_eq!(PhoneInfo::decode(&info.encode()), info);
    }

    #[test]
    fn an_older_dongle_sends_only_the_state() {
        let info = PhoneInfo::decode(&[3]);
        assert_eq!(info, PhoneInfo { state: PhoneState::Attached, ..PhoneInfo::default() });
        assert_eq!(PhoneInfo::decode(&[]), PhoneInfo::default());
    }

    #[test]
    fn unknown_values_read_as_unknown() {
        let info = PhoneInfo::decode(&[9, 9, 9, 9]);
        assert_eq!(info, PhoneInfo::default());
    }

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
