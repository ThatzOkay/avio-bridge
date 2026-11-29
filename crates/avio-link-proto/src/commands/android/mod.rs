//! Control of the Android Auto relay (`avio-bridge-android`). The relay and the control server
//! run in the same process (`avio-bridge`), so the state they share is in memory: the relay
//! publishes the phone state and takes reset requests.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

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
            _ => Err(()),
        }
    }
}

/// State of the phone side as seen by the relay.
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

static PHONE_STATE: AtomicU8 = AtomicU8::new(PhoneState::None as u8);
static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicU64 = AtomicU64::new(0);
static SESSION_WANTED: AtomicBool = AtomicBool::new(false);

/// The state the relay last published; `None` while it is not running.
pub fn phone_state() -> PhoneState {
    PhoneState::from_u8(PHONE_STATE.load(Ordering::Relaxed))
}

/// Published by the relay.
pub fn set_phone_state(state: PhoneState) {
    PHONE_STATE.store(state as u8, Ordering::Relaxed);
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
        AndroidCommand::Data | AndroidCommand::Open => None,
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
