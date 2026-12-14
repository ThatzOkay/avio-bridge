use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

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

/// Who publishes the phone side: each relay has a slot of its own, so one going quiet never wipes
/// what the other reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PhoneSource {
    Android = 0,
    CarPlay = 1,
}

// The three parts in one word per source, so a reader never sees half of an update
static PHONE_INFO: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];
static RESET_REQUESTED: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicU64 = AtomicU64::new(0);
static SESSION_WANTED: AtomicBool = AtomicBool::new(false);

/// What the relays last published: the Android one's while it has a phone, else the CarPlay one's
/// (which also wins over an Android phone that is only waiting over Bluetooth); the default (no phone)
/// while neither is running.
pub fn phone_info() -> PhoneInfo {
    let load = |source: PhoneSource| PhoneInfo::unpack(PHONE_INFO[source as usize].load(Ordering::Relaxed));
    let android = load(PhoneSource::Android);
    let carplay = load(PhoneSource::CarPlay);
    // The Android relay takes any phone that connects over Bluetooth for an Android one; a phone that
    // spoke iAP2 to the CarPlay relay is known to be an iPhone.
    let guessed = android.state == PhoneState::Attached && android.transport == PhoneTransport::Wireless;
    if android.state == PhoneState::None || (guessed && carplay.state != PhoneState::None) { carplay } else { android }
}

/// Published by the Android relay.
pub fn set_phone_info(info: PhoneInfo) {
    set_phone_info_from(PhoneSource::Android, info);
}

/// Published by one of the relays.
pub fn set_phone_info_from(source: PhoneSource, info: PhoneInfo) {
    PHONE_INFO[source as usize].store(info.pack(), Ordering::Relaxed);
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
mod tests {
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
    fn the_android_phone_wins_and_carplay_fills_in() {
        let iphone = PhoneInfo { state: PhoneState::Live, kind: PhoneKind::IPhone, transport: PhoneTransport::Usb };
        let android = PhoneInfo { state: PhoneState::Armed, kind: PhoneKind::Android, transport: PhoneTransport::Usb };
        set_phone_info_from(PhoneSource::CarPlay, iphone);
        set_phone_info(PhoneInfo::default());
        assert_eq!(phone_info(), iphone);
        set_phone_info(android);
        assert_eq!(phone_info(), android);
        // A Bluetooth phone the Android relay only guesses at loses to one the CarPlay relay holds
        let waiting = PhoneInfo { state: PhoneState::Attached, kind: PhoneKind::Android, transport: PhoneTransport::Wireless };
        let held = PhoneInfo { state: PhoneState::Attached, kind: PhoneKind::IPhone, transport: PhoneTransport::Wireless };
        set_phone_info(waiting);
        set_phone_info_from(PhoneSource::CarPlay, held);
        assert_eq!(phone_info(), held);
        set_phone_info_from(PhoneSource::CarPlay, PhoneInfo::default());
        assert_eq!(phone_info(), waiting);
        set_phone_info_from(PhoneSource::CarPlay, PhoneInfo::default());
        set_phone_info(PhoneInfo::default());
        assert_eq!(phone_info(), PhoneInfo::default());
    }
}
