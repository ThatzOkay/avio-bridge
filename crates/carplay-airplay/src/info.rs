// The `/info` declaration follows LIVI's `getInfo` (https://github.com/f-io/LIVI, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! The accessory's capability declaration, answered to the phone's `GET /info`. The phone only goes on to
//! ask for the screen stream when this is complete: display, resource modes and an input device.

use plist::{Dictionary, Value};

use crate::setup;

const STREAM_TYPE_MAIN_SCREEN: u64 = 110;
const DISPLAY_FEATURE_HIGH_FIDELITY_TOUCH: u64 = 0x08;
const DISPLAY_FEATURE_KNOBS: u64 = 0x02;
/// `primaryInputDevice`: 1 touchscreen, 2 touchpad, 3 knobs.
const PRIMARY_INPUT_KNOBS: u64 = 3;
/// Accessory feature bits: screen, audio and core capabilities.
const FEATURES: u64 = 0x61_5653_aee2;
/// The audio capability bits, cleared to advertise neither audio source nor sink.
const AUDIO_FEATURES: u64 = 0x100_0454_0a00;

/// `appearanceSetting`: 0 follows the accessory (day), the value LIVI starts from.
const APPEARANCE_SETTING: u64 = 0;
const RESOURCE_SCREEN: u64 = 1;
const RESOURCE_AUDIO: u64 = 2;
const TRANSFER_TAKE: u64 = 1;
const PRIORITY_NICE_TO_HAVE: u64 = 100;
const CONSTRAINT_ANYTIME: u64 = 100;

/// UUID of the main display, which the touch device is linked to.
pub const MAIN_DISPLAY_UUID: &str = "b7e6c5a0-1111-4000-8000-000000000001";
/// Identifier of the touch HID device, in hex as the `uuid` field of event commands carries it.
pub const TOUCH_HID_UID: u32 = 0x2a2a_2a2a;
pub const KNOB_HID_UID: u32 = 0x2a2a_2a2b;
pub const MEDIA_HID_UID: u32 = 0x2a2a_2a2c;
pub const TELEPHONY_HID_UID: u32 = 0x2a2a_2a2d;
pub(crate) const TOUCH_CONTACTS: usize = 2;

/// What the accessory is. Everything but the display is about identity.
#[derive(Clone, Debug)]
pub struct Info {
    pub source_version: String,
    /// Our device id (a MAC address) and Bluetooth address.
    pub device_id: String,
    pub bluetooth_mac: String,
    pub name: String,
    pub model: String,
    pub manufacturer: String,
    pub width_pixels: u16,
    pub height_pixels: u16,
    pub fps: u16,
    pub width_physical_mm: u16,
    /// Advertise audio source and sink. Off until the audio streams are handled.
    pub audio: bool,
}

fn uint(v: u64) -> Value {
    Value::Integer(v.into())
}

fn resource(id: u64) -> Value {
    let mut d = Dictionary::new();
    d.insert("resourceID".into(), uint(id));
    d.insert("transferType".into(), uint(TRANSFER_TAKE));
    d.insert("transferPriority".into(), uint(PRIORITY_NICE_TO_HAVE));
    d.insert("takeConstraint".into(), uint(CONSTRAINT_ANYTIME));
    d.insert("borrowConstraint".into(), uint(CONSTRAINT_ANYTIME));
    d.insert("unborrowConstraint".into(), uint(CONSTRAINT_ANYTIME));
    Value::Dictionary(d)
}

fn modes() -> Value {
    let app_state = |id: u64, key: &str, value: Value| {
        let mut d = Dictionary::new();
        d.insert("appStateID".into(), uint(id));
        d.insert(key.into(), value);
        Value::Dictionary(d)
    };
    let mut d = Dictionary::new();
    d.insert("resources".into(), Value::Array(vec![resource(RESOURCE_SCREEN), resource(RESOURCE_AUDIO)]));
    d.insert(
        "appStates".into(),
        Value::Array(vec![
            app_state(2, "state", false.into()),
            app_state(1, "speechMode", Value::Integer((-1i64).into())),
            app_state(3, "state", false.into()),
        ]),
    );
    Value::Dictionary(d)
}

/// One Finger logical collection of the digitizer: transducer index, touch bit, absolute 16-bit X and Y.
fn finger_collection(x_max: u16, y_max: u16) -> Vec<u8> {
    let [xl, xh] = x_max.to_le_bytes();
    let [yl, yh] = y_max.to_le_bytes();
    vec![
        0x05, 0x0d, 0x09, 0x22, 0xa1, 0x02, // Digitizers, Finger, Collection (Logical)
        0x09, 0x38, 0x75, 0x08, 0x95, 0x01, 0x81, 0x02, // Transducer Index, 8 bits
        0x15, 0x00, 0x25, 0x01, 0x09, 0x33, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, // Touch, 1 bit
        0x95, 0x07, 0x81, 0x03, // padding
        0x05, 0x01, 0x26, xl, xh, 0x09, 0x30, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02, // X
        0x26, yl, yh, 0x09, 0x31, 0x81, 0x02, // Y
        0xc0,
    ]
}

/// The multitouch HID report descriptor for a display of this size.
pub fn touch_descriptor(x_max: u16, y_max: u16) -> Vec<u8> {
    let mut d = vec![0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01];
    for _ in 0..TOUCH_CONTACTS {
        d.extend(finger_collection(x_max, y_max));
    }
    d.push(0xc0);
    d
}

fn display(info: &Info) -> Value {
    let mut d = Dictionary::new();
    d.insert("uuid".into(), MAIN_DISPLAY_UUID.into());
    d.insert("type".into(), uint(STREAM_TYPE_MAIN_SCREEN));
    d.insert("maxFPS".into(), uint(info.fps.into()));
    d.insert("widthPixels".into(), uint(info.width_pixels.into()));
    d.insert("heightPixels".into(), uint(info.height_pixels.into()));
    let height_mm = (u32::from(info.width_physical_mm) * u32::from(info.height_pixels) / u32::from(info.width_pixels.max(1))).max(1);
    d.insert("widthPhysical".into(), uint(info.width_physical_mm.into()));
    d.insert("heightPhysical".into(), uint(height_mm.into()));
    d.insert("features".into(), uint(DISPLAY_FEATURE_HIGH_FIDELITY_TOUCH | DISPLAY_FEATURE_KNOBS));
    d.insert("primaryInputDevice".into(), uint(PRIMARY_INPUT_KNOBS));
    // The phone offers `cornerMasks` and `viewAreas`, and expects the display to say how it is themed.
    d.insert("cornerMasks".into(), false.into());
    d.insert("adjacentViewAreas".into(), Value::Array(Vec::new()));
    for key in ["uiAppearanceMode", "mapAppearanceMode"] {
        d.insert(key.into(), uint(0));
    }
    for key in ["uiAppearanceSetting", "mapAppearanceSetting"] {
        d.insert(key.into(), uint(APPEARANCE_SETTING));
    }
    Value::Dictionary(d)
}

const KNOB_DESCRIPTOR: [u8; 70] = [
    0x05, 0x01, 0x09, 0x08, 0xa1, 0x01, 0x05, 0x09, 0x09, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x05,
    0x0c, 0x0a, 0x23, 0x02, 0x0a, 0x24, 0x02, 0x95, 0x02, 0x81, 0x02, 0x95, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x01, 0xa1, 0x00,
    0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x02, 0x81, 0x02, 0xc0, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f,
    0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0,
];
const MEDIA_DESCRIPTOR: [u8; 40] = [
    0x05, 0x0c, 0x09, 0x01, 0xa1, 0x01, 0x15, 0x00, 0x25, 0x06, 0x05, 0x0c, 0x0a, 0x00, 0x00, 0x0a, 0xb0, 0x00, 0x0a, 0xb1, 0x00,
    0x0a, 0xcd, 0x00, 0x0a, 0xb5, 0x00, 0x0a, 0xb6, 0x00, 0x0a, 0x9e, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x00, 0xc0,
];
const TELEPHONY_DESCRIPTOR: [u8; 57] = [
    0x05, 0x0b, 0x09, 0x07, 0xa1, 0x01, 0x15, 0x00, 0x25, 0x11, 0x05, 0x0b, 0x09, 0x00, 0x09, 0x20, 0x09, 0x21, 0x09, 0x26, 0x09,
    0x2f, 0x09, 0xb0, 0x09, 0xb1, 0x09, 0xb2, 0x09, 0xb3, 0x09, 0xb4, 0x09, 0xb5, 0x09, 0xb6, 0x09, 0xb7, 0x09, 0xb8, 0x09, 0xb9,
    0x09, 0xba, 0x09, 0xbb, 0x05, 0x07, 0x09, 0x2a, 0x75, 0x08, 0x95, 0x01, 0x81, 0x00, 0xc0,
];

fn hid_device(uid: u32, name: String, descriptor: Vec<u8>) -> Value {
    let mut d = Dictionary::new();
    d.insert("hidProductID".into(), uint(1));
    d.insert("hidVendorID".into(), uint(2));
    d.insert("hidCountryCode".into(), uint(0));
    d.insert("uuid".into(), format!("{uid:x}").into());
    d.insert("name".into(), name.into());
    d.insert("displayUUID".into(), MAIN_DISPLAY_UUID.into());
    d.insert("hidDescriptor".into(), Value::Data(descriptor));
    Value::Dictionary(d)
}

fn hid_devices(info: &Info) -> Value {
    Value::Array(vec![
        hid_device(TOUCH_HID_UID, format!("{} Touchscreen", info.name), touch_descriptor(info.width_pixels, info.height_pixels)),
        hid_device(KNOB_HID_UID, format!("{} Knob", info.name), KNOB_DESCRIPTOR.to_vec()),
        hid_device(MEDIA_HID_UID, format!("{} Media", info.name), MEDIA_DESCRIPTOR.to_vec()),
        hid_device(TELEPHONY_HID_UID, format!("{} Telephony", info.name), TELEPHONY_DESCRIPTOR.to_vec()),
    ])
}

/// Informational A/V-sync latency per stream.
fn audio_latencies() -> Value {
    let entry = |kind: u64, audio_type: Option<&str>| {
        let mut d = Dictionary::new();
        d.insert("type".into(), uint(kind));
        d.insert("inputLatencyMicros".into(), uint(0));
        d.insert("outputLatencyMicros".into(), uint(0));
        if let Some(t) = audio_type {
            d.insert("audioType".into(), t.into());
        }
        Value::Dictionary(d)
    };
    Value::Array(vec![
        entry(100, None),
        entry(100, Some("default")),
        entry(100, Some("media")),
        entry(100, Some("telephony")),
        entry(100, Some("speechRecognition")),
        entry(100, Some("alert")),
        entry(101, None),
        entry(101, Some("default")),
        entry(102, Some("default")),
    ])
}

/// The codecs on offer per stream: PCM and Opus for the low-latency streams, AAC-LC (48 kHz) for entertainment.
fn audio_formats() -> Value {
    const PCM_VOICE: u64 = 0x3fc;
    const PCM: u64 = PCM_VOICE | 0xc000;
    const PCM_MONO: u64 = 0x154 | 0x4000;
    const OPUS: u64 = 0x7000_0000;
    const AAC_LC: u64 = 0x80_0000;
    let entry = |kind: u64, audio_type: &str, output: u64, input: Option<u64>| {
        let mut d = Dictionary::new();
        d.insert("type".into(), uint(kind));
        d.insert("audioType".into(), audio_type.into());
        d.insert("audioOutputFormats".into(), uint(output));
        if let Some(input) = input {
            d.insert("audioInputFormats".into(), uint(input));
        }
        Value::Dictionary(d)
    };
    Value::Array(vec![
        entry(100, "compatibility", PCM, Some(PCM_MONO)),
        entry(101, "compatibility", PCM, None),
        entry(100, "default", PCM | OPUS, Some(PCM_MONO | OPUS)),
        entry(100, "alert", PCM | OPUS, None),
        entry(100, "media", PCM, None),
        entry(100, "telephony", PCM_MONO | OPUS, Some(PCM_MONO | OPUS)),
        entry(100, "speechRecognition", PCM_MONO | OPUS, Some(PCM_MONO | OPUS)),
        entry(101, "default", PCM | OPUS, None),
        entry(102, "media", AAC_LC, None),
    ])
}

/// The `/info` answer as a binary plist.
pub fn reply(info: &Info) -> Vec<u8> {
    let mut d = Dictionary::new();
    d.insert("sourceVersion".into(), info.source_version.clone().into());
    d.insert("features".into(), uint(if info.audio { FEATURES } else { FEATURES & !AUDIO_FEATURES }));
    d.insert("statusFlags".into(), uint(4));
    d.insert("model".into(), info.model.clone().into());
    d.insert("manufacturer".into(), info.manufacturer.clone().into());
    d.insert("deviceID".into(), info.device_id.clone().into());
    d.insert("bluetoothIDs".into(), Value::Array(vec![info.bluetooth_mac.clone().into()]));
    d.insert("name".into(), info.name.clone().into());
    d.insert("nightMode".into(), false.into());
    d.insert("rightHandDrive".into(), false.into());
    d.insert("keepAliveLowPower".into(), true.into());
    d.insert("keepAliveSendStatsAsBody".into(), false.into());
    d.insert("modes".into(), modes());
    d.insert("extendedFeatures".into(), Value::Array(vec!["vocoderInfo".into(), "enhancedRequestCarUI".into()]));
    d.insert("displays".into(), Value::Array(vec![display(info)]));
    d.insert("hidDevices".into(), hid_devices(info));
    if info.audio {
        d.insert("audioLatencies".into(), audio_latencies());
        d.insert("audioFormats".into(), audio_formats());
    }
    setup::encode(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> Info {
        Info {
            source_version: "950.7.1".into(),
            device_id: "02:00:00:00:00:01".into(),
            bluetooth_mac: "38:BA:B0:15:62:F1".into(),
            name: "Avio".into(),
            model: "Avio Link".into(),
            manufacturer: "Avio".into(),
            width_pixels: 800,
            height_pixels: 480,
            fps: 60,
            width_physical_mm: 200,
            audio: false,
        }
    }

    #[test]
    fn declares_a_display_modes_and_a_touch_device() {
        let dict = setup::decode(&reply(&info())).unwrap();
        let display = dict["displays"].as_array().unwrap()[0].as_dictionary().unwrap();
        assert_eq!(display["widthPixels"].as_unsigned_integer(), Some(800));
        assert_eq!(display["heightPhysical"].as_unsigned_integer(), Some(120));
        assert_eq!(dict["modes"].as_dictionary().unwrap()["resources"].as_array().unwrap().len(), 2);
        let devices = dict["hidDevices"].as_array().unwrap();
        assert_eq!(devices.len(), 4);
        let hid = devices[0].as_dictionary().unwrap();
        assert_eq!(hid["displayUUID"].as_string(), Some(MAIN_DISPLAY_UUID));
        assert_eq!(hid["uuid"].as_string(), Some("2a2a2a2a"));
    }

    #[test]
    fn audio_bits_are_cleared_unless_audio_is_on() {
        let features = |audio| setup::decode(&reply(&Info { audio, ..info() })).unwrap()["features"].as_unsigned_integer().unwrap();
        assert_eq!(features(true), FEATURES);
        assert_eq!(features(false) & AUDIO_FEATURES, 0);
        assert_ne!(features(false), 0);
    }

    #[test]
    fn audio_formats_and_latencies_come_with_audio() {
        let with = setup::decode(&reply(&Info { audio: true, ..info() })).unwrap();
        assert_eq!(with["audioFormats"].as_array().unwrap().len(), 9);
        assert_eq!(with["audioLatencies"].as_array().unwrap().len(), 9);
        assert!(setup::decode(&reply(&info())).unwrap().get("audioFormats").is_none());
    }

    #[test]
    fn the_touch_descriptor_is_two_fingers_with_the_display_extent() {
        let d = touch_descriptor(800, 480);
        assert_eq!(&d[..6], &[0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01]);
        assert_eq!(d.last(), Some(&0xc0));
        let x_max = [0x26, 0x20, 0x03];
        assert_eq!(d.windows(3).filter(|w| *w == x_max).count(), 2);
    }
}
