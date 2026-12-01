// The session-level SETUP follows LIVI's `livi-cp` control channel (https://github.com/f-io/LIVI,
// GPL-3.0-or-later, Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! The two SETUP requests of a CarPlay session. The first one, without `streams`, carries the
//! phone's identity and timing port and is answered with the ports the phone then connects to
//! (events, timing, keep-alive). The second one names the media streams and is answered per stream.

use plist::{Dictionary, Value};

/// The accessory ports the phone is told about. They live on whatever machine terminates the
/// phone's connections, so the caller picks them.
#[derive(Clone, Copy, Debug)]
pub struct Ports {
    pub event: u16,
    pub timing: u16,
    pub keep_alive: u16,
    /// TCP port for the screen stream's packets.
    pub screen: u16,
}

/// What the phone said about itself in the session-level SETUP.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Peer {
    pub name: String,
    pub device_id: String,
    pub mac_address: String,
    pub model: String,
    /// The phone's UDP timing port, which the accessory drives clock sync against.
    pub timing_port: u16,
    pub keep_alive_low_power: bool,
}

pub fn decode(body: &[u8]) -> Result<Dictionary, String> {
    match Value::from_reader(std::io::Cursor::new(body)).map_err(|e| format!("SETUP body is not a plist: {e}"))? {
        Value::Dictionary(d) => Ok(d),
        _ => Err("SETUP body is not a dictionary".into()),
    }
}

pub fn encode(dict: Dictionary) -> Vec<u8> {
    let mut out = Vec::new();
    Value::Dictionary(dict).to_writer_binary(&mut out).expect("a plist dictionary serialises to memory");
    out
}

/// True for the stream-level SETUP.
pub fn has_streams(dict: &Dictionary) -> bool {
    matches!(dict.get("streams"), Some(Value::Array(_)))
}

fn string(dict: &Dictionary, key: &str) -> String {
    dict.get(key).and_then(Value::as_string).unwrap_or_default().to_string()
}

pub fn peer(dict: &Dictionary) -> Peer {
    Peer {
        name: string(dict, "name"),
        device_id: string(dict, "deviceID"),
        mac_address: string(dict, "macAddress"),
        model: string(dict, "model"),
        timing_port: dict.get("timingPort").and_then(Value::as_unsigned_integer).and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
        keep_alive_low_power: matches!(dict.get("keepAliveLowPower"), Some(Value::Boolean(true)) | Some(Value::Integer(_))),
    }
}

pub const STREAM_MAIN_SCREEN: u64 = 110;
pub const STREAM_MAIN_AUDIO: u64 = 100;
pub const STREAM_ALT_AUDIO: u64 = 101;
pub const STREAM_MAIN_HIGH_AUDIO: u64 = 102;

/// UDP ports of the audio streams: the data port of stream type 100 + n is `AUDIO_DATA_BASE + n`, its
/// control port `AUDIO_CONTROL_BASE + n`.
pub const AUDIO_DATA_BASE: u16 = 7011;
pub const AUDIO_CONTROL_BASE: u16 = 7021;

/// The data and control port of an audio stream type.
pub fn audio_ports(kind: u64) -> Option<(u16, u16)> {
    let n = u16::try_from(kind.checked_sub(STREAM_MAIN_AUDIO).filter(|n| *n <= 2)?).ok()?;
    Some((AUDIO_DATA_BASE + n, AUDIO_CONTROL_BASE + n))
}

/// One entry of the stream-level SETUP: its type and the id its keys derive from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamRequest {
    pub kind: u64,
    pub connection_id: String,
    /// The audio format bit the phone picked, for an audio stream.
    pub audio_format: u64,
    pub audio_type: String,
}

fn id_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::Integer(n)) => n.as_unsigned().map(|u| u.to_string()).or_else(|| n.as_signed().map(|i| (i as u64).to_string())).unwrap_or_default(),
        Some(Value::String(s)) => s.clone(),
        _ => "undefined".into(),
    }
}

/// The streams a stream-level SETUP asks for.
pub fn stream_requests(dict: &Dictionary) -> Vec<StreamRequest> {
    let Some(Value::Array(streams)) = dict.get("streams") else { return Vec::new() };
    streams
        .iter()
        .filter_map(Value::as_dictionary)
        .map(|s| StreamRequest {
            kind: s.get("type").and_then(Value::as_unsigned_integer).unwrap_or(0),
            connection_id: id_text(s.get("streamConnectionID")),
            audio_format: s.get("audioFormat").and_then(Value::as_unsigned_integer).unwrap_or(0),
            audio_type: s.get("audioType").and_then(Value::as_string).unwrap_or("media").to_string(),
        })
        .collect()
}

/// The answer to a stream-level SETUP: the data port of each stream we take and, for audio, its control port.
pub fn streams_reply(accepted: &[(u64, u16, Option<u16>)]) -> Vec<u8> {
    let entries = accepted
        .iter()
        .map(|&(kind, port, control)| {
            let mut d = Dictionary::new();
            d.insert("type".into(), Value::Integer(kind.into()));
            d.insert("dataPort".into(), Value::Integer(u64::from(port).into()));
            if let Some(control) = control {
                d.insert("controlPort".into(), Value::Integer(u64::from(control).into()));
            }
            Value::Dictionary(d)
        })
        .collect();
    let mut reply = Dictionary::new();
    reply.insert("streams".into(), Value::Array(entries));
    encode(reply)
}

/// The answer to the session-level SETUP.
pub fn session_reply(peer: &Peer, ports: Ports) -> Vec<u8> {
    let mut reply = Dictionary::new();
    reply.insert("timingPort".into(), Value::Integer(u64::from(ports.timing).into()));
    reply.insert("eventPort".into(), Value::Integer(u64::from(ports.event).into()));
    if peer.keep_alive_low_power {
        reply.insert("keepAlivePort".into(), Value::Integer(u64::from(ports.keep_alive).into()));
    }
    reply.insert(
        "enabledFeatures".into(),
        Value::Array(["iAPChannel", "viewAreas"].into_iter().map(Value::from).collect()),
    );
    encode(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Vec<u8> {
        let mut d = Dictionary::new();
        d.insert("name".into(), "Phone".into());
        d.insert("deviceID".into(), "70:81:EB:2B:1E:89".into());
        d.insert("macAddress".into(), "70:81:eb:2b:1e:77".into());
        d.insert("model".into(), "iPhone8,2".into());
        d.insert("timingPort".into(), Value::Integer(51234u64.into()));
        d.insert("keepAliveLowPower".into(), true.into());
        encode(d)
    }

    #[test]
    fn reads_the_phones_identity_from_the_first_setup() {
        let dict = decode(&request()).unwrap();
        assert!(!has_streams(&dict));
        let p = peer(&dict);
        assert_eq!((p.name.as_str(), p.model.as_str(), p.timing_port), ("Phone", "iPhone8,2", 51234));
        assert!(p.keep_alive_low_power);
    }

    #[test]
    fn the_reply_names_our_ports_and_features() {
        let dict = decode(&request()).unwrap();
        let reply = decode(&session_reply(&peer(&dict), Ports { event: 7001, timing: 7002, keep_alive: 7003, screen: 7010 })).unwrap();
        let port = |k: &str| reply.get(k).and_then(Value::as_unsigned_integer);
        assert_eq!((port("eventPort"), port("timingPort"), port("keepAlivePort")), (Some(7001), Some(7002), Some(7003)));
        assert_eq!(reply.get("enabledFeatures").and_then(Value::as_array).map(Vec::len), Some(2));
    }

    #[test]
    fn no_keep_alive_port_unless_asked() {
        let reply = decode(&session_reply(&Peer::default(), Ports { event: 1, timing: 2, keep_alive: 3, screen: 4 })).unwrap();
        assert!(reply.get("keepAlivePort").is_none());
    }

    #[test]
    fn stream_setups_are_told_apart() {
        let mut d = Dictionary::new();
        d.insert("streams".into(), Value::Array(vec![]));
        assert!(has_streams(&d));
    }

    #[test]
    fn a_stream_setup_names_its_streams_and_gets_a_data_port() {
        let mut stream = Dictionary::new();
        stream.insert("type".into(), Value::Integer(110u64.into()));
        stream.insert("streamConnectionID".into(), Value::Integer(5557555946782149843u64.into()));
        let mut d = Dictionary::new();
        d.insert("streams".into(), Value::Array(vec![Value::Dictionary(stream)]));
        let requests = stream_requests(&decode(&encode(d)).unwrap());
        assert_eq!(
            requests,
            vec![StreamRequest { kind: 110, connection_id: "5557555946782149843".into(), audio_format: 0, audio_type: "media".into() }]
        );
        let reply = decode(&streams_reply(&[(110, 7010, None), (100, 7011, Some(7021))])).unwrap();
        let first = reply["streams"].as_array().unwrap()[0].as_dictionary().unwrap();
        assert_eq!(first["dataPort"].as_unsigned_integer(), Some(7010));
    }

    #[test]
    fn garbage_is_refused() {
        assert!(decode(b"not a plist").is_err());
    }
}
