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
        let reply = decode(&session_reply(&peer(&dict), Ports { event: 7001, timing: 7002, keep_alive: 7003 })).unwrap();
        let port = |k: &str| reply.get(k).and_then(Value::as_unsigned_integer);
        assert_eq!((port("eventPort"), port("timingPort"), port("keepAlivePort")), (Some(7001), Some(7002), Some(7003)));
        assert_eq!(reply.get("enabledFeatures").and_then(Value::as_array).map(Vec::len), Some(2));
    }

    #[test]
    fn no_keep_alive_port_unless_asked() {
        let reply = decode(&session_reply(&Peer::default(), Ports { event: 1, timing: 2, keep_alive: 3 })).unwrap();
        assert!(reply.get("keepAlivePort").is_none());
    }

    #[test]
    fn stream_setups_are_told_apart() {
        let mut d = Dictionary::new();
        d.insert("streams".into(), Value::Array(vec![]));
        assert!(has_streams(&d));
    }

    #[test]
    fn garbage_is_refused() {
        assert!(decode(b"not a plist").is_err());
    }
}
