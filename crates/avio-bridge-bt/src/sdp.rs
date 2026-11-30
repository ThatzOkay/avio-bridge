//! Registers SDP service records with BlueZ 4's SDP daemon over its unix socket
//! (`/var/run/sdp`), the way `libbluetooth`'s `sdp_record_register` does for a local session.
//! sdpd removes a record when the connection that registered it closes, so a [`Registration`]
//! must stay alive as long as the service is offered.

use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
};

const SDP_SOCKET: &str = "/var/run/sdp";
const SDP_SVC_REGISTER_REQ: u8 = 0x75;
const SDP_SVC_REGISTER_RSP: u8 = 0x76;
const HEADER: usize = 5;

pub const UUID_L2CAP: u16 = 0x0100;
pub const UUID_RFCOMM: u16 = 0x0003;
pub const UUID_BROWSE_ROOT: u16 = 0x1002;
pub const UUID_SERIAL_PORT: u16 = 0x1101;

/// A serial-port style service on an RFCOMM channel.
pub struct Record<'a> {
    /// 128-bit service class UUID, big-endian bytes.
    pub uuid: [u8; 16],
    pub channel: u8,
    pub name: &'a str,
}

/// Wire pieces of SDP data elements.
mod element {
    pub fn seq(body: &[u8]) -> Vec<u8> {
        let mut out = vec![0x35, body.len() as u8];
        out.extend_from_slice(body);
        out
    }
    pub fn uuid16(id: u16) -> Vec<u8> {
        let mut out = vec![0x19];
        out.extend_from_slice(&id.to_be_bytes());
        out
    }
    pub fn uuid128(uuid: &[u8; 16]) -> Vec<u8> {
        let mut out = vec![0x1c];
        out.extend_from_slice(uuid);
        out
    }
    pub fn uint8(v: u8) -> Vec<u8> {
        vec![0x08, v]
    }
    pub fn uint16(v: u16) -> Vec<u8> {
        let mut out = vec![0x09];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
    pub fn uint32(v: u32) -> Vec<u8> {
        let mut out = vec![0x0a];
        out.extend_from_slice(&v.to_be_bytes());
        out
    }
    pub fn text(s: &str) -> Vec<u8> {
        let mut out = vec![0x25, s.len() as u8];
        out.extend_from_slice(s.as_bytes());
        out
    }
}

/// The record as the data element sequence sdpd expects: attribute id / value pairs. The
/// service record handle (0x0000) is left out, sdpd assigns it.
pub fn encode(record: &Record) -> Vec<u8> {
    use element::*;
    let protocol = seq(&[seq(&uuid16(UUID_L2CAP)), seq(&[uuid16(UUID_RFCOMM), uint8(record.channel)].concat())].concat());
    let profile = seq(&seq(&[uuid16(UUID_SERIAL_PORT), uint16(0x0100)].concat()));
    let attributes = [
        (0x0001u16, seq(&uuid128(&record.uuid))),
        (0x0002, uint32(0)),
        (0x0004, protocol),
        (0x0005, seq(&uuid16(UUID_BROWSE_ROOT))),
        (0x0008, uint8(0xff)),
        (0x0009, profile),
        (0x0100, text(record.name)),
    ];
    let mut body = Vec::new();
    for (id, value) in attributes {
        body.extend_from_slice(&uint16(id));
        body.extend_from_slice(&value);
    }
    seq(&body)
}

/// Keeps the registered records alive.
pub struct Registration {
    socket: UnixStream,
    pub handle: u32,
}

/// Registers one record; the returned handle is the one sdpd assigned.
pub fn register(record: &Record) -> io::Result<Registration> {
    let mut socket = UnixStream::connect(SDP_SOCKET)?;
    let body = encode(record);
    let mut request = vec![SDP_SVC_REGISTER_REQ, 0, 1];
    request.extend_from_slice(&((body.len() + 1) as u16).to_be_bytes());
    request.push(0); // flags: not persistent, not a device record
    request.extend_from_slice(&body);
    socket.write_all(&request)?;

    let mut header = [0u8; HEADER];
    socket.read_exact(&mut header)?;
    let mut rest = vec![0u8; usize::from(u16::from_be_bytes([header[3], header[4]]))];
    socket.read_exact(&mut rest)?;
    if header[0] != SDP_SVC_REGISTER_RSP || rest.len() < 4 {
        return Err(io::Error::other(format!("sdpd refused the record (pdu {:#04x}, {:02x?})", header[0], rest)));
    }
    let handle = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
    Ok(Registration { socket, handle })
}

impl Registration {
    /// The connection that owns the record, for callers that want to detect sdpd going away.
    pub fn socket(&self) -> &UnixStream {
        &self.socket
    }
}

/// Parses `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` into big-endian bytes.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_uuids() {
        let u = parse_uuid("00000000-deca-fade-deca-deafdecacaff").unwrap();
        assert_eq!(u[4..8], [0xde, 0xca, 0xfa, 0xde]);
        assert_eq!(u[15], 0xff);
        assert!(parse_uuid("nope").is_none());
    }

    #[test]
    fn encodes_a_sequence_of_attribute_pairs() {
        let bytes = encode(&Record { uuid: [1; 16], channel: 3, name: "x" });
        assert_eq!(bytes[0], 0x35);
        assert_eq!(usize::from(bytes[1]), bytes.len() - 2);
        // first pair: attribute 0x0001, a sequence holding the 128-bit UUID
        assert_eq!(bytes[2..5], [0x09, 0x00, 0x01]);
        assert_eq!(bytes[5..8], [0x35, 17, 0x1c]);
    }
}
