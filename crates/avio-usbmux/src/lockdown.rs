//! Lockdown, the phone's service manager on port 62078: length-prefixed XML plists, plain until a
//! session is started and TLS afterwards.

use std::{io, time::Duration};

use plist::{Dictionary, Value};

use crate::{Bulk, ConnectionId, Mux};

pub const PORT: u16 = 62078;
const MAX_MESSAGE: usize = 1 << 20;
const PROTOCOL_VERSION: &str = "2";

/// iOS 17 changed how a phone is reached over USB; before it the usbmux/lockdown route is the one that works.
pub const FIRST_IOS_WITHOUT_USBMUX_CARPLAY: u32 = 17;

/// Whether a phone with this `ProductVersion` is driven over USBMUX and Lockdown.
pub fn uses_usbmux(product_version: &str) -> bool {
    product_version.split('.').next().and_then(|major| major.parse::<u32>().ok()).is_some_and(|major| major < FIRST_IOS_WITHOUT_USBMUX_CARPLAY)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

/// A lockdown request as it goes on the wire: 4-byte big-endian length, then the XML plist.
pub fn encode_request(request: &str, extra: impl IntoIterator<Item = (&'static str, Value)>) -> io::Result<Vec<u8>> {
    let mut dict = Dictionary::new();
    dict.insert("Label".into(), "avio-link".into());
    dict.insert("ProtocolVersion".into(), PROTOCOL_VERSION.into());
    dict.insert("Request".into(), request.into());
    for (key, value) in extra {
        dict.insert(key.into(), value);
    }
    let mut body = Vec::new();
    Value::Dictionary(dict).to_writer_xml(&mut body).map_err(|e| invalid(e.to_string()))?;
    let mut framed = (body.len() as u32).to_be_bytes().to_vec();
    framed.extend_from_slice(&body);
    Ok(framed)
}

/// The phone's answer to a request; an `Error` key becomes an `io::Error` carrying its text.
pub fn decode_response(body: &[u8]) -> io::Result<Dictionary> {
    let value = Value::from_reader(io::Cursor::new(body)).map_err(|e| invalid(format!("lockdown plist: {e}")))?;
    let Value::Dictionary(dict) = value else { return Err(invalid("lockdown reply is not a dictionary")) };
    if let Some(Value::String(error)) = dict.get("Error") {
        return Err(io::Error::other(format!("lockdown: {error}")));
    }
    Ok(dict)
}

/// Whether `error` is the phone's lockdown error `name` (`InvalidHostID`, `PasswordProtected`, ...).
pub fn is_error(error: &io::Error, name: &str) -> bool {
    error.to_string().strip_prefix("lockdown: ").is_some_and(|e| e == name)
}

/// A byte stream with a deadline; the plain mux connection, and later the TLS stream over it.
pub trait Stream {
    fn send(&mut self, data: &[u8]) -> io::Result<()>;
    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize>;
}

pub struct MuxStream<'a, B: Bulk> {
    pub mux: &'a mut Mux<B>,
    pub id: ConnectionId,
}

impl<B: Bulk> Stream for MuxStream<'_, B> {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.mux.send(self.id, data)
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.mux.recv(self.id, buf, timeout)
    }
}

/// A connection that owns its mux, for a stream handed to another thread. Closes the connection on drop.
pub struct OwnedMuxStream<B: Bulk> {
    mux: Mux<B>,
    id: ConnectionId,
}

impl<B: Bulk> OwnedMuxStream<B> {
    pub fn new(mux: Mux<B>, id: ConnectionId) -> Self {
        Self { mux, id }
    }
}

impl<B: Bulk> Stream for OwnedMuxStream<B> {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.mux.send(self.id, data)
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.mux.recv(self.id, buf, timeout)
    }
}

impl<B: Bulk> Drop for OwnedMuxStream<B> {
    fn drop(&mut self) {
        let _ = self.mux.close(self.id);
    }
}

fn read_exact(stream: &mut dyn Stream, out: &mut [u8], timeout: Duration) -> io::Result<()> {
    let mut filled = 0;
    while filled < out.len() {
        match stream.recv(&mut out[filled..], timeout)? {
            0 => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "lockdown connection closed")),
            n => filled += n,
        }
    }
    Ok(())
}

/// Sends one request and reads its answer.
pub fn exchange(
    stream: &mut dyn Stream,
    request: &str,
    extra: impl IntoIterator<Item = (&'static str, Value)>,
) -> io::Result<Dictionary> {
    stream.send(&encode_request(request, extra)?)?;
    let mut length = [0u8; 4];
    let timeout = Duration::from_secs(8);
    read_exact(stream, &mut length, timeout)?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_MESSAGE {
        return Err(invalid("lockdown reply length"));
    }
    let mut body = vec![0u8; length];
    read_exact(stream, &mut body, timeout)?;
    decode_response(&body)
}

pub fn query_type(stream: &mut dyn Stream) -> io::Result<String> {
    match exchange(stream, "QueryType", [])?.get("Type") {
        Some(Value::String(t)) => Ok(t.clone()),
        _ => Err(invalid("QueryType without Type")),
    }
}

/// A value from the phone, over the unpaired connection (`ProductVersion` and a few more are readable without pairing).
pub fn get_value(stream: &mut dyn Stream, key: &str) -> io::Result<Value> {
    exchange(stream, "GetValue", [("Key", key.into())])?.remove("Value").ok_or_else(|| invalid("GetValue without Value"))
}

pub fn product_version(stream: &mut dyn Stream) -> io::Result<String> {
    match get_value(stream, "ProductVersion")? {
        Value::String(v) => Ok(v),
        _ => Err(invalid("ProductVersion is not a string")),
    }
}

/// Starts a session for a paired host. The reply says whether the rest of the connection is TLS.
pub fn start_session(stream: &mut dyn Stream, host_id: &str, system_buid: &str) -> io::Result<bool> {
    let reply = exchange(stream, "StartSession", [("HostID", host_id.into()), ("SystemBUID", system_buid.into())])?;
    Ok(reply.get("EnableSessionSSL").and_then(Value::as_boolean).unwrap_or(false))
}

/// A started service: its (ephemeral) port on the phone and whether it speaks TLS.
pub struct Service {
    pub port: u16,
    pub ssl: bool,
}

pub fn start_service(stream: &mut dyn Stream, name: &str) -> io::Result<Service> {
    let reply = exchange(stream, "StartService", [("Service", name.into())])?;
    let port = reply
        .get("Port")
        .and_then(Value::as_unsigned_integer)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| invalid("StartService without Port"))?;
    Ok(Service { port, ssl: reply.get("EnableServiceSSL").and_then(Value::as_boolean).unwrap_or(false) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_length_prefixed_xml() {
        let framed = encode_request("QueryType", []).unwrap();
        let length = u32::from_be_bytes(framed[..4].try_into().unwrap()) as usize;
        assert_eq!(length, framed.len() - 4);
        let dict = decode_response(&framed[4..]).unwrap();
        assert_eq!(dict.get("Request").and_then(Value::as_string), Some("QueryType"));
        assert_eq!(dict.get("ProtocolVersion").and_then(Value::as_string), Some("2"));
    }

    #[test]
    fn an_error_key_is_an_error() {
        let mut dict = Dictionary::new();
        dict.insert("Error".into(), "InvalidHostID".into());
        let mut body = Vec::new();
        Value::Dictionary(dict).to_writer_xml(&mut body).unwrap();
        assert!(decode_response(&body).unwrap_err().to_string().contains("InvalidHostID"));
    }

    #[test]
    fn ios_before_17_uses_usbmux() {
        assert!(uses_usbmux("15.8.4"));
        assert!(uses_usbmux("16.7.10"));
        assert!(!uses_usbmux("17.0"));
        assert!(!uses_usbmux("18.2.1"));
        assert!(!uses_usbmux("garbage"));
    }

    #[test]
    fn exchange_reads_a_reply_split_across_receives() {
        struct Scripted(Vec<u8>, usize);
        impl Stream for Scripted {
            fn send(&mut self, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
            fn recv(&mut self, buf: &mut [u8], _: Duration) -> io::Result<usize> {
                let n = buf.len().min(7).min(self.0.len() - self.1);
                buf[..n].copy_from_slice(&self.0[self.1..self.1 + n]);
                self.1 += n;
                Ok(n)
            }
        }
        let mut dict = Dictionary::new();
        dict.insert("Type".into(), "com.apple.mobile.lockdown".into());
        let mut body = Vec::new();
        Value::Dictionary(dict).to_writer_xml(&mut body).unwrap();
        let mut wire = (body.len() as u32).to_be_bytes().to_vec();
        wire.extend_from_slice(&body);
        assert_eq!(query_type(&mut Scripted(wire, 0)).unwrap(), "com.apple.mobile.lockdown");
    }
}
