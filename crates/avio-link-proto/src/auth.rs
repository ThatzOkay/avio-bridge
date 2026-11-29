//! Authentication of the control channel: a mutual HMAC-SHA256 challenge (`Init`) and, after
//! it, a tag on every frame (`sec` = [`SEC_HMAC`]).
//!
//! Both sides share a secret [`Key`] (`/etc/avio-link/key` on the dongle). The handshake:
//!
//! 1. Client sends `Init` (sec 0) with a random client nonce `cn`.
//! 2. Server answers with a random server nonce `sn` and `proof = HMAC(key, "server" | cn | sn)`,
//!    which shows the client that the dongle holds the key.
//! 3. Both derive `session = HMAC(key, "session" | cn | sn)`. From here on every frame has
//!    `sec = 1` and its payload ends in a [`TAG_LEN`] byte tag
//!    `HMAC(session, direction | counter | proto_version | cmd_type | cmd | payload)`. The
//!    counter is per direction and implicit (frames arrive in order on TCP), so a replayed,
//!    dropped, reordered or reflected frame fails, and a valid tag shows the client holds the
//!    key too.

use std::{fs, io, io::Read, io::Write, os::unix::fs::OpenOptionsExt, path::Path};

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::Message;

pub const NONCE_LEN: usize = 16;
pub const TAG_LEN: usize = 16;
pub const PROOF_LEN: usize = 32;

/// `Message::sec` of a frame without authentication (only `Init` may use it).
pub const SEC_NONE: u8 = 0;
/// `Message::sec` of a frame whose payload ends in a tag.
pub const SEC_HMAC: u8 = 1;

const MIN_KEY_LEN: usize = 16;

type Nonce = [u8; NONCE_LEN];
type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The key file is shorter than 16 bytes.
    WeakKey,
    /// The frame has no tag (wrong `sec`, or a payload shorter than a tag).
    Unauthenticated,
    /// The tag or proof does not match: wrong key, replayed or altered frame.
    BadTag,
    /// An `Init` payload of the wrong size.
    Malformed,
}

impl core::fmt::Display for AuthError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::WeakKey => "key shorter than 16 bytes",
            Self::Unauthenticated => "frame is not authenticated",
            Self::BadTag => "authentication failed",
            Self::Malformed => "malformed init payload",
        })
    }
}

impl std::error::Error for AuthError {}

/// The shared secret.
#[derive(Clone)]
pub struct Key(Vec<u8>);

impl Key {
    /// Any secret of at least 16 bytes; surrounding whitespace is trimmed so a key written
    /// with `echo` or `base64` works.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AuthError> {
        let bytes = bytes.trim_ascii();
        if bytes.len() < MIN_KEY_LEN {
            return Err(AuthError::WeakKey);
        }
        Ok(Self(bytes.to_vec()))
    }

    /// A fresh random key: 32 random bytes as 64 hex characters (text, so it survives
    /// whitespace trimming and can be kept in a plain file).
    pub fn generate() -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(Self(bytes.iter().map(|b| format!("{b:02x}")).collect::<String>().into_bytes()))
    }

    /// The key as sent in a `Pair` payload and kept in the key file.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Writes the key (owner-only, via a temporary file and a rename so a power cut never
    /// leaves half a key).
    pub fn save(&self, path: impl AsRef<Path>) -> io::Result<()> {
        let path = path.as_ref();
        let tmp = path.with_extension("tmp");
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        file.write_all(&self.0)?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    }

    pub fn load(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::from_bytes(&fs::read(path)?).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    fn mac(&self, parts: &[&[u8]]) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.0).expect("HMAC takes any key length");
        for part in parts {
            mac.update(part);
        }
        mac
    }
}

pub fn random_nonce() -> io::Result<Nonce> {
    let mut nonce = [0u8; NONCE_LEN];
    fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
    Ok(nonce)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

/// Authenticated state of one connection.
#[derive(Clone)]
pub struct Session {
    key: Key,
    role: Role,
    sent: u64,
    received: u64,
}

impl Session {
    fn new(key: &Key, role: Role, client: &Nonce, server: &Nonce) -> Self {
        let session = key.mac(&[b"session", client, server]).finalize().into_bytes();
        Self { key: Key(session.to_vec()), role, sent: 0, received: 0 }
    }

    /// Server side of `Init`: answers the client nonce with `server nonce | proof`.
    pub fn accept(key: &Key, client_nonce: &[u8], server_nonce: Nonce) -> Result<(Self, [u8; NONCE_LEN + PROOF_LEN]), AuthError> {
        let client: Nonce = client_nonce.try_into().map_err(|_| AuthError::Malformed)?;
        let proof = key.mac(&[b"server", &client, &server_nonce]).finalize().into_bytes();

        let mut answer = [0u8; NONCE_LEN + PROOF_LEN];
        answer[..NONCE_LEN].copy_from_slice(&server_nonce);
        answer[NONCE_LEN..].copy_from_slice(&proof);
        Ok((Self::new(key, Role::Server, &client, &server_nonce), answer))
    }

    /// Client side of `Init`: checks the dongle's answer to the nonce it sent.
    pub fn connect(key: &Key, client_nonce: &Nonce, answer: &[u8]) -> Result<Self, AuthError> {
        if answer.len() != NONCE_LEN + PROOF_LEN {
            return Err(AuthError::Malformed);
        }
        let (server, proof) = answer.split_at(NONCE_LEN);
        key.mac(&[b"server", client_nonce, server]).verify_slice(proof).map_err(|_| AuthError::BadTag)?;
        Ok(Self::new(key, Role::Client, client_nonce, server.try_into().expect("split at NONCE_LEN")))
    }

    fn tag(&self, direction: Role, counter: u64, m: &Message, payload: &[u8]) -> HmacSha256 {
        let direction = [(direction == Role::Server) as u8];
        let fields = [m.proto_version, m.cmd_type, m.cmd];
        self.key.mac(&[&direction, &counter.to_le_bytes(), &fields, payload])
    }

    /// Marks the message authenticated and appends its tag.
    pub fn seal(&mut self, m: &mut Message) -> Result<(), heapless::CapacityError> {
        m.sec = SEC_HMAC;
        let tag = self.tag(self.role, self.sent, m, &m.payload).finalize().into_bytes();
        m.payload.extend_from_slice(&tag[..TAG_LEN])?;
        self.sent += 1;
        Ok(())
    }

    /// Checks and strips the tag of a received message.
    pub fn open(&mut self, m: &mut Message) -> Result<(), AuthError> {
        if m.sec != SEC_HMAC || m.payload.len() < TAG_LEN {
            return Err(AuthError::Unauthenticated);
        }
        let split = m.payload.len() - TAG_LEN;
        let peer = if self.role == Role::Client { Role::Server } else { Role::Client };
        self.tag(peer, self.received, m, &m.payload[..split])
            .verify_truncated_left(&m.payload[split..])
            .map_err(|_| AuthError::BadTag)?;
        m.payload.truncate(split);
        self.received += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::PROTO_VERSION;

    fn key() -> Key {
        Key::from_bytes(b"0123456789abcdef0123\n").unwrap()
    }

    fn message(cmd: u8, payload: &[u8]) -> Message {
        Message { proto_version: PROTO_VERSION, cmd_type: 0, cmd, sec: SEC_NONE, payload: heapless::Vec::from_slice(payload).unwrap() }
    }

    fn pair() -> (Session, Session) {
        let cn = [1u8; NONCE_LEN];
        let (server, answer) = Session::accept(&key(), &cn, [2u8; NONCE_LEN]).unwrap();
        (Session::connect(&key(), &cn, &answer).unwrap(), server)
    }

    #[test]
    fn frames_roundtrip_in_both_directions() {
        let (mut client, mut server) = pair();
        for i in 0..3 {
            let mut m = message(1, b"ping");
            client.seal(&mut m).unwrap();
            assert_eq!((m.sec, m.payload.len()), (SEC_HMAC, 4 + TAG_LEN));
            server.open(&mut m).unwrap();
            assert_eq!(&m.payload[..], b"ping", "request {i}");

            let mut r = message(1, b"pong");
            server.seal(&mut r).unwrap();
            client.open(&mut r).unwrap();
            assert_eq!(&r.payload[..], b"pong");
        }
    }

    #[test]
    fn rejects_replay_reflection_tampering_and_plain_frames() {
        let (mut client, mut server) = pair();
        let mut m = message(1, b"reboot");
        client.seal(&mut m).unwrap();

        let mut replay = m.clone();
        server.open(&mut m.clone()).unwrap();
        assert_eq!(server.open(&mut replay), Err(AuthError::BadTag), "replay");

        let (mut client, mut server) = pair();
        let mut m = message(1, b"x");
        client.seal(&mut m).unwrap();
        let mut reflected = m.clone();
        assert_eq!(client.open(&mut reflected), Err(AuthError::BadTag), "reflection");

        let mut tampered = m.clone();
        tampered.cmd = 4;
        assert_eq!(server.open(&mut tampered), Err(AuthError::BadTag), "tampered header");
        let mut tampered = m.clone();
        tampered.payload[0] ^= 1;
        assert_eq!(server.open(&mut tampered), Err(AuthError::BadTag), "tampered payload");

        assert_eq!(server.open(&mut message(1, b"plain")), Err(AuthError::Unauthenticated));
    }

    #[test]
    fn wrong_key_fails_the_handshake() {
        let cn = [1u8; NONCE_LEN];
        let (_, answer) = Session::accept(&key(), &cn, [2u8; NONCE_LEN]).unwrap();
        let other = Key::from_bytes(b"another key of enough length").unwrap();
        assert!(Session::connect(&other, &cn, &answer).is_err());
        assert_eq!(Key::from_bytes(b"short").err(), Some(AuthError::WeakKey));
        assert_eq!(Session::accept(&key(), b"short", [0; NONCE_LEN]).err(), Some(AuthError::Malformed));
    }
}
