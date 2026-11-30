// The request flow follows LIVI's `livi-cp` control channel (https://github.com/f-io/LIVI,
// GPL-3.0-or-later, Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! One phone connection to the AirPlay port: bytes in, bytes out. It answers pair-setup,
//! pair-verify and auth-setup, switches the channel to ChaCha20-Poly1305 once the phone has
//! verified, and hands every other request to the caller (answered with a plain 200).

use std::sync::Arc;

use crate::{
    auth_setup::{self, MfiSigner},
    control_cipher::ControlCipher,
    info::{self, Info},
    pair_setup::PairSetup,
    pair_verify::PairVerify,
    rtsp::{self, Request, Response},
    session_keys,
    setup::{self, Peer, Ports, STREAM_MAIN_SCREEN},
    store::{Identity, Pairings},
};

const PAIRING: &str = "application/pairing+tlv8";
const OCTET: &str = "application/octet-stream";
const PLIST: &str = "application/x-apple-binary-plist";

/// What a [`Receiver::feed`] produced.
#[derive(Default)]
pub struct Output {
    /// Bytes for the phone, already encrypted once the channel is.
    pub send: Vec<u8>,
    /// Requests this layer does not handle itself (they were answered with 200).
    pub requests: Vec<Request>,
}

/// An audio stream the phone set up: its RTP arrives on the UDP `data_port`, sealed under `key`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AudioStream {
    pub kind: u64,
    pub key: [u8; 32],
    /// The audio format bit the phone chose.
    pub format: u64,
    pub audio_type: String,
    pub data_port: u16,
}

pub struct Receiver {
    identity: Arc<Identity>,
    pairings: Arc<Pairings>,
    setup: PairSetup,
    verify: PairVerify,
    cipher: Option<ControlCipher>,
    sealed: Vec<u8>,
    plain: Vec<u8>,
    ports: Ports,
    peer: Option<Peer>,
    info: Option<Info>,
    screen_key: Option<[u8; 32]>,
    audio: Vec<AudioStream>,
}

fn status(code: u16) -> Response {
    Response { status: Some(code), ..Default::default() }
}

fn body(content_type: &str, body: Vec<u8>) -> Response {
    Response { headers: vec![("Content-Type".into(), content_type.into())], body, ..Default::default() }
}

/// Requests the phone may make before the channel is encrypted.
fn before_pairing(method: &str, path: &str) -> bool {
    method == "OPTIONS" || ["/info", "/pair-setup", "/pair-verify", "/auth-setup"].iter().any(|p| path.ends_with(p))
}

impl Receiver {
    /// `ports` are the accessory ports the session-level SETUP tells the phone to use.
    pub fn new(identity: Arc<Identity>, pairings: Arc<Pairings>, ports: Ports) -> Self {
        Self {
            identity,
            pairings,
            setup: PairSetup::new(),
            verify: PairVerify::new(),
            cipher: None,
            sealed: Vec::new(),
            plain: Vec::new(),
            ports,
            peer: None,
            info: None,
            screen_key: None,
            audio: Vec::new(),
        }
    }

    /// Answers `GET /info` with this declaration.
    pub fn with_info(mut self, info: Info) -> Self {
        self.info = Some(info);
        self
    }

    /// The key the screen stream's frames are sealed with, once the phone asked for the screen.
    /// The audio streams the phone has set up.
    pub fn audio_streams(&self) -> &[AudioStream] {
        &self.audio
    }

    pub fn screen_key(&self) -> Option<[u8; 32]> {
        self.screen_key
    }

    /// What the phone said about itself in the session-level SETUP, once it has.
    /// The secret the pair-verify agreed, once it has; the event channel's keys come from it.
    pub fn shared_secret(&self) -> Option<[u8; 32]> {
        self.verify.shared_secret()
    }

    pub fn peer(&self) -> Option<&Peer> {
        self.peer.as_ref()
    }

    /// True once the phone has verified the pairing and the channel is encrypted.
    pub fn encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    /// Takes bytes the phone sent. An error means the connection must be dropped.
    pub fn feed(&mut self, bytes: &[u8], chip: &mut impl MfiSigner) -> Result<Output, String> {
        if let Some(cipher) = self.cipher.as_mut() {
            self.sealed.extend_from_slice(bytes);
            cipher.open(&mut self.sealed, &mut self.plain).map_err(|_| "control channel decrypt failed".to_string())?;
        } else {
            self.plain.extend_from_slice(bytes);
        }
        let (requests, rest) = rtsp::parse(&self.plain).map_err(|_| "control request too large".to_string())?;
        self.plain = rest;

        let mut out = Output::default();
        for request in requests {
            let (response, handled) = self.handle(&request, chip);
            let wire = rtsp::build_response(&request, response);
            match self.cipher.as_mut() {
                Some(cipher) => out.send.extend(cipher.encrypt(&wire)),
                None => out.send.extend(wire),
            }
            // The reply to the last pair-verify message is still plain; the rest is encrypted.
            if self.cipher.is_none()
                && let Some(keys) = self.verify.control_keys()
            {
                self.cipher = Some(ControlCipher::new(keys.read, keys.write));
            }
            if !handled {
                out.requests.push(request);
            }
        }
        Ok(out)
    }

    fn handle(&mut self, request: &Request, chip: &mut impl MfiSigner) -> (Response, bool) {
        let path = request.path.to_lowercase();
        if self.cipher.is_none() && !before_pairing(&request.method, &path) {
            return (status(470), true);
        }
        if path.ends_with("/pair-setup") {
            return (body(PAIRING, self.setup.handle(&request.body, &self.identity, &self.pairings)), true);
        }
        if path.ends_with("/pair-verify") {
            return (body(PAIRING, self.verify.handle(&request.body, &self.identity, &self.pairings)), true);
        }
        if path.ends_with("/auth-setup") {
            return match auth_setup::handle(&request.body, chip) {
                Ok(Some(answer)) => (body(OCTET, answer), true),
                Ok(None) => (status(400), true),
                Err(e) => {
                    eprintln!("[airplay] auth-setup: {e}");
                    (status(500), true)
                }
            };
        }
        if path.ends_with("/info")
            && let Some(declared) = &self.info
        {
            return (body(PLIST, info::reply(declared)), true);
        }
        if request.method == "SETUP"
            && let Ok(dict) = setup::decode(&request.body)
            && setup::has_streams(&dict)
        {
            let mut accepted = Vec::new();
            for stream in setup::stream_requests(&dict) {
                if stream.kind == STREAM_MAIN_SCREEN
                    && let Some(shared) = self.verify.shared_secret()
                {
                    self.screen_key = Some(session_keys::data_stream(&shared, &stream.connection_id, session_keys::DATA_OUT));
                    accepted.push((stream.kind, self.ports.screen, None));
                }
                if let Some((data, control)) = setup::audio_ports(stream.kind)
                    && let Some(shared) = self.verify.shared_secret()
                {
                    self.audio.retain(|a| a.kind != stream.kind);
                    self.audio.push(AudioStream {
                        kind: stream.kind,
                        key: session_keys::data_stream(&shared, &stream.connection_id, session_keys::DATA_OUT),
                        format: stream.audio_format,
                        audio_type: stream.audio_type.clone(),
                        data_port: data,
                    });
                    accepted.push((stream.kind, data, Some(control)));
                }
            }
            return (body(PLIST, setup::streams_reply(&accepted)), false);
        }
        if request.method == "SETUP"
            && let Ok(dict) = setup::decode(&request.body)
            && !setup::has_streams(&dict)
        {
            let peer = setup::peer(&dict);
            let reply = setup::session_reply(&peer, self.ports);
            self.peer = Some(peer);
            return (body(PLIST, reply), false);
        }
        (status(200), request.method == "OPTIONS")
    }
}
