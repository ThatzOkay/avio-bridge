//! Pairing and authentication: decides what a received message may do.

use std::{path::PathBuf, sync::Mutex};

use avio_link_proto::{
    Message,
    auth::{Key, Session, random_nonce},
    commands::{
        android::{AndroidCommand, COMMAND_TYPE as ANDROID},
        carplay::{COMMAND_TYPE as CARPLAY, CarplayCommand},
        system::{COMMAND_TYPE as SYSTEM, SystemCommand},
    },
};

use crate::frame::reply;

/// The shared key: absent while the dongle is unpaired.
pub(crate) struct Auth {
    pub(crate) key_file: PathBuf,
    pub(crate) key: Mutex<Option<Key>>,
}

pub(crate) enum Outcome {
    /// Keep the connection, answering with the message if there is one.
    Answer(Option<Message>),
    /// Android Auto bytes from Avio, for the phone.
    Data(Vec<u8>),
    /// Avio asks for a fresh Android Auto session.
    Open,
    /// Avio subscribes to phone state changes.
    PhoneEvents,
    /// Avio starts or ends a wireless CarPlay session, or sends a frame of one of its streams.
    CarplayOpen,
    CarplayState,
    CarplayClose,
    CarplayStream(Vec<u8>),
    CarplayTiming(u16),
    Close,
}

impl Auth {
    fn key(&self) -> Option<Key> {
        self.key.lock().expect("key lock").clone()
    }

    /// Decides what a received message is allowed to do. `Init` and `Pair` are handled
    /// here; everything else goes to `callback` once the connection is authenticated.
    pub(crate) fn handle(
        &self,
        mut message: Message,
        session: &mut Option<Session>,
        callback: &impl Fn(Message) -> Option<Message>,
    ) -> Outcome {
        let key = self.key();
        let is_system = message.cmd_type == SYSTEM;
        let is_init = is_system && message.cmd == SystemCommand::Init as u8;
        let is_pair = is_system && message.cmd == SystemCommand::Pair as u8;
        let is_unpair = is_system && message.cmd == SystemCommand::Unpair as u8;

        // Init: the only frame (besides the first Pair) that may come without a tag.
        if is_init {
            *session = None;
            return Outcome::Answer(match &key {
                None => reply(&message, &[]), // empty answer: unpaired
                Some(key) => {
                    let Ok(nonce) = random_nonce() else { return Outcome::Close };
                    match Session::accept(key, &message.payload, nonce) {
                        Ok((new, answer)) => {
                            *session = Some(new);
                            reply(&message, &answer)
                        }
                        Err(e) => {
                            eprintln!("init: {e}");
                            return Outcome::Close;
                        }
                    }
                }
            });
        }

        let paired = key.is_some();
        if paired {
            // Everything else needs a valid tag: this is what keeps strangers out.
            let Some(active) = session.as_mut() else {
                eprintln!("frame before init, closing");
                return Outcome::Close;
            };
            if let Err(e) = active.open(&mut message) {
                eprintln!("rejected frame: {e}");
                return Outcome::Close;
            }
        } else if !is_pair {
            eprintln!("unpaired: ignoring a command, only Pair is accepted");
            return Outcome::Answer(None);
        }

        if message.cmd_type == ANDROID && message.cmd == AndroidCommand::Data as u8 {
            return Outcome::Data(message.payload.to_vec());
        }

        if message.cmd_type == ANDROID && message.cmd == AndroidCommand::Open as u8 {
            return Outcome::Open;
        }

        if message.cmd_type == ANDROID && message.cmd == AndroidCommand::PhoneEvents as u8 {
            return Outcome::PhoneEvents;
        }

        if message.cmd_type == CARPLAY {
            match CarplayCommand::try_from(message.cmd) {
                Ok(CarplayCommand::Open) => return Outcome::CarplayOpen,
                Ok(CarplayCommand::Close) => return Outcome::CarplayClose,
                Ok(CarplayCommand::Stream) => return Outcome::CarplayStream(message.payload.to_vec()),
                Ok(CarplayCommand::State) => return Outcome::CarplayState,
                Ok(CarplayCommand::Timing) => {
                    return match <[u8; 2]>::try_from(&message.payload[..]) {
                        Ok(port) => Outcome::CarplayTiming(u16::from_le_bytes(port)),
                        Err(_) => Outcome::Answer(None),
                    };
                }
                Err(()) => return Outcome::Answer(None),
            }
        }

        let mut response = if is_unpair {
            // Only reached through an authenticated session: the tag was checked above, and an
            // unpaired dongle has nothing to forget.
            match std::fs::remove_file(&self.key_file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    eprintln!("unpair: {e}");
                    return Outcome::Answer(None);
                }
            }
            *self.key.lock().expect("key lock") = None;
            eprintln!("unpaired, key removed from {}", self.key_file.display());
            reply(&message, &[])
        } else if is_pair {
            // Unpaired: first come, first served, and the socket is bound to the USB link.
            // Paired: only reachable through an authenticated session (a re-key).
            let stored = Key::from_bytes(&message.payload).map_err(|e| e.to_string()).and_then(|new| {
                new.save(&self.key_file).map_err(|e| e.to_string())?;
                *self.key.lock().expect("key lock") = Some(new);
                Ok(())
            });
            match stored {
                Ok(()) => {
                    eprintln!("paired, key stored in {}", self.key_file.display());
                    reply(&message, &[])
                }
                Err(e) => {
                    eprintln!("pair: {e}");
                    return Outcome::Answer(None);
                }
            }
        } else {
            callback(message)
        };

        if let (Some(response), Some(active)) = (response.as_mut(), session.as_mut()) {
            if active.seal(response).is_err() {
                eprintln!("response does not fit a frame");
                return Outcome::Answer(None);
            }
        }
        // A new or removed key invalidates the session that was set up with the old one.
        if is_pair || is_unpair {
            *session = None;
        }
        Outcome::Answer(response)
    }
}
