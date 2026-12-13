//! The control server: accepts connections and runs one task per Avio.

use std::{
    io::{ErrorKind, Result},
    os::{fd::AsFd, unix::net::UnixStream as StdUnixStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use avio_link_proto::{
    Message, encode,
    auth::{Key, SEC_NONE, Session},
    commands::{
        android::{
            AndroidCommand, COMMAND_TYPE as ANDROID, PhoneInfo, PhoneState, phone_info, request_reset, session_wanted, set_session_wanted,
        },
        carplay::{COMMAND_TYPE as CARPLAY, CarplayCommand, CarplayState},
    },
    shared::PROTO_VERSION,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, UnixStream},
    select,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
};

use crate::{
    auth::{Auth, Outcome},
    carplay::CarplayService,
    frame::read_message,
    phone::{PhoneLink, arm_phone, start_pump},
    socket::{bind_listener, enable_dead_peer_detection},
};

pub struct TcpServer {
    pub(crate) listener: TcpListener,
    auth: Arc<Auth>,
    phone: Option<Arc<PhoneLink>>,
    carplay: Option<Arc<dyn CarplayService>>,
}

/// Binds the control channel (see [`bind_listener`] for `interface`).
///
/// `key_file` is the shared key (see `avio_link_proto::auth`). Without it the dongle is
/// unpaired and only answers `Init` and `Pair`; `Pair` writes the file.
pub async fn new_tcp_server(
    addr: &str,
    key_file: impl Into<PathBuf>,
    interface: Option<&str>,
) -> Result<TcpServer> {
    let listener = bind_listener(addr, interface)?;
    let key_file = key_file.into();

    let key = match Key::load(&key_file) {
        Ok(key) => Some(key),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            eprintln!("no key at {}: unpaired, waiting for Pair", key_file.display());
            None
        }
        Err(e) => return Err(e),
    };

    Ok(TcpServer { listener, auth: Arc::new(Auth { key_file, key: Mutex::new(key) }), phone: None, carplay: None })
}

impl TcpServer {
    /// Tunnels Android Auto over the authenticated connection: `Data` frames from Avio go to
    /// `link`, and what comes back from it goes to Avio as `Data` frames. `link` is the
    /// server's end of `avio_bridge_core::new_host_link`. When the connection that used it
    /// ends, the phone is reset for the next session.
    pub fn with_phone_link(mut self, link: StdUnixStream) -> Result<Self> {
        link.set_nonblocking(true)?;
        let (from_phone, to_phone) = UnixStream::from_std(link)?.into_split();
        self.phone = Some(Arc::new(PhoneLink {
            from_phone: Arc::new(AsyncMutex::new(from_phone)),
            to_phone: AsyncMutex::new(to_phone),
        }));
        Ok(self)
    }

    /// Lets Avio start wireless CarPlay sessions and tunnels their streams over the connection.
    pub fn with_carplay(mut self, service: impl CarplayService) -> Self {
        self.carplay = Some(Arc::new(service));
        self
    }

    /// Serves connections until the listener fails. `callback` gets every authenticated
    /// message and may answer with one, which is written back on the same connection.
    pub async fn run(
        self,
        callback: impl Fn(Message) -> Option<Message> + Send + Sync + 'static,
    ) -> Result<()> {
        let callback = Arc::new(callback);

        loop {
            let (stream, addr) = self.listener.accept().await?;
            stream.set_nodelay(true)?;
            let callback = Arc::clone(&callback);
            let auth = Arc::clone(&self.auth);
            let phone = self.phone.clone();
            let carplay = self.carplay.clone();

            tokio::spawn(async move {
                // A second handle on the same socket: the halves below cannot set options.
                let options = match stream.as_fd().try_clone_to_owned() {
                    Ok(fd) => socket2::Socket::from(fd),
                    Err(e) => {
                        eprintln!("Socket {addr}: cannot duplicate the socket: {e}");
                        return;
                    }
                };
                let (mut read_half, mut write_half) = stream.into_split();

                // Frames are read by their own task: a read cut short by `select!` would lose
                // the part of the frame it had already taken.
                let (frames_tx, mut frames) = mpsc::channel::<Result<Message>>(8);
                let reader = tokio::spawn(async move {
                    loop {
                        let message = read_message(&mut read_half).await;
                        let failed = message.is_err();
                        if frames_tx.send(message).await.is_err() || failed {
                            return;
                        }
                    }
                });

                // Bytes from the phone, sealed and sent from this task so the frame counters
                // stay in order.
                let (chunks_tx, mut chunks) = mpsc::channel::<Vec<u8>>(8);
                let mut pump: Option<JoinHandle<()>> = None;
                let mut session: Option<Session> = None;
                let mut watch = tokio::time::interval(Duration::from_millis(500));
                // Frames of the CarPlay streams for Avio; `carplay_open` once Avio started a session.
                let (carplay_tx, mut carplay_rx) = mpsc::channel::<Vec<u8>>(64);
                let mut carplay_open = false;
                // The phone state last sent to a subscriber (`PhoneEvents`); `None` if not subscribed.
                let mut phone_events: Option<PhoneInfo> = None;

                loop {
                    let outcome = select! {
                        _ = watch.tick() => {
                            // The phone left (the relay ended the session): tell Avio by closing.
                            if pump.is_some() && !session_wanted() {
                                break;
                            }
                            // Tell a subscriber when the phone state changed.
                            let now = phone_info();
                            if phone_events.is_none_or(|sent| sent == now) {
                                continue;
                            }
                            phone_events = Some(now);
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: ANDROID,
                                cmd: AndroidCommand::PhoneEvents as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&now.encode()).expect("three bytes fit"),
                            };
                            let Some(active) = session.as_mut() else { continue };
                            if active.seal(&mut message).is_err() {
                                continue;
                            }
                            Outcome::Answer(Some(message))
                        }
                        frame = frames.recv() => match frame {
                            Some(Ok(message)) => auth.handle(message, &mut session, &*callback),
                            Some(Err(e)) if e.kind() == ErrorKind::UnexpectedEof => break,
                            Some(Err(e)) => {
                                eprintln!("Socket {addr} read error: {e}");
                                break;
                            }
                            None => break,
                        },
                        Some(payload) = carplay_rx.recv() => {
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: CARPLAY,
                                cmd: CarplayCommand::Stream as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&payload).expect("stream frame fits"),
                            };
                            let Some(active) = session.as_mut() else { continue };
                            if active.seal(&mut message).is_err() {
                                continue;
                            }
                            Outcome::Answer(Some(message))
                        }
                        Some(chunk) = chunks.recv() => {
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: ANDROID,
                                cmd: AndroidCommand::Data as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&chunk).expect("chunk is at most MAX_DATA"),
                            };
                            let Some(active) = session.as_mut() else { continue };
                            if active.seal(&mut message).is_err() {
                                continue;
                            }
                            Outcome::Answer(Some(message))
                        }
                    };

                    let response = match outcome {
                        Outcome::Answer(response) => response,
                        Outcome::Close => break,
                        Outcome::Open => {
                            let Some(link) = &phone else { continue };
                            if let Some(old) = pump.take() {
                                old.abort();
                            }
                            let armed = arm_phone().await;
                            if armed {
                                pump = Some(start_pump(Arc::clone(link), chunks_tx.clone()).await);
                                if let Err(e) = enable_dead_peer_detection(&options) {
                                    eprintln!("Socket {addr}: dead-peer detection unavailable: {e}");
                                }
                            }
                            let state = if armed { PhoneState::Armed } else { PhoneState::None };
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: ANDROID,
                                cmd: AndroidCommand::Open as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&[state as u8]).expect("one byte fits"),
                            };
                            if session.as_mut().is_some_and(|s| s.seal(&mut message).is_err()) {
                                continue;
                            }
                            Some(message)
                        }
                        Outcome::PhoneEvents => {
                            let info = phone_info();
                            phone_events = Some(info);
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: ANDROID,
                                cmd: AndroidCommand::PhoneEvents as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&info.encode()).expect("three bytes fit"),
                            };
                            if session.as_mut().is_some_and(|s| s.seal(&mut message).is_err()) {
                                continue;
                            }
                            Some(message)
                        }
                        Outcome::CarplayOpen | Outcome::CarplayState => {
                            let Some(service) = carplay.clone() else { continue };
                            let (cmd, state) = if matches!(outcome, Outcome::CarplayOpen) {
                                let tx = carplay_tx.clone();
                                let state = tokio::task::spawn_blocking(move || service.open(tx)).await.ok().flatten();
                                carplay_open = state.is_some();
                                (CarplayCommand::Open, state.unwrap_or(CarplayState::Idle))
                            } else {
                                (CarplayCommand::State, service.state())
                            };
                            let mut message = Message {
                                proto_version: PROTO_VERSION,
                                cmd_type: CARPLAY,
                                cmd: cmd as u8,
                                sec: SEC_NONE,
                                payload: heapless::Vec::from_slice(&[state as u8]).expect("one byte fits"),
                            };
                            if session.as_mut().is_some_and(|s| s.seal(&mut message).is_err()) {
                                continue;
                            }
                            Some(message)
                        }
                        Outcome::CarplayClose => {
                            if let Some(service) = &carplay {
                                service.close();
                            }
                            carplay_open = false;
                            continue;
                        }
                        Outcome::CarplayStream(payload) => {
                            // Frames before `Open` belong to no session.
                            if let Some(service) = carplay.as_ref().filter(|_| carplay_open) {
                                service.from_avio(&payload);
                            }
                            continue;
                        }
                        Outcome::CarplayTiming(port) => {
                            if let Some(service) = carplay.as_ref().filter(|_| carplay_open) {
                                service.start_timing(port);
                            }
                            continue;
                        }
                        Outcome::Data(bytes) => {
                            // Bytes before `Open` belong to no session.
                            let Some(link) = phone.as_ref().filter(|_| pump.is_some()) else { continue };
                            if let Err(e) = link.to_phone.lock().await.write_all(&bytes).await {
                                eprintln!("phone link write: {e}");
                                break;
                            }
                            continue;
                        }
                    };
                    let Some(response) = response else { continue };

                    let frame = match encode(&response) {
                        Ok(frame) => frame,
                        Err(e) => {
                            eprintln!("Socket {addr}: response does not fit a frame: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = write_half.write_all(&frame).await {
                        eprintln!("Socket {addr} write error: {e}");
                        break;
                    }
                }

                reader.abort();
                if let Some(service) = carplay.as_ref().filter(|_| carplay_open) {
                    // The CarPlay session ended with the connection.
                    service.close();
                }
                if let Some(pump) = pump {
                    pump.abort();
                    // The Android Auto session ended with the connection.
                    set_session_wanted(false);
                    request_reset();
                }
            });
        }
    }
}
