use std::{
    io::{Error, ErrorKind, Result},
    net::{Ipv4Addr, SocketAddr},
    os::{fd::AsFd, unix::net::UnixStream as StdUnixStream},
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use avio_link_proto::{
    Message, decode, encode, payload_len,
    auth::{Key, SEC_NONE, Session, random_nonce},
    commands::{
        carplay::{COMMAND_TYPE as CARPLAY, CarplayCommand, CarplayState},
        android::{
            COMMAND_TYPE as ANDROID, AndroidCommand, MAX_DATA, OPEN_TIMEOUT, PhoneState, armed_count, request_reset,
            reset_pending, session_wanted, set_session_wanted,
        },
        system::{COMMAND_TYPE as SYSTEM, SystemCommand},
    },
    shared::{CRC_SIZE, HEADER_SIZE, MAX_PACKET_SIZE, PROTO_VERSION},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, TcpSocket, UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    select,
    sync::{Mutex as AsyncMutex, mpsc},
    task::JoinHandle,
    time::{Instant, sleep, timeout},
};

/// How long a peer may take to deliver the rest of a frame once its header has arrived.
const FRAME_TIMEOUT: Duration = Duration::from_secs(5);

/// Keepalive probes start after this much silence once a session runs ...
const KEEPALIVE_IDLE: Duration = Duration::from_secs(3);
/// ... repeat at this interval, and the connection is dropped after [`KEEPALIVE_PROBES`] misses.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
const KEEPALIVE_PROBES: u32 = 3;
/// Data sent but never acknowledged for this long also drops the connection.
const USER_TIMEOUT: Duration = Duration::from_secs(8);

/// Makes the kernel notice an Avio that vanished without closing (crash, cable pulled, Wi-Fi
/// gone). Only switched on once a session runs: before that a connected Avio may stay quiet.
/// A dead connection ends like a closed one, so the phone is reset and the relay goes idle.
fn enable_dead_peer_detection(socket: &socket2::Socket) -> Result<()> {
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL)
            .with_retries(KEEPALIVE_PROBES),
    )?;
    socket.set_tcp_user_timeout(Some(USER_TIMEOUT))
}

/// The shared key: absent while the dongle is unpaired.
struct Auth {
    key_file: PathBuf,
    key: Mutex<Option<Key>>,
}

/// The relay's end of the Android Auto byte pipe (see `avio_bridge_core::new_host_link`).
struct PhoneLink {
    from_phone: Arc<AsyncMutex<OwnedReadHalf>>,
    to_phone: AsyncMutex<OwnedWriteHalf>,
}

/// The wireless CarPlay service the control connection drives (`avio-bridge-carplay`); a trait
/// so this crate stays free of the Bluetooth and I2C code.
pub trait CarplayService: Send + Sync + 'static {
    /// Starts a session; frames for Avio (`Stream` payloads) go to `out`. `None` when it cannot start.
    fn open(&self, out: mpsc::Sender<Vec<u8>>) -> Option<CarplayState>;
    fn close(&self);
    fn state(&self) -> CarplayState;
    /// A `Stream` payload from Avio.
    fn from_avio(&self, payload: &[u8]);
    /// Avio gives the phone's UDP timing port; the dongle drives the clock sync against it.
    fn start_timing(&self, phone_port: u16);
}

pub struct TcpServer {
    listener: TcpListener,
    auth: Arc<Auth>,
    phone: Option<Arc<PhoneLink>>,
    carplay: Option<Arc<dyn CarplayService>>,
}

/// Binds a listener that only the USB link reaches.
///
/// `interface` restricts the socket to one network interface (`SO_BINDTODEVICE`), so the
/// Wi-Fi AP cannot reach it. `None` finds the interface that routes `addr`; if there is none
/// the socket is left unrestricted and that is logged.
pub fn bind_listener(addr: &str, interface: Option<&str>) -> Result<TcpListener> {
    let addr: SocketAddr = addr.parse().map_err(|e| Error::new(ErrorKind::InvalidInput, e))?;

    let socket = if addr.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    socket.set_reuseaddr(true)?;
    let interface = interface.map(str::to_owned).or_else(|| match addr {
        SocketAddr::V4(a) => interface_routing(*a.ip()),
        SocketAddr::V6(_) => None,
    });
    match &interface {
        Some(name) => {
            socket.bind_device(Some(name.as_bytes()))?;
            eprintln!("{addr} bound to {name}");
        }
        None => eprintln!("{addr} NOT restricted to an interface (none found); set AVIO_CONTROL_IFACE"),
    }
    socket.bind(addr)?;
    socket.listen(1024)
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

/// The interface with a directly connected route covering `ip`, from `/proc/net/route`.
fn interface_routing(ip: Ipv4Addr) -> Option<String> {
    route_interface(&std::fs::read_to_string("/proc/net/route").ok()?, ip)
}

fn route_interface(table: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = u32::from_le_bytes(ip.octets());
    let hex = |s: &str| u32::from_str_radix(s, 16).ok();
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (destination, gateway, mask) = (hex(f.get(1)?)?, hex(f.get(2)?)?, hex(f.get(7)?)?);
        (gateway == 0 && mask != 0 && ip & mask == destination).then(|| f[0].to_owned())
    })
}

/// Reads exactly one frame off the stream. `UnexpectedEof` means the peer closed the
/// connection; any other error (including a malformed frame, after which the stream cannot
/// be resynchronised) means it should be dropped.
async fn read_message(stream: &mut (impl AsyncRead + Unpin)) -> Result<Message> {
    let mut frame = [0u8; MAX_PACKET_SIZE];

    stream.read_exact(&mut frame[..HEADER_SIZE]).await?;
    let len = payload_len(&frame[..HEADER_SIZE]).map_err(|e| Error::new(ErrorKind::InvalidData, e))?;

    let end = HEADER_SIZE + len + CRC_SIZE;
    timeout(FRAME_TIMEOUT, stream.read_exact(&mut frame[HEADER_SIZE..end]))
        .await
        .map_err(|_| Error::new(ErrorKind::TimedOut, "peer stalled mid-frame"))??;

    decode(&frame[..end]).map_err(|e| Error::new(ErrorKind::InvalidData, e))
}

fn reply(to: &Message, payload: &[u8]) -> Option<Message> {
    Some(Message {
        proto_version: to.proto_version,
        cmd_type: to.cmd_type,
        cmd: to.cmd,
        sec: SEC_NONE,
        payload: heapless::Vec::from_slice(payload).ok()?,
    })
}

enum Outcome {
    /// Keep the connection, answering with the message if there is one.
    Answer(Option<Message>),
    /// Android Auto bytes from Avio, for the phone.
    Data(Vec<u8>),
    /// Avio asks for a fresh Android Auto session.
    Open,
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
    fn handle(
        &self,
        mut message: Message,
        session: &mut Option<Session>,
        callback: &impl Fn(Message) -> Option<Message>,
    ) -> Outcome {
        let key = self.key();
        let is_system = message.cmd_type == SYSTEM;
        let is_init = is_system && message.cmd == SystemCommand::Init as u8;
        let is_pair = is_system && message.cmd == SystemCommand::Pair as u8;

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

        let mut response = if is_pair {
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
        // A new key invalidates the session that was set up with the old one.
        if is_pair {
            *session = None;
        }
        Outcome::Answer(response)
    }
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
                let mut session = None;
                let mut watch = tokio::time::interval(Duration::from_millis(500));
                // Frames of the CarPlay streams for Avio; `carplay_open` once Avio started a session.
                let (carplay_tx, mut carplay_rx) = mpsc::channel::<Vec<u8>>(64);
                let mut carplay_open = false;

                loop {
                    let outcome = select! {
                        _ = watch.tick() => {
                            // The phone left (the relay ended the session): tell Avio by closing.
                            if pump.is_some() && !session_wanted() {
                                break;
                            }
                            continue;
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

/// Resets the phone side and waits until the relay has armed a fresh session. False when no
/// phone showed up in time.
async fn arm_phone() -> bool {
    let deadline = Instant::now() + OPEN_TIMEOUT;
    set_session_wanted(true);
    request_reset();
    // The relay picks the request up, tears the old session down and arms a new one; only a
    // count above the one seen after the pick-up is that new session.
    while reset_pending() {
        if Instant::now() >= deadline {
            set_session_wanted(false);
            return false;
        }
        sleep(Duration::from_millis(50)).await;
    }
    let seen = armed_count();
    while armed_count() == seen {
        if Instant::now() >= deadline {
            set_session_wanted(false);
            return false;
        }
        sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Starts forwarding what the phone sends to `chunks`. Whatever the pipe still holds is from
/// an earlier session and is dropped first.
async fn start_pump(link: Arc<PhoneLink>, chunks: mpsc::Sender<Vec<u8>>) -> JoinHandle<()> {
    let mut from_phone = Arc::clone(&link.from_phone).lock_owned().await;
    let mut stale = [0u8; 4096];
    while from_phone.try_read(&mut stale).is_ok_and(|n| n > 0) {}

    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_DATA];
        loop {
            match from_phone.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if chunks.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::{io::ErrorKind, os::unix::fs::PermissionsExt, path::Path};

    use avio_link_proto::{
        auth::Key,
        client::{Connection, Init},
    };

    use super::*;

    const SERVICE: u8 = 0x42;

    /// Starts a server on a free port that answers service 0x42 with the payload reversed.
    async fn start(key_file: &Path) -> SocketAddr {
        let server = new_tcp_server("127.0.0.1:0", key_file, Some("lo")).await.unwrap();
        let addr = server.listener.local_addr().unwrap();
        tokio::spawn(server.run(|m| {
            let mut payload = m.payload.clone();
            payload.reverse();
            reply(&m, &payload)
        }));
        addr
    }

    fn key_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("avio-tcp-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("key")
    }

    fn connect(addr: SocketAddr) -> Connection {
        let mut c = Connection::connect(addr).unwrap();
        c.set_timeout(Duration::from_millis(400)).unwrap();
        c
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pairs_once_then_requires_the_key() {
        let file = key_file("pair");
        let addr = start(&file).await;
        let key = Key::generate().unwrap();

        let path = file.clone();
        tokio::task::spawn_blocking(move || {
            let file = path;
            // Unpaired: init says so and commands are ignored.
            let mut c = connect(addr);
            assert_eq!(c.init(&key).unwrap(), Init::Unpaired);
            assert!(c.request(SERVICE, 1, b"abc").is_err(), "unpaired dongle must not answer commands");

            // Pairing writes the key; afterwards the same connection can authenticate.
            c.pair(&key).unwrap();
            assert_eq!(Key::load(&file).unwrap().as_bytes(), key.as_bytes());
            assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
            for _ in 0..3 {
                assert_eq!(&c.request(SERVICE, 1, b"abc").unwrap().payload[..], b"cba");
            }

            // A client with another key does not get past the handshake.
            let other = Key::generate().unwrap();
            let err = connect(addr).init(&other).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);

            // Commands without init are refused, and a second Pair needs a session.
            let mut raw = connect(addr);
            assert!(raw.request(SERVICE, 1, b"abc").is_err());
            let mut thief = connect(addr);
            let _ = thief.pair(&other);
            assert_eq!(Key::load(&file).unwrap().as_bytes(), key.as_bytes(), "key must not change");

            // Re-keying through an authenticated session works; the old key stops working.
            let newer = Key::generate().unwrap();
            let mut c = connect(addr);
            c.init(&key).unwrap();
            c.pair(&newer).unwrap();
            assert_eq!(connect(addr).init(&key).unwrap_err().kind(), ErrorKind::PermissionDenied);
            let mut c = connect(addr);
            assert_eq!(c.init(&newer).unwrap(), Init::Authenticated);
            assert_eq!(&c.request(SERVICE, 1, b"xy").unwrap().payload[..], b"yx");
        })
        .await
        .unwrap();

        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_stored_key_survives_a_restart() {
        let file = key_file("restart");
        let key = Key::generate().unwrap();
        key.save(&file).unwrap();
        let addr = start(&file).await;

        tokio::task::spawn_blocking(move || {
            let mut c = connect(addr);
            assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
            assert_eq!(&c.request(SERVICE, 1, b"12").unwrap().payload[..], b"21");
        })
        .await
        .unwrap();
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn finds_the_interface_that_routes_an_address() {
        // 0A0A0A00 is 10.10.10.0 and 00FFFFFF the /24 mask, both little endian as the kernel prints.
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                     wlan0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                     wlan1\t0032A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                     usb0\t000A0A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
        assert_eq!(route_interface(table, Ipv4Addr::new(10, 10, 10, 1)).as_deref(), Some("usb0"));
        assert_eq!(route_interface(table, Ipv4Addr::new(8, 8, 8, 8)), None);
    }

    #[test]
    fn dead_peer_detection_sets_the_socket_options() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let socket = socket2::Socket::from(std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());
        assert!(!socket.keepalive().unwrap(), "off until a session runs");

        enable_dead_peer_detection(&socket).unwrap();

        assert!(socket.keepalive().unwrap());
        assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
        assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
        assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
        assert_eq!(socket.tcp_user_timeout().unwrap(), Some(USER_TIMEOUT));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tunnels_android_bytes_both_ways() {
        use std::io::{Read, Write};

        let file = key_file("data");
        let key = Key::generate().unwrap();
        key.save(&file).unwrap();
        let (relay, link) = StdUnixStream::pair().unwrap();
        let server = new_tcp_server("127.0.0.1:0", &file, Some("lo")).await.unwrap().with_phone_link(link).unwrap();
        let addr = server.listener.local_addr().unwrap();
        tokio::spawn(server.run(|_| None));

        tokio::task::spawn_blocking(move || {
            let mut relay = relay;
            relay.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut c = connect(addr);
            assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
            // Stands in for the relay: picks up the reset, then reports a fresh session.
            let relay_sim = std::thread::spawn(|| {
                while !reset_pending() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                avio_link_proto::commands::android::take_reset_request();
                std::thread::sleep(Duration::from_millis(100));
                avio_link_proto::commands::android::note_armed();
            });
            assert_eq!(c.open_android().unwrap(), PhoneState::Armed);
            relay_sim.join().unwrap();
            let (mut rx, mut tx) = c.into_data().unwrap();

            // Avio to phone, larger than one frame.
            let sent: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
            tx.write_all(&sent).unwrap();
            let mut got = vec![0u8; sent.len()];
            relay.read_exact(&mut got).unwrap();
            assert_eq!(got, sent);

            // Phone to Avio.
            relay.write_all(b"hello avio").unwrap();
            let mut back = [0u8; 10];
            rx.read_exact(&mut back).unwrap();
            assert_eq!(&back, b"hello avio");
        })
        .await
        .unwrap();
    }
}
