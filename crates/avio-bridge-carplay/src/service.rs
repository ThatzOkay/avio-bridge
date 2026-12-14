//! The wireless CarPlay service the control channel drives (`CarplayCommand`): while a session
//! is wanted it announces the Bluetooth services, runs the iAP2 session with the phone and
//! tunnels every connection the phone then makes to the AirPlay port as `Stream` frames.
//!
//! Frames for Avio go out through the channel given to [`open`]; frames from Avio come in
//! through [`from_avio`]. The listeners are started once and stay. A phone that connects over
//! Bluetooth while no session is wanted is held (and reported as attached) until one is.

use std::{
    collections::HashMap,
    io::{Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    net::{Shutdown, SocketAddr, SocketAddrV6, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering},
    },
    thread,
};

use avio_bridge_bt::{rfcomm::Listener, sdp};
use carplay_airplay::{setup, timing::TimingClock};
use avio_link_proto::commands::{
    carplay::{CarplayState, MAX_STREAM_DATA, Stream, StreamKind},
    status::{PhoneInfo, PhoneKind, PhoneSource, PhoneState, PhoneTransport, set_phone_info_from},
};
use tokio::sync::mpsc::Sender;

use crate::{accessory, mfi::ChipAuth, session, wired};

const IAP_UUID: &str = "00000000-deca-fade-deca-deafdecacaff";
const CARPLAY_UUID: &str = "ec884348-cd41-40a2-9727-575d50bf1fd3";
const IAP_CHANNEL: u8 = 3;
const CARPLAY_CHANNEL: u8 = 5;
const NAME: &str = "Avio";
/// TCP port the phone connects its event channel to, as told in the session-level SETUP.
pub const EVENT_PORT: u16 = 7001;
/// TCP port the screen stream's packets go to, as told in the stream SETUP.
pub const SCREEN_PORT: u16 = 7010;
/// UDP ports named in the same reply for clock sync and the keep-alive beacon.
pub const TIMING_PORT: u16 = 7002;
pub const KEEP_ALIVE_PORT: u16 = 7003;
/// UDP ports of the audio streams' RTP and of their control channel, as told in the stream SETUP.
const AUDIO_DATA_PORTS: [u16; 3] = [setup::AUDIO_DATA_BASE, setup::AUDIO_DATA_BASE + 1, setup::AUDIO_DATA_BASE + 2];
const AUDIO_CONTROL_PORTS: [u16; 3] = [setup::AUDIO_CONTROL_BASE, setup::AUDIO_CONTROL_BASE + 1, setup::AUDIO_CONTROL_BASE + 2];
/// Where the pair record of the wired phone lives.
const PAIR_DIR: &str = "/etc/avio-link/pair";

static WANTED: AtomicBool = AtomicBool::new(false);
/// Whether the session in progress runs over the USB cable rather than Bluetooth.
static WIRED_SESSION: AtomicBool = AtomicBool::new(false);
static STATE: AtomicU8 = AtomicU8::new(CarplayState::Idle as u8);
static NEXT_ID: AtomicU16 = AtomicU16::new(1);
static START: Once = Once::new();
static OUT: Mutex<Option<Sender<Vec<u8>>>> = Mutex::new(None);
/// An iAP2 connection from a phone that came while no session was wanted, and the phone's address.
static HELD: Mutex<Option<(OwnedFd, String)>> = Mutex::new(None);
static RECORDS: Mutex<Vec<sdp::Registration>> = Mutex::new(Vec::new());
/// A second handle on the running session's link (USB or Bluetooth), to end the session from [`close`].
static LINK: Mutex<Option<OwnedFd>> = Mutex::new(None);
/// The phone's address on the AirPlay control connection, where its timing port lives.
static TIMING_SOCKET: Mutex<Option<Arc<UdpSocket>>> = Mutex::new(None);
static PHONE: Mutex<Option<SocketAddrV6>> = Mutex::new(None);
/// The clock of the running session, answered on [`TIMING_PORT`] and driven against the phone's timing port.
static CLOCK: Mutex<Option<Arc<Mutex<TimingClock>>>> = Mutex::new(None);
/// Counts timing runs, so an older run's request loop ends when a newer one starts or the session closes.
static TIMING_RUN: AtomicU16 = AtomicU16::new(0);
/// The tunnel stream id of each audio port that has had a datagram this session.
static AUDIO_STREAMS: Mutex<Option<HashMap<u16, u16>>> = Mutex::new(None);
/// Write halves of the tunnelled connections.
static STREAMS: Mutex<Option<HashMap<u16, TcpStream>>> = Mutex::new(None);

pub fn state() -> CarplayState {
    CarplayState::from_u8(STATE.load(Ordering::Acquire))
}

fn set_state(state: CarplayState) {
    STATE.store(state as u8, Ordering::Release);
    publish_phone(state);
}

/// How often an idle relay looks for an iPhone on the USB bus.
const ATTACH_SCAN: std::time::Duration = std::time::Duration::from_secs(1);

/// Whether the last scan found an iPhone on the USB bus.
static ATTACHED: AtomicBool = AtomicBool::new(false);

/// Starts looking for an iPhone while no session is wanted, so the phone status can say one is
/// attached: on the USB bus (only listed, the phone is left alone until a session wants it), and
/// over Bluetooth, where the services are announced from the start so a phone can connect.
pub fn start_scan() {
    static SCAN: Once = Once::new();
    SCAN.call_once(|| {
        thread::spawn(|| {
            let mut announced = false;
            let mut failed = false;
            loop {
                if !announced {
                    match ensure_started().and_then(|_| announce()) {
                        Ok(()) => announced = true,
                        Err(e) if !failed => {
                            failed = true;
                            log(&format!("bluetooth services not announced yet: {e}"));
                        }
                        Err(_) => {}
                    }
                }
                drop_dead_held();
                let present = avio_usbmux::phone_present();
                if ATTACHED.swap(present, Ordering::AcqRel) != present {
                    publish_phone(state());
                }
                thread::sleep(ATTACH_SCAN);
            }
        });
    });
}

fn take_held() -> Option<(OwnedFd, String)> {
    HELD.lock().unwrap_or_else(|e| e.into_inner()).take()
}

fn held_present() -> bool {
    HELD.lock().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Lets go of a held connection the phone has closed.
fn drop_dead_held() {
    let dead = HELD.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|(fd, _)| {
        let mut byte = 0u8;
        // SAFETY: a one byte peek into a local buffer on a descriptor we own.
        let n = unsafe { libc::recv(fd.as_raw_fd(), (&mut byte as *mut u8).cast(), 1, libc::MSG_PEEK | libc::MSG_DONTWAIT) };
        n == 0 || (n < 0 && !matches!(std::io::Error::last_os_error().kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted))
    });
    if dead && take_held().is_some() {
        log("the held phone went away");
        publish_phone(state());
    }
}

/// Discovers the accessory and starts the listeners, the first time.
fn ensure_started() -> std::io::Result<session::Accessory> {
    let acc = accessory::discover(NAME)?;
    START.call_once(|| start_listeners(acc.clone()));
    Ok(acc)
}

/// Announces the Bluetooth services, unless they are announced already.
fn announce() -> std::io::Result<()> {
    let mut records = RECORDS.lock().unwrap_or_else(|e| e.into_inner());
    if !records.is_empty() {
        return Ok(());
    }
    for (uuid, channel, name) in [(IAP_UUID, IAP_CHANNEL, "Wireless iAP"), (CARPLAY_UUID, CARPLAY_CHANNEL, "Wireless CarPlay")] {
        let uuid = sdp::parse_uuid(uuid).expect("constant uuid");
        records.push(sdp::register(&sdp::Record { uuid, channel, name })?);
    }
    Ok(())
}

/// Tells the phone status what this relay sees: an iPhone on the cable or connected over Bluetooth
/// while idle, otherwise a phone only once its iAP2 session is up.
fn publish_phone(state: CarplayState) {
    if state == CarplayState::Idle {
        let transport = if held_present() {
            Some(PhoneTransport::Wireless)
        } else {
            ATTACHED.load(Ordering::Acquire).then_some(PhoneTransport::Usb)
        };
        if let Some(transport) = transport {
            let info = PhoneInfo { state: PhoneState::Attached, kind: PhoneKind::IPhone, transport };
            return set_phone_info_from(PhoneSource::CarPlay, info);
        }
    }
    let state = match state {
        CarplayState::Idle | CarplayState::Waiting => PhoneState::None,
        CarplayState::Connected => PhoneState::Armed,
        CarplayState::Started => PhoneState::Live,
    };
    let info = if state == PhoneState::None {
        PhoneInfo::default()
    } else {
        let transport = if WIRED_SESSION.load(Ordering::Acquire) { PhoneTransport::Usb } else { PhoneTransport::Wireless };
        PhoneInfo { state, kind: PhoneKind::IPhone, transport }
    };
    set_phone_info_from(PhoneSource::CarPlay, info);
}

/// Logs a line, stamped with the seconds since the first one, to show where the time goes.
fn log(line: &str) {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let elapsed = START.get_or_init(std::time::Instant::now).elapsed();
    eprintln!("carplay: [{:>4}.{:03}] {line}", elapsed.as_secs(), elapsed.subsec_millis());
}

fn streams<T>(op: impl FnOnce(&mut HashMap<u16, TcpStream>) -> T) -> T {
    op(STREAMS.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert_with(HashMap::new))
}

/// Sends one `Stream` payload to Avio, waiting while its channel is full. False when nobody listens.
fn to_avio(stream: &Stream) -> bool {
    let out = OUT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    out.is_some_and(|out| out.blocking_send(stream.encode()).is_ok())
}

/// Starts a session: announces the Bluetooth services and waits for the phone. Frames for Avio
/// go to `out`. Answers the state.
pub fn open(out: Sender<Vec<u8>>) -> std::io::Result<CarplayState> {
    close();
    let acc = ensure_started()?;
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
    WANTED.store(true, Ordering::Release);
    set_state(CarplayState::Waiting);
    // A phone on the USB cable is driven over it; otherwise the Bluetooth services are announced.
    let wired = avio_usbmux::phone_present();
    WIRED_SESSION.store(wired, Ordering::Release);
    if wired {
        thread::spawn(run_wired);
        return Ok(state());
    }
    announce()?;
    // A phone that connected while idle is taken into this session
    if let Some((fd, peer)) = take_held() {
        thread::spawn(move || run_iap(&acc, fd, &peer));
    }
    Ok(state())
}

/// Ends the session: shuts the phone's link and drops every tunnelled connection. The Bluetooth services stay announced, so a
/// phone can still connect while idle.
pub fn close() {
    WANTED.store(false, Ordering::Release);
    TIMING_RUN.fetch_add(1, Ordering::AcqRel);
    if let Some(fd) = LINK.lock().unwrap_or_else(|e| e.into_inner()).take() {
        // SAFETY: shutdown on a descriptor we own; the session and the pump see end of stream and release the link.
        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
    }
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) = None;
    AUDIO_STREAMS.lock().unwrap_or_else(|e| e.into_inner()).take();
    for (_, stream) in streams(std::mem::take) {
        let _ = stream.shutdown(Shutdown::Both);
    }
    set_state(CarplayState::Idle);
}

/// A `Stream` payload from Avio.
pub fn from_avio(payload: &[u8]) {
    let Some(stream) = Stream::decode(payload) else { return };
    match stream.kind {
        StreamKind::Data => {
            let Some(mut socket) = streams(|s| s.get(&stream.id).and_then(|s| s.try_clone().ok())) else { return };
            if socket.write_all(stream.bytes).is_err() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
        StreamKind::Close => {
            if let Some(socket) = streams(|s| s.remove(&stream.id)) {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
        StreamKind::Open => {}
    }
}

/// One wired session: connects to the phone over USB, runs iAP2 on the CarKit stream and ends with it.
fn run_wired() {
    let dir = std::env::var("AVIO_PAIR_DIR").unwrap_or_else(|_| PAIR_DIR.into());
    let connection = match wired::connect(std::path::Path::new(&dir), &log) {
        Ok(c) => c,
        Err(e) => return abort_wired(&format!("wired connection: {e}")),
    };
    let acc = match accessory::discover_wired(NAME, connection.ncm_interface) {
        Ok(a) => a,
        Err(e) => {
            drop(connection);
            return abort_wired(&format!("wired accessory: {e}"));
        }
    };
    if !WANTED.load(Ordering::Acquire) {
        return;
    }
    set_state(CarplayState::Connected);
    keep_link(&connection.fd);
    let result = session::run(connection.fd, &acc, &mut ChipAuth, &log, &|| set_state(CarplayState::Started));
    LINK.lock().unwrap_or_else(|e| e.into_inner()).take();
    log(&format!("wired iAP session ended: {result:?}"));
    if WANTED.load(Ordering::Acquire) {
        set_state(CarplayState::Waiting);
    }
}

/// Keeps a second handle on the session's link, so [`close`] can end the session.
fn keep_link(fd: &OwnedFd) {
    // SAFETY: dup of a descriptor we own.
    let copy = unsafe { libc::dup(fd.as_raw_fd()) };
    if copy >= 0 {
        // SAFETY: dup returned a new descriptor that nothing else owns.
        *LINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(unsafe { std::os::fd::FromRawFd::from_raw_fd(copy) });
    }
}

/// A wired session that could not start: logs why and falls back to Bluetooth at once, so the phone
/// can still connect wirelessly. Ends the session only when that is not possible either.
fn abort_wired(reason: &str) {
    log(&format!("{reason}, falling back to Bluetooth"));
    if !WANTED.load(Ordering::Acquire) {
        return;
    }
    WIRED_SESSION.store(false, Ordering::Release);
    let acc = match ensure_started().and_then(|acc| announce().map(|()| acc)) {
        Ok(acc) => acc,
        Err(e) => {
            log(&format!("no Bluetooth either: {e}"));
            return close();
        }
    };
    // A phone that connected over Bluetooth in the meantime is taken into the session
    if let Some((fd, peer)) = take_held() {
        run_iap(&acc, fd, &peer);
    }
}

fn start_listeners(acc: session::Accessory) {
    let iap_acc = acc.clone();
    thread::spawn(move || accept_iap(&iap_acc));
    thread::spawn(accept_carplay_channel);
    // The control port, then the ports the session-level SETUP hands out (see `carplay_airplay::setup::Ports`).
    for port in [acc.port as u16, EVENT_PORT, SCREEN_PORT] {
        thread::spawn(move || accept_airplay(port));
    }
    thread::spawn(answer_timing);
    thread::spawn(|| swallow_udp(KEEP_ALIVE_PORT));
    for port in AUDIO_DATA_PORTS {
        thread::spawn(move || forward_udp(port));
    }
    for port in AUDIO_CONTROL_PORTS {
        thread::spawn(move || swallow_udp(port));
    }
}

fn accept_iap(acc: &session::Accessory) {
    let listener = match Listener::bind(IAP_CHANNEL) {
        Ok(l) => l,
        Err(e) => return log(&format!("iAP channel {IAP_CHANNEL}: {e}")),
    };
    while let Ok((fd, peer)) = listener.accept() {
        let peer = peer.to_string();
        if WANTED.load(Ordering::Acquire) {
            // A wired session has its phone already
            if !WIRED_SESSION.load(Ordering::Acquire) {
                run_iap(acc, fd, &peer);
            }
            continue;
        }
        log(&format!("iAP connection from {peer} while idle: holding it"));
        *HELD.lock().unwrap_or_else(|e| e.into_inner()) = Some((fd, peer));
        publish_phone(state());
        // A session may have been wanted in the meantime
        if WANTED.load(Ordering::Acquire) && !WIRED_SESSION.load(Ordering::Acquire) {
            if let Some((fd, peer)) = take_held() {
                run_iap(acc, fd, &peer);
            }
        }
    }
}

/// One wireless session over an iAP2 connection, until the phone goes away or it fails.
fn run_iap(acc: &session::Accessory, fd: OwnedFd, peer: &str) {
    log(&format!("iAP connection from {peer}"));
    set_state(CarplayState::Connected);
    keep_link(&fd);
    let result = session::run(fd, acc, &mut ChipAuth, &log, &|| set_state(CarplayState::Started));
    LINK.lock().unwrap_or_else(|e| e.into_inner()).take();
    log(&format!("iAP session ended: {result:?}"));
    if WANTED.load(Ordering::Acquire) {
        set_state(CarplayState::Waiting);
    }
}

/// The phone connects here too but nothing is spoken on it; keep the connection open.
fn accept_carplay_channel() {
    let Ok(listener) = Listener::bind(CARPLAY_CHANNEL) else { return log("CarPlay channel busy") };
    let mut held = Vec::new();
    while let Ok((fd, peer)) = listener.accept() {
        log(&format!("CarPlay channel connection from {peer}"));
        held.push(fd);
    }
}

/// Answers the phone's timing requests on [`TIMING_PORT`]; the same socket carries our own requests.
fn answer_timing() {
    let socket = match UdpSocket::bind(("::", TIMING_PORT)) {
        Ok(s) => Arc::new(s),
        Err(e) => return log(&format!("timing port {TIMING_PORT}: {e}")),
    };
    *TIMING_SOCKET.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&socket));
    let mut buf = [0u8; 512];
    while let Ok((n, from)) = socket.recv_from(&mut buf) {
        let Some(clock) = CLOCK.lock().unwrap_or_else(|e| e.into_inner()).clone() else { continue };
        let reply = clock.lock().unwrap_or_else(|e| e.into_inner()).on_packet(&buf[..n]);
        if let Some(reply) = reply {
            let _ = socket.send_to(&reply, from);
        }
    }
}

/// Drives the clock sync against the phone's timing port: one request a second while the session lives.
pub fn start_timing(phone_port: u16) {
    let Some(mut phone) = *PHONE.lock().unwrap_or_else(|e| e.into_inner()) else { return log("timing: no phone address yet") };
    let Some(socket) = TIMING_SOCKET.lock().unwrap_or_else(|e| e.into_inner()).clone() else { return log("timing: no timing socket") };
    phone.set_port(phone_port);
    let clock = Arc::new(Mutex::new(TimingClock::new()));
    *CLOCK.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&clock));
    let run = TIMING_RUN.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    log(&format!("timing: driving clock sync to {phone}"));
    thread::spawn(move || {
        while WANTED.load(Ordering::Acquire) && TIMING_RUN.load(Ordering::Acquire) == run {
            let packet = clock.lock().unwrap_or_else(|e| e.into_inner()).request();
            if socket.send_to(&packet, SocketAddr::V6(phone)).is_err() {
                break;
            }
            thread::sleep(std::time::Duration::from_secs(1));
        }
    });
}

/// Keeps a UDP port open so the phone's datagrams to it are not answered with port-unreachable.
fn swallow_udp(port: u16) {
    let socket = match UdpSocket::bind(("::", port)) {
        Ok(s) => s,
        Err(e) => return log(&format!("UDP port {port}: {e}")),
    };
    let mut buf = [0u8; 2048];
    while let Ok((n, peer)) = socket.recv_from(&mut buf) {
        log(&format!("udp {port}: {n} bytes from {peer}"));
    }
}

/// Hands the datagrams of a UDP port to Avio as the data of one tunnelled stream, opened by the first one.
fn forward_udp(port: u16) {
    let socket = match UdpSocket::bind(("::", port)) {
        Ok(s) => s,
        Err(e) => return log(&format!("UDP port {port}: {e}")),
    };
    let mut buf = [0u8; 2048];
    while let Ok((n, _)) = socket.recv_from(&mut buf) {
        if !WANTED.load(Ordering::Acquire) || n > MAX_STREAM_DATA {
            continue;
        }
        let (id, fresh) = {
            let mut map = AUDIO_STREAMS.lock().unwrap_or_else(|e| e.into_inner());
            let map = map.get_or_insert_with(HashMap::new);
            match map.get(&port) {
                Some(id) => (*id, false),
                None => {
                    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                    map.insert(port, id);
                    (id, true)
                }
            }
        };
        if fresh {
            log(&format!("udp {port}: first datagram, stream {id}"));
            to_avio(&Stream { id, kind: StreamKind::Open, bytes: &port.to_le_bytes() });
        }
        to_avio(&Stream { id, kind: StreamKind::Data, bytes: &buf[..n] });
    }
}

fn accept_airplay(port: u16) {
    let listener = match TcpListener::bind(("::", port)) {
        Ok(l) => l,
        Err(e) => return log(&format!("AirPlay port {port}: {e}")),
    };
    while let Ok((socket, peer)) = listener.accept() {
        if !WANTED.load(Ordering::Acquire) {
            continue;
        }
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        log(&format!("AirPlay connection {id} from {peer}"));
        if port != EVENT_PORT
            && port != SCREEN_PORT
            && let SocketAddr::V6(v6) = peer
        {
            *PHONE.lock().unwrap_or_else(|e| e.into_inner()) = Some(v6);
        }
        let _ = socket.set_nodelay(true);
        let Ok(mut reader) = socket.try_clone() else { continue };
        streams(|s| s.insert(id, socket));
        if !to_avio(&Stream { id, kind: StreamKind::Open, bytes: &port.to_le_bytes() }) {
            streams(|s| s.remove(&id));
            continue;
        }
        thread::spawn(move || {
            let mut buf = vec![0u8; MAX_STREAM_DATA];
            while let Ok(n @ 1..) = reader.read(&mut buf) {
                if !to_avio(&Stream { id, kind: StreamKind::Data, bytes: &buf[..n] }) {
                    break;
                }
            }
            if streams(|s| s.remove(&id)).is_some() {
                to_avio(&Stream { id, kind: StreamKind::Close, bytes: &[] });
            }
        });
    }
}

/// The service as the control server drives it.
pub struct Control;

impl avio_link_tcp::CarplayService for Control {
    fn open(&self, out: Sender<Vec<u8>>) -> Option<CarplayState> {
        open(out).inspect_err(|e| log(&format!("open: {e}"))).ok()
    }

    fn close(&self) {
        close();
    }

    fn state(&self) -> CarplayState {
        state()
    }

    fn from_avio(&self, payload: &[u8]) {
        from_avio(payload);
    }

    fn start_timing(&self, phone_port: u16) {
        start_timing(phone_port);
    }
}
