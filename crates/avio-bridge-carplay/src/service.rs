//! The wireless CarPlay service the control channel drives (`CarplayCommand`): while a session
//! is wanted it announces the Bluetooth services, runs the iAP2 session with the phone and
//! tunnels every connection the phone then makes to the AirPlay port as `Stream` frames.
//!
//! Frames for Avio go out through the channel given to [`open`]; frames from Avio come in
//! through [`from_avio`]. The listeners are started once and stay; they drop what connects
//! while no session is wanted.

use std::{
    collections::HashMap,
    io::{Read, Write},
    os::fd::{AsRawFd, OwnedFd},
    net::{Shutdown, TcpListener, TcpStream, UdpSocket},
    sync::{
        Mutex, Once,
        atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering},
    },
    thread,
};

use avio_bridge_bt::{rfcomm::Listener, sdp};
use avio_link_proto::commands::carplay::{CarplayState, MAX_STREAM_DATA, Stream, StreamKind};
use tokio::sync::mpsc::Sender;

use crate::{accessory, mfi::ChipAuth, session, wired};

const IAP_UUID: &str = "00000000-deca-fade-deca-deafdecacaff";
const CARPLAY_UUID: &str = "ec884348-cd41-40a2-9727-575d50bf1fd3";
const IAP_CHANNEL: u8 = 3;
const CARPLAY_CHANNEL: u8 = 5;
const NAME: &str = "Avio";
/// TCP port the phone connects its event channel to, as told in the session-level SETUP.
pub const EVENT_PORT: u16 = 7001;
/// UDP ports named in the same reply for clock sync and the keep-alive beacon.
pub const TIMING_PORT: u16 = 7002;
pub const KEEP_ALIVE_PORT: u16 = 7003;
/// Where the pair record of the wired phone lives.
const PAIR_DIR: &str = "/etc/avio-link/pair";

static WANTED: AtomicBool = AtomicBool::new(false);
static STATE: AtomicU8 = AtomicU8::new(CarplayState::Idle as u8);
static NEXT_ID: AtomicU16 = AtomicU16::new(1);
static START: Once = Once::new();
static OUT: Mutex<Option<Sender<Vec<u8>>>> = Mutex::new(None);
static RECORDS: Mutex<Vec<sdp::Registration>> = Mutex::new(Vec::new());
/// A second handle on the wired session's stream, to end the session from [`close`].
static WIRED: Mutex<Option<OwnedFd>> = Mutex::new(None);
/// Write halves of the tunnelled connections.
static STREAMS: Mutex<Option<HashMap<u16, TcpStream>>> = Mutex::new(None);

pub fn state() -> CarplayState {
    CarplayState::from_u8(STATE.load(Ordering::Acquire))
}

fn set_state(state: CarplayState) {
    STATE.store(state as u8, Ordering::Release);
}

fn log(line: &str) {
    eprintln!("carplay: {line}");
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
    let acc = accessory::discover(NAME)?;
    START.call_once(|| start_listeners(acc.clone()));
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) = Some(out);
    WANTED.store(true, Ordering::Release);
    set_state(CarplayState::Waiting);
    // A phone on the USB cable is driven over it; otherwise the Bluetooth services are announced.
    if avio_usbmux::phone_present() {
        thread::spawn(run_wired);
        return Ok(state());
    }
    let mut records = Vec::new();
    for (uuid, channel, name) in [(IAP_UUID, IAP_CHANNEL, "Wireless iAP"), (CARPLAY_UUID, CARPLAY_CHANNEL, "Wireless CarPlay")] {
        let uuid = sdp::parse_uuid(uuid).expect("constant uuid");
        records.push(sdp::register(&sdp::Record { uuid, channel, name })?);
    }
    *RECORDS.lock().unwrap_or_else(|e| e.into_inner()) = records;
    Ok(state())
}

/// Ends the session: drops the Bluetooth records and every tunnelled connection.
pub fn close() {
    WANTED.store(false, Ordering::Release);
    RECORDS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    if let Some(fd) = WIRED.lock().unwrap_or_else(|e| e.into_inner()).take() {
        // SAFETY: shutdown on a descriptor we own; the session and the pump see end of stream and release the USB interface.
        unsafe { libc::shutdown(fd.as_raw_fd(), libc::SHUT_RDWR) };
    }
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) = None;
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
        Err(e) => return log(&format!("wired connection: {e}")),
    };
    let acc = match accessory::discover_wired(NAME, connection.ncm_interface) {
        Ok(a) => a,
        Err(e) => return log(&format!("wired accessory: {e}")),
    };
    if !WANTED.load(Ordering::Acquire) {
        return;
    }
    set_state(CarplayState::Connected);
    // SAFETY: dup of a descriptor we own.
    let copy = unsafe { libc::dup(connection.fd.as_raw_fd()) };
    if copy >= 0 {
        // SAFETY: dup returned a new descriptor that nothing else owns.
        *WIRED.lock().unwrap_or_else(|e| e.into_inner()) = Some(unsafe { std::os::fd::FromRawFd::from_raw_fd(copy) });
    }
    let result = session::run(connection.fd, &acc, &mut ChipAuth, &log, &|| set_state(CarplayState::Started));
    log(&format!("wired iAP session ended: {result:?}"));
    if WANTED.load(Ordering::Acquire) {
        set_state(CarplayState::Waiting);
    }
}

fn start_listeners(acc: session::Accessory) {
    let iap_acc = acc.clone();
    thread::spawn(move || accept_iap(&iap_acc));
    thread::spawn(accept_carplay_channel);
    // The control port, then the ports the session-level SETUP hands out (see `carplay_airplay::setup::Ports`).
    for port in [acc.port as u16, EVENT_PORT] {
        thread::spawn(move || accept_airplay(port));
    }
    for port in [TIMING_PORT, KEEP_ALIVE_PORT] {
        thread::spawn(move || swallow_udp(port));
    }
}

fn accept_iap(acc: &session::Accessory) {
    let listener = match Listener::bind(IAP_CHANNEL) {
        Ok(l) => l,
        Err(e) => return log(&format!("iAP channel {IAP_CHANNEL}: {e}")),
    };
    while let Ok((fd, peer)) = listener.accept() {
        if !WANTED.load(Ordering::Acquire) {
            continue;
        }
        log(&format!("iAP connection from {peer}"));
        set_state(CarplayState::Connected);
        let result = session::run(fd, acc, &mut ChipAuth, &log, &|| set_state(CarplayState::Started));
        log(&format!("iAP session ended: {result:?}"));
        if WANTED.load(Ordering::Acquire) {
            set_state(CarplayState::Waiting);
        }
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
}
