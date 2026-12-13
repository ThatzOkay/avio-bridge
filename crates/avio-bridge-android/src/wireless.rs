//! Wireless Android Auto: the phone finds the dongle over Bluetooth, is told the dongle's Wi-Fi
//! access point and the address to connect to, and then opens a TCP connection that carries the same
//! bytes the wired relay copies over USB.
//!
//! The Bluetooth side is one RFCOMM connection (the phone's own, to the service this dongle announces)
//! speaking length-prefixed protobuf messages. The messages and numbers follow the open
//! `WirelessAndroidAutoDongle` (MIT, Nisarg Jhaveri): the dongle sends `WifiStartRequest`, the
//! phone asks `WifiInfoRequest`, the dongle answers `WifiInfoResponse`, then the phone joins the Wi-Fi.

use std::{
    ffi::CStr,
    fs,
    fs::File,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    os::fd::OwnedFd,
    sync::{
        Mutex, Once,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use avio_bridge_bt::{rfcomm::Listener, sdp};

use crate::hfp;

/// The service the phone looks for on a head unit.
pub const AA_UUID: &str = "4de17a00-52cb-11e6-bdf4-0800200c9a66";
pub const CHANNEL: u8 = 8;
/// RFCOMM channel of our Hands-Free service; 3 and 5 are the CarPlay bridge's.
const HANDS_FREE_CHANNEL: u8 = 7;
/// TCP port the phone connects to once it is on the Wi-Fi.
pub const TCP_PORT: u16 = 5277;
const NAME: &str = "Android Auto Wireless";
const HOSTAPD_CONF: &str = "/etc/hostapd.conf";
const WIFI_INTERFACE: &str = "wlan0";
/// How long the Bluetooth connection is kept after the handshake, for the phone to come over Wi-Fi.
const HOLD: Duration = Duration::from_secs(30);
/// How long a phone's Bluetooth connection waits for Avio to open a session.
const IDLE_HOLD: Duration = Duration::from_secs(20);

const WIFI_START_REQUEST: u16 = 1;
const WIFI_INFO_REQUEST: u16 = 2;
const WIFI_INFO_RESPONSE: u16 = 3;
const SECURITY_WPA2_PERSONAL: u64 = 8;
const ACCESS_POINT_STATIC: u64 = 0;

/// What the phone is told about the access point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiInfo {
    pub ssid: String,
    pub key: String,
    pub bssid: String,
    pub ip: Ipv4Addr,
}

fn varint(mut v: u64, out: &mut Vec<u8>) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn string_field(tag: u8, s: &str, out: &mut Vec<u8>) {
    out.push(tag << 3 | 2);
    varint(s.len() as u64, out);
    out.extend_from_slice(s.as_bytes());
}

fn varint_field(tag: u8, v: u64, out: &mut Vec<u8>) {
    out.push(tag << 3);
    varint(v, out);
}

/// One message on the Bluetooth link: body length and message id, both big-endian, then the body.
pub fn frame(id: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// `WifiStartRequest { ip_address, port }`: where the phone connects once it is on the Wi-Fi.
pub fn start_request(ip: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut body = Vec::new();
    string_field(1, &ip.to_string(), &mut body);
    varint_field(2, u64::from(port), &mut body);
    frame(WIFI_START_REQUEST, &body)
}

/// `WifiInfoResponse { ssid, key, bssid, security_mode, access_point_type }`.
pub fn info_response(info: &WifiInfo) -> Vec<u8> {
    let mut body = Vec::new();
    string_field(1, &info.ssid, &mut body);
    string_field(2, &info.key, &mut body);
    string_field(3, &info.bssid, &mut body);
    varint_field(4, SECURITY_WPA2_PERSONAL, &mut body);
    varint_field(5, ACCESS_POINT_STATIC, &mut body);
    frame(WIFI_INFO_RESPONSE, &body)
}

fn read_frame(r: &mut impl Read) -> io::Result<(u16, Vec<u8>)> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[0], head[1]]))];
    r.read_exact(&mut body)?;
    Ok((u16::from_be_bytes([head[2], head[3]]), body))
}

/// The dongle's half of the Bluetooth conversation: it ends when the phone closes the link or goes quiet
/// after the info response, and fails when the phone's first message is not the info request.
pub fn handshake(link: &mut (impl Read + Write), info: &WifiInfo, log: &dyn Fn(&str)) -> io::Result<()> {
    log(&format!("sending WifiStartRequest (ip {}, port {TCP_PORT})", info.ip));
    link.write_all(&start_request(info.ip, TCP_PORT))?;
    let (id, _) = read_frame(link)?;
    if id != WIFI_INFO_REQUEST {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("expected WifiInfoRequest, got message {id}")));
    }
    log(&format!("sending WifiInfoResponse (ssid {}, bssid {})", info.ssid, info.bssid));
    link.write_all(&info_response(info))?;
    while let Ok((id, body)) = read_frame(link) {
        log(&format!("phone sent message {id} ({} bytes)", body.len()));
    }
    Ok(())
}

/// Reads `ssid` and `wpa_passphrase` from a hostapd configuration; commented lines are skipped.
pub fn parse_hostapd(text: &str) -> Option<(String, String)> {
    let (mut ssid, mut key) = (None, None);
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        match line.split_once('=') {
            Some(("ssid", v)) => ssid = Some(v.to_string()),
            Some(("wpa_passphrase", v)) => key = Some(v.to_string()),
            _ => {}
        }
    }
    Some((ssid?, key?))
}

/// The first IPv4 address of an interface.
fn ipv4_of(interface: &str) -> Option<Ipv4Addr> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills `list` with a chain it owns until freeifaddrs.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` is a node of the chain above, valid until it is freed.
        let entry = unsafe { &*at };
        // SAFETY: ifa_name is a NUL-terminated string.
        let name = unsafe { CStr::from_ptr(entry.ifa_name) };
        if name.to_bytes() == interface.as_bytes() && !entry.ifa_addr.is_null() {
            // SAFETY: ifa_addr points at a sockaddr whose family says what it really is.
            if i32::from(unsafe { (*entry.ifa_addr).sa_family }) == libc::AF_INET {
                // SAFETY: AF_INET sockaddrs are sockaddr_in.
                let sin = unsafe { &*(entry.ifa_addr as *const libc::sockaddr_in) };
                found = Some(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                break;
            }
        }
        at = entry.ifa_next;
    }
    // SAFETY: `list` came from getifaddrs and is freed once.
    unsafe { libc::freeifaddrs(list) };
    found
}

fn discover() -> io::Result<WifiInfo> {
    let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_string());
    let (ssid, key) = parse_hostapd(&fs::read_to_string(HOSTAPD_CONF)?).ok_or_else(|| invalid("hostapd.conf"))?;
    let bssid = fs::read_to_string(format!("/sys/class/net/{WIFI_INTERFACE}/address"))?.trim().to_uppercase();
    let ip = ipv4_of(WIFI_INTERFACE).ok_or_else(|| invalid("no IPv4 address on the Wi-Fi interface"))?;
    Ok(WifiInfo { ssid, key, bssid, ip })
}

fn log(line: &str) {
    eprintln!("wireless: {line}");
}

static WANTED: AtomicBool = AtomicBool::new(false);
static START: Once = Once::new();
static RECORDS: Mutex<Vec<sdp::Registration>> = Mutex::new(Vec::new());
/// The phone's TCP connection, waiting for the relay to take it.
static PHONE: Mutex<Option<TcpStream>> = Mutex::new(None);

/// Starts listening and announces the Android Auto and Hands-Free services over Bluetooth. A phone learns
/// a device's services when it pairs, so they are announced from the start and not only during a session.
pub fn start() {
    START.call_once(|| {
        thread::spawn(accept_bluetooth);
        thread::spawn(accept_tcp);
        thread::spawn(accept_hands_free);
    });
    let mut records = RECORDS.lock().unwrap_or_else(|e| e.into_inner());
    if !records.is_empty() {
        return;
    }
    let Some(uuid) = sdp::parse_uuid(AA_UUID) else { return };
    let registered = [
        sdp::register(&sdp::Record { uuid, channel: CHANNEL, name: NAME }),
        sdp::register_hands_free(HANDS_FREE_CHANNEL, "Hands-Free"),
    ];
    for result in registered {
        match result {
            Ok(registration) => records.push(registration),
            Err(e) => log(&format!("SDP record: {e}")),
        }
    }
}

// Phone connections held while no session is wanted, see `wait_until_wanted`
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// True while a phone has connected over Bluetooth and waits for a session. Avio is told a phone
/// is there (`PhoneState::Attached`), and opens the session the phone is waiting for.
pub fn waiting() -> bool {
    WAITING.load(Ordering::Acquire) > 0
}

/// A phone that connected while no session is wanted is not turned away: its connection is held
/// for a while, so Avio can be told (see [`waiting`]) and open the session. True once a session
/// is wanted, false when it did not come in time.
fn wait_until_wanted() -> bool {
    if WANTED.load(Ordering::Acquire) {
        return true;
    }
    WAITING.fetch_add(1, Ordering::AcqRel);
    let deadline = Instant::now() + IDLE_HOLD;
    while !WANTED.load(Ordering::Acquire) && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(100));
    }
    WAITING.fetch_sub(1, Ordering::AcqRel);
    WANTED.load(Ordering::Acquire)
}

/// Whether a session is wanted: phones are only accepted while it is.
pub fn set_wanted(wanted: bool) {
    WANTED.store(wanted, Ordering::Release);
    if !wanted {
        PHONE.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// The phone that connected over Wi-Fi, if one has.
pub fn take_phone() -> Option<TcpStream> {
    PHONE.lock().unwrap_or_else(|e| e.into_inner()).take()
}

fn accept_bluetooth() {
    let listener = match Listener::bind(CHANNEL) {
        Ok(l) => l,
        Err(e) => return log(&format!("RFCOMM channel {CHANNEL}: {e}")),
    };
    while let Ok((fd, peer)) = listener.accept() {
        if !wait_until_wanted() {
            continue;
        }
        log(&format!("Bluetooth connection from {peer}"));
        thread::spawn(move || run_link(fd));
    }
}

fn run_link(fd: OwnedFd) {
    let mut link = File::from(fd);
    let info = match discover() {
        Ok(info) => info,
        Err(e) => return log(&format!("Wi-Fi details: {e}")),
    };
    // The phone speaks again only to close; a read timeout keeps the link from lingering.
    if let Err(e) = set_read_timeout(&link, HOLD) {
        log(&format!("read timeout: {e}"));
    }
    match handshake(&mut link, &info, &log) {
        Ok(()) => log("Bluetooth link closed"),
        Err(e) => log(&format!("Bluetooth handshake: {e}")),
    }
}

/// Sets a receive timeout on a socket descriptor held in a `File`.
fn set_read_timeout(file: &File, timeout: Duration) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let tv = libc::timeval { tv_sec: timeout.as_secs() as _, tv_usec: 0 };
    // SAFETY: setsockopt on a descriptor the File owns, with a timeval of the length given.
    let r = unsafe {
        libc::setsockopt(
            file.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            size_of::<libc::timeval>() as libc::socklen_t,
        )
    };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// The phone's Hands-Free gateway connects here once it has seen our Hands-Free record.
fn accept_hands_free() {
    let listener = match Listener::bind(HANDS_FREE_CHANNEL) {
        Ok(l) => l,
        Err(e) => return log(&format!("RFCOMM channel {HANDS_FREE_CHANNEL}: {e}")),
    };
    while let Ok((fd, peer)) = listener.accept() {
        if !wait_until_wanted() {
            continue;
        }
        log(&format!("hands-free connection from {peer}"));
        thread::spawn(move || {
            let peer = peer.to_string();
            match hfp::serve(File::from(fd), &peer, &log) {
                Ok(()) => log(&format!("{peer}: hands-free link closed")),
                Err(e) => log(&format!("{peer}: hands-free: {e}")),
            }
        });
    }
}

fn accept_tcp() {
    let listener = match TcpListener::bind(("0.0.0.0", TCP_PORT)) {
        Ok(l) => l,
        Err(e) => return log(&format!("TCP port {TCP_PORT}: {e}")),
    };
    while let Ok((socket, peer)) = listener.accept() {
        if !WANTED.load(Ordering::Acquire) {
            continue;
        }
        log(&format!("phone connected over Wi-Fi from {peer}"));
        let _ = socket.set_nodelay(true);
        *PHONE.lock().unwrap_or_else(|e| e.into_inner()) = Some(socket);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    struct Duplex {
        incoming: Cursor<Vec<u8>>,
        sent: Vec<u8>,
    }

    impl Read for Duplex {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.incoming.read(buf)
        }
    }

    impl Write for Duplex {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn info() -> WifiInfo {
        WifiInfo { ssid: "AB".into(), key: "k".into(), bssid: "AA:BB".into(), ip: Ipv4Addr::new(192, 168, 50, 1) }
    }

    #[test]
    fn a_frame_is_body_length_then_id_then_body() {
        assert_eq!(frame(7, &[1, 2, 3]), [0, 3, 0, 7, 1, 2, 3]);
    }

    #[test]
    fn the_start_request_carries_the_address_and_port() {
        let m = start_request(Ipv4Addr::new(10, 0, 0, 1), 5277);
        let mut body = vec![0x0a, 8];
        body.extend_from_slice(b"10.0.0.1");
        body.extend_from_slice(&[0x10, 0x9d, 0x29]); // 5277 as a varint
        assert_eq!(m, frame(1, &body));
    }

    #[test]
    fn the_info_response_names_the_access_point() {
        let m = info_response(&info());
        assert_eq!(&m[2..4], &[0, 3]);
        assert_eq!(&m[4..], [0x0a, 2, b'A', b'B', 0x12, 1, b'k', 0x1a, 5, b'A', b'A', b':', b'B', b'B', 0x20, 8, 0x28, 0]);
    }

    #[test]
    fn the_handshake_answers_the_info_request_and_reads_what_follows() {
        let mut incoming = frame(WIFI_INFO_REQUEST, &[]);
        incoming.extend(frame(7, &[1, 2]));
        let mut link = Duplex { incoming: Cursor::new(incoming), sent: Vec::new() };
        handshake(&mut link, &info(), &|_| {}).unwrap();
        let mut expected = start_request(info().ip, TCP_PORT);
        expected.extend(info_response(&info()));
        assert_eq!(link.sent, expected);
    }

    #[test]
    fn a_phone_that_asks_for_something_else_is_refused() {
        let mut link = Duplex { incoming: Cursor::new(frame(5, &[])), sent: Vec::new() };
        assert!(handshake(&mut link, &info(), &|_| {}).is_err());
    }

    #[test]
    fn hostapd_gives_ssid_and_key() {
        assert_eq!(parse_hostapd("# ssid=no\nssid=Box\nwpa_passphrase=pw\n"), Some(("Box".into(), "pw".into())));
        assert_eq!(parse_hostapd("ssid=Box\n"), None);
    }
}
