//! Wired CarPlay for a phone that is a USB device: USBMUX and Lockdown over the phone's
//! mux interface, the CarKit service on top of them, and the iAP2 session over that service's TLS stream.
//! [`connect`] hands the stream out as a descriptor, like the Bluetooth transport does.

use std::{
    io,
    time::Instant,
    os::fd::{FromRawFd, OwnedFd, AsRawFd},
    path::Path,
    thread,
    time::Duration,
};

use avio_usbmux::{
    CARPLAY_CONFIGURATION, Mux, NusbBulk,
    lockdown::{self, MuxStream, OwnedMuxStream, PORT, Stream},
    pair::{self, PairRecord},
    pairing,
    tls::TlsStream,
};

const SERVICE: &str = "com.apple.carkit.service";
const POLL: Duration = Duration::from_millis(10);

fn socketpair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0i32; 2];
    // SAFETY: fds has room for the two descriptors socketpair writes.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors are new and owned by nobody else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn set_nonblocking(fd: &OwnedFd) {
    // SAFETY: fcntl on a descriptor we own.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// Opens the phone's mux interface; a session that is just ending may still hold it.
fn open_phone() -> io::Result<NusbBulk> {
    let mut tries = 0;
    loop {
        match NusbBulk::open() {
            Err(e) if tries < 15 && (e.raw_os_error() == Some(libc::EBUSY) || e.to_string().contains("busy")) => {
                tries += 1;
                thread::sleep(Duration::from_millis(200));
            }
            result => return result,
        }
    }
}

/// How long the phone gets to be unlocked and its Trust prompt answered.
const TRUST_WAIT: Duration = Duration::from_secs(90);

/// Starts a lockdown session with the stored pair record, pairing first when there is none or the phone
/// no longer knows it. Returns the record the session runs on; the connection is then TLS.
fn session_or_pair(stream: &mut MuxStream<'_, NusbBulk>, dir: &Path, log: &dyn Fn(&str)) -> io::Result<PairRecord> {
    if let Ok(record) = PairRecord::load(dir) {
        match lockdown::start_session(stream, &record.host_id, &record.system_buid) {
            Ok(true) => return Ok(record),
            Ok(false) => return Err(io::Error::other("the lockdown session is not TLS")),
            Err(e) if lockdown::is_error(&e, "InvalidHostID") || lockdown::is_error(&e, "InvalidPairRecord") => {
                log("the phone does not know the stored pairing; pairing again");
            }
            Err(e) => return Err(e),
        }
    }
    let host_id = pairing::new_host_id()?;
    let system_buid = pair::system_buid()?;
    let certificates = pairing::generate(&pairing::device_key_spki(&pairing::device_public_key(stream)?)?)?;
    let started = Instant::now();
    let mut told = false;
    loop {
        match pairing::pair(stream, &certificates, &host_id, &system_buid) {
            Ok(()) => break,
            Err(e)
                if ["PasswordProtected", "UserDeniedPairing", "PairingDialogResponsePending"].iter().any(|n| lockdown::is_error(&e, n))
                    && started.elapsed() < TRUST_WAIT =>
            {
                if !told {
                    log("unlock the phone and tap Trust");
                    told = true;
                }
                thread::sleep(Duration::from_secs(2));
            }
            Err(e) => return Err(e),
        }
    }
    pair::save(dir, &host_id, &certificates)?;
    log("paired; the pair record is saved");
    let record = PairRecord::load(dir)?;
    if !lockdown::start_session(stream, &record.host_id, &record.system_buid)? {
        return Err(io::Error::other("the lockdown session is not TLS"));
    }
    Ok(record)
}

/// What a wired connection gives the session.
pub struct Connection {
    /// The iAP2 byte stream.
    pub fd: OwnedFd,
    /// CDC data interface of the phone's NCM function, declared in the identification.
    pub ncm_interface: u8,
}

/// Brings the phone's mux up, starts the CarKit service with the pair record in `pair_dir` and returns the stream.
pub fn connect(pair_dir: &Path, log: &dyn Fn(&str)) -> io::Result<Connection> {
    let bulk = open_phone()?;
    let ncm_interface = bulk.ncm_interface();
    let configuration = bulk.configuration();
    let mut mux = Mux::start(bulk)?;

    let lockdown_id = mux.connect(PORT, Duration::from_secs(3))?;
    let version = lockdown::product_version(&mut MuxStream { mux: &mut mux, id: lockdown_id })?;
    log(&format!("phone runs iOS {version}, USB configuration {configuration}"));
    // iOS 17 and later only offer CarPlay over usbmux in configuration 6 (what LIVI uses); in 5 they are not driven this way.
    if !lockdown::uses_usbmux(&version) && configuration != CARPLAY_CONFIGURATION {
        return Err(io::Error::other(format!("iOS {version} is not driven over usbmux in configuration {configuration}")));
    }
    let (record, service) = {
        let mut plain = MuxStream { mux: &mut mux, id: lockdown_id };
        let record = session_or_pair(&mut plain, pair_dir, log)?;
        let mut tls = TlsStream::connect(plain, &record.identity)?;
        (record, lockdown::start_service(&mut tls, SERVICE)?)
    };
    mux.close(lockdown_id)?;
    if !service.ssl {
        return Err(io::Error::other("the CarKit service is not TLS"));
    }
    let id = mux.connect(service.port, Duration::from_secs(3))?;
    let tls = TlsStream::connect(OwnedMuxStream::new(mux, id), &record.identity)?;
    log(&format!("CarKit service on port {} is up", service.port));

    let (session_end, pump_end) = socketpair()?;
    set_nonblocking(&pump_end);
    thread::spawn(move || pump(tls, pump_end));
    Ok(Connection { fd: session_end, ncm_interface })
}

/// Moves bytes between the TLS stream and the descriptor the session reads until either side ends.
fn pump(mut tls: TlsStream<OwnedMuxStream<NusbBulk>>, socket: OwnedFd) {
    let raw = socket.as_raw_fd();
    let mut buf = vec![0u8; 16384];
    loop {
        match tls.recv(&mut buf, POLL) {
            Ok(0) => return,
            Ok(n) => {
                if write_all(raw, &buf[..n]).is_err() {
                    return;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(_) => return,
        }
        // SAFETY: buf is valid for buf.len() bytes.
        let n = unsafe { libc::read(raw, buf.as_mut_ptr().cast(), buf.len()) };
        match n {
            0 => return,
            n if n > 0 => {
                if tls.send(&buf[..n as usize]).is_err() {
                    return;
                }
            }
            _ if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock => {}
            _ => return,
        }
    }
}

fn write_all(fd: i32, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: data is valid for data.len() bytes.
        let n = unsafe { libc::write(fd, data.as_ptr().cast(), data.len()) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            return Err(e);
        }
        data = &data[n as usize..];
    }
    Ok(())
}
