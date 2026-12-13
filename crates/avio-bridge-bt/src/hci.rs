//! Raw HCI sockets (`AF_BLUETOOTH` / `BTPROTO_HCI`): the few controller commands the bridge
//! needs (device class, scan mode, adapter state) and a monitor for connection events. This
//! replaces `hciconfig`, which the dongle's stock scripts shelled out to.

use std::{
    io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::{Duration, Instant},
};

const AF_BLUETOOTH: libc::c_int = 31;
const BTPROTO_HCI: libc::c_int = 1;
const SOL_HCI: libc::c_int = 0;
const HCI_FILTER: libc::c_int = 2;
const HCI_CHANNEL_RAW: u16 = 0;

const HCIGETDEVINFO: u32 = 0x8004_48d3;
const HCISETSCAN: u32 = 0x4004_48dd;

const PKT_COMMAND: u8 = 0x01;
const PKT_EVENT: u8 = 0x04;

pub const EVT_CONNECTION_COMPLETE: u8 = 0x03;
pub const EVT_DISCONNECTION_COMPLETE: u8 = 0x05;
pub const EVT_AUTHENTICATION_COMPLETE: u8 = 0x06;
const EVT_COMMAND_COMPLETE: u8 = 0x0e;
const EVT_COMMAND_STATUS: u8 = 0x0f;

const OGF_LINK_CONTROL: u16 = 0x01;
const OCF_CREATE_CONNECTION: u16 = 0x05;
/// Command Status / Connection Complete status: an ACL link to that device exists already.
const STATUS_ACL_EXISTS: u8 = 0x0b;

const OGF_HOST_CONTROL: u16 = 0x03;
const OCF_WRITE_CLASS_OF_DEVICE: u16 = 0x24;
const OCF_READ_LE_HOST_SUPPORT: u16 = 0x6c;
const OCF_WRITE_LE_HOST_SUPPORT: u16 = 0x6d;
const OCF_READ_CLASS_OF_DEVICE: u16 = 0x23;

/// Bits of `hci_dev_info.flags`.
const HCI_UP: u32 = 1 << 0;
const HCI_ISCAN: u32 = 1 << 4;
const HCI_PSCAN: u32 = 1 << 3;

/// `SCAN_INQUIRY | SCAN_PAGE`: visible to a phone's search and connectable.
const SCAN_BOTH: u32 = 0x03;

#[repr(C)]
struct SockaddrHci {
    family: libc::sa_family_t,
    dev: u16,
    channel: u16,
}

/// `struct hci_filter`: which packet types, events and (for command results) opcode pass.
#[repr(C)]
#[derive(Default)]
struct Filter {
    type_mask: u32,
    event_mask: [u32; 2],
    opcode: u16,
}

/// `struct hci_dev_req`.
#[repr(C)]
struct DevReq {
    dev_id: u16,
    dev_opt: u32,
}

/// What the kernel knows about an adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdapterState {
    pub up: bool,
    pub inquiry_scan: bool,
    pub page_scan: bool,
}

/// A raw HCI socket, bound to one adapter or (for ioctls) to none.
pub struct Hci {
    fd: OwnedFd,
}

fn socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); the descriptor is owned right below.
    let fd = unsafe { libc::socket(AF_BLUETOOTH, libc::SOCK_RAW | libc::SOCK_CLOEXEC, BTPROTO_HCI) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is a fresh descriptor nobody else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn opcode(ogf: u16, ocf: u16) -> u16 {
    ocf | (ogf << 10)
}

/// The wire form of a device class: three bytes, least significant first.
pub fn class_bytes(class: u32) -> [u8; 3] {
    let b = class.to_le_bytes();
    [b[0], b[1], b[2]]
}

impl Hci {
    /// A socket that is not bound to an adapter, for the ioctls.
    pub fn control() -> io::Result<Self> {
        Ok(Self { fd: socket()? })
    }

    /// A socket bound to adapter `dev` that receives the events `events` (and, when `opcode`
    /// is set, the command results of that opcode).
    fn bound(dev: u16, events: &[u8], opcode: u16) -> io::Result<Self> {
        let fd = socket()?;
        let mut filter = Filter { type_mask: 1 << PKT_EVENT, opcode, ..Filter::default() };
        for event in events {
            filter.event_mask[usize::from(event >> 5)] |= 1 << (event & 31);
        }
        // SAFETY: `filter` is a plain repr(C) struct and the length passed is its size.
        let rc = unsafe {
            libc::setsockopt(fd.as_raw_fd(), SOL_HCI, HCI_FILTER, (&raw const filter).cast(), size_of::<Filter>() as libc::socklen_t)
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let addr = SockaddrHci { family: AF_BLUETOOTH as libc::sa_family_t, dev, channel: HCI_CHANNEL_RAW };
        // SAFETY: `addr` is a valid sockaddr_hci and the length passed is its size.
        let rc = unsafe { libc::bind(fd.as_raw_fd(), (&raw const addr).cast(), size_of::<SockaddrHci>() as libc::socklen_t) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    /// The kernel's view of adapter `dev`, or an error when it does not exist.
    pub fn adapter_state(&self, dev: u16) -> io::Result<AdapterState> {
        // `struct hci_dev_info` is 92 bytes with `dev_id` first and `flags` at offset 16.
        let mut info = [0u8; 96];
        info[..2].copy_from_slice(&dev.to_ne_bytes());
        // SAFETY: the buffer is larger than the structure the kernel fills in.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), HCIGETDEVINFO as _, info.as_mut_ptr()) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let flags = u32::from_ne_bytes([info[16], info[17], info[18], info[19]]);
        Ok(AdapterState { up: flags & HCI_UP != 0, inquiry_scan: flags & HCI_ISCAN != 0, page_scan: flags & HCI_PSCAN != 0 })
    }

    /// Makes the adapter discoverable and connectable (`hciconfig hci0 piscan`).
    pub fn scan_both(&self, dev: u16) -> io::Result<()> {
        let req = DevReq { dev_id: dev, dev_opt: SCAN_BOTH };
        // SAFETY: `req` is a plain repr(C) struct the kernel only reads.
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), HCISETSCAN as _, &raw const req) };
        if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    fn write_command(&self, op: u16, params: &[u8]) -> io::Result<()> {
        let mut packet = vec![PKT_COMMAND, op as u8, (op >> 8) as u8, params.len() as u8];
        packet.extend_from_slice(params);
        // SAFETY: the buffer is valid for `packet.len()` bytes.
        let written = unsafe { libc::write(self.fd.as_raw_fd(), packet.as_ptr().cast(), packet.len()) };
        if written < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Pages the device at `address` (least significant byte first, as on the wire) and waits up to
    /// `timeout` for the link. A device does not have to be discoverable to be paged, only
    /// connectable; `bluetoothd` creates the device once the link is up. A link that exists already
    /// counts as success.
    pub fn create_connection(dev: u16, address: [u8; 6], timeout: Duration) -> io::Result<()> {
        let op = opcode(OGF_LINK_CONTROL, OCF_CREATE_CONNECTION);
        let hci = Self::bound(dev, &[EVT_COMMAND_STATUS, EVT_CONNECTION_COMPLETE], op)?;
        hci.write_command(op, &create_connection_params(address))?;
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(event) = hci.read_event(left)? else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "the device did not answer a page"));
            };
            match parse_connection_result(&event, op, address) {
                Some(STATUS_OK) => return Ok(()),
                Some(STATUS_ACL_EXISTS) => return Ok(()),
                Some(status) => return Err(io::Error::other(format!("connecting failed with HCI status {status:#04x}"))),
                None => {}
            }
        }
    }

    /// Sends a command and returns the return parameters of its Command Complete, without the
    /// leading status byte (which is turned into an error when it is not zero).
    pub fn command(dev: u16, ogf: u16, ocf: u16, params: &[u8]) -> io::Result<Vec<u8>> {
        let op = opcode(ogf, ocf);
        let hci = Self::bound(dev, &[EVT_COMMAND_COMPLETE, EVT_COMMAND_STATUS], op)?;
        hci.write_command(op, params)?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(event) = hci.read_event(left)? else {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer to the HCI command"));
            };
            match parse_result(&event, op) {
                Some(Ok(rest)) => return Ok(rest),
                Some(Err(status)) => return Err(io::Error::other(format!("HCI command {op:#06x} failed with status {status:#04x}"))),
                None => {}
            }
        }
    }

    /// Reads the adapter's class of device.
    pub fn read_class(dev: u16) -> io::Result<u32> {
        let rsp = Self::command(dev, OGF_HOST_CONTROL, OCF_READ_CLASS_OF_DEVICE, &[])?;
        match rsp[..] {
            [a, b, c, ..] => Ok(u32::from_le_bytes([a, b, c, 0])),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "short class of device answer")),
        }
    }

    /// Writes the adapter's class of device.
    pub fn write_class(dev: u16, class: u32) -> io::Result<()> {
        Self::command(dev, OGF_HOST_CONTROL, OCF_WRITE_CLASS_OF_DEVICE, &class_bytes(class)).map(|_| ())
    }

    /// Tells the controller the host does not do LE, so it stops claiming "LE supported" to
    /// remote devices. Returns true when it was on and has been turned off.
    ///
    /// A phone that sees that claim after a Secure Connections pairing starts a second pairing
    /// over the classic link (cross-transport key derivation, SMP on L2CAP channel 7) that this
    /// device never answers; the phone times out and deletes the bond it just made. The head unit
    /// only uses classic Bluetooth, so the claim is simply withdrawn.
    pub fn disable_le_host(dev: u16) -> io::Result<bool> {
        let rsp = Self::command(dev, OGF_HOST_CONTROL, OCF_READ_LE_HOST_SUPPORT, &[])?;
        if rsp.first().copied().unwrap_or(0) == 0 {
            return Ok(false);
        }
        Self::command(dev, OGF_HOST_CONTROL, OCF_WRITE_LE_HOST_SUPPORT, &[0, 0])?;
        Ok(true)
    }

    /// A socket that sees connection, authentication and disconnection events of adapter `dev`.
    pub fn monitor(dev: u16) -> io::Result<Self> {
        Self::bound(dev, &[EVT_CONNECTION_COMPLETE, EVT_DISCONNECTION_COMPLETE, EVT_AUTHENTICATION_COMPLETE], 0)
    }

    /// Waits up to `timeout` for the next event packet (`04 <event> <len> <params>`).
    pub fn read_event(&self, timeout: Duration) -> io::Result<Option<Vec<u8>>> {
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid pollfd.
        let rc = unsafe { libc::poll(&raw mut pfd, 1, timeout.as_millis().min(i32::MAX as u128) as libc::c_int) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted { Ok(None) } else { Err(err) };
        }
        if rc == 0 {
            return Ok(None);
        }
        let mut buf = [0u8; 300];
        // SAFETY: the buffer is valid for its whole length.
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(buf[..n as usize].to_vec()))
    }
}

/// Picks the result of command `op` out of an event packet: `Ok(return parameters)` for a
/// successful Command Complete, `Err(status)` for a failed one, `None` for anything else.
fn parse_result(packet: &[u8], op: u16) -> Option<Result<Vec<u8>, u8>> {
    let [PKT_EVENT, event, _len, params @ ..] = packet else { return None };
    match *event {
        EVT_COMMAND_COMPLETE => {
            // number of packets, opcode, status, return parameters
            let [_, lo, hi, status, rest @ ..] = params else { return None };
            if u16::from_le_bytes([*lo, *hi]) != op {
                return None;
            }
            Some(if *status == 0 { Ok(rest.to_vec()) } else { Err(*status) })
        }
        EVT_COMMAND_STATUS => {
            // status, number of packets, opcode: only a failure ends the command here
            let [status, _, lo, hi, ..] = params else { return None };
            (u16::from_le_bytes([*lo, *hi]) == op && *status != 0).then_some(Err(*status))
        }
        _ => None,
    }
}

const STATUS_OK: u8 = 0;

/// The parameters of Create Connection: the address, every ACL packet type, page scan repetition
/// mode R1, no clock offset and role switching allowed.
fn create_connection_params(address: [u8; 6]) -> [u8; 13] {
    let mut params = [0u8; 13];
    params[..6].copy_from_slice(&address);
    params[6..8].copy_from_slice(&0xcc18u16.to_le_bytes());
    params[8] = 0x01;
    params[12] = 0x01;
    params
}

/// What a Create Connection to `address` came to: the status of its Command Status when that is
/// a failure, or the status of the Connection Complete for that address. `None` for anything else.
fn parse_connection_result(packet: &[u8], op: u16, address: [u8; 6]) -> Option<u8> {
    let [PKT_EVENT, event, _len, params @ ..] = packet else { return None };
    match *event {
        EVT_COMMAND_STATUS => {
            let [status, _, lo, hi, ..] = params else { return None };
            (u16::from_le_bytes([*lo, *hi]) == op && *status != 0).then_some(*status)
        }
        EVT_CONNECTION_COMPLETE => {
            // status, handle (2), address (6), link type, encryption
            let [status, _, _, a @ .., _, _] = params else { return None };
            (a == address).then_some(*status)
        }
        _ => None,
    }
}

/// A connection or authentication event the stale-key handling cares about.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Connected { handle: u16, address: [u8; 6] },
    Disconnected { handle: u16 },
    Authenticated { handle: u16, status: u8 },
}

/// Parses a monitor packet; the address is kept in wire order (least significant byte first).
pub fn parse_event(packet: &[u8]) -> Option<Event> {
    let [PKT_EVENT, event, _len, params @ ..] = packet else { return None };
    match (*event, params) {
        (EVT_CONNECTION_COMPLETE, [0, h0, h1, a @ ..]) if a.len() >= 6 => {
            Some(Event::Connected { handle: u16::from_le_bytes([*h0, *h1]) & 0x0fff, address: a[..6].try_into().ok()? })
        }
        (EVT_DISCONNECTION_COMPLETE, [_, h0, h1, ..]) => Some(Event::Disconnected { handle: u16::from_le_bytes([*h0, *h1]) & 0x0fff }),
        (EVT_AUTHENTICATION_COMPLETE, [status, h0, h1, ..]) => {
            Some(Event::Authenticated { handle: u16::from_le_bytes([*h0, *h1]) & 0x0fff, status: *status })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_connection_pages_the_address_with_all_packet_types() {
        let params = create_connection_params([1, 2, 3, 4, 5, 6]);
        assert_eq!(params, [1, 2, 3, 4, 5, 6, 0x18, 0xcc, 1, 0, 0, 0, 1]);
    }

    #[test]
    fn a_connection_result_is_read_for_the_address_it_was_asked_for() {
        let address = [1, 2, 3, 4, 5, 6];
        let op = opcode(OGF_LINK_CONTROL, OCF_CREATE_CONNECTION);
        let complete = |status: u8, who: [u8; 6]| {
            let mut packet = vec![PKT_EVENT, EVT_CONNECTION_COMPLETE, 11, status, 0x0b, 0x00];
            packet.extend_from_slice(&who);
            packet.extend_from_slice(&[1, 0]);
            packet
        };
        assert_eq!(parse_connection_result(&complete(0, address), op, address), Some(0));
        assert_eq!(parse_connection_result(&complete(0x04, address), op, address), Some(0x04));
        assert_eq!(parse_connection_result(&complete(0, [9; 6]), op, address), None);
        let status = |status: u8| vec![PKT_EVENT, EVT_COMMAND_STATUS, 4, status, 1, op as u8, (op >> 8) as u8];
        assert_eq!(parse_connection_result(&status(0x0c), op, address), Some(0x0c));
        // A Command Status that says "pending" is not the end
        assert_eq!(parse_connection_result(&status(0), op, address), None);
    }

    #[test]
    fn class_is_three_little_endian_bytes() {
        assert_eq!(class_bytes(0x200408), [0x08, 0x04, 0x20]);
    }

    #[test]
    fn opcode_packs_group_and_command() {
        assert_eq!(opcode(OGF_HOST_CONTROL, OCF_WRITE_CLASS_OF_DEVICE), 0x0c24);
    }

    #[test]
    fn picks_command_complete_of_the_right_opcode() {
        let ok = [4, 0x0e, 7, 1, 0x23, 0x0c, 0, 0x08, 0x04, 0x20];
        assert_eq!(parse_result(&ok, 0x0c23), Some(Ok(vec![0x08, 0x04, 0x20])));
        assert_eq!(parse_result(&ok, 0x0c24), None);
        let failed = [4, 0x0e, 4, 1, 0x24, 0x0c, 0x0c];
        assert_eq!(parse_result(&failed, 0x0c24), Some(Err(0x0c)));
        let status = [4, 0x0f, 4, 0x01, 1, 0x24, 0x0c];
        assert_eq!(parse_result(&status, 0x0c24), Some(Err(1)));
        let pending = [4, 0x0f, 4, 0x00, 1, 0x24, 0x0c];
        assert_eq!(parse_result(&pending, 0x0c24), None);
    }

    #[test]
    fn parses_connection_events() {
        let connected = [4, 0x03, 11, 0, 0x2a, 0x00, 1, 2, 3, 4, 5, 6, 1, 0];
        assert_eq!(parse_event(&connected), Some(Event::Connected { handle: 0x2a, address: [1, 2, 3, 4, 5, 6] }));
        // a failed connection is not a connection
        let failed = [4, 0x03, 11, 4, 0x2a, 0x00, 1, 2, 3, 4, 5, 6, 1, 0];
        assert_eq!(parse_event(&failed), None);
        assert_eq!(parse_event(&[4, 0x06, 3, 6, 0x2a, 0x20]), Some(Event::Authenticated { handle: 0x2a, status: 6 }));
        assert_eq!(parse_event(&[4, 0x05, 4, 0, 0x2a, 0, 0x13]), Some(Event::Disconnected { handle: 0x2a }));
        assert_eq!(parse_event(&[4, 0x7f, 0]), None);
    }
}
