//! The BlueZ 5 side: `bluetoothd` over D-Bus. Services are registered as `org.bluez.Profile1`
//! objects, and `bluetoothd` listens on their RFCOMM channels and hands every accepted
//! connection over as a descriptor (`NewConnection`), which [`crate::rfcomm::Listener`] passes on.
//! The pairing agent answers for the user, and the adapter is kept powered, pairable and
//! discoverable. [`run`] keeps all of that registered while the process lives, because
//! `bluetoothd` forgets it when it restarts.

use std::{
    collections::HashMap,
    io,
    os::fd::{AsRawFd, OwnedFd},
    sync::{
        Mutex, OnceLock,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::Duration,
};

use zbus::{
    blocking::{Connection, Proxy},
    fdo, interface,
    zvariant::{ObjectPath, OwnedFd as DbusFd, OwnedValue, Value},
};

use crate::{hci::Hci, rfcomm::Address};

const BLUEZ: &str = "org.bluez";
const AGENT_PATH: &str = "/org/avio/agent";
const CAPABILITY: &str = "DisplayYesNo";
/// The PIN given to a phone that pairs the legacy way; secure simple pairing needs none.
const PIN: &str = "0000";
const ADAPTER_PATH: &str = "/org/bluez/hci0";
/// The number in [`ADAPTER_PATH`].
const ADAPTER_INDEX: u16 = 0;
const RETRY: Duration = Duration::from_secs(5);

/// A service offered to phones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub channel: u8,
    pub uuid: String,
    pub name: String,
    /// The SDP record `bluetoothd` publishes for it.
    pub record: String,
}

type Connections = Sender<(OwnedFd, Address)>;

/// Where the connections of each RFCOMM channel go.
fn subscribers() -> &'static Mutex<HashMap<u8, Connections>> {
    static MAP: OnceLock<Mutex<HashMap<u8, Connections>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

/// The services that are wanted right now, kept registered by [`run`].
fn active() -> &'static Mutex<HashMap<u8, Service>> {
    static MAP: OnceLock<Mutex<HashMap<u8, Service>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn log(line: &str) {
    eprintln!("bluez5: {line}");
}

/// The connections that arrive on `channel`; there is one consumer per channel.
pub fn subscribe(channel_number: u8) -> Receiver<(OwnedFd, Address)> {
    let (tx, rx) = channel();
    lock(subscribers()).insert(channel_number, tx);
    rx
}

/// Offers `service`. The registration with `bluetoothd` is retried by [`run`] until it holds.
pub fn offer(service: Service) {
    let channel_number = service.channel;
    lock(active()).insert(channel_number, service);
    if let Ok(connection) = connection() {
        let _ = register_profiles(&connection);
    }
}

/// Stops offering the service of `channel`.
pub fn withdraw(channel_number: u8) {
    lock(active()).remove(&channel_number);
    if let Ok(connection) = connection() {
        let path = profile_path(channel_number);
        if let Ok(manager) = manager(&connection) {
            let _ = manager.call::<_, _, ()>("UnregisterProfile", &(ObjectPath::try_from(path.as_str()).expect("profile path"),));
        }
    }
}

fn profile_path(channel_number: u8) -> String {
    format!("/org/avio/profile/ch{channel_number}")
}

/// `/org/bluez/hci0/dev_FC_5B_8C_21_AF_AE` to the device's address.
pub fn address_from_path(path: &str) -> Option<Address> {
    let name = path.rsplit('/').next()?.strip_prefix("dev_")?;
    let parts: Vec<u8> = name.split('_').map(|p| u8::from_str_radix(p, 16)).collect::<Result<_, _>>().ok()?;
    let mut wire: [u8; 6] = parts.try_into().ok()?;
    wire.reverse();
    Some(Address(wire))
}

/// `AA:BB:CC:DD:EE:FF` to `/org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF`.
pub fn device_path(address: &str) -> String {
    format!("{ADAPTER_PATH}/dev_{}", address.replace(':', "_").to_ascii_uppercase())
}

/// Drops the bonded device so it can pair again.
pub fn remove_device(address: &str) -> zbus::Result<()> {
    let connection = connection()?;
    let adapter = Proxy::new(&connection, BLUEZ, ADAPTER_PATH, "org.bluez.Adapter1")?;
    adapter.call::<_, _, ()>("RemoveDevice", &(ObjectPath::try_from(device_path(address))?,))
}

/// The adapter's own address, `AA:BB:CC:DD:EE:FF`.
pub fn adapter_address() -> io::Result<String> {
    let connection = connection().map_err(unavailable)?;
    let properties = Proxy::new(&connection, BLUEZ, ADAPTER_PATH, "org.freedesktop.DBus.Properties").map_err(unavailable)?;
    let value: OwnedValue = properties.call("Get", &("org.bluez.Adapter1", "Address")).map_err(unavailable)?;
    String::try_from(value).map_err(|e| io::Error::other(format!("adapter address: {e}")))
}

/// How long [`pair`] looks for the phone before it gives up.
const FIND_TIMEOUT: Duration = Duration::from_secs(12);

/// How long a page may take (the controller itself gives up after about five seconds).
const PAGE_TIMEOUT: Duration = Duration::from_secs(8);

/// How long `bluetoothd` gets to create the device once the link to it is up.
const DEVICE_APPEARS: Duration = Duration::from_secs(3);

/// Connects to the phone directly, without a search: a phone is connectable even when it is not
/// discoverable, and `bluetoothd` creates the device for the link. True when the device exists.
fn page(connection: &Connection, address: &str, path: &str) -> bool {
    let Some(wire) = address_from_path(path) else { return false };
    if let Err(e) = Hci::create_connection(ADAPTER_INDEX, wire.0, PAGE_TIMEOUT) {
        log(&format!("paging {address}: {e}"));
        return false;
    }
    let deadline = std::time::Instant::now() + DEVICE_APPEARS;
    while device_paired(connection, path).is_none() && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(250));
    }
    device_paired(connection, path).is_some()
}

fn device_paired(connection: &Connection, path: &str) -> Option<bool> {
    let device = Proxy::new(connection, BLUEZ, path.to_owned(), "org.freedesktop.DBus.Properties").ok()?;
    let value: OwnedValue = device.call("Get", &("org.bluez.Device1", "Paired")).ok()?;
    bool::try_from(value).ok()
}

/// Pairs the adapter with the phone at `address` and trusts it. Returns whether it was paired
/// already. A phone `bluetoothd` has not seen yet is paged directly, and searched for only when
/// that fails; the agent answers the pairing prompts. Blocks for up to [`PAGE_TIMEOUT`] plus
/// [`FIND_TIMEOUT`] plus the pairing itself.
pub fn pair(address: &str) -> io::Result<bool> {
    let connection = connection().map_err(unavailable)?;
    let path = device_path(address);
    if let Some(paired) = device_paired(&connection, &path)
        && paired
    {
        return Ok(true);
    }

    if device_paired(&connection, &path).is_none() {
        page(&connection, address, &path);
    }

    if device_paired(&connection, &path).is_none() {
        let adapter = Proxy::new(&connection, BLUEZ, ADAPTER_PATH, "org.bluez.Adapter1").map_err(unavailable)?;
        // A phone is found by classic inquiry: leave LE scanning out so the whole search goes to it
        let filter = HashMap::from([("Transport", Value::from("bredr"))]);
        if let Err(e) = adapter.call::<_, _, ()>("SetDiscoveryFilter", &(filter,)) {
            log(&format!("discovery filter: {e}"));
        }
        let started = match adapter.call::<_, _, ()>("StartDiscovery", &()) {
            Ok(()) => true,
            Err(e) => {
                log(&format!("start discovery: {e}"));
                false
            }
        };
        let deadline = std::time::Instant::now() + FIND_TIMEOUT;
        while device_paired(&connection, &path).is_none() && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(500));
        }
        if started {
            let _ = adapter.call::<_, _, ()>("StopDiscovery", &());
        }
        if device_paired(&connection, &path).is_none() {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("{address} not found over Bluetooth")));
        }
    }

    let device = Proxy::new(&connection, BLUEZ, path.clone(), "org.bluez.Device1").map_err(unavailable)?;
    device.call::<_, _, ()>("Pair", &()).map_err(|e| io::Error::other(format!("pairing {address}: {e}")))?;
    let properties = Proxy::new(&connection, BLUEZ, path, "org.freedesktop.DBus.Properties").map_err(unavailable)?;
    properties
        .call::<_, _, ()>("Set", &("org.bluez.Device1", "Trusted", Value::from(true)))
        .map_err(|e| io::Error::other(format!("trusting {address}: {e}")))?;
    Ok(false)
}

/// True when something owns `org.bluez` on the system bus.
pub fn bluetoothd_present() -> bool {
    let Ok(connection) = connection() else { return false };
    let Ok(bus) = zbus::blocking::fdo::DBusProxy::new(&connection) else { return false };
    zbus::names::BusName::try_from(BLUEZ).ok().is_some_and(|name| bus.name_has_owner(name).unwrap_or(false))
}

/// The one system bus connection of the process; it serves the agent and the profiles.
fn connection() -> zbus::Result<Connection> {
    static CONNECTION: OnceLock<Connection> = OnceLock::new();
    if let Some(c) = CONNECTION.get() {
        return Ok(c.clone());
    }
    let c = Connection::system()?;
    c.object_server().at(AGENT_PATH, Agent)?;
    Ok(CONNECTION.get_or_init(|| c).clone())
}

fn manager(connection: &Connection) -> zbus::Result<Proxy<'static>> {
    Proxy::new(connection, BLUEZ, "/org/bluez", "org.bluez.ProfileManager1")
}

/// Clears `O_NONBLOCK` on a descriptor. `bluetoothd` opens its sockets through GLib, which makes them
/// non-blocking, and the flag is shared with our copy: the readers of a link expect `read` to wait.
fn set_blocking(fd: &OwnedFd) -> io::Result<()> {
    let raw = fd.as_raw_fd();
    // SAFETY: fcntl(F_GETFL) on a descriptor `fd` keeps open.
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fcntl(F_SETFL) on the same open descriptor, with flags it reported.
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags & !libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

struct Profile {
    channel: u8,
}

#[interface(name = "org.bluez.Profile1")]
impl Profile {
    fn release(&self) {}

    fn new_connection(&self, device: ObjectPath<'_>, fd: DbusFd, _properties: HashMap<String, OwnedValue>) {
        let Some(peer) = address_from_path(device.as_str()) else { return log(&format!("connection from an unknown device {device}")) };
        let sender = lock(subscribers()).get(&self.channel).cloned();
        match sender {
            Some(tx) => {
                let fd = OwnedFd::from(fd);
                if let Err(e) = set_blocking(&fd) {
                    log(&format!("could not make the link from {peer} blocking: {e}"));
                }
                let _ = tx.send((fd, peer));
            }
            None => log(&format!("channel {} has no listener, dropping the connection from {peer}", self.channel)),
        }
    }

    fn request_disconnection(&self, _device: ObjectPath<'_>) {}
}

fn already_exists(e: &zbus::Error) -> bool {
    matches!(e, zbus::Error::MethodError(name, ..) if name.as_str().ends_with("AlreadyExists"))
}

/// Registers every wanted service that `bluetoothd` does not know yet.
fn register_profiles(connection: &Connection) -> zbus::Result<()> {
    let wanted: Vec<Service> = lock(active()).values().cloned().collect();
    let manager = manager(connection)?;
    for service in wanted {
        let path = profile_path(service.channel);
        connection.object_server().at(path.as_str(), Profile { channel: service.channel })?;
        let mut options: HashMap<&str, Value<'_>> = HashMap::new();
        options.insert("Name", Value::from(service.name.as_str()));
        options.insert("Role", Value::from("server"));
        options.insert("Channel", Value::from(u16::from(service.channel)));
        options.insert("RequireAuthentication", Value::from(false));
        options.insert("RequireAuthorization", Value::from(false));
        options.insert("ServiceRecord", Value::from(service.record.as_str()));
        match manager.call::<_, _, ()>("RegisterProfile", &(ObjectPath::try_from(path.as_str())?, service.uuid.as_str(), options)) {
            Ok(()) => log(&format!("offering {} on channel {}", service.name, service.channel)),
            Err(e) if already_exists(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct Agent;

#[interface(name = "org.bluez.Agent1")]
impl Agent {
    fn release(&self) {}

    fn request_pin_code(&self, device: ObjectPath<'_>) -> String {
        log(&format!("PIN requested for {device}"));
        PIN.to_string()
    }

    fn display_pin_code(&self, _device: ObjectPath<'_>, _pincode: String) {}

    fn request_passkey(&self, _device: ObjectPath<'_>) -> u32 {
        0
    }

    fn display_passkey(&self, _device: ObjectPath<'_>, _passkey: u32, _entered: u16) {}

    fn request_confirmation(&self, device: ObjectPath<'_>, passkey: u32) {
        log(&format!("confirmed {passkey:06} for {device}"));
    }

    fn request_authorization(&self, device: ObjectPath<'_>) {
        log(&format!("authorized pairing of {device}"));
    }

    fn authorize_service(&self, device: ObjectPath<'_>, uuid: String) -> fdo::Result<()> {
        log(&format!("authorized {device} for {uuid}"));
        Ok(())
    }

    fn cancel(&self) {}
}

/// Registers the agent as the default one; true when it is newly taken.
fn register_agent(connection: &Connection) -> zbus::Result<bool> {
    let manager = Proxy::new(connection, BLUEZ, "/org/bluez", "org.bluez.AgentManager1")?;
    let path = ObjectPath::try_from(AGENT_PATH)?;
    match manager.call::<_, _, ()>("RegisterAgent", &(path.clone(), CAPABILITY)) {
        Ok(()) => {
            manager.call::<_, _, ()>("RequestDefaultAgent", &(path,))?;
            Ok(true)
        }
        Err(e) if already_exists(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Powers the adapter and makes it pairable and discoverable for good (no timeouts).
fn keep_visible(connection: &Connection) -> zbus::Result<()> {
    let properties = Proxy::new(connection, BLUEZ, ADAPTER_PATH, "org.freedesktop.DBus.Properties")?;
    for (name, value) in [
        ("Powered", Value::from(true)),
        ("Pairable", Value::from(true)),
        ("PairableTimeout", Value::from(0u32)),
        ("Discoverable", Value::from(true)),
        ("DiscoverableTimeout", Value::from(0u32)),
    ] {
        properties.call::<_, _, ()>("Set", &("org.bluez.Adapter1", name, value))?;
    }
    Ok(())
}

/// Keeps the agent, the profiles and the adapter settings in place for as long as the process lives.
pub fn run() {
    let mut last = String::new();
    loop {
        let now = match connection() {
            Err(e) => format!("D-Bus: {e}"),
            Ok(c) if !bluetoothd_present() => {
                drop(c);
                "waiting for bluetoothd".to_string()
            }
            Ok(c) => match register_agent(&c).and_then(|_| register_profiles(&c)).and_then(|_| keep_visible(&c)) {
                Ok(()) => "ready".to_string(),
                Err(e) => format!("setup: {e}"),
            },
        };
        // bluetoothd turns it back on whenever the adapter is powered, so it is checked every round
        match Hci::disable_le_host(0) {
            Ok(true) => log("LE host support turned off, so the phone does not start a second pairing"),
            Ok(false) => {}
            Err(e) => log(&format!("LE host support: {e}")),
        }
        // Only changes are worth a line: the round repeats every few seconds.
        if now != last {
            log(&now);
            last = now;
        }
        thread::sleep(RETRY);
    }
}

/// An error for callers that cannot reach `bluetoothd`.
pub fn unavailable(e: zbus::Error) -> io::Error {
    io::Error::other(format!("bluetoothd: {e}"))
}

fn uuid_text(uuid: &[u8; 16]) -> String {
    let h: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

/// A serial-port style record on an RFCOMM channel, like the one the BlueZ 4 backend registers.
pub fn serial_service(uuid: &[u8; 16], channel: u8, name: &str) -> Service {
    let id = uuid_text(uuid);
    let record = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><record>\
<attribute id=\"0x0001\"><sequence><uuid value=\"{id}\" /></sequence></attribute>\
<attribute id=\"0x0004\"><sequence><sequence><uuid value=\"0x0100\" /></sequence>\
<sequence><uuid value=\"0x0003\" /><uint8 value=\"0x{channel:02x}\" /></sequence></sequence></attribute>\
<attribute id=\"0x0005\"><sequence><uuid value=\"0x1002\" /></sequence></attribute>\
<attribute id=\"0x0009\"><sequence><sequence><uuid value=\"0x1101\" /><uint16 value=\"0x0100\" /></sequence></sequence></attribute>\
<attribute id=\"0x0100\"><text value=\"{name}\" /></attribute></record>"
    );
    Service { channel, uuid: id, name: name.to_string(), record }
}

/// A Hands-Free unit (class list 0x111e and 0x1203, profile 1.6).
pub fn hands_free_service(channel: u8, name: &str) -> Service {
    let record = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" ?><record>\
<attribute id=\"0x0001\"><sequence><uuid value=\"0x111e\" /><uuid value=\"0x1203\" /></sequence></attribute>\
<attribute id=\"0x0004\"><sequence><sequence><uuid value=\"0x0100\" /></sequence>\
<sequence><uuid value=\"0x0003\" /><uint8 value=\"0x{channel:02x}\" /></sequence></sequence></attribute>\
<attribute id=\"0x0005\"><sequence><uuid value=\"0x1002\" /></sequence></attribute>\
<attribute id=\"0x0009\"><sequence><sequence><uuid value=\"0x111e\" /><uint16 value=\"0x0106\" /></sequence></sequence></attribute>\
<attribute id=\"0x0100\"><text value=\"{name}\" /></attribute>\
<attribute id=\"0x0311\"><uint16 value=\"0x0010\" /></attribute></record>"
    );
    Service { channel, uuid: "0000111e-0000-1000-8000-00805f9b34fb".to_string(), name: name.to_string(), record }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    #[test]
    fn reads_the_address_out_of_a_device_path() {
        let a = address_from_path("/org/bluez/hci0/dev_FC_5B_8C_21_AF_AE").unwrap();
        assert_eq!(a.to_string(), "FC:5B:8C:21:AF:AE");
        assert!(address_from_path("/org/bluez/hci0").is_none());
        assert!(address_from_path("/org/bluez/hci0/dev_FC_5B").is_none());
    }

    #[test]
    fn a_non_blocking_link_is_made_blocking() {
        let mut ends = [0; 2];
        // SAFETY: socketpair fills the two descriptors of the array.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_NONBLOCK, 0, ends.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors are fresh and owned here.
        let (a, _b) = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        let is_non_blocking = || unsafe { libc::fcntl(a.as_raw_fd(), libc::F_GETFL) } & libc::O_NONBLOCK != 0;
        assert!(is_non_blocking());
        set_blocking(&a).unwrap();
        assert!(!is_non_blocking());
    }

    #[test]
    fn builds_the_device_path_of_an_address() {
        assert_eq!(device_path("fc:5b:8c:21:af:ae"), "/org/bluez/hci0/dev_FC_5B_8C_21_AF_AE");
    }

    #[test]
    fn a_serial_record_names_the_uuid_channel_and_name() {
        let uuid = [0xde, 0xca, 0xfa, 0xde, 0, 0, 0x10, 0, 0x80, 0, 0, 0x80, 0x5f, 0x9b, 0x34, 0xfb];
        let s = serial_service(&uuid, 3, "Wireless iAP");
        assert_eq!(s.uuid, "decafade-0000-1000-8000-00805f9b34fb");
        assert!(s.record.contains("value=\"decafade-0000-1000-8000-00805f9b34fb\""));
        assert!(s.record.contains("<uint8 value=\"0x03\" />"));
        assert!(s.record.contains("<text value=\"Wireless iAP\" />"));
    }

    #[test]
    fn the_hands_free_record_has_both_classes_the_channel_and_the_profile() {
        let s = hands_free_service(7, "HF");
        assert!(s.record.contains("<uuid value=\"0x111e\" /><uuid value=\"0x1203\" />"));
        assert!(s.record.contains("<uint8 value=\"0x07\" />"));
        assert!(s.record.contains("<uuid value=\"0x111e\" /><uint16 value=\"0x0106\" />"));
        assert_eq!(s.uuid, "0000111e-0000-1000-8000-00805f9b34fb");
    }
}
