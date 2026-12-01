//! Brings the dongle's BlueZ 4 stack up and keeps it up, without the closed `bluetoothDaemon`:
//! `dbus-daemon` and `hcid` run as children of the bridge, the device class and scan mode are
//! kept the way phones expect, and the key of a
//! phone that forgot the dongle is dropped so it can pair again. Pairing answers come from
//! [`crate::agent`] and the paired devices survive reboots through [`crate::store`].
//!
//! With BlueZ 5 the same job is done with `bluetoothd`; which one is used follows the rootfs
//! ([`crate::backend`]).
//!
//! The adapter itself (`hci0`: firmware patch, `hciconfig up`) is attached by the rootfs
//! scripts; this waits for it. A stack that is already running (an older rootfs that still
//! starts `bluetoothDaemon`) is left alone and only supervised.

use std::{
    collections::HashMap,
    fs,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

use crate::{
    backend::{self, Backend},
    bluez5,
    hci::{self, Event, Hci},
    rfcomm::Address,
    store,
};

/// Audio/Video, Hands-free: the class a phone expects of a car kit (the stock firmware's).
/// `hcid.conf` says 0x000100 (a computer) and hcid writes that when it starts.
pub const CAR_KIT_CLASS: u32 = 0x200408;

/// Authentication Complete statuses that mean the phone does not have the key we hold:
/// "authentication failure" and "PIN or key missing".
const STALE_KEY_STATUSES: [u8; 2] = [0x05, 0x06];

const TICK: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct Config {
    /// Adapter number (`hci0`).
    pub adapter: u16,
    pub class: u32,
    pub dbus_socket: PathBuf,
    pub sdp_socket: PathBuf,
    pub dbus_daemon: PathBuf,
    pub hcid: PathBuf,
    pub bluetoothd: PathBuf,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            adapter: 0,
            class: CAR_KIT_CLASS,
            dbus_socket: "/var/run/dbus/system_bus_socket".into(),
            sdp_socket: "/var/run/sdp".into(),
            // Buildroot installs dbus-daemon in /usr/bin, the stock rootfs in /usr/sbin.
            dbus_daemon: ["/usr/bin/dbus-daemon", "/usr/sbin/dbus-daemon"]
                .into_iter()
                .find(|p| Path::new(p).exists())
                .unwrap_or("/usr/sbin/dbus-daemon")
                .into(),
            hcid: "/usr/sbin/hcid".into(),
            bluetoothd: "/usr/libexec/bluetooth/bluetoothd".into(),
        }
    }
}

/// Starts the supervising thread.
pub fn spawn(config: Config) {
    let spawned = thread::Builder::new().name("bt-stack".into()).spawn(move || Supervisor::new(config).run());
    if let Err(e) = spawned {
        eprintln!("bt: cannot start the stack thread: {e}");
    }
}

struct Supervisor {
    config: Config,
    dbus: Option<Child>,
    hcid: Option<Child>,
    adapter_address: Option<String>,
    monitoring: bool,
}

impl Supervisor {
    fn new(config: Config) -> Self {
        Self { config, dbus: None, hcid: None, adapter_address: None, monitoring: false }
    }

    fn run(mut self) {
        let mut announced_up = false;
        loop {
            let up = Hci::control().and_then(|c| c.adapter_state(self.config.adapter)).is_ok_and(|s| s.up);
            if up != announced_up {
                announced_up = up;
                eprintln!("bt: hci{} is {}", self.config.adapter, if up { "up" } else { "not up yet" });
            }
            if up {
                self.tick();
            }
            thread::sleep(TICK);
        }
    }

    fn tick(&mut self) {
        let Some(address) = self.address() else { return };
        if !alive(&self.config.dbus_socket) && !running(&mut self.dbus) {
            // dbus-daemon refuses to start over the socket a dead one left behind.
            let _ = fs::remove_file(&self.config.dbus_socket);
            self.dbus = start("dbus-daemon", Command::new(&self.config.dbus_daemon).args(["--system", "--nofork"]));
        }
        let ready = match backend::current() {
            Backend::Bluez4 => {
                if alive(&self.config.dbus_socket) && !alive(&self.config.sdp_socket) && !running(&mut self.hcid) {
                    // The flags of the stock daemon: no fork, experimental features, ACL MTU 8196.
                    self.hcid = start("hcid", Command::new(&self.config.hcid).args(["-x", "-n", "-m", "8196"]));
                }
                alive(&self.config.sdp_socket)
            }
            Backend::Bluez5 => {
                let present = alive(&self.config.dbus_socket) && bluez5::bluetoothd_present();
                if alive(&self.config.dbus_socket) && !present && !running(&mut self.hcid) {
                    self.hcid = start("bluetoothd", Command::new(&self.config.bluetoothd).arg("-n"));
                }
                present
            }
        };
        if !ready {
            return;
        }

        // bluetoothd keeps its own class (main.conf) and scan mode (bluez5::run).
        if backend::current() == Backend::Bluez4 {
            self.keep_visible();
        }
        if !self.monitoring {
            self.monitoring = true;
            let adapter = self.config.adapter;
            let spawned = thread::Builder::new().name("bt-monitor".into()).spawn(move || monitor(adapter, address));
            if let Err(e) = spawned {
                self.monitoring = false;
                eprintln!("bt: cannot start the connection monitor: {e}");
            }
        }
    }

    /// The adapter's address, the name of its key directory.
    fn address(&mut self) -> Option<String> {
        if self.adapter_address.is_none() {
            let path = format!("/sys/class/bluetooth/hci{}/address", self.config.adapter);
            self.adapter_address = fs::read_to_string(path).ok().map(|a| a.trim().to_ascii_uppercase()).filter(|a| a.len() == 17);
        }
        self.adapter_address.clone()
    }

    /// Class of device and scan mode: hcid writes its own at startup and when services change.
    fn keep_visible(&self) {
        let adapter = self.config.adapter;
        match Hci::read_class(adapter) {
            Ok(class) if class == self.config.class => {}
            Ok(class) => match Hci::write_class(adapter, self.config.class) {
                Ok(()) => eprintln!("bt: device class {class:#08x} -> {:#08x}", self.config.class),
                Err(e) => eprintln!("bt: cannot set the device class: {e}"),
            },
            Err(e) => eprintln!("bt: cannot read the device class: {e}"),
        }
        let Ok(control) = Hci::control() else { return };
        if control.adapter_state(adapter).is_ok_and(|s| !(s.inquiry_scan && s.page_scan)) {
            match control.scan_both(adapter) {
                Ok(()) => eprintln!("bt: discoverable and connectable"),
                Err(e) => eprintln!("bt: cannot set the scan mode: {e}"),
            }
        }
    }
}

/// True when something accepts connections on the unix socket at `path`.
fn alive(path: &PathBuf) -> bool {
    UnixStream::connect(path).is_ok()
}

/// True while the child is still running (it may just be starting up); a finished one is reaped.
fn running(child: &mut Option<Child>) -> bool {
    match child {
        Some(c) => match c.try_wait() {
            Ok(None) => true,
            Ok(Some(status)) => {
                eprintln!("bt: a child of the stack exited ({status})");
                *child = None;
                false
            }
            Err(_) => false,
        },
        None => false,
    }
}

fn start(name: &str, command: &mut Command) -> Option<Child> {
    match command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
        Ok(child) => {
            eprintln!("bt: started {name}");
            Some(child)
        }
        Err(e) => {
            eprintln!("bt: cannot start {name}: {e}");
            None
        }
    }
}

/// Tracks which connection belongs to which phone and says whose key to drop when a phone
/// fails authentication against a key we hold.
#[derive(Default)]
struct StaleKeys {
    connections: HashMap<u16, Address>,
}

impl StaleKeys {
    fn on_event(&mut self, event: Event) -> Option<Address> {
        match event {
            Event::Connected { handle, address } => {
                self.connections.insert(handle, Address(address));
                None
            }
            Event::Disconnected { handle } => {
                self.connections.remove(&handle);
                None
            }
            Event::Authenticated { handle, status } => {
                if STALE_KEY_STATUSES.contains(&status) { self.connections.get(&handle).copied() } else { None }
            }
        }
    }
}

/// Watches connection events and forgets the key of a phone that no longer has ours; its next
/// pairing then starts from scratch instead of failing against the old key.
fn monitor(adapter: u16, address: String) {
    let mut tracker = StaleKeys::default();
    loop {
        let socket = match Hci::monitor(adapter) {
            Ok(socket) => socket,
            Err(e) => {
                eprintln!("bt: cannot watch adapter events: {e}");
                thread::sleep(Duration::from_secs(5));
                continue;
            }
        };
        loop {
            let packet = match socket.read_event(Duration::from_secs(5)) {
                Ok(Some(packet)) => packet,
                Ok(None) => continue,
                Err(e) => {
                    eprintln!("bt: adapter event socket failed: {e}");
                    break;
                }
            };
            let Some(phone) = hci::parse_event(&packet).and_then(|event| tracker.on_event(event)) else { continue };
            match store::forget_device(&address, &phone.to_string()) {
                Ok(true) => eprintln!("bt: {phone} lost our pairing key, forgot its key so it can pair again"),
                Ok(false) => {}
                Err(e) => eprintln!("bt: cannot forget the key of {phone}: {e}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIRE: [u8; 6] = [0x89, 0x1e, 0x2b, 0xeb, 0x81, 0x70];

    #[test]
    fn names_the_phone_whose_authentication_found_the_key_missing() {
        let mut t = StaleKeys::default();
        assert_eq!(t.on_event(Event::Connected { handle: 7, address: WIRE }), None);
        assert_eq!(t.on_event(Event::Authenticated { handle: 7, status: 0 }), None);
        let stale = t.on_event(Event::Authenticated { handle: 7, status: 0x06 });
        assert_eq!(stale.map(|a| a.to_string()), Some("70:81:EB:2B:1E:89".to_string()));
        assert!(t.on_event(Event::Authenticated { handle: 7, status: 0x05 }).is_some());
        // another failure (timeout, rejected by the user) is not a stale key
        assert_eq!(t.on_event(Event::Authenticated { handle: 7, status: 0x04 }), None);
    }

    #[test]
    fn ignores_connections_it_never_saw_or_that_ended() {
        let mut t = StaleKeys::default();
        assert_eq!(t.on_event(Event::Authenticated { handle: 9, status: 0x06 }), None);
        t.on_event(Event::Connected { handle: 9, address: WIRE });
        t.on_event(Event::Disconnected { handle: 9 });
        assert_eq!(t.on_event(Event::Authenticated { handle: 9, status: 0x06 }), None);
    }
}
