//! Listener setup: binding to the USB link only, and noticing a dead peer.

use std::{
    io::{Error, ErrorKind, Result},
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::net::{TcpListener, TcpSocket};

/// Keepalive probes start after this much silence once a session runs ...
pub(crate) const KEEPALIVE_IDLE: Duration = Duration::from_secs(3);
/// ... repeat at this interval, and the connection is dropped after [`KEEPALIVE_PROBES`] misses.
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(2);
pub(crate) const KEEPALIVE_PROBES: u32 = 3;
/// Data sent but never acknowledged for this long also drops the connection.
pub(crate) const USER_TIMEOUT: Duration = Duration::from_secs(8);

/// Makes the kernel notice an Avio that vanished without closing (crash, cable pulled, Wi-Fi
/// gone). Only switched on once a session runs: before that a connected Avio may stay quiet.
/// A dead connection ends like a closed one, so the phone is reset and the relay goes idle.
pub(crate) fn enable_dead_peer_detection(socket: &socket2::Socket) -> Result<()> {
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(KEEPALIVE_IDLE)
            .with_interval(KEEPALIVE_INTERVAL)
            .with_retries(KEEPALIVE_PROBES),
    )?;
    socket.set_tcp_user_timeout(Some(USER_TIMEOUT))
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

/// The interface with a directly connected route covering `ip`, from `/proc/net/route`.
fn interface_routing(ip: Ipv4Addr) -> Option<String> {
    route_interface(&std::fs::read_to_string("/proc/net/route").ok()?, ip)
}

pub(crate) fn route_interface(table: &str, ip: Ipv4Addr) -> Option<String> {
    let ip = u32::from_le_bytes(ip.octets());
    let hex = |s: &str| u32::from_str_radix(s, 16).ok();
    table.lines().skip(1).find_map(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        let (destination, gateway, mask) = (hex(f.get(1)?)?, hex(f.get(2)?)?, hex(f.get(7)?)?);
        (gateway == 0 && mask != 0 && ip & mask == destination).then(|| f[0].to_owned())
    })
}
