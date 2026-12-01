//! RFCOMM server sockets (the kernel's `AF_BLUETOOTH` / `BTPROTO_RFCOMM`).

use std::{
    io,
    sync::{Mutex, mpsc::Receiver},
    mem::{size_of, zeroed},
    os::fd::{FromRawFd, OwnedFd},
};

use crate::{
    backend::{self, Backend},
    bluez5,
};

const AF_BLUETOOTH: libc::c_int = 31;
const BTPROTO_RFCOMM: libc::c_int = 3;

/// `struct sockaddr_rc`; the address is stored least significant byte first.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockaddrRc {
    family: libc::sa_family_t,
    bdaddr: [u8; 6],
    channel: u8,
}

/// A Bluetooth device address, printed most significant byte first.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(pub [u8; 6]);

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = self.0;
        write!(f, "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", b[5], b[4], b[3], b[2], b[1], b[0])
    }
}

impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

pub struct Listener {
    inner: Inner,
    pub channel: u8,
}

enum Inner {
    /// BlueZ 4: a kernel socket bound to the channel.
    Kernel(OwnedFd),
    /// BlueZ 5: `bluetoothd` listens and hands the connections over.
    Bluez5(Mutex<Receiver<(OwnedFd, Address)>>),
}

fn last_error<T>() -> io::Result<T> {
    Err(io::Error::last_os_error())
}

impl Listener {
    /// Listens on one RFCOMM channel of any local adapter.
    pub fn bind(channel: u8) -> io::Result<Self> {
        match backend::current() {
            Backend::Bluez4 => Self::bind_kernel(channel),
            Backend::Bluez5 => Ok(Self { inner: Inner::Bluez5(Mutex::new(bluez5::subscribe(channel))), channel }),
        }
    }

    fn bind_kernel(channel: u8) -> io::Result<Self> {
        // SAFETY: plain socket(2); the descriptor is owned right below.
        let raw = unsafe { libc::socket(AF_BLUETOOTH, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, BTPROTO_RFCOMM) };
        if raw < 0 {
            return last_error();
        }
        // SAFETY: raw is a fresh descriptor nothing else owns.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let addr = SockaddrRc { family: AF_BLUETOOTH as libc::sa_family_t, bdaddr: [0; 6], channel };
        // SAFETY: addr is a valid sockaddr_rc of the length given.
        let bound = unsafe {
            libc::bind(raw, (&addr as *const SockaddrRc).cast(), size_of::<SockaddrRc>() as libc::socklen_t)
        };
        if bound < 0 {
            return last_error();
        }
        // SAFETY: raw is a bound socket.
        if unsafe { libc::listen(raw, 4) } < 0 {
            return last_error();
        }
        Ok(Self { inner: Inner::Kernel(fd), channel })
    }

    /// Waits for a phone to connect.
    pub fn accept(&self) -> io::Result<(OwnedFd, Address)> {
        use std::os::fd::AsRawFd;
        let fd = match &self.inner {
            Inner::Kernel(fd) => fd,
            Inner::Bluez5(rx) => {
                let rx = rx.lock().unwrap_or_else(|e| e.into_inner());
                return rx.recv().map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the Bluetooth listener was closed"));
            }
        };
        // SAFETY: an all-zero sockaddr_rc is valid, it is plain integers.
        let mut addr: SockaddrRc = unsafe { zeroed() };
        let mut len = size_of::<SockaddrRc>() as libc::socklen_t;
        // SAFETY: addr and len describe a buffer the kernel may fill.
        let raw = unsafe {
            libc::accept4(fd.as_raw_fd(), (&mut addr as *mut SockaddrRc).cast(), &mut len, libc::SOCK_CLOEXEC)
        };
        if raw < 0 {
            return last_error();
        }
        // SAFETY: accept4 returned a new descriptor nothing else owns.
        Ok((unsafe { OwnedFd::from_raw_fd(raw) }, Address(addr.bdaddr)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_the_address_most_significant_byte_first() {
        assert_eq!(Address([0xF1, 0x62, 0x15, 0xB0, 0xBA, 0x38]).to_string(), "38:BA:B0:15:62:F1");
    }

    #[test]
    fn matches_the_kernel_struct_size() {
        assert_eq!(size_of::<SockaddrRc>(), 10);
    }
}
