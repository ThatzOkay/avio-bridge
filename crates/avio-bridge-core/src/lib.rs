//! Pieces shared by the per-protocol bridges (`avio-bridge-android`, `avio-bridge-carplay`).

use std::{
    fs::File,
    io,
    os::{fd::OwnedFd, unix::net::UnixStream},
    sync::Mutex,
    thread,
    time::Duration,
};

use nusb::{DeviceInfo, MaybeFuture};

pub type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The byte pipe to Avio: `rx` carries bytes from Avio, `tx` goes to Avio. Use
/// `File::try_clone` for more handles.
pub struct HostLink {
    pub rx: File,
    pub tx: File,
}

static RELAY_END: Mutex<Option<HostLink>> = Mutex::new(None);

/// Creates the pipe between the relay and the control server and returns the server's end;
/// the relay's end is what [`open_host_link`] hands out. The server tunnels the bytes to Avio
/// as `Data` frames (see `avio-link-proto`), so the relay never sees a socket.
pub fn new_host_link() -> io::Result<UnixStream> {
    let (relay, server) = UnixStream::pair()?;
    let tx = File::from(OwnedFd::from(relay.try_clone()?));
    let rx = File::from(OwnedFd::from(relay));
    *RELAY_END.lock().expect("relay end lock") = Some(HostLink { rx, tx });
    Ok(server)
}

/// The relay's end of the host link, waiting until [`new_host_link`] has made it.
pub fn open_host_link() -> HostLink {
    loop {
        if let Some(link) = RELAY_END.lock().expect("relay end lock").take() {
            return link;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn find_device(pred: impl Fn(&DeviceInfo) -> bool) -> Res<Option<DeviceInfo>> {
    Ok(nusb::list_devices().wait()?.find(|d| pred(d)))
}
