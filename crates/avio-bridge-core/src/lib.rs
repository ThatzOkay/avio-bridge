//! Pieces shared by the per-protocol bridges (`avio-bridge-android`, `avio-bridge-carplay`).

use std::{
    fs::{self, File, OpenOptions},
    path::Path,
    thread,
    time::Duration,
};

use avio_link_proto::PhoneState;
use nusb::{DeviceInfo, MaybeFuture};

pub mod ffs;

pub type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Legacy host link on the 3.14 kernel: the accessory gadget node (one open only).
pub const GADGET_NODE: &str = "/dev/usb_accessory";

/// Where the bridge publishes the phone state for `avio-linkd` (`0` none, `1` armed, `2` live).
pub const PHONE_STATE_FILE: &str = "/tmp/avio-link/phone-state";

/// Written by the `session-start` hook of `avio-linkd`: the host starts a fresh session, so
/// the phone side is reset and re-armed. The relay removes the file when it acts on it.
pub const RESET_REQUEST_FILE: &str = "/tmp/avio-link/reset-request";

/// The byte pipe to Avio: `rx` carries bytes from Avio, `tx` goes to Avio. Use
/// `File::try_clone` for more handles.
pub struct HostLink {
    pub rx: File,
    pub tx: File,
}

/// Opens the host link: FunctionFS (`/dev/avio-ffs`, 6.18 kernel) when it is mounted, else the
/// legacy accessory node, waiting until one exists.
pub fn open_host_link() -> HostLink {
    loop {
        if Path::new(ffs::FFS_DIR).join("ep0").exists() {
            match ffs::open(Path::new(ffs::FFS_DIR)) {
                Ok(l) => return l,
                Err(e) => eprintln!("ffs: {e}"),
            }
        } else {
            match OpenOptions::new().read(true).write(true).open(GADGET_NODE) {
                Ok(f) => match f.try_clone() {
                    Ok(tx) => return HostLink { rx: f, tx },
                    Err(e) => eprintln!("clone {GADGET_NODE}: {e}"),
                },
                Err(e) => eprintln!("waiting for a host link ({GADGET_NODE} or {}): {e}", ffs::FFS_DIR),
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
}

pub fn find_device(pred: impl Fn(&DeviceInfo) -> bool) -> Res<Option<DeviceInfo>> {
    Ok(nusb::list_devices().wait()?.find(|d| pred(d)))
}

/// Publishes the phone state for `avio-linkd`. Best effort: a missing directory is created,
/// other errors are ignored.
pub fn publish_phone_state(state: PhoneState) {
    let _ = fs::create_dir_all("/tmp/avio-link");
    let _ = fs::write(PHONE_STATE_FILE, format!("{}\n", state as u8));
}
