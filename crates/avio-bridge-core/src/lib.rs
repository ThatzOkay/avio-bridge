//! Pieces shared by the per-protocol bridges (`avio-bridge-android`, `avio-bridge-carplay`).

use std::{
    fs::{self, File, OpenOptions},
    thread,
    time::Duration,
};

use avio_link_proto::PhoneState;
use nusb::{DeviceInfo, MaybeFuture};

pub type Res<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// The byte pipe to Avio. Today the legacy accessory gadget node (3.14 kernel); the
/// FunctionFS bulk pair on 6.18 will replace it behind the same type.
pub const GADGET_NODE: &str = "/dev/usb_accessory";

/// Where the bridge publishes the phone state for `avio-linkd` (`0` none, `1` armed, `2` live).
pub const PHONE_STATE_FILE: &str = "/tmp/avio-link/phone-state";

/// Opens the host link, waiting until the gadget exists. The node can only be opened once;
/// use `File::try_clone` for the other direction.
pub fn open_host_link() -> File {
    loop {
        match OpenOptions::new().read(true).write(true).open(GADGET_NODE) {
            Ok(f) => return f,
            Err(e) => {
                eprintln!("waiting for {GADGET_NODE}: {e}");
                thread::sleep(Duration::from_secs(1));
            }
        }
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
