//! CarPlay side of the bridge. Not implemented yet.
//!
//! Planned (see the project wiki, design and todo):
//! - `mfi`: MFi authentication chip on `/dev/i2c-1` (address 0x11): certificate read and
//!   challenge/response signing (the protocol is proven with a Python probe, not ported yet),
//! - `iap2`: iAP2 link over USB (usbmux/NCM) and over Bluetooth RFCOMM for wireless,
//! - the iPhone USB role switch and the NCM link to Avio.

use avio_bridge_core::Res;

/// Apple's USB vendor id; the Android bridge ignores these devices.
pub const APPLE_VID: u16 = 0x05ac;

pub fn run() -> Res<()> {
    Err("CarPlay bridge is not implemented yet".into())
}
