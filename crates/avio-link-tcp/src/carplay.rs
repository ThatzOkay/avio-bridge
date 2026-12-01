//! The wireless CarPlay service the control connection drives.

use avio_link_proto::commands::carplay::CarplayState;
use tokio::sync::mpsc;

/// The wireless CarPlay service the control connection drives (`avio-bridge-carplay`); a trait
/// so this crate stays free of the Bluetooth and I2C code.
pub trait CarplayService: Send + Sync + 'static {
    /// Starts a session; frames for Avio (`Stream` payloads) go to `out`. `None` when it cannot start.
    fn open(&self, out: mpsc::Sender<Vec<u8>>) -> Option<CarplayState>;
    fn close(&self);
    fn state(&self) -> CarplayState;
    /// A `Stream` payload from Avio.
    fn from_avio(&self, payload: &[u8]);
    /// Avio gives the phone's UDP timing port; the dongle drives the clock sync against it.
    fn start_timing(&self, phone_port: u16);
}
