//! Shows the screen stream in a window.

use std::io::Write;

use carplay_airplay::screen::{AnnexB, Codec, ScreenSink};

/// Shows the screen stream in a GStreamer window: Annex B H.264 piped into `gst-launch-1.0`.
pub struct GstWindow {
    child: std::process::Child,
    annexb: Option<AnnexB>,
    frames: u64,
}

impl GstWindow {
    pub fn start() -> std::io::Result<Self> {
        let child = std::process::Command::new("gst-launch-1.0")
            .args(["-q", "fdsrc", "fd=0", "!", "h264parse", "!", "avdec_h264", "!", "videoconvert", "!", "autovideosink", "sync=false"])
            .stdin(std::process::Stdio::piped())
            .spawn()?;
        Ok(Self { child, annexb: None, frames: 0 })
    }

    fn write(&mut self, bytes: &[u8]) {
        if let Some(stdin) = self.child.stdin.as_mut() {
            let _ = stdin.write_all(bytes);
        }
    }
}

impl ScreenSink for GstWindow {
    fn on_config(&mut self, codec: Codec, record: &[u8]) {
        println!("screen: {codec:?} configuration, {} bytes", record.len());
        if let Some((annexb, params)) = AnnexB::from_avcc(record).filter(|_| codec == Codec::H264) {
            self.annexb = Some(annexb);
            self.write(&params);
        }
    }

    fn on_frame(&mut self, access_unit: &[u8]) {
        self.frames += 1;
        if self.frames % 120 == 1 {
            println!("screen: frame {} ({} bytes)", self.frames, access_unit.len());
        }
        if let Some(frame) = self.annexb.as_ref().and_then(|a| a.frame(access_unit)) {
            self.write(&frame);
        }
    }
}

impl Drop for GstWindow {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}
