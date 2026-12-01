//! Plays one audio stream.

use std::io::Write;

use carplay_airplay::audio::{Codec as AudioCodec, RtpOpener, format_of};

/// Plays one audio stream in GStreamer: the unsealed RTP, framed as RFC 4571 for `rtpstreamdepay`.
pub struct AudioPlayer {
    child: std::process::Child,
    opener: RtpOpener,
    packets: u64,
}

impl AudioPlayer {
    pub fn start(stream: &carplay_airplay::session::AudioStream) -> Result<Self, String> {
        let format = format_of(stream.format).ok_or_else(|| format!("audio format 0x{:x} is not known", stream.format))?;
        let (depay, decode, clock) = match format.codec {
            AudioCodec::Pcm => ("encoding-name=L16", "rtpL16depay", format.rate),
            AudioCodec::Opus => ("encoding-name=OPUS", "rtpopusdepay ! opusdec", 48000),
            AudioCodec::AacLc => return Err("AAC-LC audio is not played yet".into()),
        };
        let pipeline = format!(
            "fdsrc fd=0 ! application/x-rtp-stream,media=audio,clock-rate={clock},{depay},channels={},payload={} ! rtpstreamdepay ! {decode} ! audioconvert ! audioresample ! autoaudiosink sync=false",
            format.channels, stream.kind
        );
        println!("audio: {:?} {} Hz, {} ch ({}), gst: {pipeline}", format.codec, format.rate, format.channels, stream.audio_type);
        let args: Vec<&str> = std::iter::once("-q").chain(pipeline.split_whitespace()).collect();
        let child = std::process::Command::new("gst-launch-1.0")
            .args(args)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("gst-launch-1.0: {e}"))?;
        Ok(Self { child, opener: RtpOpener::new(stream.key), packets: 0 })
    }

    pub fn push(&mut self, packet: &[u8]) {
        let Some(rtp) = self.opener.open(packet) else {
            eprintln!("[audio] packet failed authentication");
            return;
        };
        self.packets += 1;
        if self.packets % 500 == 1 {
            println!("audio: packet {} ({} bytes)", self.packets, rtp.len());
        }
        if let Some(stdin) = self.child.stdin.as_mut() {
            let _ = stdin.write_all(&(rtp.len() as u16).to_be_bytes());
            let _ = stdin.write_all(&rtp);
        }
    }
}

impl Drop for AudioPlayer {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}
