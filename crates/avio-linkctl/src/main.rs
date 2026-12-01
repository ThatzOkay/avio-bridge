//! Host-side client for an avio-link dongle (stands in for Avio while testing).
//!
//! `avio-linkctl [--addr 10.10.10.1:42069] [--key FILE] <command>`
//!
//! `pair`      give an unpaired dongle the key (a fresh one is generated if the file is missing)
//! System:     `kernel`, `firmware`, `uptime`, `reboot`
//! Android:    `phone` (state of the phone side), `reset` (fresh session),
//!             `data` (opens a session, sends an Android Auto version request through the
//!             tunnel and prints what the phone answers)
//! CarPlay:    `carplay` (starts a wireless session and prints the phone's connections and what
//!             it sends through the tunnel until interrupted; answers nothing)
//! Apple:      `mfi-cert` (the MFi chip's certificate, hex), `mfi-sign [CHALLENGE_HEX]` (a
//!             signature over the challenge, default 20 bytes `00 01 .. 13`, hex)
//!
//! The key defaults to `$XDG_CONFIG_HOME/avio-link/key` (or `~/.config/avio-link/key`). Every
//! command except `pair` authenticates first, as Avio does when the dongle is plugged in.

use std::{
    collections::HashMap,
    io::{ErrorKind, Read, Write},
    path::PathBuf,
    process::exit,
    sync::Arc,
    time::Duration,
};

use carplay_airplay::{
    audio::{Codec as AudioCodec, RtpOpener, format_of},
    auth_setup::MfiSigner,
    events::{Contact, EventChannel},
    info::Info,
    screen::{AnnexB, Codec, ScreenSink, ScreenStream},
    session::Receiver,
    setup::{self, Ports},
    store::{Identity, Pairings},
};
use avio_link_proto::{
    auth::Key,
    client::{Connection, Init},
    commands::android::{self, AndroidCommand, PhoneState},
    commands::carplay::{MAX_STREAM_DATA, StreamKind},
    commands::mfi::{self, MfiCommand},
    commands::system::{self, SystemCommand},
};

const DEFAULT_ADDR: &str = "10.10.10.1:42069";

fn usage() -> ! {
    eprintln!("usage: avio-linkctl [--addr {DEFAULT_ADDR}] [--key FILE] pair|kernel|firmware|uptime|reboot|phone|reset|data|carplay|mfi-cert|mfi-sign [CHALLENGE_HEX]");
    exit(2);
}

fn fail(what: &str, e: impl std::fmt::Display) -> ! {
    eprintln!("{what}: {e}");
    exit(1);
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn from_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || !text.is_ascii() {
        return None;
    }
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok()).collect()
}

fn default_key_file() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("avio-link/key")
}

fn main() {
    let mut addr = DEFAULT_ADDR.to_string();
    let mut key_file = default_key_file();
    let mut command = None;
    let mut challenge = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--addr" => addr = args.next().unwrap_or_else(|| usage()),
            "--key" => key_file = args.next().unwrap_or_else(|| usage()).into(),
            _ if command.is_none() => command = Some(a),
            _ if challenge.is_none() && command.as_deref() == Some("mfi-sign") => challenge = Some(a),
            _ => usage(),
        }
    }
    let command = command.unwrap_or_else(|| usage());

    let (cmd_type, cmd) = match command.as_str() {
        "pair" => (0, 0),
        "kernel" => (system::COMMAND_TYPE, SystemCommand::KernelVersion as u8),
        "firmware" => (system::COMMAND_TYPE, SystemCommand::FirmwareVersion as u8),
        "uptime" => (system::COMMAND_TYPE, SystemCommand::Uptime as u8),
        "reboot" => (system::COMMAND_TYPE, SystemCommand::Reboot as u8),
        "phone" => (android::COMMAND_TYPE, AndroidCommand::PhoneState as u8),
        "reset" => (android::COMMAND_TYPE, AndroidCommand::ResetSession as u8),
        "data" | "carplay" => (0, 0),
        "mfi-cert" => (mfi::COMMAND_TYPE, MfiCommand::Certificate as u8),
        "mfi-sign" => (mfi::COMMAND_TYPE, MfiCommand::Sign as u8),
        _ => usage(),
    };
    let payload = match (command.as_str(), challenge) {
        ("mfi-sign", Some(hex)) => from_hex(&hex).unwrap_or_else(|| fail("challenge", "not hex")),
        ("mfi-sign", None) => (0..20).collect(),
        _ => Vec::new(),
    };

    let key = match Key::load(&key_file) {
        Ok(key) => key,
        Err(e) if e.kind() == ErrorKind::NotFound && command == "pair" => {
            let key = Key::generate().unwrap_or_else(|e| fail("generate key", e));
            key.save(&key_file).unwrap_or_else(|e| fail(&format!("write {}", key_file.display()), e));
            eprintln!("new key in {}", key_file.display());
            key
        }
        Err(e) => fail(&format!("key {}", key_file.display()), e),
    };

    let mut dongle = Connection::connect(&addr).unwrap_or_else(|e| fail(&format!("connect {addr}"), e));
    let init = dongle.init(&key).unwrap_or_else(|e| fail("init", e));

    if command == "pair" {
        if init == Init::Authenticated {
            println!("already paired with this key");
            return;
        }
        dongle.pair(&key).unwrap_or_else(|e| fail("pair", e));
        println!("paired");
        return;
    }
    if init == Init::Unpaired {
        fail("dongle", "not paired yet, run `avio-linkctl pair` first");
    }

    if command == "data" {
        return data(dongle);
    }
    if command == "carplay" {
        return carplay(dongle);
    }

    // A command that is unknown or fails on the dongle gets no answer, so a timeout says so.
    dongle.set_timeout(Duration::from_secs(5)).ok();
    let reply = dongle.request(cmd_type, cmd, &payload).unwrap_or_else(|e| match e.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => fail("request", "no answer (command unknown or failed on the dongle)"),
        _ => fail("request", e),
    });

    match command.as_str() {
        "uptime" => match <[u8; 4]>::try_from(&reply.payload[..]) {
            Ok(b) => println!("{:.0} s", f32::from_le_bytes(b)),
            Err(_) => println!("unexpected payload {:02x?}", &reply.payload[..]),
        },
        "reboot" => println!("rebooting"),
        "phone" => println!("{:?}", reply.payload.first().copied().map_or(PhoneState::None, PhoneState::from_u8)),
        "reset" => println!("ok"),
        "mfi-cert" | "mfi-sign" => println!("{}", to_hex(&reply.payload)),
        _ => println!("{}", String::from_utf8_lossy(&reply.payload)),
    }
}

/// What Avio does: open a session, then talk Android Auto through the tunnel.
fn data(mut dongle: Connection) {
    let state = dongle.open_android().unwrap_or_else(|e| fail("open", e));
    println!("session: {state:?}");
    if state != PhoneState::Armed {
        fail("open", "no phone on the dongle");
    }
    let (mut rx, mut tx) = dongle.into_data().unwrap_or_else(|e| fail("data", e));

    // VERSION_REQUEST: channel 0, flags 0x03, length 6, message type 1, version 1.7.
    let request = [0x00, 0x03, 0x00, 0x06, 0x00, 0x01, 0x00, 0x01, 0x00, 0x07];
    tx.write_all(&request).unwrap_or_else(|e| fail("write", e));
    println!("sent    {request:02x?}");

    let reader = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        match rx.read(&mut buf) {
            Ok(n) if n > 0 => println!("phone   {:02x?}", &buf[..n]),
            Ok(_) => println!("dongle closed the connection"),
            Err(e) => println!("read: {e}"),
        }
    });
    std::thread::sleep(Duration::from_secs(5));
    if !reader.is_finished() {
        println!("no answer within 5 s");
    }
    exit(0);
}

/// The MFi chip on the dongle, as the AirPlay layer's signer.
struct Chip<'a>(&'a mut Connection);

impl Chip<'_> {
    fn ask(&mut self, cmd: MfiCommand, payload: &[u8]) -> Result<Vec<u8>, String> {
        let answer = self.0.request(mfi::COMMAND_TYPE, cmd as u8, payload).map_err(|e| e.to_string())?;
        Ok(answer.payload.to_vec())
    }
}

impl MfiSigner for Chip<'_> {
    fn certificate(&mut self) -> Result<Vec<u8>, String> {
        self.ask(MfiCommand::Certificate, &[])
    }

    fn sign(&mut self, digest: &[u8]) -> Result<Vec<u8>, String> {
        self.ask(MfiCommand::Sign, digest)
    }

    fn protocol_major(&mut self) -> Result<u8, String> {
        self.ask(MfiCommand::ProtocolMajor, &[])?.first().copied().ok_or_else(|| "empty answer".into())
    }
}

/// The dongle's TCP port for the phone's event channel; the others are UDP and not tunnelled yet.
const EVENT_PORT: u16 = 7001;
const SCREEN_PORT: u16 = 7010;
const AIRPLAY_PORTS: Ports = Ports { event: EVENT_PORT, timing: 7002, keep_alive: 7003, screen: SCREEN_PORT };

/// Shows the screen stream in a GStreamer window: Annex B H.264 piped into `gst-launch-1.0`.
struct GstWindow {
    child: std::process::Child,
    annexb: Option<AnnexB>,
    frames: u64,
}

impl GstWindow {
    fn start() -> std::io::Result<Self> {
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

/// Plays one audio stream in GStreamer: the unsealed RTP, framed as RFC 4571 for `rtpstreamdepay`.
struct AudioPlayer {
    child: std::process::Child,
    opener: RtpOpener,
    packets: u64,
}

impl AudioPlayer {
    fn start(stream: &carplay_airplay::session::AudioStream) -> Result<Self, String> {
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

    fn push(&mut self, packet: &[u8]) {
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

/// What this accessory declares to the phone: a stand-in for the head unit's own description.
fn accessory_info() -> Info {
    Info {
        source_version: "950.7.1".into(),
        device_id: "AC:83:F3:15:62:F1".into(),
        bluetooth_mac: "38:BA:B0:15:62:F1".into(),
        name: "Avio".into(),
        model: "Avio Link".into(),
        manufacturer: "Avio".into(),
        width_pixels: 800,
        height_pixels: 480,
        fps: 60,
        width_physical_mm: 200,
        audio: true,
    }
}

/// What Avio does for wireless CarPlay: open a session and be the AirPlay receiver for the
/// phone's connections, signing with the dongle's MFi chip.
fn carplay(mut dongle: Connection) {
    let state = dongle.open_carplay().unwrap_or_else(|e| fail("open", e));
    println!("session: {state:?}; connect the phone over Bluetooth");
    dongle.set_timeout(Duration::from_secs(3600)).ok();
    let identity = Arc::new(Identity::generate());
    let pairings = Arc::new(Pairings::new());
    let mut receivers: HashMap<u16, Receiver> = HashMap::new();
    let mut ports: HashMap<u16, u16> = HashMap::new();
    let mut timed: std::collections::HashSet<u16> = std::collections::HashSet::new();
    let mut screens: HashMap<u16, ScreenStream<GstWindow>> = HashMap::new();
    let mut audio: HashMap<u16, AudioPlayer> = HashMap::new();
    let mut events: HashMap<u16, (EventChannel, std::time::Instant)> = HashMap::new();
    // `AVIO_TAP=x,y` (fractions of the screen) taps once, a few seconds after the event channel is up.
    let mut tap: Option<(f64, f64)> = std::env::var("AVIO_TAP").ok().and_then(|t| {
        let (x, y) = t.split_once(',')?;
        Some((x.trim().parse().ok()?, y.trim().parse().ok()?))
    });
    loop {
        if let Some((fx, fy)) = tap
            && let Some((id, (channel, since))) = events.iter_mut().next().map(|(id, e)| (*id, e))
            && since.elapsed() > Duration::from_secs(8)
        {
            tap = None;
            let info = accessory_info();
            let at = |down| [Contact { x: (fx * f64::from(info.width_pixels)) as u16, y: (fy * f64::from(info.height_pixels)) as u16, down }];
            for (down, wait) in [(true, 120), (false, 0)] {
                println!("touch: {} at {fx},{fy}", if down { "down" } else { "up" });
                for chunk in channel.touch(&at(down)).chunks(MAX_STREAM_DATA) {
                    dongle.send_stream(id, StreamKind::Data, chunk).unwrap_or_else(|e| fail("send", e));
                }
                std::thread::sleep(Duration::from_millis(wait));
            }
        }
        let frame = dongle.recv_stream().unwrap_or_else(|e| fail("stream", e));
        let id = frame.id;
        match frame.kind {
            StreamKind::Open => {
                let port = <[u8; 2]>::try_from(&frame.bytes[..]).map_or(0, u16::from_le_bytes);
                println!("stream {id}: the phone connected to port {port}");
                ports.insert(id, port);
                if port == SCREEN_PORT {
                    let key = receivers.values().find_map(Receiver::screen_key);
                    match (key, GstWindow::start()) {
                        (Some(key), Ok(window)) => {
                            screens.insert(id, ScreenStream::new(key, window));
                        }
                        (None, _) => println!("stream {id}: the screen port without a screen SETUP"),
                        (_, Err(e)) => println!("stream {id}: gst-launch-1.0: {e}"),
                    }
                } else if (setup::AUDIO_DATA_BASE..setup::AUDIO_DATA_BASE + 3).contains(&port) {
                    match receivers.values().flat_map(|r| r.audio_streams()).find(|a| a.data_port == port).map(AudioPlayer::start) {
                        Some(Ok(player)) => {
                            audio.insert(id, player);
                        }
                        Some(Err(e)) => println!("stream {id}: {e}"),
                        None => println!("stream {id}: audio port {port} without an audio SETUP"),
                    }
                } else if port == EVENT_PORT {
                    match receivers.values().find_map(Receiver::shared_secret) {
                        Some(shared) => {
                            events.insert(id, (EventChannel::new(&shared), std::time::Instant::now()));
                        }
                        None => println!("stream {id}: the event port before pair-verify"),
                    }
                } else {
                    receivers.insert(id, Receiver::new(Arc::clone(&identity), Arc::clone(&pairings), AIRPLAY_PORTS).with_info(accessory_info()));
                }
            }
            StreamKind::Close => {
                println!("stream {id}: closed");
                receivers.remove(&id);
                screens.remove(&id);
                events.remove(&id);
                audio.remove(&id);
                ports.remove(&id);
            }
            StreamKind::Data if screens.contains_key(&id) => {
                if let Some(screen) = screens.get_mut(&id)
                    && let Err(e) = screen.push(&frame.bytes)
                {
                    println!("stream {id}: implausible screen message {e:?}");
                    screens.remove(&id);
                }
            }
            StreamKind::Data if audio.contains_key(&id) => {
                if let Some(player) = audio.get_mut(&id) {
                    player.push(&frame.bytes);
                }
            }
            StreamKind::Data if events.contains_key(&id) => {
                let Some((channel, _)) = events.get_mut(&id) else { continue };
                match channel.feed(&frame.bytes) {
                    Ok((out, requests)) => {
                        for chunk in out.chunks(MAX_STREAM_DATA) {
                            dongle.send_stream(id, StreamKind::Data, chunk).unwrap_or_else(|e| fail("send", e));
                        }
                        for request in requests {
                            println!("stream {id}: event {} {}", request.method, request.path);
                        }
                    }
                    Err(e) => {
                        println!("stream {id}: event channel {e:?}");
                        events.remove(&id);
                    }
                }
            }
            StreamKind::Data => {
                let Some(receiver) = receivers.get_mut(&id) else { continue };
                match receiver.feed(&frame.bytes, &mut Chip(&mut dongle)) {
                    Ok(out) => {
                        for chunk in out.send.chunks(MAX_STREAM_DATA) {
                            dongle.send_stream(id, StreamKind::Data, chunk).unwrap_or_else(|e| fail("send", e));
                        }
                        for request in out.requests {
                            let text = String::from_utf8_lossy(&request.body[..request.body.len().min(200)]).into_owned();
                            let plist = carplay_airplay::setup::decode(&request.body).map_or_else(|_| format!("{text:?}"), |d| format!("{d:?}"));
                            println!("stream {id}: {} {} {:?} body {} bytes {plist}", request.method, request.path, request.headers, request.body.len());
                        }
                        if let Some(peer) = receiver.peer().filter(|p| p.timing_port > 0 && timed.insert(id)) {
                            println!("stream {id}: phone timing port {}", peer.timing_port);
                            dongle.start_timing(peer.timing_port).unwrap_or_else(|e| fail("timing", e));
                        }
                        if receiver.encrypted() {
                            println!("stream {id}: encrypted channel up");
                        }
                    }
                    Err(e) => {
                        println!("stream {id}: {e}");
                        receivers.remove(&id);
                        dongle.send_stream(id, StreamKind::Close, &[]).unwrap_or_else(|e| fail("send", e));
                    }
                }
            }
        }
    }
}
