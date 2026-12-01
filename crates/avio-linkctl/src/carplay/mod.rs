//! `carplay`: what Avio does for wireless CarPlay, with this tool standing in for Avio.

mod audio;
mod chip;
mod window;

use std::{collections::HashMap, sync::Arc, time::Duration};

use avio_link_proto::{
    client::Connection,
    commands::carplay::{MAX_STREAM_DATA, StreamKind},
};
use carplay_airplay::{
    events::{Contact, EventChannel},
    info::Info,
    screen::ScreenStream,
    session::Receiver,
    setup::{self, Ports},
    store::{Identity, Pairings},
};

use crate::util::fail;
use {audio::AudioPlayer, chip::Chip, window::GstWindow};

/// The dongle's TCP port for the phone's event channel; the others are UDP and not tunnelled yet.
const EVENT_PORT: u16 = 7001;
const SCREEN_PORT: u16 = 7010;
const AIRPLAY_PORTS: Ports = Ports { event: EVENT_PORT, timing: 7002, keep_alive: 7003, screen: SCREEN_PORT };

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
pub fn carplay(mut dongle: Connection) {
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
