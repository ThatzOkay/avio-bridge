//! Wired Android Auto relay for the avio-link dongle.
//!
//! Phone on the USB-A host port: AOA handshake, then raw bulk relay to the
//! accessory gadget on USB-C (the host link), where Avio reads it.
//! No framing yet: bytes are copied as-is in both directions.
//!
//! The phone is armed (clean accessory-mode session, waiting for the head unit) and
//! stays untouched until the host sends bytes. When the host side ends (gadget
//! offline, or a new Android Auto VERSION_REQUEST arrives on a live session) the phone
//! is reset and re-armed, so every host session meets a fresh phone session.

use std::{
    fs::File,
    io::{Read, Write},
    sync::mpsc::{self, RecvTimeoutError, Sender},
    thread,
    time::Duration,
};

use avio_bridge_core::{RESET_REQUEST_FILE, Res, find_device, open_host_link, publish_phone_state};
use avio_link_proto::PhoneState;
use nusb::{
    descriptors::TransferType,
    transfer::{Bulk, ControlIn, ControlOut, ControlType, In, Out, Recipient},
    io::EndpointWrite,
    Device, DeviceInfo, Interface, MaybeFuture,
};

const AOA_VID: u16 = 0x18d1;
const AOA_PIDS: std::ops::RangeInclusive<u16> = 0x2d00..=0x2d05;
const BUF: usize = 16384;
const CTRL_TIMEOUT: Duration = Duration::from_secs(1);

const AOA_STRINGS: [&str; 6] = [
    "Android",
    "Android Auto",
    "Android Auto",
    "1.0",
    "https://developer.android.com/auto/",
    "0123456789",
];

const IGNORED_VENDORS: [u16; 2] = [0x05ac, 0x1d6b];

fn is_phone_candidate(d: &DeviceInfo) -> bool {
    d.class() != 0x09 && !IGNORED_VENDORS.contains(&d.vendor_id())
}

fn is_accessory(d: &DeviceInfo) -> bool {
    d.vendor_id() == AOA_VID && AOA_PIDS.contains(&d.product_id())
}

fn aoa_switch(info: &DeviceInfo) -> Res<()> {
    let dev = info.open().wait()?;
    let proto = dev
        .control_in(
            ControlIn {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: 51,
                value: 0,
                index: 0,
                length: 2,
            },
            CTRL_TIMEOUT,
        )
        .wait()?;
    let version = u16::from_le_bytes([proto[0], *proto.get(1).unwrap_or(&0)]);
    eprintln!("phone {:04x}:{:04x} supports AOA protocol {version}", info.vendor_id(), info.product_id());
    if version < 1 {
        return Err("AOA not supported".into());
    }
    for (i, s) in AOA_STRINGS.iter().enumerate() {
        let mut data = s.as_bytes().to_vec();
        data.push(0);
        dev.control_out(
            ControlOut {
                control_type: ControlType::Vendor,
                recipient: Recipient::Device,
                request: 52,
                value: 0,
                index: i as u16,
                data: &data,
            },
            CTRL_TIMEOUT,
        )
        .wait()?;
    }
    dev.control_out(
        ControlOut {
            control_type: ControlType::Vendor,
            recipient: Recipient::Device,
            request: 53,
            value: 0,
            index: 0,
            data: &[],
        },
        CTRL_TIMEOUT,
    )
    .wait()?;
    Ok(())
}

/// Interface number plus bulk IN/OUT endpoint addresses of the accessory function.
fn bulk_pair(dev: &Device) -> Res<(u8, u8, u8)> {
    let cfg = dev.active_configuration()?;
    for group in cfg.interfaces() {
        for alt in group.alt_settings() {
            let mut ep_in = None;
            let mut ep_out = None;
            for ep in alt.endpoints() {
                if ep.transfer_type() == TransferType::Bulk {
                    if ep.address() & 0x80 != 0 {
                        ep_in.get_or_insert(ep.address());
                    } else {
                        ep_out.get_or_insert(ep.address());
                    }
                }
            }
            if let (Some(i), Some(o)) = (ep_in, ep_out) {
                return Ok((alt.interface_number(), i, o));
            }
        }
    }
    Err("no bulk in/out pair".into())
}

/// Reset a phone that is still in accessory mode so it drops its old Android Auto
/// session (TLS state included) and goes back to normal mode, then wait for that.
fn reset_stale_accessory() -> Res<()> {
    let Some(stale) = find_device(is_accessory)? else {
        return Ok(());
    };
    eprintln!("phone still in accessory mode ({:04x}:{:04x}), resetting it", stale.vendor_id(), stale.product_id());
    if let Ok(dev) = stale.open().wait() {
        let _ = dev.reset().wait();
    }
    for _ in 0..100 {
        thread::sleep(Duration::from_millis(100));
        if find_device(is_accessory)?.is_none() {
            thread::sleep(Duration::from_millis(500));
            return Ok(());
        }
    }
    Err("phone stayed in accessory mode after reset".into())
}

enum Msg {
    Host(Vec<u8>),
    HostGone,
    PhoneGone(u64),
}

struct Phone {
    id: u64,
    dev: Device,
    _iface: Interface,
    tx: EndpointWrite<Bulk>,
}

/// Puts the phone into a fresh accessory-mode session and starts forwarding its bytes
/// to the gadget node.
fn arm(id: u64, mut node_tx: File, msgs: Sender<Msg>) -> Res<Phone> {
    reset_stale_accessory()?;
    let phone = find_device(is_phone_candidate)?.ok_or("no phone on the host port")?;
    aoa_switch(&phone)?;
    let mut found = None;
    for _ in 0..50 {
        thread::sleep(Duration::from_millis(100));
        if let Some(d) = find_device(is_accessory)? {
            found = Some(d);
            break;
        }
    }
    let accessory = found.ok_or("phone did not re-enumerate in accessory mode")?;
    let dev = accessory.open().wait()?;
    let (ifnum, ep_in, ep_out) = bulk_pair(&dev)?;
    eprintln!("armed: accessory interface {ifnum} in {ep_in:#04x} out {ep_out:#04x}");
    let iface = dev.detach_and_claim_interface(ifnum).wait()?;
    let mut rx = iface.endpoint::<Bulk, In>(ep_in)?.reader(BUF).with_num_transfers(4);
    let tx = iface.endpoint::<Bulk, Out>(ep_out)?.writer(BUF).with_num_transfers(4);
    thread::spawn(move || {
        let mut buf = vec![0u8; BUF];
        loop {
            match rx.read(&mut buf) {
                Ok(n) if n > 0 => {
                    // Gadget offline: drop the data, the host reader reports HostGone.
                    let _ = node_tx.write_all(&buf[..n]);
                }
                _ => {
                    let _ = msgs.send(Msg::PhoneGone(id));
                    return;
                }
            }
        }
    });
    Ok(Phone { id, dev, _iface: iface, tx })
}

fn teardown(phone: Phone) {
    // A USB reset makes the phone drop accessory mode and its Android Auto session.
    let _ = phone.dev.reset().wait();
}

fn forward(phone: &mut Phone, bytes: &[u8]) -> Res<()> {
    phone.tx.write_all(bytes)?;
    phone.tx.flush()?;
    Ok(())
}

/// First message of every Android Auto session: channel 0, VERSION_REQUEST (type 1).
fn looks_like_version_request(b: &[u8]) -> bool {
    b.len() >= 10 && b[0] == 0x00 && b[2..4] == [0x00, 0x06] && b[4..6] == [0x00, 0x01]
}

/// Runs the Android Auto relay forever: arms the phone on the host port, copies bytes
/// between it and the host link, and resets the phone when the host session ends.
pub fn run() -> ! {
    let link = open_host_link();
    let (msgs_tx, msgs_rx) = mpsc::channel::<Msg>();

    // Host reader: lives for the whole run, the node can only be opened once.
    let mut node_rx = link.rx;
    let host_tx = msgs_tx.clone();
    thread::spawn(move || {
        let mut buf = vec![0u8; BUF];
        loop {
            match node_rx.read(&mut buf) {
                Ok(n) if n > 0 => {
                    let _ = host_tx.send(Msg::Host(buf[..n].to_vec()));
                }
                _ => {
                    let _ = host_tx.send(Msg::HostGone);
                    thread::sleep(Duration::from_millis(300));
                }
            }
        }
    });

    let mut next_id = 1u64;
    let mut phone: Option<Phone> = None;
    let mut live = false;
    let mut pending: Vec<u8> = Vec::new();
    let mut published = None;
    loop {
        let state = match (&phone, live) {
            (None, _) => PhoneState::None,
            (Some(_), false) => PhoneState::Armed,
            (Some(_), true) => PhoneState::Live,
        };
        if published != Some(state) {
            publish_phone_state(state);
            published = Some(state);
        }
        if std::fs::remove_file(RESET_REQUEST_FILE).is_ok() {
            eprintln!("host asked for a fresh session: resetting the phone");
            if let Some(p) = phone.take() {
                teardown(p);
            }
            pending.clear();
            live = false;
        }
        if phone.is_none() {
            match arm(next_id, link.tx.try_clone().expect("clone host link"), msgs_tx.clone()) {
                Ok(p) => {
                    next_id += 1;
                    live = false;
                    // Arming takes seconds: whatever the host sent or the gadget reported
                    // meanwhile belongs to an older, already dead attempt.
                    pending.clear();
                    while msgs_rx.try_recv().is_ok() {}
                    phone = Some(p);
                }
                Err(e) => {
                    eprintln!("arm: {e}");
                    thread::sleep(Duration::from_secs(1));
                }
            }
        }
        if let Some(p) = phone.as_mut() {
            if !pending.is_empty() {
                live = true;
                if let Err(e) = forward(p, &std::mem::take(&mut pending)) {
                    eprintln!("phone write: {e}");
                    teardown(phone.take().unwrap());
                    continue;
                }
            }
        }
        match msgs_rx.recv_timeout(Duration::from_millis(500)) {
            Ok(Msg::Host(b)) => {
                if live && looks_like_version_request(&b) {
                    eprintln!("new host session while live: resetting the phone");
                    if let Some(p) = phone.take() {
                        teardown(p);
                    }
                    pending = b;
                } else {
                    pending.extend_from_slice(&b);
                }
            }
            Ok(Msg::HostGone) => {
                if live {
                    eprintln!("host session ended: resetting the phone");
                    if let Some(p) = phone.take() {
                        teardown(p);
                    }
                }
            }
            Ok(Msg::PhoneGone(id)) => {
                if phone.as_ref().map(|p| p.id) == Some(id) {
                    eprintln!("phone went away");
                    phone = None;
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::process::exit(0),
        }
    }
}
