//! iAP2 over the iPhone's USB HID interface (config 2, interface 2, interrupt IN 0x83, output
//! reports as SET_REPORT), the route an earlier Python probe (`tools/iap2_probe.py`) proved on
//! a PC: detect, link SYN, SYN-ACK, final ACK, then the phone asks for the certificate
//! (`ReqAuthCert`, 0xAA00). Report ids and sizes and the link layer are from that probe and
//! from LIVI's iap2-link (GPL-3.0-or-later, Lasse Heitgres). Only the link is brought up; no
//! authentication is attempted. Needs config 2 selected first (bConfigurationValue).

use std::{io::Read, sync::mpsc, thread, time::{Duration, Instant}};

use avio_bridge_carplay::APPLE_VID;
use nusb::{
    MaybeFuture,
    transfer::{ControlOut, ControlType, In, Interrupt, Recipient},
};

const IFACE: u8 = 2;
const EP_IN: u8 = 0x83;
const DETECT: [u8; 6] = [0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10];
const OUTPUT_SIZES: [usize; 9] = [5, 9, 13, 17, 25, 49, 95, 193, 255];
const INPUT_SIZES: [usize; 12] = [5, 9, 13, 17, 25, 49, 95, 193, 257, 385, 513, 767];
const SYN: u8 = 0x80;
const ACK: u8 = 0x40;

fn checksum(data: &[u8]) -> u8 {
    data.iter().fold(0u8, |s, b| s.wrapping_sub(*b))
}

fn packet(flags: u8, seq: u8, ack: u8, sid: u8, payload: &[u8]) -> Vec<u8> {
    let len = (9 + payload.len() + usize::from(!payload.is_empty())) as u16;
    let mut out = vec![0xFF, 0x5A, (len >> 8) as u8, len as u8, flags, seq, ack, sid];
    out.push(checksum(&out));
    if !payload.is_empty() {
        out.extend_from_slice(payload);
        out.push(checksum(payload));
    }
    out
}

/// The HID output reports for an iAP2 packet: (report id, report bytes including the id). A
/// packet over one report is split; the flag byte after the id is 0 for a whole packet and
/// 2 / 3 / 1 for the first, a middle and the last fragment.
fn reports(packet: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let max = OUTPUT_SIZES[OUTPUT_SIZES.len() - 1] - 1;
    let chunks: Vec<&[u8]> = packet.chunks(max).collect();
    let last = chunks.len() - 1;
    chunks
        .iter()
        .enumerate()
        .map(|(i, chunk)| {
            let flag = match (chunks.len(), i) {
                (1, _) => 0,
                (_, 0) => 2,
                (_, i) if i == last => 1,
                _ => 3,
            };
            let index = OUTPUT_SIZES.iter().position(|s| chunk.len() + 1 <= *s).expect("chunk fits");
            let id = 0x0d + index as u8;
            let mut out = vec![id, flag];
            out.extend_from_slice(chunk);
            out.resize(OUTPUT_SIZES[index] + 1, 0);
            (id, out)
        })
        .collect()
}

fn control(id: u16, params: &[(u16, &[u8])]) -> Vec<u8> {
    let body: Vec<u8> = params
        .iter()
        .flat_map(|(param, value)| {
            let mut v = ((value.len() + 4) as u16).to_be_bytes().to_vec();
            v.extend_from_slice(&param.to_be_bytes());
            v.extend_from_slice(value);
            v
        })
        .collect();
    let mut out = b"@@".to_vec();
    out.extend_from_slice(&((body.len() + 6) as u16).to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn put(out: &mut Vec<u8>, pid: u16, value: &[u8]) {
    out.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(&pid.to_be_bytes());
    out.extend_from_slice(value);
}

fn text(value: &str) -> Vec<u8> {
    let mut v = value.as_bytes().to_vec();
    v.push(0);
    v
}

fn ids(messages: &[u16]) -> Vec<u8> {
    messages.iter().flat_map(|m| m.to_be_bytes()).collect()
}

// Message ids the accessory sends / receives, as LIVI announces them for a wired session.
const SENT: &[u16] = &[
    0xA101, 0x5703, 0x5000, 0x5002, 0x5003, 0x5200, 0x5203, 0xFFFB, 0xAE00, 0xAE02, 0x4157, 0x4159, 0x4154, 0x4156,
    0x4301, 0xAE03,
];
const RECEIVED: &[u16] = &[
    0xEA00, 0xEA01, 0xA100, 0xA102, 0x4E0D, 0x4E0E, 0x5702, 0x5001, 0x5201, 0x5202, 0x5204, 0xFFFA, 0xFFFC, 0xAE01,
    0x4158, 0x4155, 0x4E0B, 0x4300,
];

/// IdentificationInformation (0x1D01) for a USB host accessory that supports CarPlay. Field
/// layout from LIVI's iap2-csm / livi-helper-stack (GPL-3.0-or-later, Lasse Heitgres); the
/// vehicle, status, location and route guidance components are left out.
fn identification(carplay_interface: u8) -> Vec<u8> {
    let mut p = Vec::new();
    put(&mut p, 0, &text("Avio Link"));
    put(&mut p, 1, &text("cpc200-cp2a"));
    put(&mut p, 2, &text("Avio"));
    put(&mut p, 3, &text("0000001"));
    put(&mut p, 4, &text("0.1.0"));
    put(&mut p, 5, &text("1.0"));
    let (sent, received): (&[u16], &[u16]) = match std::env::var("LISTS").as_deref() {
        Ok("min") => (&[0xAE00, 0xAE02], &[0xAE01]),
        Ok("none") => (&[], &[]),
        Ok("carplay") => (&[0x4301, 0xAE00, 0xAE02], &[0x4300, 0x4E0D, 0x4E0E, 0xAE01]),
        _ => (SENT, RECEIVED),
    };
    put(&mut p, 6, &ids(sent));
    put(&mut p, 7, &ids(received));
    put(&mut p, 8, &[2]);
    put(&mut p, 9, &20u16.to_be_bytes());
    let mut ea = Vec::new();
    put(&mut ea, 0, &[1]);
    if std::env::var("EA_CARPLAY").is_ok() {
        // CarPlay declared as an external accessory protocol on the USB device transport.
        put(&mut ea, 1, &text("com.apple.carplay"));
        put(&mut ea, 2, &[4]);
        put(&mut ea, 3, &0u16.to_be_bytes());
        put(&mut ea, 4, &[]);
    } else {
        put(&mut ea, 1, &text("nl.avio.link"));
        put(&mut ea, 2, &[4]);
    }
    put(&mut p, 10, &ea);
    put(&mut p, 12, &text("en"));
    put(&mut p, 13, &text("en"));
    // The phone is a USB device here (the dongle is the host), which iAP2 calls the phone's
    // "USB device mode": component 15. `carplay_interface` is only used for component 16.
    let mut component = Vec::new();
    put(&mut component, 0, &0u16.to_be_bytes());
    put(&mut component, 1, &text("USBDeviceTransport"));
    put(&mut component, 2, &[]);
    put(&mut component, 4, &text("USBDeviceTransport"));
    put(&mut component, 5, &[]);
    let mode = std::env::args().nth(1).unwrap_or_default();
    if mode == "both" {
        put(&mut p, 15, &component);
    }
    if mode == "host" || mode == "both" {
        let mut host = Vec::new();
        put(&mut host, 0, &0u16.to_be_bytes());
        put(&mut host, 1, &text("USBHostTransport"));
        put(&mut host, 2, &[]);
        put(&mut host, 3, &[carplay_interface]);
        put(&mut host, 4, &[]);
        put(&mut host, 5, &[]);
        put(&mut p, 16, &host);
    } else if mode.is_empty() || mode == "device" {
        put(&mut p, 15, &component);
    } else if mode == "plain" || mode == "rate" {
        // Spec layout: 0 id, 1 name, 2 supports iAP2, 3 audio sample rate (optional).
        let mut c = Vec::new();
        put(&mut c, 0, &0u16.to_be_bytes());
        put(&mut c, 1, &text("USBDeviceTransport"));
        put(&mut c, 2, &[]);
        if mode == "rate" {
            put(&mut c, 3, &[8]);
        }
        put(&mut p, 15, &c);
    }
    wrap(0x1D01, &p)
}

/// CarPlayStartSession (0x4301) with wired attributes; the address, port and key are
/// placeholders for a protocol probe.
fn start_session() -> Vec<u8> {
    let mut wired = Vec::new();
    put(&mut wired, 0, &text("192.168.50.2"));
    let mut p = Vec::new();
    put(&mut p, 0, &wired);
    put(&mut p, 2, &7000u32.to_be_bytes());
    put(&mut p, 3, &text("02:00:00:00:00:01"));
    put(&mut p, 4, &text("0000000000000000000000000000000000000000000000000000000000000000"));
    put(&mut p, 5, &text("280.33.8"));
    println!("sending CarPlayStartSession");
    wrap(0x4301, &p)
}

fn wrap(id: u16, params: &[u8]) -> Vec<u8> {
    let mut out = b"@@".to_vec();
    out.extend_from_slice(&((params.len() + 6) as u16).to_be_bytes());
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(params);
    out
}

fn params(payload: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = 6;
    while at + 4 <= payload.len() {
        let size = u16::from_be_bytes([payload[at], payload[at + 1]]) as usize;
        if size < 4 || at + size > payload.len() {
            break;
        }
        out.push((u16::from_be_bytes([payload[at + 2], payload[at + 3]]), payload[at + 4..at + size].to_vec()));
        at += size;
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let info = nusb::list_devices().wait()?.find(|d| d.vendor_id() == APPLE_VID).ok_or("no Apple device")?;
    let device = info.open().wait()?;
    let iface = device.detach_and_claim_interface(IFACE).wait()?;
    let mut rx = iface.endpoint::<Interrupt, In>(EP_IN)?.reader(1024).with_num_transfers(2);

    let (sender, receiver) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        // Input reports have fixed sizes per id, so the stream splits without packet bounds.
        let mut pending: Vec<u8> = Vec::new();
        let mut buf = [0u8; 1024];
        while let Ok(n) = rx.read(&mut buf) {
            if n == 0 {
                break;
            }
            pending.extend_from_slice(&buf[..n]);
            while let Some(&id) = pending.first() {
                let Some(size) = INPUT_SIZES.get((id as usize).wrapping_sub(1)).map(|s| s + 1) else {
                    println!("unknown input report id {id:#04x}, dropping {} bytes", pending.len());
                    pending.clear();
                    break;
                };
                if pending.len() < size {
                    break;
                }
                let r: Vec<u8> = pending.drain(..size).collect();
                if sender.send(r).is_err() {
                    return;
                }
            }
        }
    });

    let send = |what: &str, p: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
        for (id, data) in reports(p) {
            println!("TX {what}: report {id:#04x} flag {} {} bytes {:02x?}", data[1], data.len(), &data[..data.len().min(24)]);
            iface
                .control_out(
                    ControlOut {
                        control_type: ControlType::Class,
                        recipient: Recipient::Interface,
                        request: 0x09,
                        value: 0x0200 | u16::from(id),
                        index: u16::from(IFACE),
                        data: &data,
                    },
                    Duration::from_secs(2),
                )
                .wait()?;
        }
        Ok(())
    };
    let recv = |wait: Duration| receiver.recv_timeout(wait).ok();

    // 1. detect
    send("detect", &DETECT)?;
    match recv(Duration::from_secs(3)) {
        Some(r) if r[2..].starts_with(&DETECT) => println!("RX detect answered"),
        other => return Err(format!("no detect answer: {other:02x?}").into()),
    }

    // 2. SYN
    let mut syn_payload = vec![1, 5, 0x00, 0xFE, 0x03, 0xE8, 0x00, 0x64, 3, 3];
    syn_payload.extend_from_slice(&[0x0a, 0x00, 0x01, 0x0b, 0x01, 0x01]);
    send("SYN", &packet(SYN, 1, 0, 0, &syn_payload))?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut peer_seq = None;
    while let Some(wait) = deadline.checked_duration_since(Instant::now()) {
        let Some(r) = recv(wait) else { break };
        let p = &r[2..];
        if p.len() >= 9 && p[..2] == [0xFF, 0x5A] {
            println!("RX link flags={:#04x} seq={} ack={} sid={} payload={:02x?}", p[4], p[5], p[6], p[7], &p[9..p.len().min(32)]);
            if p[4] & (SYN | ACK) == SYN | ACK {
                peer_seq = Some(p[5]);
                break;
            }
        }
    }
    let mut remote_seq = peer_seq.ok_or("no SYN-ACK")?;
    println!("link synchronised, peer seq {remote_seq}");

    // 3. final ACK, then answer the authentication with the MFi chip
    let mut local_seq = 1u8;
    send("ACK", &packet(ACK, local_seq, remote_seq, 0, &[]))?;
    let mut chip = avio_bridge_carplay::mfi::Coprocessor::open()?;
    let mut buffer: Vec<u8> = Vec::new();
    let end = Instant::now() + Duration::from_secs(45);
    while let Some(wait) = end.checked_duration_since(Instant::now()) {
        let Some(r) = recv(wait) else { break };
        println!("RX report {:#04x} flag {}", r[0], r[1]);
        let flag = r[1];
        if flag == 0 || flag == 2 {
            buffer.clear();
        }
        buffer.extend_from_slice(&r[2..]);
        if buffer.len() < 9 || buffer[..2] != [0xFF, 0x5A] {
            continue;
        }
        let len = u16::from_be_bytes([buffer[2], buffer[3]]) as usize;
        if buffer.len() < len {
            continue;
        }
        let p: Vec<u8> = buffer[..len].to_vec();
        buffer.clear();
        let payload = if len > 9 { &p[9..len - 1] } else { &[][..] };
        println!("RX link flags={:#04x} seq={} ack={} sid={} {} payload bytes", p[4], p[5], p[6], p[7], payload.len());
        if p[4] != ACK || payload.is_empty() {
            continue;
        }
        if p[5] != remote_seq.wrapping_add(1) {
            send("ACK (repeat)", &packet(ACK, local_seq, remote_seq, 0, &[]))?;
            continue;
        }
        remote_seq = p[5];
        send("ACK", &packet(ACK, local_seq, remote_seq, 0, &[]))?;
        if p[7] != 10 || payload.len() < 6 {
            println!("session {} data {:02x?}", p[7], &payload[..payload.len().min(32)]);
            continue;
        }
        let id = u16::from_be_bytes([payload[4], payload[5]]);
        println!("CONTROL {id:#06x} params {:?} {:02x?}", params(payload).iter().map(|(k, v)| (*k, v.len())).collect::<Vec<_>>(), &payload[..payload.len().min(60)]);
        let answer = match id {
            0xAA00 => {
                let cert = chip.certificate()?;
                println!("certificate {} bytes from the chip", cert.len());
                Some(control(0xAA01, &[(0, &cert)]))
            }
            0xAA02 => {
                let challenge = params(payload).into_iter().find(|(k, _)| *k == 0).map(|(_, v)| v).ok_or("no challenge")?;
                let started = Instant::now();
                let signature = chip.sign(&challenge)?;
                println!("signed a {} byte challenge in {:?}", challenge.len(), started.elapsed());
                Some(control(0xAA03, &[(0, &signature)]))
            }
            0xAA05 => {
                println!("AUTHENTICATION SUCCEEDED");
                None
            }
            0xAA04 => {
                println!("AUTHENTICATION FAILED");
                None
            }
            0x1D00 => {
                println!("StartIdentification: sending IdentificationInformation");
                Some(identification(3))
            }
            0x1D02 => {
                println!("IDENTIFICATION ACCEPTED");
                if std::env::var("START").is_ok() {
                    Some(start_session())
                } else {
                    None
                }
            }
            0x1D03 => {
                println!("IDENTIFICATION REJECTED, fields {:?}", params(payload).iter().map(|(k, _)| *k).collect::<Vec<_>>());
                None
            }
            _ => None,
        };
        if let Some(message) = answer {
            local_seq = local_seq.wrapping_add(1);
            send("control", &packet(ACK, local_seq, remote_seq, 10, &message))?;
        }
    }
    println!("done");
    Ok(())
}
