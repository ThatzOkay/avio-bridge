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
    let end = Instant::now() + Duration::from_secs(25);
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
        println!("CONTROL {id:#06x} params {:?}", params(payload).iter().map(|(k, v)| (*k, v.len())).collect::<Vec<_>>());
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
