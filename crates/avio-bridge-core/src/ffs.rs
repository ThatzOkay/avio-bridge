//! FunctionFS host link (6.18 kernel): one vendor interface with a bulk OUT (host to
//! dongle, `ep1`) and a bulk IN (dongle to host, `ep2`) endpoint.
//!
//! The ConfigFS gadget function `ffs.avio` is mounted (`mount -t functionfs avio <dir>`);
//! this module writes the descriptors to `ep0`, which is what lets the gadget bind to the
//! UDC, and then answers `ep0` events. The init script waits for [`READY_FILE`].

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    thread,
};

use crate::{HostLink, Res};

pub const FFS_DIR: &str = "/dev/avio-ffs";
pub const READY_FILE: &str = "/tmp/avio-link/ffs-ready";

const DESCS_MAGIC_V2: u32 = 3;
const STRINGS_MAGIC: u32 = 2;
const HAS_FS_DESC: u32 = 1;
const HAS_HS_DESC: u32 = 2;

const EVENT_SETUP: u8 = 4;
const EVENT_ENABLE: u8 = 2;
const EVENT_DISABLE: u8 = 3;

fn interface() -> [u8; 9] {
    // bLength, bDescriptorType (interface), number 0, alt 0, 2 endpoints,
    // class/subclass/protocol vendor specific, iInterface 1
    [9, 4, 0, 0, 2, 0xff, 0, 0, 1]
}

fn endpoint(addr: u8, max_packet: u16) -> [u8; 7] {
    let m = max_packet.to_le_bytes();
    [7, 5, addr, 0x02, m[0], m[1], 0]
}

fn descriptors() -> Vec<u8> {
    let fs = [interface().as_slice(), &endpoint(0x01, 64), &endpoint(0x82, 64)].concat();
    let hs = [interface().as_slice(), &endpoint(0x01, 512), &endpoint(0x82, 512)].concat();
    let length = 12 + 8 + fs.len() + hs.len();
    let mut d = Vec::with_capacity(length);
    d.extend(DESCS_MAGIC_V2.to_le_bytes());
    d.extend((length as u32).to_le_bytes());
    d.extend((HAS_FS_DESC | HAS_HS_DESC).to_le_bytes());
    d.extend(3u32.to_le_bytes()); // fs descriptor count
    d.extend(3u32.to_le_bytes()); // hs descriptor count
    d.extend(fs);
    d.extend(hs);
    d
}

fn strings() -> Vec<u8> {
    let s = b"Avio Link data\0";
    let length = 16 + 2 + s.len();
    let mut d = Vec::with_capacity(length);
    d.extend(STRINGS_MAGIC.to_le_bytes());
    d.extend((length as u32).to_le_bytes());
    d.extend(1u32.to_le_bytes()); // string count
    d.extend(1u32.to_le_bytes()); // language count
    d.extend(0x0409u16.to_le_bytes());
    d.extend(s);
    d
}

/// Writes the descriptors, opens the bulk endpoints and starts the `ep0` event thread.
pub fn open(dir: &Path) -> Res<HostLink> {
    let mut ep0 = OpenOptions::new().read(true).write(true).open(dir.join("ep0"))?;
    ep0.write_all(&descriptors())?;
    ep0.write_all(&strings())?;
    // ep1/ep2 appear once the descriptors are accepted
    let rx = File::open(dir.join("ep1"))?;
    let tx = OpenOptions::new().write(true).open(dir.join("ep2"))?;
    let _ = fs::create_dir_all("/tmp/avio-link");
    let _ = fs::write(READY_FILE, "1\n");
    eprintln!("ffs: descriptors written, endpoints open");
    thread::spawn(move || ep0_events(ep0));
    Ok(HostLink { rx, tx })
}

/// Reads `ep0` events. Control requests nobody handles are stalled, as `ffs-test` does.
fn ep0_events(mut ep0: File) {
    let mut ev = [0u8; 12];
    loop {
        match ep0.read(&mut ev) {
            Ok(12) => match ev[8] {
                EVENT_SETUP => {
                    let to_host = ev[0] & 0x80 != 0;
                    let _ = if to_host { ep0.read(&mut []).map(|_| ()) } else { ep0.write(&[]).map(|_| ()) };
                }
                EVENT_ENABLE => eprintln!("ffs: host enabled the function"),
                EVENT_DISABLE => eprintln!("ffs: host disabled the function"),
                _ => {}
            },
            Ok(_) => {}
            Err(e) => {
                eprintln!("ffs: ep0: {e}");
                return;
            }
        }
    }
}
