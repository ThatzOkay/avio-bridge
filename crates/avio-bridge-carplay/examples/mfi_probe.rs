//! Talks to the MFi chip directly, for trying it on the dongle: protocol version, the
//! certificate (length and head) and a signature over a 20-byte challenge.
//!
//! `mfi_probe [CHALLENGE_BYTES]` (default 20). `AVIO_MFI_I2C` names another bus device.

use avio_bridge_carplay::mfi::Coprocessor;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let n: usize = std::env::args().nth(1).map_or(Ok(20), |a| a.parse())?;
    let mut chip = Coprocessor::open()?;
    println!("protocol major {}", chip.protocol_major()?);
    let cert = chip.certificate()?;
    println!("certificate {} bytes, starts {:02x?}", cert.len(), &cert[..cert.len().min(8)]);
    let challenge: Vec<u8> = (0..n).map(|i| i as u8).collect();
    let started = std::time::Instant::now();
    let signature = chip.sign(&challenge)?;
    println!("signature {} bytes in {:?}", signature.len(), started.elapsed());
    Ok(())
}
