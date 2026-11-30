// Register map, timings and the probe/retry approach come from LIVI's `iap2-mfi` crate
// (https://github.com/f-io/LIVI, GPL-3.0-or-later, Copyright 2025-2026 Lasse Heitgres).
// Based on LIVI by Lasse Heitgres.

//! The Apple MFi authentication coprocessor on the dongle's I2C bus (`/dev/i2c-1`, address
//! 0x11, protocol 2.0). It reads the accessory certificate and signs the challenge an iPhone
//! sends during iAP2 authentication.
//!
//! The chip sleeps between uses and NACKs the first access (which wakes it), so every register
//! access is retried for a short while.

use std::{
    fs,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    thread::sleep,
    time::{Duration, Instant},
};

use avio_link_proto::commands::mfi::CHALLENGE_MAX;

const CHALLENGE_MIN: usize = 1;

const REG_PROTOCOL_MAJOR: u8 = 0x02;
const REG_ERROR_CODE: u8 = 0x05;
const REG_AUTH_CONTROL_STATUS: u8 = 0x10;
const REG_SIGNATURE_LENGTH: u8 = 0x11;
const REG_SIGNATURE_DATA: u8 = 0x12;
const REG_CHALLENGE_LENGTH: u8 = 0x20;
const REG_CHALLENGE_DATA: u8 = 0x21;
const REG_CERT_LENGTH: u8 = 0x30;
const REG_CERT_DATA: u8 = 0x31;

const AUTH_START: u8 = 0x01;
const AUTH_DONE: u8 = 0x10;

/// Addresses the chip answers on, depending on how its address pin is tied.
const ADDRESSES: [u16; 2] = [0x10, 0x11];

const I2C_SLAVE: libc::c_ulong = 0x0703;

const BUSY_RETRY: Duration = Duration::from_micros(500);
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_TIMEOUT: Duration = Duration::from_millis(200);
const AUTH_POLL: Duration = Duration::from_millis(10);
const AUTH_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug)]
pub enum MfiError {
    Timeout(String),
    ChallengeSize(usize),
    AuthFailed { error_code: Option<u8> },
    NoChip,
    Io(String),
}

impl std::fmt::Display for MfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout(what) => write!(f, "timeout during {what}"),
            Self::ChallengeSize(n) => write!(f, "challenge must be {CHALLENGE_MIN}..={CHALLENGE_MAX} bytes, got {n}"),
            Self::AuthFailed { error_code: Some(c) } => write!(f, "auth failed (error code 0x{c:02X})"),
            Self::AuthFailed { error_code: None } => write!(f, "auth failed (error unreadable)"),
            Self::NoChip => write!(f, "no coprocessor answered at 0x10 or 0x11"),
            Self::Io(e) => write!(f, "i2c: {e}"),
        }
    }
}

impl std::error::Error for MfiError {}

pub struct Coprocessor {
    file: fs::File,
}

impl Coprocessor {
    /// Opens the I2C bus (`/dev/i2c-1` unless `AVIO_MFI_I2C` names another) and finds the chip.
    /// Probing only reads.
    pub fn open() -> Result<Self, MfiError> {
        let path = std::env::var("AVIO_MFI_I2C").unwrap_or_else(|_| "/dev/i2c-1".into());
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| MfiError::Io(format!("open {path}: {e}")))?;
        Self::probe(&file).ok_or(MfiError::NoChip)?;
        Ok(Self { file })
    }

    /// Leaves the bus addressed at the chip and returns that address.
    fn probe(mut file: &fs::File) -> Option<u16> {
        let deadline = Instant::now() + PROBE_TIMEOUT;
        while Instant::now() < deadline {
            for address in ADDRESSES {
                let mut buf = [0u8; 1];
                if set_slave(file, address).is_ok() && file.read_exact(&mut buf).is_ok() {
                    return Some(address);
                }
            }
            sleep(BUSY_RETRY);
        }
        None
    }

    fn retry(&mut self, what: &str, mut op: impl FnMut(&mut fs::File) -> bool) -> Result<(), MfiError> {
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            if op(&mut self.file) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(MfiError::Timeout(what.to_string()));
            }
            sleep(BUSY_RETRY);
        }
    }

    fn read_reg(&mut self, reg: u8, n: usize) -> Result<Vec<u8>, MfiError> {
        self.retry(&format!("register select 0x{reg:02X}"), |f| f.write_all(&[reg]).is_ok())?;
        let mut buf = vec![0u8; n];
        self.retry(&format!("read at 0x{reg:02X}"), |f| f.read_exact(&mut buf).is_ok())?;
        Ok(buf)
    }

    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        let mut frame = Vec::with_capacity(data.len() + 1);
        frame.push(reg);
        frame.extend_from_slice(data);
        self.retry(&format!("write at 0x{reg:02X}"), |f| f.write_all(&frame).is_ok())
    }

    fn read_len(&mut self, reg: u8) -> Result<usize, MfiError> {
        let v = self.read_reg(reg, 2)?;
        Ok(u16::from_be_bytes([v[0], v[1]]) as usize)
    }

    pub fn protocol_major(&mut self) -> Result<u8, MfiError> {
        Ok(self.read_reg(REG_PROTOCOL_MAJOR, 1)?[0])
    }

    pub fn certificate(&mut self) -> Result<Vec<u8>, MfiError> {
        let size = self.read_len(REG_CERT_LENGTH)?;
        self.read_reg(REG_CERT_DATA, size)
    }

    /// The chip signs 1..=128 bytes; anything else is refused before the bus is touched.
    pub fn check_challenge(challenge: &[u8]) -> Result<(), MfiError> {
        match challenge.len() {
            n if (CHALLENGE_MIN..=CHALLENGE_MAX).contains(&n) => Ok(()),
            n => Err(MfiError::ChallengeSize(n)),
        }
    }

    pub fn sign(&mut self, challenge: &[u8]) -> Result<Vec<u8>, MfiError> {
        Self::check_challenge(challenge)?;
        let n = challenge.len();
        self.write_reg(REG_CHALLENGE_LENGTH, &(n as u16).to_be_bytes())?;
        self.write_reg(REG_CHALLENGE_DATA, challenge)?;
        self.write_reg(REG_AUTH_CONTROL_STATUS, &[AUTH_START])?;

        // The chip ignores polls while it computes, so poll from 10 ms on and tolerate NACKs.
        sleep(AUTH_POLL);
        let deadline = Instant::now() + AUTH_TIMEOUT;
        loop {
            if let Ok(status) = self.read_reg(REG_AUTH_CONTROL_STATUS, 1)
                && status[0] == AUTH_DONE
            {
                break;
            }
            if Instant::now() >= deadline {
                let error_code = self.read_reg(REG_ERROR_CODE, 1).ok().map(|v| v[0]);
                return Err(MfiError::AuthFailed { error_code });
            }
            sleep(AUTH_POLL);
        }

        let size = self.read_len(REG_SIGNATURE_LENGTH)?;
        self.read_reg(REG_SIGNATURE_DATA, size)
    }
}

fn set_slave(file: &fs::File, address: u16) -> Result<(), MfiError> {
    // SAFETY: the file is open for the call and I2C_SLAVE takes the address by value.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), I2C_SLAVE as _, address as libc::c_ulong) };
    if rc < 0 {
        Err(MfiError::Io(format!("I2C_SLAVE 0x{address:02X}: {}", io::Error::last_os_error())))
    } else {
        Ok(())
    }
}

/// The chip as the authentication source of an iAP2 session. Each call takes the chip lock and
/// opens the bus, like [`crate::handle_mfi`], so a session and Avio's own requests never interleave.
pub struct ChipAuth;

impl ChipAuth {
    fn with_chip<T>(op: impl FnOnce(&mut Coprocessor) -> Result<T, MfiError>) -> Result<T, String> {
        let _chip = crate::CHIP.lock().unwrap_or_else(|e| e.into_inner());
        let mut chip = Coprocessor::open().map_err(|e| e.to_string())?;
        op(&mut chip).map_err(|e| e.to_string())
    }
}

impl crate::session::Auth for ChipAuth {
    fn certificate(&mut self) -> Result<Vec<u8>, String> {
        Self::with_chip(Coprocessor::certificate)
    }

    fn sign(&mut self, challenge: &[u8]) -> Result<Vec<u8>, String> {
        Self::with_chip(|chip| chip.sign(challenge))
    }

    fn protocol_major(&mut self) -> u8 {
        Self::with_chip(Coprocessor::protocol_major).unwrap_or(0)
    }
}
