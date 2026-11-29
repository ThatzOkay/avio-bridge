
use crate::service::ServiceType;

pub const COMMAND_TYPE: u8 = ServiceType::System as u8;

#[repr(u8)]
pub enum SystemCommand {
    KernelVersion = 0x01,
    FirmwareVersion = 0x02,
    Uptime        = 0x03,
    Reboot        = 0x04,
    /// Authentication handshake, answered by the transport (see [`crate::auth`]), not here.
    Init          = 0x05,
    /// Sets the shared key (see [`crate::auth`]), answered by the transport as well.
    Pair          = 0x06,
}

impl TryFrom<u8> for SystemCommand {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, ()> {
        match value {
            0x01 => Ok(Self::KernelVersion),
            0x02 => Ok(Self::FirmwareVersion),
            0x03 => Ok(Self::Uptime),
            0x04 => Ok(Self::Reboot),
            0x05 => Ok(Self::Init),
            0x06 => Ok(Self::Pair),
            _ => Err(()),
        }
    }
}

pub fn run_command(cmd: SystemCommand) -> Option<Vec<u8>> {
    match cmd {
        SystemCommand::KernelVersion => {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
            Some(kernel.trim().as_bytes().to_vec())
        }
        SystemCommand::FirmwareVersion => {
            let fw = std::fs::read_to_string("/etc/avio-link/version").ok()?;
            Some(fw.trim().as_bytes().to_vec())
        }
        SystemCommand::Uptime => {
            let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
            let uptime_s = uptime.split_whitespace().next()?.parse::<f32>().ok()?;
            Some(uptime_s.to_le_bytes().to_vec())
        }
        SystemCommand::Init | SystemCommand::Pair => None,
        SystemCommand::Reboot => {
            // Attempt to reboot the system
            std::process::Command::new("reboot").spawn().ok()?;
            Some(Vec::new())
        }
    }
}