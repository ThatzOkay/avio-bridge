
use crate::service::ServiceType;

pub mod update;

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
    /// Text of `/etc/avio-link/build-info` (`key=value` lines: firmware, kernel release and commit,
    /// bridge version and commit); empty when the image has none.
    BuildInfo     = 0x07,
    /// Forgets the shared key so the dongle can be paired again (see [`crate::auth`]); only
    /// accepted from an authenticated session, answered by the transport.
    Unpair        = 0x08,
    /// Replaces `avio-bridge` with a binary the head unit sends, in steps (see [`update`]); answers
    /// `[status, received]` to each. Only accepted from an authenticated session. After a
    /// successful commit the bridge exits and `supervise` starts the new one, so the connection
    /// drops.
    BridgeUpdate  = 0x09,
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
            0x07 => Ok(Self::BuildInfo),
            0x08 => Ok(Self::Unpair),
            0x09 => Ok(Self::BridgeUpdate),
            _ => Err(()),
        }
    }
}

/// The trimmed text of a file, empty when it cannot be read.
fn read_text(path: &str) -> Vec<u8> {
    std::fs::read_to_string(path).map(|text| text.trim().as_bytes().to_vec()).unwrap_or_default()
}

pub fn run_command(cmd: SystemCommand, payload: &[u8]) -> Option<Vec<u8>> {
    match cmd {
        SystemCommand::KernelVersion => {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
            Some(kernel.trim().as_bytes().to_vec())
        }
        // An image without the file answers with an empty payload ("unknown"), not with no answer.
        SystemCommand::FirmwareVersion => Some(read_text("/etc/avio-link/version")),
        SystemCommand::BuildInfo => Some(read_text("/etc/avio-link/build-info")),
        SystemCommand::Uptime => {
            let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
            let uptime_s = uptime.split_whitespace().next()?.parse::<f32>().ok()?;
            Some(uptime_s.to_le_bytes().to_vec())
        }
        SystemCommand::BridgeUpdate => Some(update::run(payload)),
        SystemCommand::Init | SystemCommand::Pair | SystemCommand::Unpair => None,
        SystemCommand::Reboot => {
            // Attempt to reboot the system
            std::process::Command::new("reboot").spawn().ok()?;
            Some(Vec::new())
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpair_is_a_command() {
        assert!(matches!(SystemCommand::try_from(0x08), Ok(SystemCommand::Unpair)));
    }

    #[test]
    fn bridge_update_is_a_command() {
        assert!(matches!(SystemCommand::try_from(0x09), Ok(SystemCommand::BridgeUpdate)));
    }

    #[test]
    fn build_info_is_a_command() {
        assert!(matches!(SystemCommand::try_from(0x07), Ok(SystemCommand::BuildInfo)));
    }

    #[test]
    fn an_unreadable_file_is_an_empty_answer() {
        assert!(read_text("/nonexistent/avio-link/build-info").is_empty());
    }

    #[test]
    fn a_file_is_answered_trimmed() {
        let path = std::env::temp_dir().join(format!("avio-build-info-{}", std::process::id()));
        std::fs::write(&path, "firmware=0.1.0\nbridge=0.5.0\n").unwrap();
        assert_eq!(read_text(path.to_str().unwrap()), b"firmware=0.1.0\nbridge=0.5.0");
        std::fs::remove_file(path).unwrap();
    }
}
