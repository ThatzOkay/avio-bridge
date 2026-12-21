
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
    /// Drops the Bluetooth link of every phone connected to the dongle, so a head unit that is
    /// quitting leaves no phone half connected; answers one byte, the number of links dropped.
    /// A phone that reconnects by itself (most Android phones) does so afterwards.
    DisconnectPhones = 0x0A,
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
            0x0A => Ok(Self::DisconnectPhones),
            _ => Err(()),
        }
    }
}

/// The trimmed text of a file, empty when it cannot be read.
fn read_text(path: &str) -> Vec<u8> {
    std::fs::read_to_string(path).map(|text| text.trim().as_bytes().to_vec()).unwrap_or_default()
}

/// The build-info file is written when the image is built, so a bridge that was updated since
/// (over the link or by hand) would still be reported as the image's. The running binary knows its
/// own release and commit: it replaces `bridge=` and `bridge_commit=`. A binary built without a
/// known commit keeps the file's commit only while the file still names this release.
fn build_info(file: &[u8], running: &str, commit: &str) -> Vec<u8> {
    let text = String::from_utf8_lossy(file);
    let mut out = String::new();
    let mut stale = false;
    for line in text.lines() {
        match line.split_once('=') {
            Some(("bridge", version)) => stale = version.trim().trim_start_matches('v') != running,
            Some(("bridge_commit", _)) => {}
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out.push_str(&format!("bridge={running}\n"));
    let file_commit = text.lines().find_map(|line| line.strip_prefix("bridge_commit="));
    let commit = match (commit, file_commit) {
        ("unknown", Some(file_commit)) if !stale => file_commit,
        (commit, _) => commit,
    };
    out.push_str(&format!("bridge_commit={commit}\n"));
    out.trim_end().as_bytes().to_vec()
}

/// The addresses of the open links in the output of `hcitool con` (`> ACL AA:BB:CC:DD:EE:FF handle ...`).
fn acl_addresses(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            words.find(|word| *word == "ACL")?;
            let address = words.next()?;
            let valid = address.len() == 17 && address.split(':').count() == 6 && address.split(':').all(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()));
            valid.then(|| address.to_owned())
        })
        .collect()
}

/// Drops every open Bluetooth link with `hcitool`, which both BlueZ stacks come with. Returns how
/// many were dropped.
fn disconnect_phones() -> u8 {
    let Ok(output) = std::process::Command::new("hcitool").arg("con").output() else { return 0 };
    let links = acl_addresses(&String::from_utf8_lossy(&output.stdout));
    let dropped = links
        .iter()
        .filter(|address| std::process::Command::new("hcitool").args(["dc", address]).status().is_ok_and(|status| status.success()))
        .count();
    u8::try_from(dropped).unwrap_or(u8::MAX)
}

pub fn run_command(cmd: SystemCommand, payload: &[u8]) -> Option<Vec<u8>> {
    match cmd {
        SystemCommand::KernelVersion => {
            let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
            Some(kernel.trim().as_bytes().to_vec())
        }
        // An image without the file answers with an empty payload ("unknown"), not with no answer.
        SystemCommand::FirmwareVersion => Some(read_text("/etc/avio-link/version")),
        SystemCommand::BuildInfo => Some(build_info(&read_text("/etc/avio-link/build-info"), env!("CARGO_PKG_VERSION"), env!("AVIO_BRIDGE_COMMIT"))),
        SystemCommand::Uptime => {
            let uptime = std::fs::read_to_string("/proc/uptime").ok()?;
            let uptime_s = uptime.split_whitespace().next()?.parse::<f32>().ok()?;
            Some(uptime_s.to_le_bytes().to_vec())
        }
        SystemCommand::BridgeUpdate => Some(update::run(payload)),
        SystemCommand::DisconnectPhones => Some(vec![disconnect_phones()]),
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
    fn disconnect_phones_is_a_command() {
        assert!(matches!(SystemCommand::try_from(0x0A), Ok(SystemCommand::DisconnectPhones)));
    }

    #[test]
    fn links_are_read_from_hcitool_output() {
        let text = "Connections:\n\t> ACL FC:5B:8C:21:AF:AE handle 11 state 1 lm PERIPHERAL AUTH ENCRYPT\n\t< ACL 70:81:EB:2B:1E:89 handle 12 state 1 lm CENTRAL\n\t> SCO not:an:address handle 3\n";
        assert_eq!(acl_addresses(text), ["FC:5B:8C:21:AF:AE", "70:81:EB:2B:1E:89"]);
        assert!(acl_addresses("Connections:\n").is_empty());
    }

    #[test]
    fn build_info_is_a_command() {
        assert!(matches!(SystemCommand::try_from(0x07), Ok(SystemCommand::BuildInfo)));
    }

    #[test]
    fn build_info_reports_the_running_bridge() {
        let file = b"firmware=0.1.0\nbridge=0.5.0\nbridge_commit=57ec670b2db5";
        // Updated since the image was built: the running binary's release and commit
        assert_eq!(build_info(file, "0.8.0", "abc123"), b"firmware=0.1.0\nbridge=0.8.0\nbridge_commit=abc123");
        // Built without a commit and not the image's release: the file's commit would be wrong
        assert_eq!(build_info(file, "0.8.0", "unknown"), b"firmware=0.1.0\nbridge=0.8.0\nbridge_commit=unknown");
        // Still the image's release and built without a commit: the file's commit stands
        assert_eq!(build_info(file, "0.5.0", "unknown"), b"firmware=0.1.0\nbridge=0.5.0\nbridge_commit=57ec670b2db5");
        // No file (a development run): the running version and commit are reported
        assert_eq!(build_info(b"", "0.8.0", "abc123"), b"bridge=0.8.0\nbridge_commit=abc123");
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
