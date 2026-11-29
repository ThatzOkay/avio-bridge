//! Follows the USB-C gadget port: every time the head unit attaches or goes away the phone
//! side gets a fresh session, and the optional hooks run.
//!
//! `<hooks>/session-start` runs on attach and `<hooks>/session-end` on detach (any executable,
//! missing ones are skipped); the default directory is `/etc/avio-link/hooks`.
//!
//! It also pins the USB-A controller to host role. Both controllers are OTG capable and the
//! chipidea driver switches role on ID-pin and VBUS session events; on the USB-A port that
//! tears the host down about once a second (`ci_hdrc.0: remove, state 1`), and every device
//! on it disconnects. `AVIO_HOST_CONTROLLER` names the controller (default `ci_hdrc.0`).

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

use avio_link_proto::commands::android::request_reset;

const POLL: Duration = Duration::from_secs(1);

/// True when any USB device controller (the USB-C gadget port; the other port is a host)
/// reports `configured`, i.e. the head unit has enumerated us.
fn host_attached() -> bool {
    let Ok(dir) = fs::read_dir("/sys/class/udc") else { return false };
    dir.flatten().any(|e| fs::read_to_string(e.path().join("state")).is_ok_and(|s| s.trim() == "configured"))
}

/// Writes `host` to the controller's `role` file unless it already says so. Returns the role
/// that was found when it had to be corrected.
fn pin_host_role(controller: &str) -> Option<String> {
    let role = Path::new("/sys/bus/platform/devices").join(controller).join("role");
    let current = fs::read_to_string(&role).ok()?;
    let current = current.trim();
    if current == "host" {
        return None;
    }
    match fs::write(&role, "host") {
        Ok(()) => Some(current.to_owned()),
        Err(e) => {
            eprintln!("host role: {}: {e}", role.display());
            None
        }
    }
}

fn run_hook(dir: &Path, name: &str) {
    let hook = dir.join(name);
    if !hook.exists() {
        return;
    }
    match Command::new(&hook).status() {
        Ok(s) if s.success() => {}
        Ok(s) => eprintln!("hook {name}: {s}"),
        Err(e) => eprintln!("hook {name}: {e}"),
    }
}

/// Starts the watcher on its own thread.
pub fn watch() {
    let hooks = PathBuf::from(std::env::var("AVIO_HOOKS_DIR").unwrap_or_else(|_| "/etc/avio-link/hooks".into()));

    let controller = std::env::var("AVIO_HOST_CONTROLLER").unwrap_or_else(|_| "ci_hdrc.0".into());

    thread::spawn(move || {
        let mut attached = false;
        loop {
            if let Some(found) = pin_host_role(&controller) {
                eprintln!("{controller} was in {found} role, pinned it to host");
            }
            let now_attached = host_attached();
            if now_attached != attached {
                eprintln!("host {}", if now_attached { "attached" } else { "went away" });
                request_reset();
                run_hook(&hooks, if now_attached { "session-start" } else { "session-end" });
                attached = now_attached;
            }
            thread::sleep(POLL);
        }
    });
}
