//! Keeps the paired devices across reboots. `hcid` keeps its state in RAM (`/tmp/bluetooth/<adapter>/`); the
//! files that make a phone a paired device (its link key and its name) are mirrored to flash whenever they
//! change and merged back into RAM when the bridge starts. Writes go through a temporary file and a rename,
//! so a power cut leaves the old copy, and nothing is written while nothing changed, which spares the flash.

use crate::{
    backend::{self, Backend},
    bluez5,
};
use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    thread,
    time::Duration,
};

/// Where `hcid` keeps its state.
pub const LIVE_DIR: &str = "/tmp/bluetooth";
/// Where `bluetoothd` (BlueZ 5) keeps its state.
pub const LIVE_DIR_BLUEZ5: &str = "/var/lib/bluetooth";
/// Where the copy lives that survives a reboot.
pub const FLASH_DIR: &str = "/etc/avio-link/bluetooth";
/// The files of an adapter's directory that make up the paired devices; each line starts with the device address.
const FILES: [&str; 2] = ["linkkeys", "names"];
const POLL: Duration = Duration::from_secs(3);

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path).map(|t| t.lines().filter(|l| !l.trim().is_empty()).map(str::to_string).collect()).unwrap_or_default()
}

fn address(line: &str) -> &str {
    line.split_whitespace().next().unwrap_or("")
}

/// `keep` with the lines of `extra` whose device it does not have, and nothing else changed.
pub fn merge(keep: &[String], extra: &[String]) -> Vec<String> {
    let known: HashMap<String, ()> = keep.iter().map(|l| (address(l).to_uppercase(), ())).collect();
    keep.iter().chain(extra.iter().filter(|l| !known.contains_key(&address(l).to_uppercase()))).cloned().collect()
}

fn write_atomically(path: &Path, content: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, content)?;
    fs::File::open(&tmp)?.sync_all()?;
    fs::rename(&tmp, path)
}

fn adapters(root: &Path) -> Vec<PathBuf> {
    fs::read_dir(root).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect()
}

/// Adds what the flash copy knows and RAM does not to the files in RAM.
pub fn restore(live: &Path, flash: &Path) -> io::Result<()> {
    for dir in adapters(flash) {
        let target = live.join(dir.file_name().unwrap_or_default());
        fs::create_dir_all(&target)?;
        for file in FILES {
            let merged = merge(&lines(&target.join(file)), &lines(&dir.join(file)));
            if !merged.is_empty() {
                write_atomically(&target.join(file), &(merged.join("\n") + "\n"))?;
            }
        }
    }
    Ok(())
}

/// Copies the files in RAM whose content differs from the flash copy; returns how many were written.
pub fn save(live: &Path, flash: &Path) -> io::Result<usize> {
    let mut written = 0;
    for dir in adapters(live) {
        let target = flash.join(dir.file_name().unwrap_or_default());
        for file in FILES {
            let now = lines(&dir.join(file));
            if now == lines(&target.join(file)) || (now.is_empty() && !dir.join(file).exists()) {
                continue;
            }
            write_atomically(&target.join(file), &(now.join("\n") + "\n"))?;
            written += 1;
        }
    }
    Ok(written)
}

/// Drops the link key of `device` (`AA:BB:CC:DD:EE:FF`) from `hcid`'s files in RAM and from the flash copy, so a
/// phone that forgot the dongle can pair again; its name stays. True when a key was dropped.
pub fn forget(live: &Path, flash: &Path, adapter: &str, device: &str) -> io::Result<bool> {
    let mut dropped = false;
    for path in [live.join(adapter).join("linkkeys"), flash.join(adapter).join("linkkeys")] {
        let all = lines(&path);
        let kept: Vec<String> = all.iter().filter(|l| !address(l).eq_ignore_ascii_case(device)).cloned().collect();
        if kept.len() != all.len() {
            write_atomically(&path, &if kept.is_empty() { String::new() } else { kept.join("\n") + "\n" })?;
            dropped = true;
        }
    }
    Ok(dropped)
}

/// The files of one device that make it a paired device with BlueZ 5: its `info` holds the link key and name.
const INFO: &str = "info";

fn device_dirs(adapter: &Path) -> Vec<PathBuf> {
    adapters(adapter).into_iter().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().contains(':'))).collect()
}

/// BlueZ 5 keeps `<adapter>/<device>/info`; brings back the devices that RAM does not have.
pub fn restore_bluez5(live: &Path, flash: &Path) -> io::Result<()> {
    for adapter in adapters(flash) {
        for device in device_dirs(&adapter) {
            let target = live.join(adapter.file_name().unwrap_or_default()).join(device.file_name().unwrap_or_default()).join(INFO);
            if !target.exists()
                && let Ok(content) = fs::read_to_string(device.join(INFO))
            {
                write_atomically(&target, &content)?;
            }
        }
    }
    Ok(())
}

/// Copies the `info` files of RAM whose content differs from the flash copy; returns how many were written.
pub fn save_bluez5(live: &Path, flash: &Path) -> io::Result<usize> {
    let mut written = 0;
    for adapter in adapters(live) {
        for device in device_dirs(&adapter) {
            let Ok(content) = fs::read_to_string(device.join(INFO)) else { continue };
            let target = flash.join(adapter.file_name().unwrap_or_default()).join(device.file_name().unwrap_or_default()).join(INFO);
            if fs::read_to_string(&target).ok().as_deref() != Some(content.as_str()) {
                write_atomically(&target, &content)?;
                written += 1;
            }
        }
    }
    Ok(written)
}

/// Removes a device's directory in RAM and in flash (BlueZ 5); true when either had it.
pub fn forget_bluez5(live: &Path, flash: &Path, adapter: &str, device: &str) -> io::Result<bool> {
    let mut dropped = false;
    for root in [live, flash] {
        let dir = root.join(adapter).join(device.to_ascii_uppercase());
        if dir.exists() {
            fs::remove_dir_all(dir)?;
            dropped = true;
        }
    }
    Ok(dropped)
}

/// Forgets the pairing of `device` on the adapter `adapter` (its address) with whichever BlueZ runs.
pub fn forget_device(adapter: &str, device: &str) -> io::Result<bool> {
    match backend::current() {
        Backend::Bluez4 => forget(Path::new(LIVE_DIR), Path::new(FLASH_DIR), adapter, device),
        Backend::Bluez5 => {
            // bluetoothd keeps the bond in memory too: it has to let go of the device itself.
            let known = bluez5::remove_device(device).is_ok();
            let stored = forget_bluez5(Path::new(LIVE_DIR_BLUEZ5), Path::new(FLASH_DIR), adapter, device)?;
            Ok(known || stored)
        }
    }
}

/// Restores once, then keeps the flash copy up to date for as long as the process lives.
pub fn run() {
    if backend::current() == Backend::Bluez5 {
        return run_bluez5();
    }
    let (live, flash) = (Path::new(LIVE_DIR), Path::new(FLASH_DIR));
    match restore(live, flash) {
        Ok(()) => eprintln!("bluetooth store: paired devices restored from {FLASH_DIR}"),
        Err(e) => eprintln!("bluetooth store: restore: {e}"),
    }
    loop {
        match save(live, flash) {
            Ok(0) => {}
            Ok(n) => eprintln!("bluetooth store: {n} file(s) saved to {FLASH_DIR}"),
            Err(e) => eprintln!("bluetooth store: save: {e}"),
        }
        thread::sleep(POLL);
    }
}

fn run_bluez5() {
    let (live, flash) = (Path::new(LIVE_DIR_BLUEZ5), Path::new(FLASH_DIR));
    // bluetoothd reads the state once at start, so the devices go back before it runs.
    match restore_bluez5(live, flash) {
        Ok(()) => eprintln!("bluetooth store: paired devices restored from {FLASH_DIR}"),
        Err(e) => eprintln!("bluetooth store: restore: {e}"),
    }
    loop {
        match save_bluez5(live, flash) {
            Ok(0) => {}
            Ok(n) => eprintln!("bluetooth store: {n} file(s) saved to {FLASH_DIR}"),
            Err(e) => eprintln!("bluetooth store: save: {e}"),
        }
        thread::sleep(POLL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("avio-bt-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn merging_adds_only_the_devices_ram_does_not_have() {
        let merged = merge(&strings(&["AA:01 new 5"]), &strings(&["aa:01 old 5", "BB:02 other 5"]));
        assert_eq!(merged, strings(&["AA:01 new 5", "BB:02 other 5"]));
    }

    #[test]
    fn a_saved_device_comes_back_after_a_reboot() {
        let (live, flash) = (scratch("live"), scratch("flash"));
        let adapter = live.join("38:BA:B0:15:62:F1");
        fs::create_dir_all(&adapter).unwrap();
        fs::write(adapter.join("linkkeys"), "FC:5B:8C:21:AF:AE 5808C0F3 5 -1\n").unwrap();
        assert_eq!(save(&live, &flash).unwrap(), 1);
        assert_eq!(save(&live, &flash).unwrap(), 0, "unchanged files are not written again");

        let rebooted = scratch("rebooted");
        restore(&rebooted, &flash).unwrap();
        assert_eq!(lines(&rebooted.join("38:BA:B0:15:62:F1/linkkeys")), strings(&["FC:5B:8C:21:AF:AE 5808C0F3 5 -1"]));
    }

    #[test]
    fn a_forgotten_device_leaves_ram_and_flash_but_keeps_the_others() {
        let (live, flash) = (scratch("live3"), scratch("flash3"));
        for dir in [&live, &flash] {
            fs::create_dir_all(dir.join("A")).unwrap();
            fs::write(dir.join("A/linkkeys"), "70:81:EB:2B:1E:89 aa 4 -1\nFC:5B:8C:21:AF:AE bb 5 -1\n").unwrap();
        }
        assert!(forget(&live, &flash, "A", "fc:5b:8c:21:af:ae").unwrap());
        assert_eq!(lines(&live.join("A/linkkeys")), strings(&["70:81:EB:2B:1E:89 aa 4 -1"]));
        assert_eq!(lines(&flash.join("A/linkkeys")), strings(&["70:81:EB:2B:1E:89 aa 4 -1"]));
        assert!(!forget(&live, &flash, "A", "FC:5B:8C:21:AF:AE").unwrap());
        // the next restore does not bring it back
        restore(&live, &flash).unwrap();
        assert_eq!(lines(&live.join("A/linkkeys")).len(), 1);
    }

    #[test]
    fn a_device_hcid_already_knows_keeps_its_fresh_key() {
        let (live, flash) = (scratch("live2"), scratch("flash2"));
        fs::create_dir_all(live.join("A")).unwrap();
        fs::create_dir_all(flash.join("A")).unwrap();
        fs::write(live.join("A/linkkeys"), "FC:5B fresh\n").unwrap();
        fs::write(flash.join("A/linkkeys"), "FC:5B stale\n70:81 iphone\n").unwrap();
        restore(&live, &flash).unwrap();
        assert_eq!(lines(&live.join("A/linkkeys")), strings(&["FC:5B fresh", "70:81 iphone"]));
    }

    #[test]
    fn a_bluez5_device_comes_back_after_a_reboot_and_can_be_forgotten() {
        let (live, flash) = (scratch("live5"), scratch("flash5"));
        let info = live.join("38:BA:B0:15:62:F1/FC:5B:8C:21:AF:AE");
        fs::create_dir_all(&info).unwrap();
        fs::write(info.join("info"), "[LinkKey]\nKey=AA\n").unwrap();
        assert_eq!(save_bluez5(&live, &flash).unwrap(), 1);
        assert_eq!(save_bluez5(&live, &flash).unwrap(), 0, "unchanged files are not written again");

        let rebooted = scratch("rebooted5");
        restore_bluez5(&rebooted, &flash).unwrap();
        let back = fs::read_to_string(rebooted.join("38:BA:B0:15:62:F1/FC:5B:8C:21:AF:AE/info")).unwrap();
        assert_eq!(back, "[LinkKey]\nKey=AA\n");

        assert!(forget_bluez5(&live, &flash, "38:BA:B0:15:62:F1", "fc:5b:8c:21:af:ae").unwrap());
        assert!(!live.join("38:BA:B0:15:62:F1/FC:5B:8C:21:AF:AE").exists());
        assert!(!flash.join("38:BA:B0:15:62:F1/FC:5B:8C:21:AF:AE").exists());
        assert!(!forget_bluez5(&live, &flash, "38:BA:B0:15:62:F1", "FC:5B:8C:21:AF:AE").unwrap());
    }
}
