//! Stamps the commit the bridge was built from into the binary (`AVIO_BRIDGE_COMMIT`), so the
//! dongle can report it even after the binary was replaced without rebuilding the image. CI sets
//! the variable (a `cross` container has no usable git); a local build asks git.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=AVIO_BRIDGE_COMMIT");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    let commit = std::env::var("AVIO_BRIDGE_COMMIT")
        .ok()
        .filter(|commit| !commit.trim().is_empty())
        .or_else(|| {
            let out = Command::new("git").args(["rev-parse", "--short=12", "HEAD"]).output().ok()?;
            out.status.success().then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
        })
        .filter(|commit| !commit.is_empty())
        .unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=AVIO_BRIDGE_COMMIT={commit}");
}
