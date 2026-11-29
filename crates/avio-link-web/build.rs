use std::{io::ErrorKind, path::Path, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=frontend/src");
    println!("cargo:rerun-if-changed=frontend/package.json");

    match Command::new("bun").args(["run", "build"]).current_dir("frontend").status() {
        Ok(status) => assert!(status.success(), "Frontend build failed"),
        // No bun, for example inside the cross container that builds the release binary: embed
        // the frontend that was built beforehand (see .github/workflows/release.yml).
        Err(e) if e.kind() == ErrorKind::NotFound && Path::new("frontend/dist/index.html").is_file() => {
            println!("cargo:warning=bun not found, embedding the prebuilt frontend/dist");
        }
        Err(e) => panic!(
            "Failed to run `bun run build` in frontend/: {e}. Install bun, or build the frontend \
             first (`bun install && bun run build` in crates/avio-link-web/frontend)."
        ),
    }
}
