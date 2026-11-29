use std::process::Command;


fn main () {
    println!("cargo:rerun-if-changed=frontend/src");
    println!("cargo:rerun-if-changed=frontend/package.json");

    let status = Command::new("bun")
        .args(["run", "build"])
        .current_dir("frontend")
        .status()
        .expect("Failed to execute frontend build");

    assert!(status.success(), "Frontend build failed");
}