//! avio-link bridge: runs the per-protocol relay.
//!
//! `avio-bridge [android|carplay]` (default `android`).

fn main() {
    match std::env::args().nth(1).as_deref().unwrap_or("android") {
        "android" => avio_bridge_android::run(),
        "carplay" => {
            if let Err(e) = avio_bridge_carplay::run() {
                eprintln!("carplay: {e}");
                std::process::exit(1);
            }
        }
        other => {
            eprintln!("usage: avio-bridge [android|carplay] (got {other:?})");
            std::process::exit(2);
        }
    }
}
