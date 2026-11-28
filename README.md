# avio-bridge

Rust side of **avio-link**: a dongle (Carlinkit CP2A hardware, own kernel and rootfs, see
`avio-link-kernel`) that gives the Avio head unit one USB-C link to Android and iOS phones.
The dongle only provides primitives; the protocols live in Avio.

| Crate | Runs on | What |
|---|---|---|
| `avio-link-proto` | both | HID control-channel messages (64-byte vendor reports): identity (`Hello`), presence (`Status`, about 1 per second), `SessionStart`/`Ready`/`SessionEnd`, `GetInfo`/`Info` (firmware version). Use it from Avio. |
| `avio-linkd` | dongle | Answers the host on `/dev/hidg0`, runs `session-start`/`session-end` hooks (reset and re-arm the phone). |
| `avio-bridge` | dongle | Wired Android Auto relay: AOA handshake with the phone on USB-A, raw bulk copy to the host. |
| `avio-linkctl` | PC | Probe tool that stands in for Avio: `probe`, `info`, `session`. |

Build for the dongle: `cargo build --release --target armv7-unknown-linux-musleabihf -p avio-linkd`
(linker `arm-linux-musleabihf-gcc`, see `.cargo/config.toml`).

Versioning: Semantic Versioning and Conventional Commits. The protocol version byte
(`PROTO_VERSION`) changes only on a breaking wire change.
Status: 0.1.0, nothing released. `avio-bridge` still talks to the old 3.14 accessory gadget
(`/dev/usb_accessory`); the FunctionFS port for the 6.18 kernel is open.
