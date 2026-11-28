# avio-bridge

Rust side of **avio-link**: a dongle (Carlinkit CP2A hardware, own kernel and rootfs, see
`avio-link-kernel`) that gives the Avio head unit one USB-C link to Android and iOS phones.
The dongle only provides primitives; the protocols live in Avio.

| Crate | Runs on | What |
|---|---|---|
| `avio-link-proto` | both | HID control-channel messages (64-byte vendor reports): identity (`Hello`), presence (`Status`, about 1 per second), `SessionStart`/`Ready`/`SessionEnd`, `GetInfo`/`Info` (firmware version). Use it from Avio. |
| `avio-linkd` | dongle | Answers the host on `/dev/hidg0`, runs `session-start`/`session-end` hooks (reset and re-arm the phone). Reads the phone state that the bridge publishes. |
| `avio-bridge` | dongle | Binary that runs one protocol bridge: `avio-bridge [android\|carplay]`. |
| `avio-bridge-core` | dongle | Shared pieces: the host link to Avio, USB helpers, phone-state file. |
| `avio-bridge-android` | dongle | Wired Android Auto relay: AOA handshake with the phone on USB-A, raw bulk copy to the host; resets a stale phone session. Publishes the phone state. |
| `avio-bridge-carplay` | dongle | CarPlay side (MFi chip, iAP2, iPhone role switch, NCM). Skeleton only, nothing implemented. |
| `avio-linkctl` | PC | Probe tool that stands in for Avio: `probe`, `info`, `session`. |

Build for the dongle: `cargo build --release --target armv7-unknown-linux-musleabihf -p avio-linkd`
(linker `arm-linux-musleabihf-gcc`, see `.cargo/config.toml`).

Versioning: Semantic Versioning and Conventional Commits. The protocol version byte
(`PROTO_VERSION`) changes only on a breaking wire change.
Status: 0.1.0, nothing released. The host link is still the old 3.14 accessory gadget
(`/dev/usb_accessory`, in `avio-bridge-core`); the FunctionFS port for the 6.18 kernel is open.
The split into crates is build-tested only (host and `armv7-unknown-linux-musleabihf`); the relay was
not run again on hardware after it.

## Permissions

`udev/99-avio-link.rules` lets the logged-in user open the dongle without root (Avio installs an
equivalent rule itself); install steps are in the file.

## License

GPL-3.0-or-later for every crate (see `LICENSE`), the same as Avio. Modified versions that are
distributed must stay open under the same terms; the licence does not forbid commercial use.
