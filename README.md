# avio-bridge

Rust side of **avio-link**: a dongle (Carlinkit CP2A hardware, own kernel and rootfs, see
`avio-link-kernel`) that gives the Avio head unit one USB-C link to Android and iOS phones.
The dongle only provides primitives; the protocols live in Avio.

| Crate | Runs on | What |
|---|---|---|
| `avio-link-proto` | both | Framed control protocol: a shared key (`Pair`, then a tagged session per connection, see `auth`), system commands (identity, firmware, uptime, reboot) and Android commands (`PhoneState`, `ResetSession`, `Open`, `Data`) and MFi commands (`Certificate`, `Sign`). Includes a blocking client for Avio. |
| `avio-link-tcp` | dongle | The control server on the NCM address (`10.10.10.1:42069`, bound to that interface). Tunnels Android Auto bytes as `Data` frames and ends the session when the head unit closes or stops answering. |
| `avio-link-web` | dongle | Status web page on `10.10.10.1:80`. |
| `avio-bridge` | dongle | The dongle binary (no arguments): runs the Android relay, the control server and the web server, and keeps `ci_hdrc.0` in host role. |
| `avio-bridge-core` | dongle | Shared pieces: the pipe between the relay and the control server, USB helpers. |
| `avio-bridge-android` | dongle | Wired Android Auto relay: AOA handshake with the phone on USB-A and a raw bulk copy to the tunnel. Arms a phone only while a session is wanted, and never opens devices that cannot be phones (sticks, keyboards). |
| `avio-bridge-bt` | dongle | Bluetooth: starts and keeps up the Bluetooth stack without the stock `bluetoothDaemon` (BlueZ 4 `hcid` on the stock-derived rootfs, BlueZ 5 `bluetoothd` on the Buildroot image, picked at runtime; `BLUEZ=4|5` overrides), sets the car-kit device class (0x200408) and discoverable/connectable mode, answers pairing requests, keeps paired phones across reboots, drops the key of a phone that forgot the dongle, and offers SDP records and RFCOMM servers. |
| `avio-bridge-carplay` | dongle | CarPlay side. The MFi chip (`/dev/i2c-1`) is served to Avio as the `Mfi` commands `Certificate` and `Sign`; iAP2 and the iPhone role switch are not built yet. The MFi code is based on LIVI (see below). |
| `avio-linkctl` | PC | Command line that stands in for Avio: `pair`, `firmware`, `kernel`, `uptime`, `phone`, `reset`, `data`, `mfi-cert`, `mfi-sign`, `reboot`. |

Build for the dongle: `cargo build --release --target armv7-unknown-linux-musleabihf -p avio-bridge`
(linker `arm-linux-musleabihf-gcc`, see `.cargo/config.toml`).

Versioning: Semantic Versioning and Conventional Commits. The protocol version byte
(`PROTO_VERSION`) changes only on a breaking wire change.
Status: 0.1.0, nothing released. The head unit reaches the dongle over TCP on the USB NCM link
and must be paired once (`avio-linkctl pair`); the key lives in `/etc/avio-link/key` on the
dongle's rootfs, so a rootfs flash unpairs it. Verified on hardware: pairing, the Android Auto
version handshake through the tunnel (`avio-linkctl data`) and a session from Avio. Not verified:
the dead-peer timeout (a head unit that vanishes mid-session).

## Permissions

`udev/99-avio-link.rules` lets the logged-in user open the dongle without root (Avio installs an
equivalent rule itself); install steps are in the file.

## Credits

Based on LIVI by Lasse Heitgres (https://github.com/f-io/LIVI, GPL-3.0-or-later): the MFi coprocessor
register map and timings in `avio-bridge-carplay` and the AirPlay receiver in `carplay-airplay` (pairing, the
encrypted control and event channels, the screen, audio and touch layouts), and the hands-free exchange for
wireless Android Auto in `avio-bridge-android`. LIVI's NOTICE asks that this attribution stays in the
documentation and in an About screen of anything that uses its code; the exact terms are in `NOTICE`.

The Bluetooth messages and numbers of wireless Android Auto (the `WifiStartRequest` / `WifiInfoResponse`
exchange on RFCOMM channel 8) follow `WirelessAndroidAutoDongle` by Nisarg Jhaveri
(https://github.com/nisargjhaveri/WirelessAndroidAutoDongle, MIT); no code was taken from it.

## License

GPL-3.0-or-later for every crate (see `LICENSE`), the same as Avio. Modified versions that are
distributed must stay open under the same terms; the licence does not forbid commercial use.
