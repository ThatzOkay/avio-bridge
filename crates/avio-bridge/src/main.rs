//! avio-link bridge: runs the per-protocol relay.
//!
//! `avio-bridge [android|carplay]` (default `android`).

// fn main() {
//     match std::env::args().nth(1).as_deref().unwrap_or("android") {
//         "android" => avio_bridge_android::run(),
//         "carplay" => {
//             if let Err(e) = avio_bridge_carplay::run() {
//                 eprintln!("carplay: {e}");
//                 std::process::exit(1);
//             }
//         }
//         other => {
//             eprintln!("usage: avio-bridge [android|carplay] (got {other:?})");
//             std::process::exit(2);
//         }
//     }
// }

mod cable;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    //let state = Arc::new(AppState::new());

    // The Android Auto relay is blocking work, so it gets its own thread; the control server
    // below shares its phone state and reset requests through avio-link-proto.
    // Android Auto bytes to and from Avio travel as `Data` frames over the control connection.
    let phone_link = avio_bridge_core::new_host_link().unwrap_or_else(|e| {
        eprintln!("host link: {e}");
        std::process::exit(1);
    });
    std::thread::spawn(|| avio_bridge_android::run());
    // Answers the phones' pairing requests for hcid, which the closed stock daemon used to do.
    std::thread::spawn(avio_bridge_bt::agent::run);
    // Keeps the paired phones across reboots: hcid holds its keys in RAM.
    std::thread::spawn(avio_bridge_bt::store::run);
    cable::watch();
    // dbus-daemon, hcid, device class and pairing keys: the stack no longer needs bluetoothDaemon.
    avio_bridge_bt::stack::spawn(Default::default());

    // Shared key of this dongle, written by the first `Pair` from Avio (see avio-link-proto's auth).
    let key_file = std::env::var("AVIO_KEY_FILE").unwrap_or_else(|_| "/etc/avio-link/key".into());
    // Interface the control channel is restricted to; found from the routing table when unset.
    let interface = std::env::var("AVIO_CONTROL_IFACE").ok();
    avio_bridge_carplay::service::start_scan();
    let tcp_server = avio_link_tcp::new_tcp_server("10.10.10.1:42069", key_file, interface.as_deref())
        .await
        .and_then(|server| server.with_phone_link(phone_link))
        .map(|server| server.with_carplay(avio_bridge_carplay::service::Control))
        .unwrap_or_else(|e| {
            eprintln!("tcp server: {e}");
            std::process::exit(1);
        });

    let web_server = avio_link_web::new_web_server("10.10.10.1:80", interface.as_deref()).await.unwrap_or_else(|e| {
        eprintln!("web server: {e}");
        std::process::exit(1);
    });

    tokio::spawn(tcp_server.run(|message| {
        bluetooth_pair(&message)
            .or_else(|| avio_bridge_carplay::handle_mfi(&message))
            .or_else(|| avio_link_proto::run_command(&message))
    }));

    //Every request is inside the webserver
    tokio::spawn(web_server.run());

    tokio::signal::ctrl_c().await.unwrap();
}

/// `AndroidCommand::BluetoothPair`: pairs the dongle's Bluetooth with the phone that asked the
/// head unit to. Answers `[PairStatus, already_paired]`; only BlueZ 5 can do it.
fn bluetooth_pair(message: &avio_link_proto::Message) -> Option<avio_link_proto::Message> {
    use avio_link_proto::commands::android::{self, AndroidCommand, BluetoothPair, PairStatus};

    if message.cmd_type != android::COMMAND_TYPE {
        return None;
    }
    if message.cmd == AndroidCommand::BluetoothAddress as u8 {
        let address = match avio_bridge_bt::backend::current() {
            avio_bridge_bt::backend::Backend::Bluez5 => avio_bridge_bt::bluez5::adapter_address().unwrap_or_default(),
            avio_bridge_bt::backend::Backend::Bluez4 => String::new(),
        };
        return Some(avio_link_proto::Message {
            proto_version: message.proto_version,
            cmd_type: message.cmd_type,
            cmd: message.cmd,
            sec: message.sec,
            payload: heapless::Vec::from_slice(address.as_bytes()).ok()?,
        });
    }
    if message.cmd != AndroidCommand::BluetoothPair as u8 {
        return None;
    }
    let request = BluetoothPair::decode(&message.payload)?;
    let (status, already) = if avio_bridge_bt::backend::current() != avio_bridge_bt::backend::Backend::Bluez5 {
        (PairStatus::Unavailable, false)
    } else {
        match avio_bridge_bt::bluez5::pair(&request.address) {
            Ok(already) => (PairStatus::Ok, already),
            // A phone that cannot be reached over Bluetooth is no reason to end the Android Auto
            // session: say there is no Bluetooth, so it goes on over USB
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("bluetooth pair {}: {e}, carrying on without Bluetooth", request.address);
                (PairStatus::Unavailable, false)
            }
            Err(e) => {
                eprintln!("bluetooth pair {}: {e}", request.address);
                (PairStatus::Failed, false)
            }
        }
    };
    Some(avio_link_proto::Message {
        proto_version: message.proto_version,
        cmd_type: message.cmd_type,
        cmd: message.cmd,
        sec: message.sec,
        payload: heapless::Vec::from_slice(&[status as u8, already as u8]).ok()?,
    })
}
