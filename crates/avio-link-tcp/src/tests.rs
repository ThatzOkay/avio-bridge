use std::{
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr},
    os::unix::{fs::PermissionsExt, net::UnixStream as StdUnixStream},
    path::{Path, PathBuf},
    time::Duration,
};

use avio_link_proto::{
    auth::Key,
    client::{Connection, Init},
    commands::android::{PhoneState, reset_pending},
};

use crate::{
    frame::reply,
    new_tcp_server,
    socket::{KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_PROBES, USER_TIMEOUT, enable_dead_peer_detection, route_interface},
};

const SERVICE: u8 = 0x42;

/// Starts a server on a free port that answers service 0x42 with the payload reversed.
async fn start(key_file: &Path) -> SocketAddr {
    let server = new_tcp_server("127.0.0.1:0", key_file, Some("lo")).await.unwrap();
    let addr = server.listener.local_addr().unwrap();
    tokio::spawn(server.run(|m| {
        let mut payload = m.payload.clone();
        payload.reverse();
        reply(&m, &payload)
    }));
    addr
}

fn key_file(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("avio-tcp-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("key")
}

fn connect(addr: SocketAddr) -> Connection {
    let mut c = Connection::connect(addr).unwrap();
    c.set_timeout(Duration::from_millis(400)).unwrap();
    c
}

#[tokio::test(flavor = "multi_thread")]
async fn pairs_once_then_requires_the_key() {
    let file = key_file("pair");
    let addr = start(&file).await;
    let key = Key::generate().unwrap();

    let path = file.clone();
    tokio::task::spawn_blocking(move || {
        let file = path;
        // Unpaired: init says so and commands are ignored.
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Unpaired);
        assert!(c.request(SERVICE, 1, b"abc").is_err(), "unpaired dongle must not answer commands");

        // Pairing writes the key; afterwards the same connection can authenticate.
        c.pair(&key).unwrap();
        assert_eq!(Key::load(&file).unwrap().as_bytes(), key.as_bytes());
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        for _ in 0..3 {
            assert_eq!(&c.request(SERVICE, 1, b"abc").unwrap().payload[..], b"cba");
        }

        // A client with another key does not get past the handshake.
        let other = Key::generate().unwrap();
        let err = connect(addr).init(&other).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::PermissionDenied);

        // Commands without init are refused, and a second Pair needs a session.
        let mut raw = connect(addr);
        assert!(raw.request(SERVICE, 1, b"abc").is_err());
        let mut thief = connect(addr);
        let _ = thief.pair(&other);
        assert_eq!(Key::load(&file).unwrap().as_bytes(), key.as_bytes(), "key must not change");

        // Re-keying through an authenticated session works; the old key stops working.
        let newer = Key::generate().unwrap();
        let mut c = connect(addr);
        c.init(&key).unwrap();
        c.pair(&newer).unwrap();
        assert_eq!(connect(addr).init(&key).unwrap_err().kind(), ErrorKind::PermissionDenied);
        let mut c = connect(addr);
        assert_eq!(c.init(&newer).unwrap(), Init::Authenticated);
        assert_eq!(&c.request(SERVICE, 1, b"xy").unwrap().payload[..], b"yx");
    })
    .await
    .unwrap();

    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stored_key_survives_a_restart() {
    let file = key_file("restart");
    let key = Key::generate().unwrap();
    key.save(&file).unwrap();
    let addr = start(&file).await;

    tokio::task::spawn_blocking(move || {
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        assert_eq!(&c.request(SERVICE, 1, b"12").unwrap().payload[..], b"21");
    })
    .await
    .unwrap();
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);

    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[test]
fn finds_the_interface_that_routes_an_address() {
    // 0A0A0A00 is 10.10.10.0 and 00FFFFFF the /24 mask, both little endian as the kernel prints.
    let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                 wlan0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                 wlan1\t0032A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n\
                 usb0\t000A0A0A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";
    assert_eq!(route_interface(table, Ipv4Addr::new(10, 10, 10, 1)).as_deref(), Some("usb0"));
    assert_eq!(route_interface(table, Ipv4Addr::new(8, 8, 8, 8)), None);
}

#[test]
fn dead_peer_detection_sets_the_socket_options() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let socket = socket2::Socket::from(std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap());
    assert!(!socket.keepalive().unwrap(), "off until a session runs");

    enable_dead_peer_detection(&socket).unwrap();

    assert!(socket.keepalive().unwrap());
    assert_eq!(socket.tcp_keepalive_time().unwrap(), KEEPALIVE_IDLE);
    assert_eq!(socket.tcp_keepalive_interval().unwrap(), KEEPALIVE_INTERVAL);
    assert_eq!(socket.tcp_keepalive_retries().unwrap(), KEEPALIVE_PROBES);
    assert_eq!(socket.tcp_user_timeout().unwrap(), Some(USER_TIMEOUT));
}

#[tokio::test(flavor = "multi_thread")]
async fn tunnels_android_bytes_both_ways() {
    use std::io::{Read, Write};

    let file = key_file("data");
    let key = Key::generate().unwrap();
    key.save(&file).unwrap();
    let (relay, link) = StdUnixStream::pair().unwrap();
    let server = new_tcp_server("127.0.0.1:0", &file, Some("lo")).await.unwrap().with_phone_link(link).unwrap();
    let addr = server.listener.local_addr().unwrap();
    tokio::spawn(server.run(|_| None));

    tokio::task::spawn_blocking(move || {
        let mut relay = relay;
        relay.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        // Stands in for the relay: picks up the reset, then reports a fresh session.
        let relay_sim = std::thread::spawn(|| {
            while !reset_pending() {
                std::thread::sleep(Duration::from_millis(10));
            }
            avio_link_proto::commands::android::take_reset_request();
            std::thread::sleep(Duration::from_millis(100));
            avio_link_proto::commands::android::note_armed();
        });
        assert_eq!(c.open_android().unwrap(), PhoneState::Armed);
        relay_sim.join().unwrap();
        let (mut rx, mut tx) = c.into_data().unwrap();

        // Avio to phone, larger than one frame.
        let sent: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
        tx.write_all(&sent).unwrap();
        let mut got = vec![0u8; sent.len()];
        relay.read_exact(&mut got).unwrap();
        assert_eq!(got, sent);

        // Phone to Avio.
        relay.write_all(b"hello avio").unwrap();
        let mut back = [0u8; 10];
        rx.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello avio");
    })
    .await
    .unwrap();
}

// The phone state is one value for the whole process: the tests that set it take turns
static PHONE_STATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[tokio::test(flavor = "multi_thread")]
async fn tells_a_subscriber_when_the_phone_state_changes() {
    use avio_link_proto::commands::android::{phone_state, set_phone_state};

    let file = key_file("phone-events");
    let key = Key::generate().unwrap();
    key.save(&file).unwrap();
    let addr = start(&file).await;

    tokio::task::spawn_blocking(move || {
        let _turn = PHONE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        // The server checks for a change every half second.
        c.set_timeout(Duration::from_millis(1500)).unwrap();
        set_phone_state(PhoneState::None);
        assert_eq!(c.watch_phone().unwrap(), PhoneState::None);
        // Nothing changed: no event.
        assert!(c.next_phone_event().is_err());

        set_phone_state(PhoneState::Attached);
        assert_eq!(c.next_phone_event().unwrap(), PhoneState::Attached);
        set_phone_state(PhoneState::Armed);
        assert_eq!(c.next_phone_event().unwrap(), PhoneState::Armed);
        assert_eq!(phone_state(), PhoneState::Armed);
        set_phone_state(PhoneState::None);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_event_says_what_kind_of_phone_and_how_it_is_connected() {
    use avio_link_proto::commands::android::{PhoneInfo, PhoneKind, PhoneTransport, set_phone_info};

    let file = key_file("phone-events-info");
    let key = Key::generate().unwrap();
    key.save(&file).unwrap();
    let addr = start(&file).await;

    tokio::task::spawn_blocking(move || {
        let _turn = PHONE_STATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        c.set_timeout(Duration::from_millis(1500)).unwrap();
        set_phone_info(PhoneInfo::default());
        assert_eq!(c.watch_phone_info().unwrap(), PhoneInfo::default());

        let wireless = PhoneInfo {
            state: PhoneState::Attached,
            kind: PhoneKind::Android,
            transport: PhoneTransport::Wireless,
        };
        set_phone_info(wireless);
        assert_eq!(c.next_phone_info().unwrap(), wireless);
        // Same state, other connection: still an event
        let usb = PhoneInfo { transport: PhoneTransport::Usb, ..wireless };
        set_phone_info(usb);
        assert_eq!(c.next_phone_info().unwrap(), usb);
        set_phone_info(PhoneInfo::default());
    })
    .await
    .unwrap();
}

/// A bridge update replaces the running binary, so it must never be reachable without the key.
#[tokio::test(flavor = "multi_thread")]
async fn a_bridge_update_needs_an_authenticated_session() {
    use avio_link_proto::commands::system::{COMMAND_TYPE, SystemCommand, update};

    let file = key_file("update");
    let server = new_tcp_server("127.0.0.1:0", &file, Some("lo")).await.unwrap();
    let addr = server.listener.local_addr().unwrap();
    tokio::spawn(server.run(|m| avio_link_proto::run_command(&m)));
    let key = Key::generate().unwrap();

    tokio::task::spawn_blocking(move || {
        let begin = update::begin_request(100, &[0; 32]);

        // Unpaired: ignored, nothing is staged.
        let mut c = connect(addr);
        assert!(c.request(COMMAND_TYPE, SystemCommand::BridgeUpdate as u8, &begin).is_err());
        c.pair(&key).unwrap();

        // Paired, but not authenticated: the connection is dropped.
        let mut c = connect(addr);
        assert!(c.request(COMMAND_TYPE, SystemCommand::BridgeUpdate as u8, &begin).is_err());

        // Authenticated: Begin and Abort are answered (Commit is not tried: it would replace the test binary).
        let mut c = connect(addr);
        assert_eq!(c.init(&key).unwrap(), Init::Authenticated);
        let answer = c.request(COMMAND_TYPE, SystemCommand::BridgeUpdate as u8, &begin).unwrap();
        assert_eq!(answer.payload[0], update::Status::Ok as u8);
        let answer = c.request(COMMAND_TYPE, SystemCommand::BridgeUpdate as u8, &[update::Op::Abort as u8]).unwrap();
        assert_eq!(answer.payload[0], update::Status::Ok as u8);
    })
    .await
    .unwrap();
}
