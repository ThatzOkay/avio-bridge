// The message sequence follows LIVI's accessory bring-up (livi-helper-stack, GPL-3.0-or-later,
// Copyright 2025-2026 Lasse Heitgres). Based on LIVI by Lasse Heitgres.

//! One iAP2 accessory session with an iPhone over any byte stream (Bluetooth RFCOMM, or the
//! USB carkit stream): link sync, MFi authentication, identification and the CarPlay start.
//! The loop is blocking and `poll(2)` driven; time and I/O come from the caller's descriptor.

use std::{
    io,
    os::fd::{AsRawFd, OwnedFd},
    time::{Duration, Instant},
};

use iap2_csm::{
    CSM_START, CsmMessage,
    messages::{
        authentication::{AuthenticationCertificate, AuthenticationResponse, RequestAuthenticationChallengeResponse},
        car_play::{CarPlayStartSession, CarPlayStartSessionWiredAttributes, CarPlayStartSessionWirelessAttributes},
        power::PowerSourceUpdate,
        identification::{
            BluetoothTransportComponent, ExternalAccessoryProtocol, IdentificationInformation, MatchAction,
            PowerProvidingCapability, USBHostTransportComponent, WirelessCarPlayTransportComponent,
        },
        wifi::{AccessoryWiFiConfigurationInformation, AccessoryWiFiSecurityType},
    },
};
use iap2_link::{CONTROL_SESSION_ID, Event, LinkConfig, LinkEngine, LinkState};

/// What the MFi chip does for the session.
pub trait Auth {
    fn certificate(&mut self) -> Result<Vec<u8>, String>;
    fn sign(&mut self, challenge: &[u8]) -> Result<Vec<u8>, String>;
    /// Protocol major of the chip; 3 means the chip supports mutual authentication.
    fn protocol_major(&mut self) -> u8;
}

#[derive(Clone, Debug)]
pub struct Wifi {
    pub ssid: String,
    pub passphrase: String,
    pub channel: u8,
}

/// How the phone reaches the CarPlay (AirPlay) side. Everything that differs between the
/// transports lives behind this: the iAP2 session itself is the same byte stream either way.
#[derive(Clone, Debug)]
pub enum Transport {
    /// Bluetooth RFCOMM for iAP2, then the phone joins the dongle's Wi-Fi.
    Wireless {
        bt_mac: [u8; 6],
        wifi: Wifi,
        /// Link-local IPv6 address of the Wi-Fi interface the phone is sent to.
        ip: String,
    },
    /// The phone is a USB device (configuration with USBMUX and CDC-NCM); iAP2 runs over the
    /// TLS-wrapped `com.apple.carkit.service` stream and the phone connects over the NCM link.
    Wired {
        /// CDC-NCM data interface number in the phone's active configuration.
        ncm_interface: u8,
        /// Link-local IPv6 address of the dongle's side of the NCM link (`usb0`).
        ip: String,
    },
}

impl Transport {
    fn ip(&self) -> &str {
        match self {
            Self::Wireless { ip, .. } | Self::Wired { ip, .. } => ip,
        }
    }
}

/// Everything the accessory tells the phone about itself.
#[derive(Clone, Debug)]
pub struct Accessory {
    pub name: String,
    pub transport: Transport,
    pub port: u32,
    pub device_id: String,
    pub public_key: String,
    pub source_version: String,
}

const SENT: &[u16] = &[
    0xA101, 0x5703, 0x5000, 0x5002, 0x5003, 0x5200, 0x5203, 0xFFFB, 0xAE00, 0xAE02, 0x4157, 0x4159, 0x4154, 0x4156,
    0x4301,
];
const RECEIVED: &[u16] = &[
    0xEA00, 0xEA01, 0xA100, 0xA102, 0x4E0D, 0x4E0E, 0x5702, 0x5001, 0x5201, 0x5202, 0x5204, 0xFFFA, 0xFFFC, 0xAE01,
    0x4158, 0x4155, 0x4E0B, 0x4300,
];
/// What older iPhones accept when they reject the full lists (see DiPlay 0.2.17).
const SENT_MIN: &[u16] = &[0x5703, 0x4301, 0xAE00, 0xAE02];
const RECEIVED_MIN: &[u16] = &[0x5702, 0x4300, 0x4E0D, 0x4E0E, 0xAE01];

/// `PowerSourceUpdate`: the accessory tells the phone what current it can give.
const POWER_SOURCE_UPDATE: u16 = 0xAE03;
/// Current the dongle offers a wired phone, in mA. The USB-A port is an external 5 V supply, not a limit of its own.
const WIRED_AVAILABLE_MA: u16 = 1000;

fn ids(messages: &[u16]) -> Vec<u8> {
    messages.iter().flat_map(|m| m.to_be_bytes()).collect()
}

fn identification(acc: &Accessory, minimal: bool) -> IdentificationInformation {
    let (sent, received) = if minimal { (SENT_MIN, RECEIVED_MIN) } else { (SENT, RECEIVED) };
    let wired = matches!(acc.transport, Transport::Wired { .. });
    let mut sent = sent.to_vec();
    if wired {
        sent.push(POWER_SOURCE_UPDATE);
    }
    IdentificationInformation {
        name: acc.name.clone(),
        model_identifier: "Avio Link".into(),
        manufacturer: "Avio".into(),
        serial_number: "0000001".into(),
        firmware_version: env!("CARGO_PKG_VERSION").into(),
        hardware_version: "1.0".into(),
        messages_sent_by_accessory: ids(&sent),
        messages_received_from_accessory: ids(received),
        // A wired phone charges from the dongle; without this it is told no power is provided.
        power_providing_capability: if wired { PowerProvidingCapability::Advanced } else { PowerProvidingCapability::None },
        maximum_current_drawn_from_device: 20,
        supported_external_accessory_protocol: vec![ExternalAccessoryProtocol {
            id: 1,
            name: "nl.avio.link".into(),
            match_action: MatchAction::NoActionNoCommunication,
            native_transport_component_identifier: None,
            car_play: false,
        }],
        app_match_team_id: None,
        current_language: "en".into(),
        supported_language: vec!["en".into()],
        serial_transport_component: vec![],
        usb_device_transport_component: vec![],
        usb_host_transport_component: match &acc.transport {
            Transport::Wired { ncm_interface, .. } => vec![USBHostTransportComponent {
                id: 0,
                name: "USBHostTransport".into(),
                // The phone rejects the component without this marker (verified on iOS 15.8.4).
                supports_iap2_connection: true,
                car_play_interface_number: Some(*ncm_interface),
                supports_car_play: true,
                theme_asset_identifier: None,
            }],
            Transport::Wireless { .. } => vec![],
        },
        bluetooth_transport_component: match &acc.transport {
            Transport::Wireless { bt_mac, .. } => vec![BluetoothTransportComponent {
                id: 0,
                name: "blue".into(),
                supports_iap2_connection: true,
                bluetooth_transport_mac: bt_mac.to_vec(),
            }],
            Transport::Wired { .. } => vec![],
        },
        vehicle_information_component: None,
        vehicle_status_component: None,
        location_information_component: None,
        wireless_car_play_transport_component: match &acc.transport {
            Transport::Wireless { wifi, .. } => Some(WirelessCarPlayTransportComponent {
                id: 1,
                name: wifi.ssid.clone(),
                supports_iap2_connection: true,
                supports_car_play: true,
                theme_asset_identifier: None,
            }),
            Transport::Wired { .. } => None,
        },
        route_guidance_display_component: vec![],
    }
}

fn start_session(acc: &Accessory, mutual: bool) -> CarPlayStartSession {
    let (wired_attributes, wireless_attributes) = match &acc.transport {
        Transport::Wireless { wifi, ip, .. } => (
            None,
            Some(CarPlayStartSessionWirelessAttributes {
                wifi_ssid: Some(wifi.ssid.clone()),
                passphrase: Some(wifi.passphrase.clone()),
                channel: Some(wifi.channel),
                ip_address: vec![ip.clone()],
                security_type: None,
            }),
        ),
        Transport::Wired { ip, .. } => (Some(CarPlayStartSessionWiredAttributes { ip_address: vec![ip.clone()] }), None),
    };
    CarPlayStartSession {
        wired_attributes,
        wireless_attributes,
        port: Some(acc.port),
        device_identifier: Some(acc.device_id.clone()),
        public_key: Some(acc.public_key.clone()),
        source_version: Some(acc.source_version.clone()),
        sdk_version: None,
        asset: None,
        supports_mutual_authentication: mutual.then_some(true),
    }
}

/// Splits the control session's byte stream into `@@` framed messages.
#[derive(Default)]
struct Frames(Vec<u8>);

impl Frames {
    fn next(&mut self) -> Option<Vec<u8>> {
        loop {
            let start = self
                .0
                .windows(2)
                .position(|w| u16::from_be_bytes([w[0], w[1]]) == CSM_START)
                .unwrap_or(self.0.len().saturating_sub(1));
            self.0.drain(..start);
            if self.0.len() < 6 {
                return None;
            }
            let len = usize::from(u16::from_be_bytes([self.0[2], self.0[3]]));
            if len < 6 {
                self.0.drain(..1);
                continue;
            }
            if self.0.len() < len {
                return None;
            }
            return Some(self.0.drain(..len).collect());
        }
    }
}

fn message_id(frame: &[u8]) -> u16 {
    u16::from_be_bytes([frame[4], frame[5]])
}

fn set_nonblocking(fd: i32) {
    // SAFETY: fcntl on a descriptor the caller owns.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

fn wait(fd: i32, writable: bool, timeout: Duration) -> io::Result<bool> {
    let mut p = libc::pollfd { fd, events: if writable { libc::POLLOUT } else { libc::POLLIN }, revents: 0 };
    // SAFETY: p is one valid pollfd.
    let n = unsafe { libc::poll(&mut p, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(false) } else { Err(e) };
    }
    Ok(n > 0)
}

fn read_fd(fd: i32, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

fn write_fd(fd: i32, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: buf is valid for buf.len() bytes.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n < 0 { Err(io::Error::last_os_error()) } else { Ok(n as usize) }
}

/// Runs a CarPlay accessory session over `fd` until the phone goes away or it fails.
/// `on_started` is called when the phone has been told to start CarPlay.
pub fn run(
    fd: OwnedFd,
    acc: &Accessory,
    auth: &mut dyn Auth,
    log: &dyn Fn(&str),
    on_started: &dyn Fn(),
) -> Result<(), String> {
    let raw = fd.as_raw_fd();
    set_nonblocking(raw);
    let started = Instant::now();
    let now = || started.elapsed().as_millis() as u64;
    let mut engine = LinkEngine::new(LinkConfig { max_outstanding: 4, control_version: 2, ..LinkConfig::default() });
    engine.start(false, now());
    let mut pending = engine.take_output();
    let mut frames = Frames::default();
    let mut cert: Option<Vec<u8>> = None;
    let mut identified_minimal = false;
    let mut buf = [0u8; 4096];

    loop {
        // write what the engine has
        while !pending.is_empty() {
            match write_fd(raw, &pending) {
                Ok(n) => {
                    pending.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(raw, true, Duration::from_millis(200)).map_err(|e| e.to_string())?;
                }
                Err(e) => return Err(format!("write: {e}")),
            }
        }
        let sleep = engine.next_deadline().map_or(Duration::from_secs(5), |d| Duration::from_millis(d.saturating_sub(now())));
        if wait(raw, false, sleep.min(Duration::from_secs(5))).map_err(|e| e.to_string())? {
            match read_fd(raw, &mut buf) {
                Ok(0) => engine.feed_eof(),
                Ok(n) => engine.feed(&buf[..n], now()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(format!("read: {e}")),
            }
        }
        engine.advance_time(now());

        let mut outgoing: Vec<Vec<u8>> = Vec::new();
        while let Some(event) = engine.poll_event() {
            match event {
                Event::Control(bytes) => {
                    frames.0.extend_from_slice(&bytes);
                    while let Some(frame) = frames.next() {
                        handle(&frame, acc, auth, &mut cert, &mut identified_minimal, &mut outgoing, log, on_started)?;
                    }
                }
                Event::Dead { reason } => {
                    return match reason {
                        Some(r) => Err(format!("link dead: {r}")),
                        None => Ok(()),
                    };
                }
                _ => {}
            }
        }
        for message in outgoing {
            engine.send(CONTROL_SESSION_ID, message, now());
        }
        pending.extend(engine.take_output());
        if engine.state() == LinkState::Dead {
            return Ok(());
        }
    }
}

fn handle(
    frame: &[u8],
    acc: &Accessory,
    auth: &mut dyn Auth,
    cert: &mut Option<Vec<u8>>,
    minimal: &mut bool,
    out: &mut Vec<Vec<u8>>,
    log: &dyn Fn(&str),
    started: &dyn Fn(),
) -> Result<(), String> {
    let id = message_id(frame);
    match id {
        0x1D00 => {
            log("StartIdentification: sending IdentificationInformation");
            out.push(identification(acc, *minimal).encode());
        }
        0x1D02 => log("identification accepted"),
        0x1D03 => {
            log(&format!("identification rejected: {:02x?}", &frame[6..]));
            if *minimal {
                return Err("the phone rejected even the minimal identification".into());
            }
            *minimal = true;
            out.push(identification(acc, true).encode());
        }
        0xAA00 => {
            if cert.is_none() {
                *cert = Some(auth.certificate()?);
            }
            log("ReqAuthCert: sending the certificate");
            out.push(AuthenticationCertificate { certificate: cert.clone().unwrap_or_default() }.encode());
        }
        0xAA02 => {
            let request = RequestAuthenticationChallengeResponse::decode(frame).map_err(|e| e.to_string())?;
            let started = Instant::now();
            let response = auth.sign(&request.challenge)?;
            log(&format!("signed a {} byte challenge in {:?}", request.challenge.len(), started.elapsed()));
            out.push(AuthenticationResponse { response }.encode());
        }
        0xAA05 => {
            log("authentication succeeded");
            if matches!(acc.transport, Transport::Wired { .. }) {
                log(&format!("offering the phone {WIRED_AVAILABLE_MA} mA"));
                out.push(
                    PowerSourceUpdate {
                        available_current_for_device: Some(WIRED_AVAILABLE_MA),
                        device_battery_should_charge_if_power_is_present: Some(true),
                    }
                    .encode(),
                );
            }
        }
        0xAA04 => return Err("the phone reports authentication failed".into()),
        0x5702 => match &acc.transport {
            Transport::Wireless { wifi, .. } => {
                log("phone asks for the Wi-Fi configuration");
                out.push(
                    AccessoryWiFiConfigurationInformation {
                        ssid: Some(wifi.ssid.clone()),
                        passphrase: Some(wifi.passphrase.clone()),
                        security_type: AccessoryWiFiSecurityType::Wpa2OrWpa3Transition,
                        channel: wifi.channel,
                    }
                    .encode(),
                );
            }
            Transport::Wired { .. } => log("ignoring a Wi-Fi configuration request on the wired transport"),
        },
        0x4300 => {
            let mutual = auth.protocol_major() == 3;
            log(&format!("CarPlayAvailability {:02x?}: sending CarPlayStartSession to {} port {}", &frame[6..], acc.transport.ip(), acc.port));
            out.push(start_session(acc, mutual).encode());
            started();
        }
        other => log(&format!("message {other:#06x} ({} bytes)", frame.len())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_frames_across_chunks() {
        let mut f = Frames::default();
        f.0.extend_from_slice(&[0x40, 0x40, 0x00, 0x06, 0xA1]);
        assert!(f.next().is_none());
        f.0.extend_from_slice(&[0x00, 0x40, 0x40, 0x00, 0x06, 0x1D, 0x00]);
        assert_eq!(message_id(&f.next().unwrap()), 0xA100);
        assert_eq!(message_id(&f.next().unwrap()), 0x1D00);
        assert!(f.next().is_none());
    }

    #[test]
    fn wired_identifies_as_usb_host_with_the_ncm_interface() {
        let acc = Accessory {
            name: "Avio".into(),
            transport: Transport::Wired { ncm_interface: 3, ip: "fe80::1".into() },
            port: 7000,
            device_id: "02:00:00:00:00:01".into(),
            public_key: "00".into(),
            source_version: "950.7.1".into(),
        };
        let id = identification(&acc, true);
        assert_eq!(id.power_providing_capability, PowerProvidingCapability::Advanced);
        assert!(id.messages_sent_by_accessory.chunks(2).any(|m| m == POWER_SOURCE_UPDATE.to_be_bytes()));
        assert_eq!(id.usb_host_transport_component.len(), 1);
        assert_eq!(id.usb_host_transport_component[0].car_play_interface_number, Some(3));
        assert!(id.bluetooth_transport_component.is_empty() && id.wireless_car_play_transport_component.is_none());
        let start = start_session(&acc, false);
        assert_eq!(start.wired_attributes.unwrap().ip_address, vec!["fe80::1".to_string()]);
        assert!(start.wireless_attributes.is_none());
    }

    #[test]
    fn identification_lists_fit_the_minimal_form() {
        let acc = Accessory {
            name: "Avio".into(),
            transport: Transport::Wireless {
                bt_mac: [1; 6],
                wifi: Wifi { ssid: "s".into(), passphrase: "p".into(), channel: 36 },
                ip: "fe80::1".into(),
            },
            port: 7000,
            device_id: "02:00:00:00:00:01".into(),
            public_key: "00".into(),
            source_version: "950.7.1".into(),
        };
        let full = identification(&acc, false).encode();
        let minimal = identification(&acc, true).encode();
        assert!(minimal.len() < full.len());
        assert_eq!(message_id(&full), 0x1D01);
    }
}
