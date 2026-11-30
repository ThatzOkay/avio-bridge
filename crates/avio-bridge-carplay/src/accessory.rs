//! Fills in [`Accessory`] from what the dongle knows about itself: the Bluetooth address, the
//! hostapd configuration of the Wi-Fi access point and the address of the Wi-Fi interface.

use std::{fs, io};

use crate::session::{Accessory, Transport, Wifi};

const HOSTAPD_CONF: &str = "/etc/hostapd.conf";
const BT_ADDRESS: &str = "/sys/class/bluetooth/hci0/address";
const WIFI_INTERFACE: &str = "wlan0";
const AIRPLAY_PORT: u32 = 7000;
const SOURCE_VERSION: &str = "950.7.1";

pub fn parse_mac(text: &str) -> Option<[u8; 6]> {
    let mut mac = [0u8; 6];
    let mut parts = text.trim().split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

/// The EUI-64 link-local address of an interface (`ac:83:f3:15:62:f1` is `fe80::ae83:f3ff:fe15:62f1`).
pub fn link_local(mac: [u8; 6]) -> String {
    format!(
        "fe80::{:x}:{:x}:{:x}:{:x}",
        u16::from_be_bytes([mac[0] ^ 0x02, mac[1]]),
        u16::from_be_bytes([mac[2], 0xff]),
        u16::from_be_bytes([0xfe, mac[3]]),
        u16::from_be_bytes([mac[4], mac[5]]),
    )
}

/// Reads `ssid`, `wpa_passphrase` and `channel` from a hostapd configuration; commented lines are skipped.
pub fn parse_hostapd(text: &str) -> Option<Wifi> {
    let (mut ssid, mut passphrase, mut channel) = (None, None, None);
    for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
        match line.split_once('=') {
            Some(("ssid", v)) => ssid = Some(v.to_string()),
            Some(("wpa_passphrase", v)) => passphrase = Some(v.to_string()),
            Some(("channel", v)) => channel = v.trim().parse().ok(),
            _ => {}
        }
    }
    Some(Wifi { ssid: ssid?, passphrase: passphrase?, channel: channel? })
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

/// Reads the accessory description on the dongle. `name` is what the phone shows.
pub fn discover(name: &str) -> io::Result<Accessory> {
    let bt_mac = parse_mac(&fs::read_to_string(BT_ADDRESS)?).ok_or_else(|| invalid("Bluetooth address"))?;
    let wifi = parse_hostapd(&fs::read_to_string(HOSTAPD_CONF)?).ok_or_else(|| invalid("hostapd.conf"))?;
    let wlan_text = fs::read_to_string(format!("/sys/class/net/{WIFI_INTERFACE}/address"))?;
    let wlan_mac = parse_mac(&wlan_text).ok_or_else(|| invalid("Wi-Fi address"))?;
    Ok(Accessory {
        name: name.to_string(),
        transport: Transport::Wireless { bt_mac, wifi, ip: link_local(wlan_mac) },
        port: AIRPLAY_PORT,
        device_id: wlan_text.trim().to_string(),
        public_key: "00".into(),
        source_version: SOURCE_VERSION.into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_flips_the_universal_bit() {
        assert_eq!(link_local(parse_mac("ac:83:f3:15:62:f1").unwrap()), "fe80::ae83:f3ff:fe15:62f1");
    }

    #[test]
    fn rejects_malformed_addresses() {
        assert!(parse_mac("ac:83:f3:15:62").is_none());
        assert!(parse_mac("ac:83:f3:15:62:f1:00").is_none());
        assert!(parse_mac("zz:83:f3:15:62:f1").is_none());
    }

    #[test]
    fn reads_the_stock_hostapd_config() {
        let conf = "interface=wlan0\nssid=AUDI MMIEE\nwpa_passphrase=12345678\n#channel=11\nhw_mode=a\nchannel=36\n";
        let wifi = parse_hostapd(conf).unwrap();
        assert_eq!((wifi.ssid.as_str(), wifi.passphrase.as_str(), wifi.channel), ("AUDI MMIEE", "12345678", 36));
        assert!(parse_hostapd("ssid=x\n").is_none());
    }
}
