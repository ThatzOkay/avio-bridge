//! Pairing with a phone that has not seen this host: the certificates a pair record holds and the
//! Lockdown `Pair` request that makes the phone trust them. The certificates have the shape
//! libimobiledevice gives them: names left empty, a self-signed CA root, and a host and a device
//! certificate (the phone's own public key) signed by that root, all SHA-256 with RSA-2048.

use std::io;

use plist::{Dictionary, Value};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_RSA_SHA256, SubjectPublicKeyInfo,
    date_time_ymd,
};

use crate::lockdown::{self, Stream};

/// The PEM files of a fresh pair record.
pub struct Certificates {
    pub root_certificate: String,
    pub root_private_key: String,
    pub host_certificate: String,
    pub host_private_key: String,
    pub device_certificate: String,
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// DER length bytes.
fn der_length(len: usize) -> Vec<u8> {
    match len {
        0..=0x7f => vec![len as u8],
        0x80..=0xff => vec![0x81, len as u8],
        _ => vec![0x82, (len >> 8) as u8, len as u8],
    }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend(der_length(body.len()));
    out.extend_from_slice(body);
    out
}

/// A PKCS#1 `RSAPublicKey` wrapped as a `SubjectPublicKeyInfo` (rsaEncryption, no parameters).
pub fn spki_from_pkcs1(pkcs1: &[u8]) -> Vec<u8> {
    const RSA_ENCRYPTION: [u8; 15] = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
    let mut bits = vec![0u8];
    bits.extend_from_slice(pkcs1);
    let mut body = RSA_ENCRYPTION.to_vec();
    body.extend(der(0x03, &bits));
    der(0x30, &body)
}

/// The phone's `DevicePublicKey` (a PEM `RSA PUBLIC KEY`, or `PUBLIC KEY`) as a `SubjectPublicKeyInfo`.
pub fn device_key_spki(pem_bytes: &[u8]) -> io::Result<Vec<u8>> {
    let block = pem::parse(pem_bytes).map_err(other)?;
    Ok(match block.tag() {
        "RSA PUBLIC KEY" => spki_from_pkcs1(block.contents()),
        "PUBLIC KEY" => block.contents().to_vec(),
        tag => return Err(other(format!("unexpected device key PEM `{tag}`"))),
    })
}

fn params(ca: bool) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    // The dongle has no battery-backed clock, so do not tie validity to it.
    p.not_before = date_time_ymd(2020, 1, 1);
    p.not_after = date_time_ymd(2120, 1, 1);
    if ca {
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    } else {
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyEncipherment];
    }
    p
}

/// Builds the root, host and device certificates for a phone with this public key (`SubjectPublicKeyInfo` DER).
pub fn generate(device_spki: &[u8]) -> io::Result<Certificates> {
    let root_key = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(other)?;
    let host_key = KeyPair::generate_for(&PKCS_RSA_SHA256).map_err(other)?;
    let device_key = SubjectPublicKeyInfo::from_der(device_spki).map_err(other)?;

    let root_params = params(true);
    let root = root_params.self_signed(&root_key).map_err(other)?;
    let issuer = Issuer::from_params(&root_params, &root_key);
    let host = params(false).signed_by(&host_key, &issuer).map_err(other)?;
    let device = params(false).signed_by(&device_key, &issuer).map_err(other)?;
    Ok(Certificates {
        root_certificate: root.pem(),
        root_private_key: root_key.serialize_pem(),
        host_certificate: host.pem(),
        host_private_key: host_key.serialize_pem(),
        device_certificate: device.pem(),
    })
}

/// The phone's public key, readable before pairing.
pub fn device_public_key(stream: &mut dyn Stream) -> io::Result<Vec<u8>> {
    match lockdown::get_value(stream, "DevicePublicKey")? {
        Value::Data(bytes) => Ok(bytes),
        _ => Err(other("DevicePublicKey is not data")),
    }
}

/// Sends `Pair`. The phone answers `PasswordProtected` while it is locked and a pairing error until the
/// user taps Trust; those come back as errors the caller can retry on.
pub fn pair(stream: &mut dyn Stream, certificates: &Certificates, host_id: &str, system_buid: &str) -> io::Result<()> {
    let mut record = Dictionary::new();
    record.insert("DeviceCertificate".into(), Value::Data(certificates.device_certificate.clone().into_bytes()));
    record.insert("HostCertificate".into(), Value::Data(certificates.host_certificate.clone().into_bytes()));
    record.insert("RootCertificate".into(), Value::Data(certificates.root_certificate.clone().into_bytes()));
    record.insert("HostID".into(), host_id.into());
    record.insert("SystemBUID".into(), system_buid.into());
    let mut options = Dictionary::new();
    options.insert("ExtendedPairingErrors".into(), true.into());
    lockdown::exchange(stream, "Pair", [("PairRecord", Value::Dictionary(record)), ("PairingOptions", Value::Dictionary(options))])?;
    Ok(())
}

/// A fresh uppercase UUID (version 4) for the host.
pub fn new_host_id() -> io::Result<String> {
    use std::io::Read;
    let mut b = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02X}")).collect();
    Ok(format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use x509_parser::prelude::{FromDer, X509Certificate};

    fn phone_key() -> (KeyPair, Vec<u8>) {
        let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
        let spki = spki_from_pkcs1(key.public_key_raw());
        (key, spki)
    }

    #[test]
    fn pkcs1_key_wraps_into_a_spki_rcgen_accepts() {
        let (key, spki) = phone_key();
        let info = SubjectPublicKeyInfo::from_der(&spki).unwrap();
        assert_eq!(rcgen::PublicKeyData::der_bytes(&info), rcgen::PublicKeyData::der_bytes(&key));
    }

    #[test]
    fn device_key_arrives_as_pkcs1_pem() {
        let (key, spki) = phone_key();
        let pem = pem::encode(&pem::Pem::new("RSA PUBLIC KEY", key.public_key_raw().to_vec()));
        assert_eq!(device_key_spki(pem.as_bytes()).unwrap(), spki);
    }

    #[test]
    fn certificates_chain_to_the_root_and_carry_the_phones_key() {
        let (key, spki) = phone_key();
        let c = generate(&spki).unwrap();
        let der = |p: &str| pem::parse(p).unwrap().into_contents();
        let (root_der, host_der, device_der) = (der(&c.root_certificate), der(&c.host_certificate), der(&c.device_certificate));
        let root = X509Certificate::from_der(&root_der).unwrap().1;
        let host = X509Certificate::from_der(&host_der).unwrap().1;
        let device = X509Certificate::from_der(&device_der).unwrap().1;

        assert!(root.is_ca());
        assert!(!host.is_ca() && !device.is_ca());
        assert_eq!(root.subject().iter().count(), 0, "names stay empty");
        root.verify_signature(None).unwrap();
        host.verify_signature(Some(root.public_key())).unwrap();
        device.verify_signature(Some(root.public_key())).unwrap();
        assert_eq!(device.public_key().subject_public_key.data.as_ref(), key.public_key_raw());
    }

    #[test]
    fn host_ids_are_uppercase_v4_uuids() {
        let id = new_host_id().unwrap();
        assert_eq!(id.len(), 36);
        assert_eq!(id, id.to_uppercase());
        assert_eq!(&id[14..15], "4");
    }
}
