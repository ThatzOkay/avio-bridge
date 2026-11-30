//! The pairing the phone trusts: its certificates and the host's identity, kept in a directory with the
//! file names libimobiledevice-style tools use.

use std::{fs, io, path::Path};

use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

use crate::tls::Identity;

const SYSTEM_CONFIGURATION: &str = "/var/lib/lockdown/SystemConfiguration.plist";

pub struct PairRecord {
    /// Uppercase UUID; the phone only accepts the spelling it was paired with.
    pub host_id: String,
    pub system_buid: String,
    pub identity: Identity,
}

fn invalid(what: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_string())
}

impl PairRecord {
    /// Reads `HostID`, `DeviceCertificate.pem`, `RootCertificate.pem` and `RootPrivateKey.pem` from `dir`
    /// and the `SystemBUID` of this dongle from its lockdown configuration.
    pub fn load(dir: &Path) -> io::Result<Self> {
        let pem = |name: &str| fs::read(dir.join(name));
        let identity = Identity {
            device_certificate: CertificateDer::from_pem_slice(&pem("DeviceCertificate.pem")?).map_err(invalid)?,
            root_certificate: CertificateDer::from_pem_slice(&pem("RootCertificate.pem")?).map_err(invalid)?,
            root_private_key: PrivateKeyDer::from_pem_slice(&pem("RootPrivateKey.pem")?).map_err(invalid)?,
        };
        let host_id = fs::read_to_string(dir.join("HostID"))?.trim().to_uppercase();
        let system_buid = plist::Value::from_file(SYSTEM_CONFIGURATION)
            .map_err(invalid)?
            .into_dictionary()
            .and_then(|d| d.get("SystemBUID").and_then(plist::Value::as_string).map(str::to_string))
            .ok_or_else(|| invalid("no SystemBUID in the lockdown configuration"))?;
        Ok(Self { host_id, system_buid, identity })
    }
}
