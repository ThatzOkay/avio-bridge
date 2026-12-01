//! Hardware check for an existing pair record: Lockdown session over TLS, then the CarKit service over TLS.
//! Usage: tls_probe <pair-record-dir>   (HostID, RootCertificate.pem, RootPrivateKey.pem, DeviceCertificate.pem)

use std::{fs, path::Path, time::Duration};

use avio_usbmux::{
    Mux, NusbBulk,
    lockdown::{self, MuxStream, PORT},
    tls::{Identity, TlsStream},
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};

const SERVICE: &str = "com.apple.carkit.service";
const SYSTEM_CONFIGURATION: &str = "/var/lib/lockdown/SystemConfiguration.plist";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::args().nth(1).ok_or("usage: tls_probe <pair-record-dir>")?;
    let dir = Path::new(&dir);
    let host_id = fs::read_to_string(dir.join("HostID"))?.trim().to_uppercase();
    let identity = Identity {
        device_certificate: CertificateDer::from_pem_slice(&fs::read(dir.join("DeviceCertificate.pem"))?)?,
        root_certificate: CertificateDer::from_pem_slice(&fs::read(dir.join("RootCertificate.pem"))?)?,
        root_private_key: PrivateKeyDer::from_pem_slice(&fs::read(dir.join("RootPrivateKey.pem"))?)?,
    };
    let buid = plist::Value::from_file(SYSTEM_CONFIGURATION)?
        .into_dictionary()
        .and_then(|d| d.get("SystemBUID").and_then(plist::Value::as_string).map(str::to_string))
        .ok_or("no SystemBUID")?;

    let mut mux = Mux::start(NusbBulk::open()?)?;
    let id = mux.connect(PORT, Duration::from_secs(3))?;
    let mut plain = MuxStream { mux: &mut mux, id };
    let ssl = lockdown::start_session(&mut plain, &host_id, &buid)?;
    println!("StartSession ok, SSL={ssl}");
    let service = {
        let mut tls = TlsStream::connect(plain, &identity)?;
        println!("lockdown TLS handshake ok");
        lockdown::start_service(&mut tls, SERVICE)?
    };
    println!("StartService {SERVICE}: port {} ssl={}", service.port, service.ssl);

    let id = mux.connect(service.port, Duration::from_secs(3))?;
    let _tls = TlsStream::connect(MuxStream { mux: &mut mux, id }, &identity)?;
    println!("service TLS handshake ok");
    Ok(())
}
