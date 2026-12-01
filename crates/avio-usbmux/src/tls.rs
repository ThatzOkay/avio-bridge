//! TLS over a lockdown stream. The phone presents the device certificate from the pair record and
//! wants the pairing root certificate as the client identity, so the server is checked by pinning that
//! one certificate instead of by a trust chain (the pair-record certificates have empty names).

use std::{
    io::{self, Read, Write},
    sync::Arc,
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as TlsError, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, aws_lc_rs, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
};

use crate::lockdown::Stream;

/// What the phone's pairing gave us: the certificate to pin and the identity to answer with.
pub struct Identity {
    pub device_certificate: CertificateDer<'static>,
    pub root_certificate: CertificateDer<'static>,
    pub root_private_key: PrivateKeyDer<'static>,
}

#[derive(Debug)]
struct Pinned {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        if end_entity.as_ref() == self.certificate.as_ref() {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(TlsError::General("the phone's certificate is not the paired device certificate".into()))
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

fn tls_error(e: TlsError) -> io::Error {
    io::Error::other(format!("tls: {e}"))
}

pub struct TlsStream<S: Stream> {
    inner: S,
    conn: ClientConnection,
}

struct Sink<'a, S: Stream>(&'a mut S);

impl<S: Stream> Write for Sink<'_, S> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.0.send(data)?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<S: Stream> TlsStream<S> {
    /// Runs the handshake as a client, presenting `identity` and requiring the pinned device certificate.
    pub fn connect(inner: S, identity: &Identity) -> io::Result<Self> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .map_err(tls_error)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Pinned { certificate: identity.device_certificate.clone(), provider }))
            .with_client_auth_cert(vec![identity.root_certificate.clone()], identity.root_private_key.clone_key())
            .map_err(tls_error)?;
        let name = ServerName::try_from("lockdown").map_err(|e| io::Error::other(e.to_string()))?;
        let conn = ClientConnection::new(Arc::new(config), name).map_err(tls_error)?;
        let mut stream = Self { inner, conn };
        while stream.conn.is_handshaking() {
            stream.flush_tls()?;
            if stream.conn.is_handshaking() {
                stream.read_tls(Duration::from_secs(8))?;
            }
        }
        stream.flush_tls()?;
        Ok(stream)
    }

    fn flush_tls(&mut self) -> io::Result<()> {
        while self.conn.wants_write() {
            self.conn.write_tls(&mut Sink(&mut self.inner))?;
        }
        Ok(())
    }

    /// Takes one receive from the transport into the TLS state; `Ok(false)` when the transport is at its end.
    fn read_tls(&mut self, timeout: Duration) -> io::Result<bool> {
        let mut buf = [0u8; 4096];
        let n = self.inner.recv(&mut buf, timeout)?;
        if n == 0 {
            return Ok(false);
        }
        self.conn.read_tls(&mut &buf[..n])?;
        self.conn.process_new_packets().map_err(|e| {
            let _ = self.flush_tls();
            tls_error(e)
        })?;
        Ok(true)
    }
}

impl<S: Stream> Stream for TlsStream<S> {
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        self.conn.writer().write_all(data)?;
        self.flush_tls()
    }

    fn recv(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        loop {
            match self.conn.reader().read(buf) {
                Ok(n) => return Ok(n),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if !self.read_tls(timeout)? {
                        return Ok(0);
                    }
                    self.flush_tls()?;
                }
                // a close without close_notify is how the phone ends some services
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                Err(e) => return Err(e),
            }
        }
    }
}
