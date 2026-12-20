// phinet-core/src/link_tls.rs
//! # TLS on every link
//!
//! Tor runs every relay-to-relay and client-to-relay connection inside TLS
//! (tor-spec §2). The TLS layer authenticates nothing that matters to Tor;
//! identity is proven inside it. What it buys is a connection that, on the
//! wire, is an ordinary TLS session: a censor or a passive observer sees a
//! ClientHello, a certificate and encrypted records, the same as for any
//! web site, rather than a protocol of its own to fingerprint and block.
//!
//! ΦNET links used to open with a length-prefixed JSON message in the clear
//! (`{"PowChallenge":{"challenge":…,"min_bits":256,…}}`), which a single
//! byte pattern identifies. Now the whole link handshake runs inside TLS.
//!
//! As in Tor:
//! * each node makes a fresh self-signed certificate for a random
//!   `www.<random>.com` name when it starts;
//! * the dialler sends a random name of the same shape as SNI and accepts
//!   any certificate. That is safe because the TLS layer isn't trusted for
//!   identity: the link handshake inside it is a signed X25519 exchange
//!   (`identity::link_transcript`), so a man in the middle who terminates
//!   TLS still can't read or join the link.
//!
//! For censorship that blocks TLS to unknown hosts, pluggable transports
//! (`transport.rs`) wrap the TLS bytes in turn.

use crate::{Error, Result};
use rand::Rng;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::rustls;

/// A `www.<8–20 random letters>.com` name, the shape Tor uses for its
/// link certificates and SNI.
pub fn random_hostname() -> String {
    let mut rng = rand::thread_rng();
    let n = rng.gen_range(8..=20);
    let label: String = (0..n).map(|_| (b'a' + rng.gen_range(0..26)) as char).collect();
    format!("www.{label}.com")
}

/// rustls marks the ring provider deprecated because it lacks the hybrid
/// post-quantum key exchange. That exchange would protect only the TLS
/// wrapper; the link's own keys come from the signed X25519 handshake
/// inside it, so ring's portability wins here.
#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// One node's TLS state: its certificate (made at startup) and the client
/// configuration it dials with.
pub struct LinkTls {
    acceptor: tokio_rustls::TlsAcceptor,
    connector: tokio_rustls::TlsConnector,
}

impl LinkTls {
    pub fn new() -> Result<Self> {
        let host = random_hostname();
        let key = rcgen::KeyPair::generate()
            .map_err(|e| Error::Crypto(format!("link cert key: {e}")))?;
        let params = rcgen::CertificateParams::new(vec![host])
            .map_err(|e| Error::Crypto(format!("link cert params: {e}")))?;
        let cert = params.self_signed(&key)
            .map_err(|e| Error::Crypto(format!("link cert: {e}")))?;
        let der_key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())
            .map_err(|e| Error::Crypto(format!("link cert key der: {e}")))?;

        let server = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Crypto(format!("tls versions: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], der_key)
            .map_err(|e| Error::Crypto(format!("tls server config: {e}")))?;

        let client = rustls::ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::Crypto(format!("tls versions: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCert(provider())))
            .with_no_client_auth();

        Ok(Self {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
            connector: tokio_rustls::TlsConnector::from(Arc::new(client)),
        })
    }

    /// Server side of a link: complete the TLS handshake on `s`.
    pub async fn accept<S>(&self, s: S) -> Result<tokio_rustls::server::TlsStream<S>>
    where S: AsyncRead + AsyncWrite + Unpin {
        self.acceptor.accept(s).await.map_err(|e| Error::Handshake(format!("tls accept: {e}")))
    }

    /// Dialling side: TLS to the peer under a random SNI.
    pub async fn connect<S>(&self, s: S) -> Result<tokio_rustls::client::TlsStream<S>>
    where S: AsyncRead + AsyncWrite + Unpin {
        let name = rustls::pki_types::ServerName::try_from(random_hostname())
            .map_err(|e| Error::Handshake(format!("tls sni: {e}")))?;
        self.connector.connect(name, s).await.map_err(|e| Error::Handshake(format!("tls connect: {e}")))
    }
}

/// Accepts any certificate. Identity is proven by the signed link
/// handshake inside TLS, not by the certificate (see the module docs).
/// Handshake signatures are still checked, so the TLS session is a real
/// one with the holder of that certificate's key.
#[derive(Debug)]
struct AnyCert(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn hostnames_look_like_toris() {
        for _ in 0..50 {
            let h = random_hostname();
            let label = h.strip_prefix("www.").and_then(|r| r.strip_suffix(".com")).unwrap();
            assert!((8..=20).contains(&label.len()));
            assert!(label.bytes().all(|b| b.is_ascii_lowercase()));
        }
    }

    /// The first bytes a dialler sends are a TLS ClientHello, and data
    /// round-trips through the session.
    #[tokio::test]
    async fn links_open_with_a_tls_client_hello() {
        let server_tls = LinkTls::new().unwrap();
        let client_tls = LinkTls::new().unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        // A tap between client and server that records the first bytes.
        let tap = tokio::spawn(async move {
            let (mut inbound, _) = l.accept().await.unwrap();
            let mut first = [0u8; 3];
            inbound.read_exact(&mut first).await.unwrap();
            (first, inbound)
        });
        let raw = tokio::net::TcpStream::connect(addr).await.unwrap();
        let client = tokio::spawn(async move {
            let mut c = client_tls.connect(raw).await.unwrap();
            c.write_all(b"cell").await.unwrap();
            c.flush().await.unwrap();
            let mut back = [0u8; 4];
            c.read_exact(&mut back).await.unwrap();
            back
        });
        let (first, inbound) = tap.await.unwrap();
        // 0x16 = handshake record, 0x03 0x01 = TLS record version.
        assert_eq!(first[0], 0x16, "TLS handshake record");
        assert_eq!(first[1], 0x03);
        // Replay the 3 tapped bytes ahead of the rest of the stream.
        let stream = Prefixed { prefix: first.to_vec(), inner: inbound };
        let mut s = server_tls.accept(stream).await.unwrap();
        let mut got = [0u8; 4];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"cell");
        s.write_all(b"back").await.unwrap();
        s.flush().await.unwrap();
        assert_eq!(&client.await.unwrap(), b"back");
    }

    /// A stream that yields `prefix` before reading from `inner`.
    struct Prefixed { prefix: Vec<u8>, inner: tokio::net::TcpStream }
    impl AsyncRead for Prefixed {
        fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>,
                     buf: &mut tokio::io::ReadBuf<'_>) -> std::task::Poll<std::io::Result<()>> {
            if !self.prefix.is_empty() {
                let n = self.prefix.len().min(buf.remaining());
                let head: Vec<u8> = self.prefix.drain(..n).collect();
                buf.put_slice(&head);
                return std::task::Poll::Ready(Ok(()));
            }
            std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Prefixed {
        fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, b: &[u8])
            -> std::task::Poll<std::io::Result<usize>> { std::pin::Pin::new(&mut self.inner).poll_write(cx, b) }
        fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
            -> std::task::Poll<std::io::Result<()>> { std::pin::Pin::new(&mut self.inner).poll_flush(cx) }
        fn poll_shutdown(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>)
            -> std::task::Poll<std::io::Result<()>> { std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) }
    }
}
