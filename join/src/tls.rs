//! The TLS connection to the issuer (join.md, "The exchange with the
//! issuer").
//!
//! One TCP connection to the first issuer address that answers, in the
//! config's order. TLS 1.3 only, on rustls and ring, with no session
//! resumption and no early data. The join trusts nothing but the config's
//! fingerprint of the issuer root: the issuer presents its leaf and that
//! root, the root must hash to the pin and be a self-signed P-256 CA, and the
//! leaf must chain straight to it, name the config's issuer name, carry the
//! server EKU and be valid now. The handshake completes, with every check
//! passed, before [`connect`] returns, so nothing is ever sent to an issuer
//! that failed them.
//!
//! Every failure here is [`Stop::Retry`]: an unreachable issuer, a dropped
//! connection and an issuer that fails the checks (a fake one, join.md's
//! failure modes) all exit 75, with nothing written, and the init tries
//! again. Only a message that does not read is the issuer breaking the
//! protocol, which is permanent.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, DnsName, PrivateKeyDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme,
};
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::answer::{self_signed_p256_ca, valid_at};
use crate::der::{self, EKU_SERVER};
use crate::state::{Reason, Stop};
use crate::wire::{self, FrameError, Message};

/// The exporter label the Proof's signatures bind (join.md, step 3).
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-ninelives-join";

/// The exporter label a Renew's signatures bind (issuer.md, "Renewal").
pub const RENEW_EXPORTER_LABEL: &[u8] = b"EXPORTER-ninelives-renew";

/// Bytes of exporter output a Proof signs.
pub const EXPORTER_LEN: usize = 32;

/// How long one address gets to accept the TCP connection before the next
/// is tried.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long one read or write on the connection may block. The run's own
/// 300-second timeout bounds the whole exchange.
pub const IO_TIMEOUT: Duration = Duration::from_secs(60);

/// The only signature the issuer's handshake and certificates may use:
/// every key in 0008 is P-256.
static ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[webpki::ring::ECDSA_P256_SHA256],
    mapping: &[(
        SignatureScheme::ECDSA_NISTP256_SHA256,
        &[webpki::ring::ECDSA_P256_SHA256],
    )],
};

/// Why a client config could not be built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError;

/// The client config for one issuer: its name and its root's pin.
///
/// # Errors
///
/// [`ConfigError`] when the name is not a DNS name. The config reader
/// already holds it to lowercase LDH labels, so this does not happen.
pub fn client_config(
    issuer_name: &str,
    issuer_root: [u8; 32],
) -> Result<ClientConfig, ConfigError> {
    client_config_at(
        issuer_name,
        issuer_root,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
        None,
    )
}

/// The client config for one issuer that also presents `certificate` with
/// `key` as its TLS client certificate: an operator's self-signed one for
/// Admin (issuer.md, "Operators"), or a service's own for a renewal. The
/// issuer is checked exactly as [`client_config`] checks it.
///
/// # Errors
///
/// [`ConfigError`] when the name is not a DNS name, or the key is not one
/// rustls can sign with or does not match the certificate.
pub fn client_config_as(
    issuer_name: &str,
    issuer_root: [u8; 32],
    certificate: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    client_config_with_chain(issuer_name, issuer_root, vec![certificate], key)
}

/// As [`client_config_as`], presenting a whole chain: a service's leaf and
/// the intermediate it was issued under. The issuer trusts only the CA
/// roots for client certificates (0008: the intermediates are online and
/// replaced), so a machine's certificate is checked only with its
/// intermediate beside it.
///
/// # Errors
///
/// As [`client_config_as`].
pub fn client_config_with_chain(
    issuer_name: &str,
    issuer_root: [u8; 32],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    client_config_at(
        issuer_name,
        issuer_root,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
        Some((chain, key)),
    )
}

/// A client config for the control plane's API (felix-tokens.md, "One
/// exchange"): TLS 1.3, the server's chain checked against the cluster
/// roots by webpki, and the service's certificate presented.
///
/// # Errors
///
/// [`ConfigError`] when a root or the certificate does not read.
pub fn control_plane_config(
    roots: &[Vec<u8>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ClientConfig, ConfigError> {
    control_plane_config_at(
        roots,
        chain,
        key,
        Arc::new(rustls::time_provider::DefaultTimeProvider),
    )
}

fn control_plane_config_at(
    roots: &[Vec<u8>],
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    time: Arc<dyn TimeProvider>,
) -> Result<ClientConfig, ConfigError> {
    // As client_config_at: ring, classical key exchange.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut store = rustls::RootCertStore::empty();
    for root in roots {
        store
            .add(CertificateDer::from(root.clone()))
            .map_err(|_| ConfigError)?;
    }
    let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(store),
        provider.clone(),
    )
    .build()
    .map_err(|_| ConfigError)?;
    let mut config = ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ConfigError)?
        .with_webpki_verifier(verifier)
        .with_client_auth_cert(chain, key)
        .map_err(|_| ConfigError)?;
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

fn client_config_at(
    issuer_name: &str,
    issuer_root: [u8; 32],
    time: Arc<dyn TimeProvider>,
    identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, ConfigError> {
    let name = DnsName::try_from(issuer_name.to_owned()).map_err(|_| ConfigError)?;
    // rustls marks ring's provider deprecated because ring has no
    // post-quantum key exchange. Decided: classical key exchange is enough
    // here. Nothing on this connection stays secret for long: the token
    // secret is single-use and dead within an hour, the answer holds only
    // public certificates and the cluster's addresses, and the private keys
    // never cross it. A future quantum computer could read a recording, not
    // forge the live handshake, so the issuer's authentication is not at
    // risk. aws-lc-rs would bring a second crypto library and a C build.
    #[allow(deprecated)]
    // This rustls is built without TLS 1.2, so every suite is TLS 1.3.
    let provider = rustls::crypto::ring::default_provider();
    let verifier = IssuerVerifier {
        name: ServerName::DnsName(name),
        pin: issuer_root,
    };
    let builder = ClientConfig::builder_with_details(Arc::new(provider), time)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ConfigError)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier));
    let mut config = match identity {
        None => builder.with_no_client_auth(),
        Some((chain, key)) => builder
            .with_client_auth_cert(chain, key)
            .map_err(|_| ConfigError)?,
    };
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

/// Checks the issuer's certificates: the join's whole trust in it.
#[derive(Debug)]
struct IssuerVerifier {
    name: ServerName<'static>,
    pin: [u8; 32],
}

impl ServerCertVerifier for IssuerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        check_issuer(&self.name, &self.pin, end_entity, intermediates, now)
            .map(|()| ServerCertVerified::assertion())
            .map_err(|()| {
                rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
            })
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // Never reached: only TLS 1.3 is offered.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &ALGS)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        ALGS.supported_schemes()
    }
}

/// The issuer presents exactly its leaf and the issuer root.
fn check_issuer(
    name: &ServerName<'_>,
    pin: &[u8; 32],
    leaf_der: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
) -> Result<(), ()> {
    let [root_der] = intermediates else {
        return Err(());
    };
    let root = der::parse(root_der).map_err(|_| ())?;
    let fingerprint: [u8; 32] = Sha256::digest(root.spki).into();
    // Not secret: the pin is in the config and the root is public.
    if &fingerprint != pin {
        return Err(());
    }
    let now_since = Duration::from_secs(now.as_secs());
    if !self_signed_p256_ca(&root) || !valid_at(&root, now_since) {
        return Err(());
    }
    let leaf = der::parse(leaf_der).map_err(|_| ())?;
    let server = leaf
        .ekus
        .as_ref()
        .is_some_and(|ekus| ekus.contains(&EKU_SERVER));
    if leaf.ca == Some(true) || !server {
        return Err(());
    }
    let anchors = [webpki::anchor_from_trusted_cert(root_der).map_err(|_| ())?];
    let ee = EndEntityCert::try_from(leaf_der).map_err(|_| ())?;
    // Signed by the root itself: the issuer root has no intermediates.
    let direct = |path: &VerifiedPath<'_>| {
        if path.intermediate_certificates().count() == 0 {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    ee.verify_for_usage(
        ALGS.all,
        &anchors,
        &[],
        now,
        KeyUsage::server_auth(),
        None,
        Some(&direct),
    )
    .map_err(|_| ())?;
    ee.verify_is_valid_for_subject_name(name).map_err(|_| ())?;
    Ok(())
}

/// A connection whose reads and writes all end by one moment, so a server
/// that answers a byte at a time cannot hold its caller: a timeout on each
/// read alone never comes with one.
#[derive(Debug)]
pub struct Until {
    stream: TcpStream,
    end: Instant,
}

impl Until {
    /// Connects to `address` within [`CONNECT_TIMEOUT`]; everything on the
    /// connection ends `within` from now.
    ///
    /// # Errors
    ///
    /// The connection was not made in time.
    pub fn connect(address: &SocketAddr, within: Duration) -> std::io::Result<Self> {
        let end = Instant::now()
            .checked_add(within)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        let stream = TcpStream::connect_timeout(address, CONNECT_TIMEOUT.min(within))?;
        Ok(Self { stream, end })
    }

    /// What is left, never zero, which a socket timeout refuses.
    fn left(&self) -> std::io::Result<Duration> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        Ok(left)
    }
}

impl Read for Until {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.set_read_timeout(Some(self.left()?))?;
        self.stream.read(buf)
    }
}

impl Write for Until {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.set_write_timeout(Some(self.left()?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A finished handshake with an issuer that passed every check.
pub struct Session<S: Read + Write> {
    conn: ClientConnection,
    stream: S,
}

impl<S: Read + Write> std::fmt::Debug for Session<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

/// Connects to the first address that accepts, then completes the
/// handshake on that connection alone.
///
/// # Errors
///
/// [`Stop::Retry`] when no address answers, or the handshake or the issuer's
/// certificates fail.
pub fn connect(
    addresses: &[SocketAddr],
    config: Arc<ClientConfig>,
    issuer_name: &str,
) -> Result<Session<TcpStream>, Stop> {
    let stream = addresses
        .iter()
        .find_map(|address| TcpStream::connect_timeout(address, CONNECT_TIMEOUT).ok())
        .ok_or(Stop::Retry)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Stop::Retry)?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|_| Stop::Retry)?;
    stream.set_nodelay(true).map_err(|_| Stop::Retry)?;
    handshake(stream, config, issuer_name)
}

/// Runs the whole handshake on `stream`.
///
/// # Errors
///
/// [`Stop::Retry`] when it fails, the issuer's certificates included.
pub fn handshake<S: Read + Write>(
    mut stream: S,
    config: Arc<ClientConfig>,
    issuer_name: &str,
) -> Result<Session<S>, Stop> {
    let name = ServerName::try_from(issuer_name.to_owned()).map_err(|_| Stop::Retry)?;
    let mut conn = ClientConnection::new(config, name).map_err(|_| Stop::Retry)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream).map_err(|_| Stop::Retry)?;
    }
    Ok(Session { conn, stream })
}

impl<S: Read + Write> Session<S> {
    /// The exporter output a Proof signs (label [`EXPORTER_LABEL`], empty
    /// context).
    ///
    /// # Errors
    ///
    /// [`Stop::Retry`] if rustls cannot export, which a finished TLS 1.3
    /// handshake does not cause.
    pub fn exporter(&self) -> Result<[u8; EXPORTER_LEN], Stop> {
        self.conn
            .export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, Some(&[]))
            .map_err(|_| Stop::Retry)
    }

    /// The exporter output a Renew signs (label [`RENEW_EXPORTER_LABEL`],
    /// empty context).
    ///
    /// # Errors
    ///
    /// As [`Session::exporter`].
    pub fn renew_exporter(&self) -> Result<[u8; EXPORTER_LEN], Stop> {
        self.conn
            .export_keying_material([0u8; EXPORTER_LEN], RENEW_EXPORTER_LABEL, Some(&[]))
            .map_err(|_| Stop::Retry)
    }

    /// The issuer root the handshake checked against the pin, DER: the
    /// second and last certificate the issuer presented.
    ///
    /// # Errors
    ///
    /// [`Stop::Retry`] before a finished handshake, which [`connect`] never
    /// returns.
    pub fn issuer_root(&self) -> Result<Vec<u8>, Stop> {
        match self.conn.peer_certificates() {
            Some([_, root]) => Ok(root.as_ref().to_vec()),
            _ => Err(Stop::Retry),
        }
    }

    /// Sends one message as one frame.
    ///
    /// # Errors
    ///
    /// [`Stop::Retry`] if the connection fails. A message that cannot be
    /// encoded is the join's own fault and also only retried.
    pub fn send(&mut self, message: &Message) -> Result<(), Stop> {
        let frame = message.encode().map_err(|_| Stop::Retry)?;
        let mut tls = rustls::Stream::new(&mut self.conn, &mut self.stream);
        tls.write_all(&frame).map_err(|_| Stop::Retry)?;
        tls.flush().map_err(|_| Stop::Retry)
    }

    /// Reads one message.
    ///
    /// # Errors
    ///
    /// [`Stop::Retry`] if the connection drops or times out;
    /// [`Reason::Protocol`] if the frame or the message does not read.
    pub fn receive(&mut self) -> Result<Message, Stop> {
        let mut tls = rustls::Stream::new(&mut self.conn, &mut self.stream);
        let body = wire::read_frame(&mut tls).map_err(frame_stop)?;
        Message::decode(&body).map_err(|_| Stop::Permanent(Reason::Protocol))
    }
}

fn frame_stop(e: FrameError) -> Stop {
    match e {
        FrameError::Closed | FrameError::Truncated | FrameError::Io(_) => Stop::Retry,
        _ => Stop::Permanent(Reason::Protocol),
    }
}

#[cfg(test)]
mod tests;
