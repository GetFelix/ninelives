//! The real [`Link`]: TLS 1.3 through rustls with ring over TCP, the same
//! stack and rules as the join's side, and the accept loop.

use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use ninelives_join::der::{self as join_der, ECDSA_WITH_SHA256};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::tls::{EXPORTER_LABEL, RENEW_EXPORTER_LABEL};
use ninelives_join::wire::{self, FrameError, Message};
use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig,
    ServerConnection, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, UnixTime};

use super::{Done, Got, IO_TIMEOUT, Link, MAX_CONNECTIONS, Shared, handle};
use crate::join::Stop;
use crate::registry::Disk;

/// The server's TLS settings could not be made from its certificates.
#[derive(Debug)]
pub struct ConfigError(rustls::Error);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the issuer's TLS settings: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

/// The server's TLS settings: TLS 1.3 only, ring, no session resumption
/// and no early data. It presents `chain` (`server.pem`: its leaf, then
/// the issuer root) with `key`. A client certificate is optional; one that
/// is sent must chain to one of `client_roots` (the cluster, internal,
/// Raft and storage roots) and be valid now or have been valid at its own end, or be a
/// lone self-signed P-256 certificate, as an operator's is. The issuer
/// checks either against the registry before acting on it, and takes an
/// expired one only for a break-glass renewal.
///
/// # Errors
///
/// The chain, the key or the roots are not usable.
pub fn server_config(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_roots: &[CertificateDer<'static>],
) -> Result<ServerConfig, ConfigError> {
    // As the join's client: ring's provider, classical key exchange (see
    // the join's tls module for why), and this rustls has no TLS 1.2.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = RootCertStore::empty();
    for root in client_roots {
        roots.add(root.clone()).map_err(ConfigError)?;
    }
    let inner = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| ConfigError(rustls::Error::General(e.to_string())))?;
    let verifier: Arc<dyn ClientCertVerifier> = Arc::new(OperatorAware(inner));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(ConfigError)?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(ConfigError)?;
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    Ok(config)
}

/// The client certificate check: the cluster's own certificates as webpki
/// checks them, and besides them a lone self-signed P-256 certificate whose
/// signature is its own key's (issuer.md, "Operators").
///
/// The handshake does not look at the operator list: a self-signed
/// certificate only reaches the request, where Admin looks its key up on
/// the list and every other request checks the client against the
/// issuer's own CAs, so a stranger's is refused there and counts against
/// its source. The certificate's dates are not checked: an operator makes
/// their own, and the list's expiry and removals are what bound them.
/// TLS still has the client prove it holds the key.
///
/// A cluster certificate that has expired is checked again as of its last
/// valid second, so it still has to chain to a root through an
/// intermediate valid then. The handshake cannot see whether a
/// break-glass window is open, so the request does: every request but a
/// renewal under break-glass refuses a certificate past its `notAfter`
/// (0008).
#[derive(Debug)]
struct OperatorAware(Arc<dyn ClientCertVerifier>);

impl ClientCertVerifier for OperatorAware {
    fn offer_client_auth(&self) -> bool {
        self.0.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.0.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.0.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        match self.0.verify_client_cert(end_entity, intermediates, now) {
            Ok(verified) => Ok(verified),
            Err(rustls::Error::InvalidCertificate(
                CertificateError::Expired | CertificateError::ExpiredContext { .. },
            )) if expired_but_chains(&*self.0, end_entity, intermediates) => {
                Ok(ClientCertVerified::assertion())
            }
            Err(_) if intermediates.is_empty() && self_signed_p256(end_entity) => {
                Ok(ClientCertVerified::assertion())
            }
            Err(e) => Err(e),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

/// Whether an expired certificate verifies as of its own last valid
/// second: everything else about it holds, and only time ran out.
fn expired_but_chains(
    inner: &dyn ClientCertVerifier,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
) -> bool {
    let Ok(cert) = join_der::parse(end_entity) else {
        return false;
    };
    let Some(last) = cert.not_after.checked_sub(1) else {
        return false;
    };
    inner
        .verify_client_cert(
            end_entity,
            intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(last)),
        )
        .is_ok()
}

/// Whether `der` reads as a certificate whose issuer is its subject and
/// whose ECDSA P-256 SHA-256 signature its own key made.
pub(crate) fn self_signed_p256(der: &[u8]) -> bool {
    let Ok(cert) = join_der::parse(der) else {
        return false;
    };
    let Some(point) = cert.spki.strip_prefix(&SPKI_PREFIX) else {
        return false;
    };
    cert.spki.len() == SPKI_LEN
        && cert.issuer == cert.subject
        && cert.signature_alg == ECDSA_WITH_SHA256
        && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(cert.tbs, cert.signature)
            .is_ok()
}

/// One TLS connection, after its handshake.
pub struct TlsLink {
    conn: ServerConnection,
    sock: TcpStream,
    peer: IpAddr,
    exporter: [u8; 32],
    renew_exporter: [u8; 32],
    certificate: Option<Vec<u8>>,
}

impl std::fmt::Debug for TlsLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsLink")
            .field("peer", &self.peer)
            .field("certificate", &self.certificate.is_some())
            .finish_non_exhaustive()
    }
}

/// Reads through TLS, giving up at `deadline`, whatever the socket's
/// reads do in between.
struct Timed<'a> {
    conn: &'a mut ServerConnection,
    sock: &'a mut TcpStream,
    deadline: Instant,
}

/// Bounds the socket's next read by what is left until `deadline`.
fn arm(sock: &TcpStream, deadline: Instant) -> io::Result<()> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::Error::from(io::ErrorKind::TimedOut));
    }
    sock.set_read_timeout(Some(left.min(IO_TIMEOUT)))
}

impl Read for Timed<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        arm(self.sock, self.deadline)?;
        rustls::Stream::new(&mut *self.conn, &mut *self.sock)
            .read(buf)
            .map_err(|e| match e.kind() {
                // How Linux reports a read timeout.
                io::ErrorKind::WouldBlock => io::Error::from(io::ErrorKind::TimedOut),
                _ => e,
            })
    }
}

/// Completes the handshake on `sock`, within [`IO_TIMEOUT`] in all.
///
/// # Errors
///
/// The handshake failed or ran out of time.
pub fn accept(sock: TcpStream, config: Arc<ServerConfig>) -> io::Result<TlsLink> {
    sock.set_write_timeout(Some(IO_TIMEOUT))?;
    sock.set_nodelay(true)?;
    let peer = sock.peer_addr()?.ip();
    let mut conn = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut sock = sock;
    let deadline = Instant::now()
        .checked_add(IO_TIMEOUT)
        .ok_or_else(|| io::Error::other("clock"))?;
    while conn.is_handshaking() {
        arm(&sock, deadline)?;
        conn.complete_io(&mut sock)?;
    }
    let exporter = conn
        .export_keying_material([0u8; 32], EXPORTER_LABEL, Some(&[]))
        .map_err(io::Error::other)?;
    let renew_exporter = conn
        .export_keying_material([0u8; 32], RENEW_EXPORTER_LABEL, Some(&[]))
        .map_err(io::Error::other)?;
    // The leaf; any intermediates the client sent are of no use here.
    let certificate = conn
        .peer_certificates()
        .and_then(<[_]>::first)
        .map(|c| c.as_ref().to_vec());
    Ok(TlsLink {
        conn,
        sock,
        peer,
        exporter,
        renew_exporter,
        certificate,
    })
}

impl TlsLink {
    /// Sends TLS's close and stops; errors are of no use by now.
    pub fn close(mut self) {
        self.conn.send_close_notify();
        let _ = self.conn.complete_io(&mut self.sock);
    }
}

impl Link for TlsLink {
    fn peer(&self) -> IpAddr {
        self.peer
    }

    fn client_certificate(&self) -> Option<&[u8]> {
        self.certificate.as_deref()
    }

    fn exporter(&self) -> [u8; 32] {
        self.exporter
    }

    fn renew_exporter(&self) -> [u8; 32] {
        self.renew_exporter
    }

    fn send(&mut self, message: &Message) -> io::Result<()> {
        let frame = message.encode().map_err(io::Error::other)?;
        let mut tls = rustls::Stream::new(&mut self.conn, &mut self.sock);
        tls.write_all(&frame)?;
        tls.flush()
    }

    fn receive(&mut self, limit: Duration) -> io::Result<Got> {
        let deadline = Instant::now()
            .checked_add(limit)
            .ok_or_else(|| io::Error::other("clock"))?;
        let mut timed = Timed {
            conn: &mut self.conn,
            sock: &mut self.sock,
            deadline,
        };
        match wire::read_frame(&mut timed) {
            Ok(body) => Ok(match Message::decode(&body) {
                Ok(message) => Got::Message(message),
                Err(_) => Got::Unreadable,
            }),
            Err(FrameError::Empty | FrameError::TooLong(_)) => Ok(Got::Unreadable),
            Err(FrameError::Io(e)) => Err(e),
            Err(FrameError::Closed | FrameError::Truncated) => {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            }
        }
    }
}

/// What the issuer writes for each connection, without its secrets: the
/// source and how it ended.
pub type Log = dyn Fn(IpAddr, &Done) + Send + Sync;

/// Counts a connection open until it is dropped.
struct Open(Arc<AtomicUsize>);

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Serves `listener` until a connection needs the issuer to stop, a
/// thread per connection and at most [`MAX_CONNECTIONS`] at once; beyond
/// that a new connection is closed after accept. The handshake and every
/// read and write are bounded, and a connection has [`FIRST_MESSAGE`] to
/// send its first message.
///
/// Returns the [`Stop`] that ended it: the issuer exits 78.
///
/// # Errors
///
/// The accept loop's thread could not be started.
pub fn run<D: Disk + Send + 'static>(
    shared: Arc<Shared<D>>,
    listener: TcpListener,
    config: Arc<ServerConfig>,
    log: Arc<Log>,
) -> io::Result<Stop> {
    let (stop_tx, stop_rx) = mpsc::channel();
    let open = Arc::new(AtomicUsize::new(0));
    let accepting = thread::Builder::new()
        .name("nl-issuer accept".into())
        .spawn(move || {
            for sock in listener.incoming() {
                let Ok(sock) = sock else {
                    // Out of descriptors or memory for a moment: wait,
                    // rather than spin.
                    thread::sleep(Duration::from_millis(100));
                    continue;
                };
                if open.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    open.fetch_sub(1, Ordering::SeqCst);
                    drop(sock);
                    continue;
                }
                let guard = Open(open.clone());
                let shared = shared.clone();
                let config = config.clone();
                let log = log.clone();
                let stop_tx = stop_tx.clone();
                let spawned =
                    thread::Builder::new()
                        .name("nl-issuer conn".into())
                        .spawn(move || {
                            let _guard = guard;
                            if let Err(stop) = connection(&shared, sock, config, &*log) {
                                let _ = stop_tx.send(stop);
                            }
                        });
                // No thread: the connection is dropped with the closure.
                drop(spawned);
            }
        });
    drop(accepting?);
    // The sender lives as long as the accept loop, which never ends; if it
    // did, the issuer could not answer anyone, and stops the same way.
    Ok(stop_rx.recv().unwrap_or(Stop::Registry))
}

fn connection<D: Disk>(
    shared: &Shared<D>,
    sock: TcpStream,
    config: Arc<ServerConfig>,
    log: &Log,
) -> Result<(), Stop> {
    let peer = sock.peer_addr().map(|a| a.ip());
    let mut link = match accept(sock, config) {
        Ok(link) => link,
        Err(e) => {
            if let Ok(peer) = peer {
                log(peer, &Done::Dropped(e.kind()));
            }
            return Ok(());
        }
    };
    let done = handle(shared, &mut link)?;
    log(link.peer, &done);
    link.close();
    Ok(())
}

#[cfg(test)]
mod tests;
