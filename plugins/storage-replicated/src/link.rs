//! The TLS around a session between a volume's two copies (0029,
//! storage-replicated.md "Between machines"): TLS 1.3 only, both machines
//! presenting their storage peer certificate, each checking the other's
//! against the storage root alone.
//!
//! The chain says only "a storage peer". Which one may hold a volume is the
//! record's word, so the keeper hands the session a [`Caller`] and its
//! [`crate::keeper::Volumes`] asks it whether the certificate names the
//! record's holder at the hello's epoch. The holder connects to the keeper
//! by its node id, and the keeper's certificate must carry that name.
//!
//! Certificates renew every 12 hours, so the service loads [`Credentials`]
//! again for each new session rather than once at start.

use std::fmt;
use std::fs;
use std::io;
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

/// The largest file read here: a chain of two certificates, a key, or one
/// or two roots.
const MAX_FILE: u64 = 16 * 1024;

/// How long a handshake takes at most, and how long the holder waits on one
/// read or write after it (storage-replicated.md: 3 s).
pub const WITHIN: Duration = Duration::from_secs(3);

/// `credentials/storage-replicated/` under the data directory, where the
/// join and the renewal helper write `peer.pem` and `peer.key`.
#[must_use]
pub fn credentials_dir(data: &Path) -> PathBuf {
    data.join("credentials").join("storage-replicated")
}

/// The storage root's file: in the generation `trust/current` names once
/// the trust updater has installed one, else where the join wrote it.
#[must_use]
pub fn trust_file(data: &Path) -> PathBuf {
    let current = data.join("trust").join("current");
    if current.is_dir() {
        current.join("storage.pem")
    } else {
        data.join("trust").join("storage.pem")
    }
}

/// Why the link could not be set up.
#[derive(Debug)]
pub enum LinkError {
    /// A file could not be read.
    Io(io::Error),
    /// A file is not what it should hold: no certificate, no key, or a
    /// root that does not read.
    Pem(&'static str),
    /// rustls refused the settings.
    Tls(rustls::Error),
    /// A node id that is not a DNS name.
    Name,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Io(e) => write!(f, "reading the link's files: {e}"),
            LinkError::Pem(what) => write!(f, "the link's files: {what}"),
            LinkError::Tls(e) => write!(f, "the link's TLS settings: {e}"),
            LinkError::Name => f.write_str("a node id that is not a DNS name"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(e: io::Error) -> LinkError {
        LinkError::Io(e)
    }
}

impl From<rustls::Error> for LinkError {
    fn from(e: rustls::Error) -> LinkError {
        LinkError::Tls(e)
    }
}

/// ring's provider with classical key exchange, as the issuer and the join
/// use: ring is the one crypto library NineLives links.
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    let length = fs::metadata(path)?.len();
    if length > MAX_FILE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a file larger than the link reads",
        ));
    }
    fs::read(path)
}

/// This machine's storage peer certificate and key, and the storage
/// roots, one or two while a rotation overlaps them.
pub struct Credentials {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: Arc<RootCertStore>,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("chain", &self.chain.len())
            .field("roots", &self.roots.len())
            .finish_non_exhaustive()
    }
}

impl Credentials {
    /// Reads `peer.pem` and `peer.key` from `dir` and the roots from
    /// `trust`.
    ///
    /// # Errors
    ///
    /// A file is missing, too large, or holds no certificate, key or
    /// usable root.
    pub fn load(dir: &Path, trust: &Path) -> Result<Credentials, LinkError> {
        let chain = CertificateDer::pem_slice_iter(&read(&dir.join("peer.pem"))?)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| LinkError::Pem("peer.pem does not read"))?;
        if chain.is_empty() {
            return Err(LinkError::Pem("peer.pem holds no certificate"));
        }
        let key = PrivateKeyDer::from_pem_slice(&read(&dir.join("peer.key"))?)
            .map_err(|_| LinkError::Pem("peer.key holds no key"))?;
        let mut roots = RootCertStore::empty();
        for root in CertificateDer::pem_slice_iter(&read(trust)?) {
            let root = root.map_err(|_| LinkError::Pem("storage.pem does not read"))?;
            roots
                .add(root)
                .map_err(|_| LinkError::Pem("a storage root is not a usable root"))?;
        }
        if roots.is_empty() {
            return Err(LinkError::Pem("storage.pem holds no root"));
        }
        Ok(Credentials {
            chain,
            key,
            roots: Arc::new(roots),
        })
    }

    /// The keeper's side: a client certificate is required, and must chain
    /// to a storage root with the client EKU.
    ///
    /// # Errors
    ///
    /// rustls refuses the key or the roots.
    pub fn keeper(&self) -> Result<Arc<ServerConfig>, LinkError> {
        let provider = provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(self.roots.clone(), provider.clone())
                .build()
                .map_err(|e| LinkError::Tls(rustls::Error::General(e.to_string())))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain.clone(), self.key.clone_key())?;
        // A resumed session would stand on a certificate checked earlier.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    /// The holder's side: the keeper's certificate must chain to a storage
    /// root with the server EKU, and name the keeper's node id.
    ///
    /// # Errors
    ///
    /// rustls refuses the key or the roots.
    pub fn holder(&self) -> Result<Arc<ClientConfig>, LinkError> {
        let provider = provider();
        let verifier =
            WebPkiServerVerifier::builder_with_provider(self.roots.clone(), provider.clone())
                .build()
                .map_err(|e| LinkError::Tls(rustls::Error::General(e.to_string())))?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(self.chain.clone(), self.key.clone_key())?;
        config.resumption = Resumption::disabled();
        Ok(Arc::new(config))
    }
}

/// A session's stream to the keeper.
pub type ToKeeper = StreamOwned<ClientConnection, TcpStream>;
/// A session's stream from the holder.
pub type FromHolder = StreamOwned<ServerConnection, TcpStream>;

/// Finishes the handshake on `tcp`, all of it within `within`: the other end
/// is nobody yet, and may send nothing, or a byte at a time.
fn handshake<D: rustls::SideData>(
    tls: &mut ConnectionCommon<D>,
    tcp: &mut TcpStream,
    within: Duration,
) -> io::Result<()> {
    let until = Instant::now().checked_add(within);
    while tls.is_handshaking() || tls.wants_write() {
        let left = until
            .and_then(|until| until.checked_duration_since(Instant::now()))
            .filter(|left| !left.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        if tls.wants_write() {
            tcp.set_write_timeout(Some(left))?;
            tls.write_tls(tcp)?;
            continue;
        }
        tcp.set_read_timeout(Some(left))?;
        match tls.read_tls(tcp) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if let Err(error) = tls.process_new_packets() {
            // The alert that says why, if it can still be sent.
            let _ = tls.write_tls(tcp);
            return Err(io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Ok(())
}

/// Opens TLS to the keeper on `keeper`, a machine whose node id is
/// `node`, and finishes the handshake before the hello goes out. Every read
/// and write after it is limited to [`WITHIN`].
///
/// # Errors
///
/// The node id is not a DNS name, or the handshake failed: the keeper's
/// certificate is not a storage peer's or does not name `node`.
pub fn connect(
    config: Arc<ClientConfig>,
    node: &str,
    mut keeper: TcpStream,
) -> Result<ToKeeper, LinkError> {
    let name = ServerName::try_from(node.to_owned()).map_err(|_| LinkError::Name)?;
    let mut tls = ClientConnection::new(config, name)?;
    handshake(&mut tls, &mut keeper, WITHIN)?;
    keeper.set_read_timeout(Some(WITHIN))?;
    keeper.set_write_timeout(Some(WITHIN))?;
    Ok(StreamOwned::new(tls, keeper))
}

/// Takes a holder's connection: finishes the handshake, which checks the
/// caller's certificate against the storage roots, and gives the caller
/// whose node the record then has to name. A write after it is limited to
/// [`WITHIN`]; a read is not, since a holder is silent while its VM writes
/// nothing.
///
/// # Errors
///
/// The handshake failed or took longer than [`WITHIN`]: no certificate, or
/// one that is not a storage peer's.
pub fn accept(
    config: Arc<ServerConfig>,
    mut holder: TcpStream,
) -> Result<(FromHolder, Caller), LinkError> {
    let mut tls = ServerConnection::new(config)?;
    handshake(&mut tls, &mut holder, WITHIN)?;
    holder.set_read_timeout(None)?;
    holder.set_write_timeout(Some(WITHIN))?;
    let leaf = tls
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.clone().into_owned())
        .ok_or(LinkError::Pem("the holder sent no certificate"))?;
    Ok((StreamOwned::new(tls, holder), Caller { leaf }))
}

/// The machine on the other end of a session, as its checked certificate
/// names it.
#[derive(Clone, Debug)]
pub struct Caller {
    leaf: CertificateDer<'static>,
}

impl Caller {
    /// A caller from a certificate rustls has already checked against the
    /// storage roots.
    #[must_use]
    pub fn from_checked(leaf: CertificateDer<'static>) -> Caller {
        Caller { leaf }
    }
}

impl crate::keeper::Caller for Caller {
    fn is(&self, node: &str) -> bool {
        let Ok(name) = ServerName::try_from(node) else {
            return false;
        };
        webpki::EndEntityCert::try_from(&self.leaf)
            .is_ok_and(|cert| cert.verify_is_valid_for_subject_name(&name).is_ok())
    }
}

#[cfg(test)]
mod tests;
