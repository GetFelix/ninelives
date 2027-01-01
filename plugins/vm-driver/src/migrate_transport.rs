//! Authenticated mTLS 1.3 transport and framed handover protocol for inter-node
//! live VM migration (`#337`).
//!
//! QEMU itself runs in a jailed child pool whose seccomp filter forbids `AF_INET`
//! sockets: all cluster network I/O stays inside `nl-vm-driver`. Each migration
//! runs over a mutual TLS 1.3 TCP connection between the source and target
//! drivers:
//!
//! 1. **mTLS handshake**: TLS 1.3 only, `aws_lc_rs` crypto provider, session
//!    resumption disabled, both sides presenting cluster certificates checked
//!    against the cluster CA. Source verifies the target's certificate SAN
//!    names the target node; target verifies the source's certificate SAN
//!    names the expected source node.
//! 2. **Epoch-fenced Hello**: source sends `(vm, from, to, start, epoch)`.
//!    Target checks peer identity, matching `IncomingTicket`, generation `start`,
//!    minimum epoch, and that the target is not fenced before attaching a local
//!    Unix socketpair fd to its `-incoming defer` QEMU via QMP
//!    `migrate-incoming`.
//! 3. **Framed RAM transfer + atomic switchover**:
//!    - `Data` frames carry raw QEMU migration bytes between the drivers' local
//!      Unix socketpairs (`source QEMU <-> mTLS <-> target QEMU`).
//!    - At `pre-switchover`, source flushes/closes source storage and sends
//!      `PreSwitchover`; target re-verifies epoch fencing, advances its
//!      storage/network lease epoch, and replies `SwitchoverAck`.
//!    - Source issues QMP `migrate-continue`, drains remaining bytes, and sends
//!      `DataEof`.
//!    - Target closes its QEMU fd write half, waits for target QEMU
//!      `query-migrate == completed`, re-verifies epoch fencing, issues QMP
//!      `cont`, confirms `RunState::Running`, and replies `HandoverConfirmed`.
//!    - On any transport error, `Abort`, or failed check before `cont`, target
//!      never resumes the guest and source cancels migration (`migrate_cancel`)
//!      so the source VM remains running cleanly.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, anyhow, bail};
use nl_vm_qemu::VmId;
use nl_vm_qemu::qmp::{self, Command, MigrationStatus, RunState, Session};
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::server::{NoServerSessionStorage, WebPkiClientVerifier};
use rustls::{
    ClientConfig, ClientConnection, ConnectionCommon, RootCertStore, ServerConfig,
    ServerConnection, StreamOwned,
};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::{Deserialize, Serialize};

/// Largest PEM file read for credentials or CA roots.
const MAX_PEM_FILE: u64 = 64 * 1024;
/// Maximum deadline for the mTLS handshake and initial Hello/Accept exchange.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Default socket read/write timeout during active framed migration I/O.
pub const IO_TIMEOUT: Duration = Duration::from_secs(30);
/// Largest framed payload allowed on the wire (256 KiB).
pub const MAX_FRAME_LEN: usize = 256 * 1024;
/// Raw QEMU migration stream read chunk size (64 KiB).
pub const DATA_CHUNK_LEN: usize = 64 * 1024;
/// Maximum time target waits for target QEMU to finish loading state after `DataEof`.
pub const TARGET_FINISH_TIMEOUT: Duration = Duration::from_secs(30);
/// Polling interval on target QEMU `query-migrate` after `DataEof`.
const TARGET_FINISH_POLL: Duration = Duration::from_millis(20);

const TAG_HELLO: u8 = 0x01;
const TAG_ACCEPT: u8 = 0x02;
const TAG_REJECT: u8 = 0x03;
const TAG_DATA: u8 = 0x04;
const TAG_DATA_EOF: u8 = 0x05;
const TAG_PRE_SWITCHOVER: u8 = 0x06;
const TAG_SWITCHOVER_ACK: u8 = 0x07;
const TAG_HANDOVER_CONFIRMED: u8 = 0x08;
const TAG_ABORT: u8 = 0x09;

/// Source of mTLS credentials for the migration listener and client.
///
/// File-backed credentials reload from disk on every handshake so renewed
/// certificates take effect without restarting `nl-vm-driver`.
#[derive(Clone)]
pub enum CredentialSource {
    Files {
        cert: PathBuf,
        key: PathBuf,
        ca: PathBuf,
    },
    Inline(Arc<MigrateCredentials>),
}

impl fmt::Debug for CredentialSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Files { cert, key, ca } => f
                .debug_struct("CredentialSource::Files")
                .field("cert", cert)
                .field("key", key)
                .field("ca", ca)
                .finish(),
            Self::Inline(creds) => f
                .debug_tuple("CredentialSource::Inline")
                .field(creds)
                .finish(),
        }
    }
}

impl CredentialSource {
    /// Loads credentials for a new migration handshake.
    pub fn load(&self) -> Result<Arc<MigrateCredentials>> {
        match self {
            Self::Files { cert, key, ca } => {
                MigrateCredentials::from_files(cert, key, ca).map(Arc::new)
            }
            Self::Inline(creds) => Ok(creds.clone()),
        }
    }
}

/// Loaded cluster certificate chain, private key, and CA root store for mTLS
/// live migration.
pub struct MigrateCredentials {
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: Arc<RootCertStore>,
}

impl fmt::Debug for MigrateCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MigrateCredentials")
            .field("chain_len", &self.chain.len())
            .field("roots_len", &self.roots.len())
            .finish_non_exhaustive()
    }
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    if meta.len() > MAX_PEM_FILE {
        bail!(
            "{} is {} bytes, over {MAX_PEM_FILE}",
            path.display(),
            meta.len()
        );
    }
    fs::read(path).with_context(|| format!("read {}", path.display()))
}

impl MigrateCredentials {
    /// Loads certificate chain, private key, and CA bundle from PEM files.
    pub fn from_files(cert: &Path, key: &Path, ca: &Path) -> Result<Self> {
        let cert_pem = read_bounded(cert)?;
        let key_pem = read_bounded(key)?;
        let ca_pem = read_bounded(ca)?;
        Self::from_pem(&cert_pem, &key_pem, &ca_pem)
    }

    /// Loads certificate chain, private key, and CA bundle from PEM slices.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8], ca_pem: &[u8]) -> Result<Self> {
        let chain = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .context("parse migration certificate chain PEM")?;
        if chain.is_empty() {
            bail!("migration certificate PEM holds no certificate");
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| anyhow!("migration key PEM holds no valid private key"))?;
        let mut roots = RootCertStore::empty();
        for root in CertificateDer::pem_slice_iter(ca_pem) {
            let root = root.context("parse migration CA root PEM")?;
            roots
                .add(root)
                .map_err(|_| anyhow!("migration CA PEM holds an unusable root certificate"))?;
        }
        if roots.is_empty() {
            bail!("migration CA PEM holds no root certificate");
        }
        Ok(Self {
            chain,
            key,
            roots: Arc::new(roots),
        })
    }

    /// Builds a TLS 1.3 mTLS server config requiring client certificates
    /// chaining to the cluster CA with session resumption disabled.
    pub fn server_config(&self) -> Result<Arc<ServerConfig>> {
        let provider = crypto_provider();
        let verifier =
            WebPkiClientVerifier::builder_with_provider(self.roots.clone(), provider.clone())
                .build()
                .map_err(|e| anyhow!("build migration mTLS client verifier: {e}"))?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("enable TLS 1.3 on migration server")?
            .with_client_cert_verifier(verifier)
            .with_single_cert(self.chain.clone(), self.key.clone_key())
            .context("configure migration server certificate")?;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        Ok(Arc::new(config))
    }

    /// Builds a TLS 1.3 mTLS client config verifying the target's certificate
    /// against the cluster CA and presenting this node's certificate.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>> {
        let provider = crypto_provider();
        let verifier =
            WebPkiServerVerifier::builder_with_provider(self.roots.clone(), provider.clone())
                .build()
                .map_err(|e| anyhow!("build migration mTLS server verifier: {e}"))?;
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("enable TLS 1.3 on migration client")?
            .with_webpki_verifier(verifier)
            .with_client_auth_cert(self.chain.clone(), self.key.clone_key())
            .context("configure migration client certificate")?;
        config.resumption = Resumption::disabled();
        Ok(Arc::new(config))
    }
}

/// Verified peer certificate presented during an incoming mTLS handshake.
#[derive(Clone, Debug)]
pub struct PeerIdentity {
    leaf: CertificateDer<'static>,
}

impl PeerIdentity {
    /// Returns `true` iff the peer's verified leaf certificate carries a valid
    /// Subject Alternative Name matching `node`.
    #[must_use]
    pub fn matches(&self, node: &str) -> bool {
        let Ok(name) = ServerName::try_from(node) else {
            return false;
        };
        webpki::EndEntityCert::try_from(&self.leaf)
            .is_ok_and(|cert| cert.verify_is_valid_for_subject_name(&name).is_ok())
    }
}

/// Source-side authenticated mTLS migration stream.
pub type ClientTlsStream = StreamOwned<ClientConnection, TcpStream>;
/// Target-side authenticated mTLS migration stream.
pub type ServerTlsStream = StreamOwned<ServerConnection, TcpStream>;

fn drive_handshake<D: rustls::SideData>(
    tls: &mut ConnectionCommon<D>,
    tcp: &mut TcpStream,
    within: Duration,
) -> io::Result<()> {
    let until = Instant::now().checked_add(within);
    while tls.is_handshaking() || tls.wants_write() {
        let left = until
            .and_then(|u| u.checked_duration_since(Instant::now()))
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
            let _ = tls.write_tls(tcp);
            return Err(io::Error::new(io::ErrorKind::InvalidData, error));
        }
    }
    Ok(())
}

/// Connects to a target node's migration listener over mTLS 1.3, verifying the
/// target's certificate chains to the cluster CA and names `target_node`.
pub fn connect_mtls(
    creds: &MigrateCredentials,
    target_node: &str,
    addr: SocketAddr,
    timeout: Duration,
) -> Result<ClientTlsStream> {
    let config = creds.client_config()?;
    let name = ServerName::try_from(target_node.to_owned())
        .map_err(|_| anyhow!("target node {target_node:?} is not a valid TLS server name"))?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout)
        .with_context(|| format!("connect to migration target {target_node} at {addr}"))?;
    let _ = tcp.set_nodelay(true);
    let mut tls = ClientConnection::new(config, name).context("create migration TLS client")?;
    drive_handshake(&mut tls, &mut tcp, timeout)
        .with_context(|| format!("mTLS handshake with migration target {target_node}"))?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .context("set migration client read timeout")?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .context("set migration client write timeout")?;
    Ok(StreamOwned::new(tls, tcp))
}

/// Accepts an incoming mTLS 1.3 connection on the target node and returns the
/// encrypted stream along with the peer's verified certificate identity.
pub fn accept_mtls(
    creds: &MigrateCredentials,
    mut tcp: TcpStream,
    timeout: Duration,
) -> Result<(ServerTlsStream, PeerIdentity)> {
    let config = creds.server_config()?;
    let _ = tcp.set_nodelay(true);
    let mut tls = ServerConnection::new(config).context("create migration TLS server")?;
    drive_handshake(&mut tls, &mut tcp, timeout).context("mTLS handshake with migration source")?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))
        .context("set migration server read timeout")?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))
        .context("set migration server write timeout")?;
    let leaf = tls
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|cert| cert.clone().into_owned())
        .ok_or_else(|| anyhow!("migration peer presented no client certificate"))?;
    Ok((StreamOwned::new(tls, tcp), PeerIdentity { leaf }))
}

/// Initial migration stream header sent by source after mTLS handshake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub vm: String,
    pub from: String,
    pub to: String,
    /// Monotonic placement start generation for this migration.
    pub start: u64,
    /// Source node's active claim/lease epoch.
    pub epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AcceptWire {
    target_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ReasonWire {
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PreSwitchoverWire {
    source_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EpochReplyWire {
    ok: bool,
    target_epoch: u64,
    #[serde(default)]
    error: Option<String>,
}

/// Framed message exchanged over the authenticated mTLS migration stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Hello(Hello),
    Accept {
        target_epoch: u64,
    },
    Reject {
        reason: String,
    },
    Data(Vec<u8>),
    DataEof,
    PreSwitchover {
        source_epoch: u64,
    },
    SwitchoverAck {
        ok: bool,
        target_epoch: u64,
        error: Option<String>,
    },
    HandoverConfirmed {
        ok: bool,
        target_epoch: u64,
        error: Option<String>,
    },
    Abort {
        reason: String,
    },
}

/// Writes one length-prefixed frame to the mTLS stream and flushes it.
pub fn write_frame<W: Write>(w: &mut W, frame: &Frame) -> io::Result<()> {
    let (tag, body): (u8, Vec<u8>) = match frame {
        Frame::Hello(h) => (TAG_HELLO, encode_json(h)?),
        Frame::Accept { target_epoch } => (
            TAG_ACCEPT,
            encode_json(&AcceptWire {
                target_epoch: *target_epoch,
            })?,
        ),
        Frame::Reject { reason } => (
            TAG_REJECT,
            encode_json(&ReasonWire {
                reason: reason.clone(),
            })?,
        ),
        Frame::Data(bytes) => (TAG_DATA, bytes.clone()),
        Frame::DataEof => (TAG_DATA_EOF, Vec::new()),
        Frame::PreSwitchover { source_epoch } => (
            TAG_PRE_SWITCHOVER,
            encode_json(&PreSwitchoverWire {
                source_epoch: *source_epoch,
            })?,
        ),
        Frame::SwitchoverAck {
            ok,
            target_epoch,
            error,
        } => (
            TAG_SWITCHOVER_ACK,
            encode_json(&EpochReplyWire {
                ok: *ok,
                target_epoch: *target_epoch,
                error: error.clone(),
            })?,
        ),
        Frame::HandoverConfirmed {
            ok,
            target_epoch,
            error,
        } => (
            TAG_HANDOVER_CONFIRMED,
            encode_json(&EpochReplyWire {
                ok: *ok,
                target_epoch: *target_epoch,
                error: error.clone(),
            })?,
        ),
        Frame::Abort { reason } => (
            TAG_ABORT,
            encode_json(&ReasonWire {
                reason: reason.clone(),
            })?,
        ),
    };
    if body.len() > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "migration frame length {} exceeds {MAX_FRAME_LEN}",
                body.len()
            ),
        ));
    }
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "migration frame too large"))?;
    let [b0, b1, b2, b3] = len.to_be_bytes();
    let header = [tag, b0, b1, b2, b3];
    w.write_all(&header)?;
    if !body.is_empty() {
        w.write_all(&body)?;
    }
    w.flush()
}

/// Reads one bounded length-prefixed frame from the mTLS stream.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Frame> {
    let mut header = [0u8; 5];
    r.read_exact(&mut header)?;
    let [tag, b0, b1, b2, b3] = header;
    let len = usize::try_from(u32::from_be_bytes([b0, b1, b2, b3])).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "migration frame length exceeds addressable size",
        )
    })?;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("migration frame length {len} exceeds {MAX_FRAME_LEN}"),
        ));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut body)?;
    }
    match tag {
        TAG_HELLO => Ok(Frame::Hello(decode_json(&body)?)),
        TAG_ACCEPT => {
            let wire: AcceptWire = decode_json(&body)?;
            Ok(Frame::Accept {
                target_epoch: wire.target_epoch,
            })
        }
        TAG_REJECT => {
            let wire: ReasonWire = decode_json(&body)?;
            Ok(Frame::Reject {
                reason: wire.reason,
            })
        }
        TAG_DATA => Ok(Frame::Data(body)),
        TAG_DATA_EOF => {
            if !body.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected payload in DataEof frame",
                ));
            }
            Ok(Frame::DataEof)
        }
        TAG_PRE_SWITCHOVER => {
            let wire: PreSwitchoverWire = decode_json(&body)?;
            Ok(Frame::PreSwitchover {
                source_epoch: wire.source_epoch,
            })
        }
        TAG_SWITCHOVER_ACK => {
            let wire: EpochReplyWire = decode_json(&body)?;
            Ok(Frame::SwitchoverAck {
                ok: wire.ok,
                target_epoch: wire.target_epoch,
                error: wire.error,
            })
        }
        TAG_HANDOVER_CONFIRMED => {
            let wire: EpochReplyWire = decode_json(&body)?;
            Ok(Frame::HandoverConfirmed {
                ok: wire.ok,
                target_epoch: wire.target_epoch,
                error: wire.error,
            })
        }
        TAG_ABORT => {
            let wire: ReasonWire = decode_json(&body)?;
            Ok(Frame::Abort {
                reason: wire.reason,
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unknown migration frame tag 0x{other:02x}"),
        )),
    }
}

fn encode_json<T: Serialize>(value: &T) -> io::Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn decode_json<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> io::Result<T> {
    serde_json::from_slice(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Terminal outcome of an incoming migration handled on the target node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetOutcome {
    /// Target received state, enforced epoch fencing, advanced storage/network
    /// lease epoch, and resumed guest execution via QMP `cont`.
    Completed { target_epoch: u64 },
    /// Migration was aborted or rejected before QMP `cont` was issued.
    Aborted(String),
}

/// Authorized incoming live migration slot registered by the target host once
/// its `-incoming defer` QEMU is listening on `qmp_path`.
pub struct IncomingTicket {
    pub vm: VmId,
    pub expected_from: String,
    pub local_node: String,
    /// Placement start generation that must match `Hello::start`.
    pub expected_start: u64,
    /// Target's claim/lease epoch prior to switchover handover.
    pub target_epoch: u64,
    /// Minimum source epoch accepted; rejects stale-epoch callers.
    pub min_source_epoch: u64,
    /// Target QEMU's QMP Unix socket path.
    pub qmp_path: PathBuf,
    /// Returns `true` if this target's claim/lease has been fenced.
    pub is_fenced: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Invoked during `PreSwitchover`: advances storage/network lease epoch on
    /// target and returns the new (strictly >= `target_epoch`) lease epoch.
    pub on_advance_epoch: Arc<dyn Fn() -> Result<u64> + Send + Sync>,
    /// Notified when the incoming migration finishes or aborts.
    pub on_outcome: Arc<dyn Fn(TargetOutcome) + Send + Sync>,
}

impl fmt::Debug for IncomingTicket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IncomingTicket")
            .field("vm", &self.vm)
            .field("expected_from", &self.expected_from)
            .field("local_node", &self.local_node)
            .field("expected_start", &self.expected_start)
            .field("target_epoch", &self.target_epoch)
            .field("min_source_epoch", &self.min_source_epoch)
            .field("qmp_path", &self.qmp_path)
            .finish_non_exhaustive()
    }
}

/// Thread-safe registry of armed incoming migration tickets keyed by VM id.
#[derive(Clone, Default)]
pub struct IncomingRegistry {
    tickets: Arc<Mutex<BTreeMap<String, IncomingTicket>>>,
}

impl fmt::Debug for IncomingRegistry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("IncomingRegistry")
            .field("armed", &count)
            .finish()
    }
}

impl IncomingRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an incoming migration ticket for `ticket.vm`.
    pub fn register(&self, ticket: IncomingTicket) {
        self.tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(ticket.vm.as_str().to_owned(), ticket);
    }

    /// Removes any armed ticket for `vm`.
    pub fn cancel(&self, vm: &VmId) -> Option<IncomingTicket> {
        self.tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm.as_str())
    }

    /// Returns `true` if an incoming migration ticket is currently armed for `vm`.
    #[must_use]
    pub fn contains(&self, vm: &str) -> bool {
        self.tickets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(vm)
    }

    /// Validates `hello` and `peer` against the armed ticket for `hello.vm`.
    ///
    /// Only removes and returns the ticket when peer identity, source/target
    /// node names, start generation, source epoch floor, and target fencing
    /// checks ALL pass — ensuring an unauthorized or stale probe cannot cancel
    /// a legitimate pending migration.
    fn claim(&self, hello: &Hello, peer: &PeerIdentity) -> Result<IncomingTicket, String> {
        if !peer.matches(&hello.from) {
            return Err(format!(
                "unauthorized peer certificate for claimed source node {:?}",
                hello.from
            ));
        }
        let mut map = self.tickets.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(ticket) = map.get(&hello.vm) else {
            return Err(format!("no incoming migration armed for VM {:?}", hello.vm));
        };
        if ticket.expected_from != hello.from {
            return Err(format!(
                "peer {:?} is not the authorized source {:?} for VM {:?}",
                hello.from, ticket.expected_from, hello.vm
            ));
        }
        if ticket.local_node != hello.to {
            return Err(format!(
                "target mismatch: expected {:?}, got {:?}",
                ticket.local_node, hello.to
            ));
        }
        if ticket.expected_start != hello.start {
            return Err(format!(
                "stale migration start generation: expected {}, got {}",
                ticket.expected_start, hello.start
            ));
        }
        if hello.epoch < ticket.min_source_epoch {
            return Err(format!(
                "stale source epoch: got {}, minimum required {}",
                hello.epoch, ticket.min_source_epoch
            ));
        }
        if (ticket.is_fenced)() {
            return Err("target node claim is fenced".to_owned());
        }
        map.remove(&hello.vm)
            .ok_or_else(|| format!("incoming migration ticket for {:?} vanished", hello.vm))
    }
}

/// Target-side mTLS TCP listener accepting authenticated live VM migrations.
pub struct MigrationListener {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl MigrationListener {
    /// Binds on `addr` and spawns the background mTLS accept loop serving
    /// incoming migrations armed in `registry`.
    pub fn spawn(
        addr: SocketAddr,
        creds: CredentialSource,
        registry: IncomingRegistry,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .with_context(|| format!("bind migration listener on {addr}"))?;
        let local_addr = listener
            .local_addr()
            .context("read migration listener local addr")?;
        listener
            .set_nonblocking(true)
            .context("set migration listener nonblocking")?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_loop = stop.clone();
        let handle = std::thread::Builder::new()
            .name("vm-migrate-listen".to_owned())
            .spawn(move || {
                while !stop_loop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((tcp, _peer_addr)) => {
                            let _ = tcp.set_nonblocking(false);
                            let creds = creds.clone();
                            let registry = registry.clone();
                            let _ = std::thread::Builder::new()
                                .name("vm-migrate-in".to_owned())
                                .spawn(move || {
                                    if let Err(err) = serve_incoming_tcp(tcp, &creds, &registry) {
                                        tracing::warn!(
                                            error = %format!("{err:#}"),
                                            "incoming live migration rejected or failed"
                                        );
                                    }
                                });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "migration listener accept error");
                            std::thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
            .context("spawn migration listener thread")?;
        Ok(Self {
            addr: local_addr,
            stop,
            handle: Some(handle),
        })
    }

    /// The bound local socket address (useful when bound to port `0` in tests).
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops the accept loop and joins its thread.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for MigrationListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Handles one incoming TCP connection through mTLS authentication, Hello
/// epoch/identity validation, QMP `migrate-incoming`, framed RAM transfer,
/// pre-switchover epoch advancement, and final QMP `cont`.
pub fn serve_incoming_tcp(
    tcp: TcpStream,
    creds: &CredentialSource,
    registry: &IncomingRegistry,
) -> Result<()> {
    let loaded = creds.load()?;
    let (mut tls, peer) = accept_mtls(&loaded, tcp, HANDSHAKE_TIMEOUT)?;
    let frame = read_frame(&mut tls).context("read migration Hello")?;
    let Frame::Hello(hello) = frame else {
        let _ = write_frame(
            &mut tls,
            &Frame::Reject {
                reason: "expected Hello frame".to_owned(),
            },
        );
        bail!("expected migration Hello frame");
    };
    let ticket = match registry.claim(&hello, &peer) {
        Ok(t) => t,
        Err(reason) => {
            let _ = write_frame(
                &mut tls,
                &Frame::Reject {
                    reason: reason.clone(),
                },
            );
            bail!("migration Hello rejected: {reason}");
        }
    };

    let result = run_target_session(&mut tls, &ticket);
    match &result {
        Ok(target_epoch) => {
            (ticket.on_outcome)(TargetOutcome::Completed {
                target_epoch: *target_epoch,
            });
        }
        Err(err) => {
            (ticket.on_outcome)(TargetOutcome::Aborted(format!("{err:#}")));
        }
    }
    result.map(|_| ())
}

fn open_qmp(path: &Path) -> Result<Session<UnixStream>> {
    let sock = crate::qemu::connect_within_pub(path, qmp::REPLY_LIMIT)?;
    sock.set_read_timeout(Some(qmp::REPLY_LIMIT))
        .context("set target qmp read timeout")?;
    sock.set_write_timeout(Some(qmp::REPLY_LIMIT))
        .context("set target qmp write timeout")?;
    Session::handshake(sock).context("target qmp handshake")
}

fn run_target_session<S: Read + Write>(tls: &mut S, ticket: &IncomingTicket) -> Result<u64> {
    let (mut driver_end, qemu_end) =
        UnixStream::pair().context("create target migration socketpair")?;
    driver_end
        .set_write_timeout(Some(IO_TIMEOUT))
        .context("set target socketpair write timeout")?;

    // Attach the local fd to target `-incoming defer` QEMU via QMP `migrate-incoming`.
    {
        let mut session = open_qmp(&ticket.qmp_path)?;
        session
            .migrate_incoming_fd(qemu_end.as_fd())
            .context("attach incoming migration fd to target QEMU")?;
    }
    drop(qemu_end);

    write_frame(
        tls,
        &Frame::Accept {
            target_epoch: ticket.target_epoch,
        },
    )
    .context("send migration Accept")?;

    let mut switchover_epoch: Option<u64> = None;

    loop {
        let frame = match read_frame(tls) {
            Ok(f) => f,
            Err(err) => {
                let _ = driver_end.shutdown(Shutdown::Both);
                return Err(anyhow!(
                    "migration stream interrupted before handover: {err}"
                ));
            }
        };
        match frame {
            Frame::Data(chunk) => {
                if (ticket.is_fenced)() {
                    let _ = driver_end.shutdown(Shutdown::Both);
                    let _ = write_frame(
                        tls,
                        &Frame::Abort {
                            reason: "target fenced during RAM transfer".to_owned(),
                        },
                    );
                    bail!("target claim fenced during RAM transfer");
                }
                if !chunk.is_empty()
                    && let Err(err) = driver_end.write_all(&chunk)
                {
                    let _ = write_frame(
                        tls,
                        &Frame::Abort {
                            reason: format!("target QEMU migration pipe error: {err}"),
                        },
                    );
                    bail!("write migration chunk to target QEMU: {err}");
                }
            }
            Frame::PreSwitchover { source_epoch } => {
                if source_epoch < ticket.min_source_epoch {
                    let reason = format!(
                        "stale source epoch {source_epoch} at pre-switchover (min {})",
                        ticket.min_source_epoch
                    );
                    let _ = write_frame(
                        tls,
                        &Frame::SwitchoverAck {
                            ok: false,
                            target_epoch: ticket.target_epoch,
                            error: Some(reason.clone()),
                        },
                    );
                    bail!("{reason}");
                }
                if (ticket.is_fenced)() {
                    let reason = "target claim fenced before switchover".to_owned();
                    let _ = write_frame(
                        tls,
                        &Frame::SwitchoverAck {
                            ok: false,
                            target_epoch: ticket.target_epoch,
                            error: Some(reason.clone()),
                        },
                    );
                    bail!("{reason}");
                }
                match (ticket.on_advance_epoch)() {
                    Ok(new_epoch) if new_epoch >= ticket.target_epoch && !(ticket.is_fenced)() => {
                        switchover_epoch = Some(new_epoch);
                        write_frame(
                            tls,
                            &Frame::SwitchoverAck {
                                ok: true,
                                target_epoch: new_epoch,
                                error: None,
                            },
                        )
                        .context("send SwitchoverAck")?;
                    }
                    Ok(stale_epoch) => {
                        let reason = format!(
                            "epoch fencing violation: advanced epoch {stale_epoch} < target epoch {} or fenced",
                            ticket.target_epoch
                        );
                        let _ = write_frame(
                            tls,
                            &Frame::SwitchoverAck {
                                ok: false,
                                target_epoch: stale_epoch,
                                error: Some(reason.clone()),
                            },
                        );
                        bail!("{reason}");
                    }
                    Err(err) => {
                        let reason = format!("target lease epoch handover failed: {err:#}");
                        let _ = write_frame(
                            tls,
                            &Frame::SwitchoverAck {
                                ok: false,
                                target_epoch: ticket.target_epoch,
                                error: Some(reason.clone()),
                            },
                        );
                        bail!("{reason}");
                    }
                }
            }
            Frame::DataEof => {
                // Flush and signal EOF so target QEMU finishes loading device state.
                let _ = driver_end.flush();
                let _ = driver_end.shutdown(Shutdown::Write);

                let Some(handover_epoch) = switchover_epoch else {
                    let reason =
                        "refusing QMP cont: source sent DataEof without PreSwitchover epoch handover"
                            .to_owned();
                    let _ = write_frame(
                        tls,
                        &Frame::HandoverConfirmed {
                            ok: false,
                            target_epoch: ticket.target_epoch,
                            error: Some(reason.clone()),
                        },
                    );
                    bail!("{reason}");
                };

                // Wait for target QEMU to finish loading incoming state.
                if let Err(err) =
                    wait_target_incoming_completed(&ticket.qmp_path, &ticket.is_fenced)
                {
                    let reason = format!("{err:#}");
                    let _ = write_frame(
                        tls,
                        &Frame::HandoverConfirmed {
                            ok: false,
                            target_epoch: handover_epoch,
                            error: Some(reason.clone()),
                        },
                    );
                    bail!("{reason}");
                }

                // Final epoch-fencing barrier immediately before QMP `cont`.
                if (ticket.is_fenced)() {
                    let reason = "target claim fenced immediately before QMP cont".to_owned();
                    let _ = write_frame(
                        tls,
                        &Frame::HandoverConfirmed {
                            ok: false,
                            target_epoch: handover_epoch,
                            error: Some(reason.clone()),
                        },
                    );
                    bail!("{reason}");
                }

                // Issue QMP `cont` and confirm guest is Running.
                let resumed = (|| -> Result<()> {
                    let mut session = open_qmp(&ticket.qmp_path)?;
                    session
                        .execute(Command::Cont)
                        .context("qmp cont on migration target")?;
                    let state = session.status().context("qmp query-status after cont")?;
                    if state != RunState::Running {
                        bail!("target QEMU state after cont is {state:?}, expected Running");
                    }
                    Ok(())
                })();

                match resumed {
                    Ok(()) => {
                        write_frame(
                            tls,
                            &Frame::HandoverConfirmed {
                                ok: true,
                                target_epoch: handover_epoch,
                                error: None,
                            },
                        )
                        .context("send HandoverConfirmed")?;
                        return Ok(handover_epoch);
                    }
                    Err(err) => {
                        let reason = format!("{err:#}");
                        let _ = write_frame(
                            tls,
                            &Frame::HandoverConfirmed {
                                ok: false,
                                target_epoch: handover_epoch,
                                error: Some(reason.clone()),
                            },
                        );
                        bail!("{reason}");
                    }
                }
            }
            Frame::Abort { reason } => {
                let _ = driver_end.shutdown(Shutdown::Both);
                bail!("source aborted live migration: {reason}");
            }
            other => {
                let _ = driver_end.shutdown(Shutdown::Both);
                let _ = write_frame(
                    tls,
                    &Frame::Abort {
                        reason: format!("unexpected frame from source: {other:?}"),
                    },
                );
                bail!("unexpected frame during incoming migration: {other:?}");
            }
        }
    }
}

fn wait_target_incoming_completed(
    qmp_path: &Path,
    is_fenced: &Arc<dyn Fn() -> bool + Send + Sync>,
) -> Result<()> {
    let started = Instant::now();
    let mut session = open_qmp(qmp_path)?;
    loop {
        if is_fenced() {
            bail!("target fenced while waiting for incoming state load");
        }
        let info = session
            .query_migrate()
            .context("poll target query-migrate")?;
        match info.status {
            MigrationStatus::Completed => return Ok(()),
            MigrationStatus::Failed => {
                let why = info
                    .error_desc
                    .unwrap_or_else(|| "unknown target QEMU incoming error".to_owned());
                bail!("target QEMU incoming migration failed: {why}");
            }
            MigrationStatus::Cancelled | MigrationStatus::Cancelling => {
                bail!("target QEMU incoming migration was cancelled");
            }
            MigrationStatus::None
            | MigrationStatus::Setup
            | MigrationStatus::Active
            | MigrationStatus::PreSwitchover
            | MigrationStatus::Device
            | MigrationStatus::Other(_) => {}
        }
        if started.elapsed() >= TARGET_FINISH_TIMEOUT {
            bail!(
                "target QEMU did not finish loading incoming state within {}s",
                TARGET_FINISH_TIMEOUT.as_secs()
            );
        }
        std::thread::sleep(TARGET_FINISH_POLL);
    }
}
