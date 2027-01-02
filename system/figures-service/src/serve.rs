//! Grant-checked mutual TLS read path for the collector's machine and per-VM
//! reports (#339).
//!
//! Clients connect over TLS 1.3 with a client certificate signed by the cluster
//! CA. The server extracts the caller's principal identity (certificate CN and
//! leaf SHA-256 fingerprint) and enforces grants (`figures.read` / `node.view`)
//! before returning machine or per-VM CPU, memory, disk, and network series:
//!
//! - `GET /v1/health` — mTLS liveness check
//! - `GET /v1/machines` — machines visible to the caller with latest readings
//! - `GET /v1/machines/<machine>/series` — machine CPU/mem/disk/network series
//! - `GET /v1/vms` — VMs visible to the caller with latest readings
//! - `GET /v1/vms/<vm>/series` — per-VM CPU/mem/disk/network series

use std::collections::{BTreeMap, VecDeque};
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use anyhow::{Context as _, Result};
use nl_figures::report::Report;
use nl_figures::{Figure, Figures, is_name};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// Grant name for reading collector figures.
pub const GRANT_FIGURES_READ: &str = "figures.read";
/// Grant name for viewing cluster machines (operators).
pub const GRANT_NODE_VIEW: &str = "node.view";

/// Maximum samples retained per machine or VM in memory (2 hours at 10s).
const MAX_SAMPLES: usize = 720;
/// Maximum HTTP request head accepted over the mTLS read port.
const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// Per-connection I/O timeout.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// One time-series sample for a machine or VM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamplePoint {
    pub at_ms: u64,
    pub span_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mem_kib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rd: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rx: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<u64>,
}

impl SamplePoint {
    pub fn from_figures(at_ms: u64, span_ms: u64, figures: &Figures) -> SamplePoint {
        SamplePoint {
            at_ms,
            span_ms,
            cpu: figures.get(Figure::Cpu),
            mem: figures.get(Figure::Mem),
            mem_kib: figures.get(Figure::MemKib),
            data: figures.get(Figure::Data),
            rd: figures.get(Figure::Rd),
            wr: figures.get(Figure::Wr),
            rx: figures.get(Figure::Rx),
            tx: figures.get(Figure::Tx),
        }
    }
}

/// Summary of one machine's latest collector report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachineSummary {
    pub machine: String,
    pub now: SamplePoint,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Summary of one VM's latest collector report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmSummary {
    pub vm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub now: SamplePoint,
}

#[derive(Debug, Default)]
struct MachineEntry {
    samples: VecDeque<SamplePoint>,
    services: BTreeMap<String, BTreeMap<String, u64>>,
}

#[derive(Debug, Default)]
struct VmEntry {
    machine: Option<String>,
    owner: Option<String>,
    samples: VecDeque<SamplePoint>,
}

#[derive(Debug, Default)]
struct StoreInner {
    machines: BTreeMap<String, MachineEntry>,
    vms: BTreeMap<String, VmEntry>,
    vm_owners: BTreeMap<String, String>,
}

/// Thread-safe in-memory store of recent machine and per-VM collector reports.
#[derive(Debug, Clone, Default)]
pub struct CollectorStore {
    inner: Arc<RwLock<StoreInner>>,
}

impl CollectorStore {
    pub fn new() -> CollectorStore {
        CollectorStore::default()
    }

    /// Associates a VM name with its owning principal so tenant `figures.read`
    /// grants can be enforced (F2).
    pub fn set_vm_owner(&self, vm: impl Into<String>, owner: impl Into<String>) {
        let vm = vm.into();
        let owner = owner.into();
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        guard.vm_owners.insert(vm.clone(), owner.clone());
        if let Some(entry) = guard.vms.get_mut(&vm) {
            entry.owner = Some(owner);
        }
    }

    /// Records a machine report (host + all VMs on that machine + services) at
    /// `ended_ms`.
    pub fn record(&self, report: &Report, ended_ms: u64) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let node_point = SamplePoint::from_figures(ended_ms, report.span_ms, &report.node);
        let machine_entry = guard.machines.entry(report.machine.clone()).or_default();
        push_bounded(&mut machine_entry.samples, node_point);
        if !report.services.is_empty() {
            machine_entry.services = report.services.clone();
        }
        let owners = guard.vm_owners.clone();
        for (vm_name, figures) in &report.vms {
            let vm_point = SamplePoint::from_figures(ended_ms, report.span_ms, figures);
            let entry = guard.vms.entry(vm_name.clone()).or_default();
            entry.machine = Some(report.machine.clone());
            if entry.owner.is_none() {
                entry.owner = owners.get(vm_name).cloned();
            }
            push_bounded(&mut entry.samples, vm_point);
        }
    }

    fn counts(&self) -> (usize, usize) {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        (guard.machines.len(), guard.vms.len())
    }
}

fn push_bounded(queue: &mut VecDeque<SamplePoint>, point: SamplePoint) {
    if queue.len() >= MAX_SAMPLES {
        let _ = queue.pop_front();
    }
    queue.push_back(point);
}

/// One authorization grant attached to a caller principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// Principal string (X.509 CN or 64-hex leaf certificate SHA-256).
    pub principal: String,
    /// Action: [`GRANT_FIGURES_READ`] or [`GRANT_NODE_VIEW`].
    pub action: String,
    /// Resource scope: `*`, `node/*`, `node/<machine>`, `vm/*`, `vm/<owner>/*`,
    /// or `vm/<owner>/<vm>`.
    pub scope: String,
}

impl Grant {
    pub fn new(
        principal: impl Into<String>,
        action: impl Into<String>,
        scope: impl Into<String>,
    ) -> Grant {
        Grant {
            principal: principal.into(),
            action: action.into(),
            scope: scope.into(),
        }
    }

    fn matches_scope(&self, resource: &str) -> bool {
        if self.scope == "*" {
            return true;
        }
        if let Some(prefix) = self.scope.strip_suffix('*') {
            return resource.starts_with(prefix);
        }
        self.scope == resource
    }
}

/// Verified caller identity extracted from an mTLS client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub cert_sha256: String,
    pub common_name: Option<String>,
}

impl PeerIdentity {
    fn matches_principal(&self, principal: &str) -> bool {
        self.cert_sha256 == principal || self.common_name.as_deref() == Some(principal)
    }
}

/// Evaluates whether an mTLS caller holds grants for machine or VM figures.
#[derive(Debug, Clone, Default)]
pub struct GrantAuthorizer {
    grants: Arc<Vec<Grant>>,
}

impl GrantAuthorizer {
    pub fn new(grants: Vec<Grant>) -> GrantAuthorizer {
        GrantAuthorizer {
            grants: Arc::new(grants),
        }
    }

    fn holds(&self, peer: &PeerIdentity, action: &str, resource: &str) -> bool {
        self.grants.iter().any(|g| {
            peer.matches_principal(&g.principal) && g.action == action && g.matches_scope(resource)
        })
    }

    /// True if the caller may read machine `machine`'s reports.
    pub fn can_read_machine(&self, peer: &PeerIdentity, machine: &str) -> bool {
        let resource = format!("node/{machine}");
        self.holds(peer, GRANT_NODE_VIEW, &resource)
            || self.holds(peer, GRANT_FIGURES_READ, &resource)
    }

    /// True if the caller holds any machine-level read grant.
    pub fn can_list_machines(&self, peer: &PeerIdentity) -> bool {
        self.grants.iter().any(|g| {
            peer.matches_principal(&g.principal)
                && (g.action == GRANT_NODE_VIEW || g.action == GRANT_FIGURES_READ)
                && (g.scope == "*" || g.scope.starts_with("node/"))
        })
    }

    /// True if the caller may read VM `vm` (owned by `owner`, if known).
    pub fn can_read_vm(&self, peer: &PeerIdentity, owner: Option<&str>, vm: &str) -> bool {
        if self.holds(peer, GRANT_NODE_VIEW, "node/*") || self.holds(peer, GRANT_FIGURES_READ, "*")
        {
            return true;
        }
        let resource = match owner {
            Some(owner) => format!("vm/{owner}/{vm}"),
            None => format!("vm/{vm}"),
        };
        self.holds(peer, GRANT_FIGURES_READ, &resource)
    }

    /// True if the caller holds any VM-level or operator read grant.
    pub fn can_list_vms(&self, peer: &PeerIdentity) -> bool {
        self.grants.iter().any(|g| {
            peer.matches_principal(&g.principal)
                && (g.action == GRANT_NODE_VIEW
                    || (g.action == GRANT_FIGURES_READ
                        && (g.scope == "*" || g.scope.starts_with("vm/"))))
        })
    }
}

/// Mutual TLS configuration for [`CollectorServer`].
pub struct ServerTls {
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl ServerTls {
    pub fn from_files(ca: &Path, cert: &Path, key: &Path) -> Result<ServerTls> {
        Ok(ServerTls {
            ca_pem: std::fs::read(ca).with_context(|| format!("read CA {}", ca.display()))?,
            cert_pem: std::fs::read(cert)
                .with_context(|| format!("read server cert {}", cert.display()))?,
            key_pem: std::fs::read(key)
                .with_context(|| format!("read server key {}", key.display()))?,
        })
    }

    /// Builds a TLS 1.3 `rustls::ServerConfig` that strictly requires a client
    /// certificate verified against `ca_pem`.
    pub fn build_config(&self) -> Result<Arc<ServerConfig>> {
        let mut ca_slice = self.ca_pem.as_slice();
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_reader_iter(&mut ca_slice) {
            let cert = cert.context("parse CA certificate PEM")?;
            roots
                .add(cert)
                .context("add CA certificate to root store")?;
        }
        if roots.is_empty() {
            anyhow::bail!("CA PEM contained no certificates");
        }
        let mut cert_slice = self.cert_pem.as_slice();
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_reader_iter(&mut cert_slice)
            .collect::<std::result::Result<_, _>>()
            .context("parse server certificate chain PEM")?;
        if chain.is_empty() {
            anyhow::bail!("server certificate PEM contained no certificates");
        }
        let mut key_slice = self.key_pem.as_slice();
        let key = PrivateKeyDer::from_pem_reader(&mut key_slice)
            .context("parse server private key PEM")?;

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .context("build mTLS client verifier")?;
        let config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .context("enable TLS 1.3")?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .context("configure server certificate")?;
        Ok(Arc::new(config))
    }
}

/// Running mutual-TLS collector read server.
pub struct CollectorServer {
    addr: SocketAddr,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl CollectorServer {
    /// Starts the mTLS collector read server bound to `bind_addr`.
    pub fn start(
        bind_addr: SocketAddr,
        tls: &ServerTls,
        store: CollectorStore,
        authorizer: GrantAuthorizer,
    ) -> Result<CollectorServer> {
        let config = tls.build_config()?;
        let listener = TcpListener::bind(bind_addr)
            .with_context(|| format!("bind collector mTLS listener on {bind_addr}"))?;
        listener
            .set_nonblocking(true)
            .context("set nonblocking on collector listener")?;
        let addr = listener.local_addr().context("query local address")?;
        let shutdown = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = Arc::clone(&shutdown);
        let handle = std::thread::spawn(move || {
            accept_loop(listener, config, store, authorizer, stop);
        });
        Ok(CollectorServer {
            addr,
            shutdown,
            handle: Some(handle),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Signals the listener loop to exit and joins the accept thread.
    pub fn stop(mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for CollectorServer {
    fn drop(&mut self) {
        self.shutdown
            .store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn accept_loop(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    store: CollectorStore,
    authorizer: GrantAuthorizer,
    shutdown: Arc<std::sync::atomic::AtomicBool>,
) {
    while !shutdown.load(std::sync::atomic::Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                let config = Arc::clone(&config);
                let store = store.clone();
                let authorizer = authorizer.clone();
                std::thread::spawn(move || {
                    let _ = handle_connection(stream, config, &store, &authorizer);
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn handle_connection(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    store: &CollectorStore,
    authorizer: &GrantAuthorizer,
) -> Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let server_conn = ServerConnection::new(config).context("init TLS server connection")?;
    let mut tls = StreamOwned::new(server_conn, stream);

    // Read HTTP request head; TLS handshake completes on first read.
    let mut req_buf = Vec::new();
    let mut chunk = [0u8; 2048];
    loop {
        let n = tls.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        let slice = chunk.get(..n).unwrap_or_default();
        req_buf.extend_from_slice(slice);
        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if req_buf.len() >= MAX_REQUEST_BYTES {
            write_response(
                &mut tls,
                413,
                "Payload Too Large",
                &json!({"error": "request_too_large"}),
            )?;
            return Ok(());
        }
    }

    let Some(peer) = extract_peer_identity(tls.conn.peer_certificates()) else {
        write_response(
            &mut tls,
            401,
            "Unauthorized",
            &json!({"error": "client_certificate_required"}),
        )?;
        return Ok(());
    };

    let (status, reason, body) = route_request(&req_buf, &peer, store, authorizer);
    write_response(&mut tls, status, reason, &body)?;
    Ok(())
}

fn write_response(
    tls: &mut StreamOwned<ServerConnection, TcpStream>,
    status: u16,
    reason: &str,
    body: &Value,
) -> Result<()> {
    let payload = body.to_string();
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    tls.write_all(head.as_bytes())?;
    tls.write_all(payload.as_bytes())?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

fn route_request(
    raw: &[u8],
    peer: &PeerIdentity,
    store: &CollectorStore,
    authorizer: &GrantAuthorizer,
) -> (u16, &'static str, Value) {
    let head_str = std::str::from_utf8(raw).unwrap_or_default();
    let first_line = head_str.lines().next().unwrap_or_default();
    let mut parts = first_line.split_ascii_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or(target);

    if method != "GET" {
        return (
            405,
            "Method Not Allowed",
            json!({"error": "method_not_allowed"}),
        );
    }

    if path == "/v1/health" {
        let (machines, vms) = store.counts();
        return (
            200,
            "OK",
            json!({"ok": true, "machines": machines, "vms": vms}),
        );
    }

    if path == "/v1/machines" {
        if !authorizer.can_list_machines(peer) {
            return forbidden(GRANT_NODE_VIEW, "node/*");
        }
        let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
        let machines: Vec<MachineSummary> = guard
            .machines
            .iter()
            .filter(|(name, _)| authorizer.can_read_machine(peer, name))
            .filter_map(|(name, entry)| {
                let now = entry.samples.back()?.clone();
                Some(MachineSummary {
                    machine: name.clone(),
                    now,
                    services: entry.services.clone(),
                })
            })
            .collect();
        return (200, "OK", json!({"format": 1, "machines": machines}));
    }

    if let Some(rest) = path.strip_prefix("/v1/machines/")
        && let Some(machine) = rest.strip_suffix("/series")
    {
        if !is_name(machine) {
            return (400, "Bad Request", json!({"error": "invalid_machine"}));
        }
        if !authorizer.can_read_machine(peer, machine) {
            return forbidden(GRANT_NODE_VIEW, &format!("node/{machine}"));
        }
        let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = guard.machines.get(machine) else {
            return (404, "Not Found", json!({"error": "machine_not_found"}));
        };
        let samples: Vec<SamplePoint> = entry.samples.iter().cloned().collect();
        return (
            200,
            "OK",
            json!({
                "format": 1,
                "kind": "machine",
                "name": machine,
                "now": entry.samples.back(),
                "samples": samples,
                "services": entry.services,
            }),
        );
    }

    if path == "/v1/vms" {
        if !authorizer.can_list_vms(peer) {
            return forbidden(GRANT_FIGURES_READ, "vm/*");
        }
        let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
        let vms: Vec<VmSummary> = guard
            .vms
            .iter()
            .filter(|(name, entry)| authorizer.can_read_vm(peer, entry.owner.as_deref(), name))
            .filter_map(|(name, entry)| {
                let now = entry.samples.back()?.clone();
                Some(VmSummary {
                    vm: name.clone(),
                    machine: entry.machine.clone(),
                    owner: entry.owner.clone(),
                    now,
                })
            })
            .collect();
        return (200, "OK", json!({"format": 1, "vms": vms}));
    }

    if let Some(rest) = path.strip_prefix("/v1/vms/")
        && let Some(vm) = rest.strip_suffix("/series")
    {
        if !is_name(vm) {
            return (400, "Bad Request", json!({"error": "invalid_vm"}));
        }
        let guard = store.inner.read().unwrap_or_else(PoisonError::into_inner);
        let owner = guard
            .vms
            .get(vm)
            .and_then(|e| e.owner.as_deref())
            .or_else(|| guard.vm_owners.get(vm).map(String::as_str));
        if !authorizer.can_read_vm(peer, owner, vm) {
            let scope = match owner {
                Some(o) => format!("vm/{o}/{vm}"),
                None => format!("vm/{vm}"),
            };
            return forbidden(GRANT_FIGURES_READ, &scope);
        }
        let Some(entry) = guard.vms.get(vm) else {
            return (404, "Not Found", json!({"error": "vm_not_found"}));
        };
        let samples: Vec<SamplePoint> = entry.samples.iter().cloned().collect();
        return (
            200,
            "OK",
            json!({
                "format": 1,
                "kind": "vm",
                "name": vm,
                "machine": entry.machine,
                "owner": entry.owner,
                "now": entry.samples.back(),
                "samples": samples,
            }),
        );
    }

    (404, "Not Found", json!({"error": "not_found"}))
}

fn forbidden(grant: &str, resource: &str) -> (u16, &'static str, Value) {
    (
        403,
        "Forbidden",
        json!({
            "error": "forbidden",
            "required_grant": grant,
            "resource": resource,
        }),
    )
}

/// Computes the hex SHA-256 fingerprint of a DER-encoded certificate and
/// extracts its X.509 Subject Common Name (CN), if present.
pub fn extract_peer_identity(certs: Option<&[CertificateDer<'_>]>) -> Option<PeerIdentity> {
    let leaf = certs?.first()?;
    let der = leaf.as_ref();
    let digest = Sha256::digest(der);
    let cert_sha256: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let common_name = extract_subject_cn(der);
    Some(PeerIdentity {
        cert_sha256,
        common_name,
    })
}

/// Minimal bounded ASN.1 DER parser that extracts the Subject Common Name
/// (OID 2.5.4.3 = `55 04 03`) from an X.509 v3 certificate without pulling in
/// an external x509 dependency.
fn extract_subject_cn(cert_der: &[u8]) -> Option<String> {
    // Certificate ::= SEQUENCE { tbsCertificate TBSCertificate, ... }
    let (tbs_and_rest, _) = der_elem(cert_der, 0x30)?;
    let (tbs, _) = der_elem(tbs_and_rest, 0x30)?;
    let mut rest = tbs;
    // Optional [0] EXPLICIT version
    if rest.first() == Some(&0xa0) {
        let (_, after) = der_any(rest)?;
        rest = after;
    }
    // serialNumber, signature, issuer, validity (4 elements)
    for _ in 0..4 {
        let (_, after) = der_any(rest)?;
        rest = after;
    }
    // subject Name ::= SEQUENCE OF RelativeDistinguishedName
    let (subject, _) = der_elem(rest, 0x30)?;
    let mut rdns = subject;
    while !rdns.is_empty() {
        let (rdn_set, after_rdn) = der_elem(rdns, 0x31)?;
        rdns = after_rdn;
        let mut atvs = rdn_set;
        while !atvs.is_empty() {
            let (atv, after_atv) = der_elem(atvs, 0x30)?;
            atvs = after_atv;
            let (oid, after_oid) = der_elem(atv, 0x06)?;
            if oid == [0x55, 0x04, 0x03] {
                let (val_bytes, _) = der_any(after_oid)?;
                if let Ok(s) = std::str::from_utf8(val_bytes) {
                    return Some(s.to_owned());
                }
            }
        }
    }
    None
}

fn der_elem(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    if input.first().copied()? != expected_tag {
        return None;
    }
    der_any(input)
}

fn der_any(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let first_len = *input.get(1)?;
    let (len, header_len) = if first_len < 0x80 {
        (usize::from(first_len), 2usize)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..num_bytes {
            let b = *input.get(2usize.checked_add(i)?)?;
            len = len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (len, 2usize.checked_add(num_bytes)?)
    };
    let end = header_len.checked_add(len)?;
    let content = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((content, rest))
}

#[cfg(test)]
mod tests;
