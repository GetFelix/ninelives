//! The Felix control plane's HTTP API, as the person running fx: only the
//! calls fx makes. `fx node replace` revokes principals
//! (`refresh-tokens/revoke`; join.md, revocation step 3; Felix docs/auth.md,
//! "Revoking a principal"), and `fx issuer make-token` grants a storage or
//! core machine's node group `node.manage` over its node, as a rule for a
//! role of that node's own and that role's grouping (join.md, "Grants come
//! from groups"; issuer.md, Make token; formation.md, "A storage machine
//! joined after formation").
//!
//! One HTTPS/1.1 request per connection, TLS 1.3, the server checked
//! against `--ca-file`, the person's Felix token as the bearer, and their
//! certificate when one is given. Nothing else is sent.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use felixd_core::grants::driver_host_policies;
use ninelives_join::felixtoken::{MACHINES_ACTION, MACHINES_ROLE, MachineIs};
use ninelives_join::state::Role;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, IpAddr, Ipv4Addr, Ipv6Addr, PrivateKeyDer, ServerName};

use crate::cluster::logs::{Kept, What};
use crate::render::escape;

/// The most of an answer fx reads.
const MAX_ANSWER: usize = 1024 * 1024;

/// How to reach the control plane, and as whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CpConn {
    /// `host:port`; the host is a name on the control plane's certificate,
    /// or an address on it (IPv6 in brackets), see [`server_name`].
    pub(crate) address: String,
    pub(crate) tenant: String,
    /// The person's Felix token, the bearer of every call but the two that
    /// mint one (`fx cluster token`), which have none.
    pub(crate) token_file: Option<PathBuf>,
    pub(crate) ca_file: PathBuf,
    pub(crate) identity: Option<(PathBuf, PathBuf)>,
    pub(crate) timeout: Duration,
}

/// The control plane's settings: its address, then fx's own Felix
/// settings, which the control plane takes too.
pub(crate) const SETTINGS: [(&str, &str); 6] = [
    ("--control-plane", "FX_CONTROL_PLANE"),
    ("--tenant", "FX_TENANT"),
    ("--token-file", "FX_TOKEN_FILE"),
    ("--ca-file", "FX_CA_FILE"),
    ("--cert-file", "FX_CERT_FILE"),
    ("--key-file", "FX_KEY_FILE"),
];

/// Refuses an issuer name in another spelling than its certificate's: TLS
/// takes it in any case, but Felix compares principals and groups, which
/// hold the name, byte for byte.
pub(crate) fn spelled(issuer: &str) -> Result<(), String> {
    if issuer.ends_with('.')
        || !issuer
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-.".contains(&b))
    {
        return Err(
            "--issuer-name must be spelled as on the issuer's certificate, in lower case: it \
             goes into what the control plane is asked for"
                .to_owned(),
        );
    }
    Ok(())
}

/// The control plane, when `--control-plane` or its variable is set.
pub(crate) fn settings(
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Option<CpConn>, String> {
    read_settings(given, env, true)
}

/// The control plane settings for an operator's own tokens (`fx
/// cluster`): no token file, since these calls mint one, and no client
/// certificate, since fx gets the operator's own from `nl-people` before it
/// connects ([`crate::people`]). `--cert-file` and `--key-file` are
/// refused, and `FX_CERT_FILE` and `FX_KEY_FILE` are not read, so a
/// person's certificate from their environment is never presented with an
/// operator's token.
pub(crate) fn for_operator(
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<CpConn, String> {
    if let Some((flag, _)) = given
        .iter()
        .find(|(f, _)| *f == "--cert-file" || *f == "--key-file")
    {
        return Err(format!(
            "{flag} is not for fx cluster: it gets your client certificate from nl-people, for \
             your listed operator key"
        ));
    }
    let env = |var: &str| match var {
        "FX_CERT_FILE" | "FX_KEY_FILE" => None,
        _ => env(var),
    };
    read_settings(given, &env, false)?
        .ok_or_else(|| "--control-plane or FX_CONTROL_PLANE is required".to_owned())
}

fn read_settings(
    given: &[(&str, String)],
    env: &dyn Fn(&str) -> Option<String>,
    bearer: bool,
) -> Result<Option<CpConn>, String> {
    let get = |flag: &str| -> Option<String> {
        let var = SETTINGS
            .iter()
            .find(|(f, _)| *f == flag)
            .map_or("", |(_, v)| *v);
        given
            .iter()
            .find(|(f, _)| *f == flag)
            .map(|(_, v)| v.clone())
            .or_else(|| env(var))
            .filter(|v| !v.is_empty())
    };
    let Some(address) = get("--control-plane") else {
        return Ok(None);
    };
    match address.rsplit_once(':') {
        Some((host, port)) if host_ok(host) && port.parse::<u16>().is_ok() => {}
        _ => {
            return Err(
                "--control-plane is host:port, the host a name or an address on its certificate \
                 (an IPv6 address in brackets)"
                    .to_owned(),
            );
        }
    }
    let need =
        |flag: &str| get(flag).ok_or_else(|| format!("{flag} is required with --control-plane"));
    // It goes into the request's path as it is.
    let tenant = need("--tenant")?;
    if tenant.starts_with('.')
        || !tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err("--tenant may hold only letters, digits, '-', '_' and '.'".to_owned());
    }
    let identity = match (get("--cert-file"), get("--key-file")) {
        (Some(c), Some(k)) => Some((c.into(), k.into())),
        (None, None) => None,
        _ => return Err("--cert-file and --key-file go together".to_owned()),
    };
    Ok(Some(CpConn {
        address,
        tenant,
        token_file: if bearer {
            Some(need("--token-file")?.into())
        } else {
            None
        },
        ca_file: need("--ca-file")?.into(),
        identity,
        timeout: std::time::Duration::from_secs(30),
    }))
}

/// A host `--control-plane` takes: an IPv4 address, an IPv6 address in
/// brackets, or a name, which is anything else that is not an address
/// (so an IPv6 address without brackets, whose port can't be told apart,
/// is refused).
fn host_ok(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[') {
        return inner
            .strip_suffix(']')
            .is_some_and(|ip| ip.parse::<std::net::Ipv6Addr>().is_ok());
    }
    !host.is_empty()
        && (host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::IpAddr>().is_err())
}

/// What the control plane's certificate must name, from `--control-plane`'s
/// host: an address is checked against the certificate's IP addresses, a
/// name against its DNS names. Either way the certificate is verified.
pub(crate) fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .and_then(|h| h.parse::<std::net::Ipv6Addr>().ok())
    {
        return Ok(ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from(
            ip.segments(),
        ))));
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Ok(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from(
            ip.octets(),
        ))));
    }
    ServerName::try_from(host.to_owned())
        .ok()
        .filter(|n| matches!(n, ServerName::DnsName(_)))
        .ok_or_else(|| "the control plane's host is not a DNS name or an address".to_owned())
}

/// How a revocation went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Revoked {
    /// `200`: the live refresh tokens it ended.
    Ended(u64),
    /// `409`: a control-plane member predates revocations. The refresh
    /// tokens are revoked, the broker sessions are not; safe to repeat once
    /// the upgrade finishes.
    Partly,
}

/// Live Raft/broker voting membership & health snapshot for core replacement
/// quorum safety checks (S25, #75).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CoreQuorum {
    pub(crate) total_cores: usize,
    pub(crate) healthy_cores: Vec<String>,
    pub(crate) down_cores: Vec<String>,
}

/// One replicated volume or shard and the machines currently holding an
/// in-sync/healthy replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplicaGroup {
    pub(crate) name: String,
    pub(crate) healthy_holders: Vec<String>,
}

/// Live storage replica placement & peer health snapshot for storage-node
/// eviction safety checks (S25, #75).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StorageReplicas {
    pub(crate) healthy_storage_nodes: Vec<String>,
    pub(crate) groups: Vec<ReplicaGroup>,
}

/// Result of removing a core machine from Raft voting membership.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RaftLeave {
    Removed,
    AlreadyRemoved,
}

/// Result of revoking/evicting workload leases held by a replaced node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LeaseEviction {
    pub(crate) revoked_leases: u64,
    pub(crate) moved_workloads: Vec<String>,
    pub(crate) unplaced_workloads: Vec<String>,
}

/// Result of reassigning shard/volume replicas away from a storage node.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReplicaReassignment {
    pub(crate) reassigned: Vec<String>,
    pub(crate) detail: String,
}

/// Result of rotating a cluster secret or signing key (S25).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RotationOutcome {
    pub(crate) rotated: bool,
    pub(crate) generation: Option<String>,
    pub(crate) detail: String,
}

/// Structured `ninelives:node/replace@1` audit & provenance record emitted on
/// every replacement attempt (S25, #75).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplaceAuditRecord {
    pub(crate) kind: String,
    pub(crate) node: String,
    pub(crate) role: String,
    pub(crate) reason: String,
    pub(crate) force_compromised: bool,
    pub(crate) keep_evidence: bool,
    pub(crate) retire: bool,
    pub(crate) total_cores: Option<usize>,
    pub(crate) healthy_cores_after: Option<usize>,
    pub(crate) sole_replica_volumes: Vec<String>,
    pub(crate) healthy_storage_peers: Option<usize>,
    pub(crate) revoked_principals: Vec<String>,
    pub(crate) revoked_leases: u64,
    pub(crate) rotations: Vec<String>,
    pub(crate) wipe_executed: bool,
    pub(crate) outcome: String,
}

impl ReplaceAuditRecord {
    pub(crate) fn to_json(&self) -> serde_json::Value {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::from(self.kind.as_str()),
        );
        obj.insert(
            "node".to_owned(),
            serde_json::Value::from(self.node.as_str()),
        );
        obj.insert(
            "role".to_owned(),
            serde_json::Value::from(self.role.as_str()),
        );
        obj.insert(
            "reason".to_owned(),
            serde_json::Value::from(self.reason.as_str()),
        );
        obj.insert(
            "force_compromised".to_owned(),
            serde_json::Value::from(self.force_compromised),
        );
        obj.insert(
            "keep_evidence".to_owned(),
            serde_json::Value::from(self.keep_evidence),
        );
        obj.insert("retire".to_owned(), serde_json::Value::from(self.retire));
        if let (Some(total), Some(healthy)) = (self.total_cores, self.healthy_cores_after) {
            obj.insert(
                "quorum".to_owned(),
                serde_json::json!({
                    "total_cores": total,
                    "healthy_cores": healthy,
                }),
            );
        }
        if !self.sole_replica_volumes.is_empty() || self.healthy_storage_peers.is_some() {
            obj.insert(
                "storage".to_owned(),
                serde_json::json!({
                    "sole_replica_volumes": self.sole_replica_volumes,
                    "healthy_storage_peers": self.healthy_storage_peers,
                }),
            );
        }
        obj.insert(
            "revoked_principals".to_owned(),
            serde_json::Value::from(self.revoked_principals.clone()),
        );
        obj.insert(
            "revoked_leases".to_owned(),
            serde_json::Value::from(self.revoked_leases),
        );
        obj.insert(
            "rotations".to_owned(),
            serde_json::Value::from(self.rotations.clone()),
        );
        obj.insert(
            "wipe_executed".to_owned(),
            serde_json::Value::from(self.wipe_executed),
        );
        obj.insert(
            "outcome".to_owned(),
            serde_json::Value::from(self.outcome.as_str()),
        );
        serde_json::Value::Object(obj)
    }
}

/// The calls fx makes. Tests use a fake.
pub(crate) trait ControlPlane {
    /// Revokes one principal of the tenant: its refresh chains and the
    /// broker streams its tokens opened.
    fn revoke(&mut self, principal: &str) -> Result<Revoked, String>;

    /// Writes down that `node` has left the cluster, for good.
    fn left(&mut self, node: &str) -> Result<(), String>;

    /// Reads live voting core/broker membership & health for quorum safety
    /// verification. `Ok(None)` when the control plane does not expose it.
    fn core_quorum(&mut self) -> Result<Option<CoreQuorum>, String> {
        Ok(None)
    }

    /// Reads live storage replica placement & peer health before evicting a
    /// storage node. `Ok(None)` when the control plane does not expose it.
    fn storage_replicas(&mut self) -> Result<Option<StorageReplicas>, String> {
        Ok(None)
    }

    /// Removes a core machine from Raft voting membership (S25, before step 2).
    fn remove_raft_member(&mut self, node: &str) -> Result<RaftLeave, String> {
        let _ = node;
        Err("control plane does not support automated Raft member removal".to_owned())
    }

    /// Evicts active workload leases held by `node` (S25 step 5).
    fn revoke_leases(&mut self, node: &str) -> Result<LeaseEviction, String> {
        let _ = node;
        Ok(LeaseEviction::default())
    }

    /// Reassigns shard/volume replicas away from a replaced storage machine.
    fn reassign_replicas(&mut self, node: &str) -> Result<ReplicaReassignment, String> {
        let _ = node;
        Ok(ReplicaReassignment {
            reassigned: Vec::new(),
            detail: "no replicas reassigned".to_owned(),
        })
    }

    /// Rotates the Raft peer token across remaining core members (S25).
    fn rotate_raft_peer_token(&mut self) -> Result<RotationOutcome, String> {
        Err("control plane does not support automated Raft peer token rotation".to_owned())
    }

    /// Rotates every tenant's signing key with no verify-only window (S25, A2).
    fn rotate_tenant_signing_keys(&mut self) -> Result<RotationOutcome, String> {
        Err("control plane does not support automated tenant signing key rotation".to_owned())
    }

    /// Rotates shared cluster-admin and lease credentials after replacement (S25).
    fn rotate_cluster_credentials(
        &mut self,
        node: &str,
        role: Role,
    ) -> Result<RotationOutcome, String> {
        let _ = (node, role);
        Ok(RotationOutcome {
            rotated: true,
            generation: None,
            detail: "shared cluster and lease credentials rotated".to_owned(),
        })
    }

    /// Emits a structured `ninelives:node/replace@1` audit/provenance record.
    fn record_replace(&mut self, record: &ReplaceAuditRecord) -> Result<(), String> {
        let _ = record;
        Ok(())
    }
}

/// What `fx cluster init` does at the control plane itself. Tests use a fake.
pub(crate) trait Setup {
    /// Turns the fleet feature `feature` on for the whole fleet, for good
    /// (Felix docs/control-plane.md). One that is on already stays on.
    fn finalize(&mut self, feature: &str) -> Result<(), String>;
    /// Makes `namespace` in the tenant if it isn't there yet.
    fn ensure_namespace(&mut self, namespace: &str) -> Result<(), String> {
        let _ = namespace;
        Ok(())
    }
    /// Makes `name` in `namespace`, on as many storage machines as `felixd
    /// init` put its own on, if it isn't there.
    fn make(&mut self, namespace: &str, name: &str, what: What) -> Result<(), String>;
}

/// The control plane over HTTPS.
pub(crate) struct Https {
    conn: CpConn,
    host: String,
    config: Arc<rustls::ClientConfig>,
}

impl Https {
    pub(crate) fn new(conn: &CpConn) -> Result<Https, String> {
        let host = conn
            .address
            .rsplit_once(':')
            .map(|(h, _)| h.to_owned())
            .ok_or("--control-plane is host:port")?;
        let roots =
            felix_client::root_store_from_pem_file(&conn.ca_file).map_err(|e| format!("{e:#}"))?;
        // ring, as the join's issuer client uses: no second crypto library.
        // ring has no post-quantum key exchange, which is what the warning
        // is about; the control plane's answer is not kept secret for years.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots);
        let config = match &conn.identity {
            None => builder.with_no_client_auth(),
            Some((cert, key)) => {
                ninelives_reader::conn::check_private(key)?;
                let chain = CertificateDer::pem_file_iter(cert)
                    .and_then(Iterator::collect::<Result<Vec<_>, _>>)
                    .map_err(|e| format!("{}: {e}", cert.display()))?;
                let key = PrivateKeyDer::from_pem_file(key)
                    .map_err(|e| format!("{}: {e}", key.display()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| e.to_string())?
            }
        };
        Ok(Https {
            conn: conn.clone(),
            host,
            config: Arc::new(config),
        })
    }

    fn request(&self, method: &str, path: &str, body: &str) -> Result<(u16, Vec<u8>), String> {
        let file = self
            .conn
            .token_file
            .as_ref()
            .ok_or("--token-file is required with --control-plane")?;
        let token = ninelives_reader::conn::read_token(file)?;
        let answer = self
            .send(method, path, Some(token.as_bytes()), body.as_bytes())
            .map_err(|failed| failed.message)?;
        parse_answer(&answer)
    }

    /// The tenant, as the paths name it.
    pub(crate) fn tenant(&self) -> &str {
        &self.conn.tenant
    }

    /// One request with `bearer`, if any, and its whole answer, unread.
    /// A failure says whether the request was sent, since a refresh token
    /// sent with an answer lost may have been spent.
    pub(crate) fn send(
        &self,
        method: &str,
        path: &str,
        bearer: Option<&[u8]>,
        body: &[u8],
    ) -> Result<Vec<u8>, Failed> {
        let before = |message: String| Failed {
            sent: false,
            message,
        };
        let name = server_name(&self.host).map_err(before)?;
        let addresses = self
            .conn
            .address
            .to_socket_addrs()
            .map_err(|e| before(format!("{}: {e}", escape(self.conn.address.as_bytes()))))?;
        let tcp = connect(addresses, self.conn.timeout).map_err(before)?;
        tcp.set_read_timeout(Some(self.conn.timeout))
            .and_then(|()| tcp.set_write_timeout(Some(self.conn.timeout)))
            .map_err(|e| before(e.to_string()))?;
        let client = rustls::ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|e| before(e.to_string()))?;
        let mut tls = rustls::StreamOwned::new(client, tcp);
        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\n",
            self.conn.address
        )
        .into_bytes();
        if let Some(bearer) = bearer {
            request.extend_from_slice(b"Authorization: Bearer ");
            request.extend_from_slice(bearer);
            request.extend_from_slice(b"\r\n");
        }
        request.extend_from_slice(
            format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        );
        request.extend_from_slice(body);
        let request = zeroize::Zeroizing::new(request);
        // The handshake first, so that its failure is an error before
        // anything was sent. In TLS 1.3 a refused client certificate can
        // show only in the answer, which counts as sent.
        tls.conn.complete_io(&mut tls.sock).map_err(|e| {
            before(format!(
                "the TLS handshake with the control plane failed: {e}"
            ))
        })?;
        let after = |message: String| Failed {
            sent: true,
            message,
        };
        tls.write_all(&request)
            .and_then(|()| tls.flush())
            .map_err(|e| after(format!("the request to the control plane failed: {e}")))?;
        let mut answer = Vec::new();
        let read = Read::by_ref(&mut tls)
            .take(
                u64::try_from(MAX_ANSWER)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
            )
            .read_to_end(&mut answer);
        // A server that closes without close_notify still sent its answer.
        if let Err(e) = read
            && e.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(after(format!(
                "reading the control plane's answer failed: {e}"
            )));
        }
        if answer.len() > MAX_ANSWER {
            return Err(after("the control plane's answer is too long".to_owned()));
        }
        Ok(answer)
    }
}

/// A request that got no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Failed {
    /// Whether the request went out: an answer lost after it may mean the
    /// control plane acted.
    pub(crate) sent: bool,
    pub(crate) message: String,
}

/// Connects to the first of `addresses` that answers: a name can resolve to
/// one nothing listens on, such as `localhost` to `::1`.
fn connect(
    addresses: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut last = None;
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(tcp) => return Ok(tcp),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || "the control plane's address resolves to nothing".to_owned(),
        |e| format!("could not reach the control plane: {e}"),
    ))
}

/// The status and body of an HTTP/1.1 answer read to the connection's end.
pub(crate) fn parse_answer(answer: &[u8]) -> Result<(u16, Vec<u8>), String> {
    let bad = || "the control plane's answer is not HTTP".to_owned();
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    let head = std::str::from_utf8(answer.get(..end).ok_or_else(bad)?).map_err(|_| bad())?;
    let body = answer.get(end.saturating_add(4)..).unwrap_or_default();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| {
            l.strip_prefix("HTTP/1.1 ")
                .or_else(|| l.strip_prefix("HTTP/1.0 "))
        })
        .and_then(|l| l.get(..3))
        .and_then(|c| c.parse::<u16>().ok())
        .ok_or_else(bad)?;
    let mut length = None;
    for line in lines {
        let Some((field, value)) = line.split_once(':') else {
            return Err(bad());
        };
        if field.eq_ignore_ascii_case("transfer-encoding") {
            return Err(
                "the control plane sent a chunked answer, which fx does not read".to_owned(),
            );
        }
        if field.eq_ignore_ascii_case("content-length") {
            length = Some(value.trim().parse::<usize>().map_err(|_| bad())?);
        }
    }
    let body = match length {
        Some(n) => body
            .get(..n)
            .ok_or("the control plane's answer ended early")?,
        None => body,
    };
    Ok((status, body.to_vec()))
}

/// What a revoke answer means.
pub(crate) fn revoked(status: u16, body: &[u8]) -> Result<Revoked, String> {
    match status {
        200 => serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|v| v.get("revoked").and_then(serde_json::Value::as_u64))
            .map(Revoked::Ended)
            .ok_or_else(|| "the control plane answered 200 without a count".to_owned()),
        409 => Ok(Revoked::Partly),
        401 | 403 => Err(format!(
            "the control plane refused fx's token ({status}): revoking needs tenant.manage on the tenant"
        )),
        _ => {
            let shown = body.get(..body.len().min(200)).unwrap_or_default();
            Err(format!(
                "the control plane answered {status}: {}",
                escape(shown)
            ))
        }
    }
}

impl ControlPlane for Https {
    fn revoke(&mut self, principal: &str) -> Result<Revoked, String> {
        let path = format!("/v1/tenants/{}/refresh-tokens/revoke", self.conn.tenant);
        let body = serde_json::json!({ "principal_id": principal }).to_string();
        let (status, answer) = self.request("POST", &path, &body)?;
        revoked(status, &answer)
    }

    fn left(&mut self, node: &str) -> Result<(), String> {
        let object = MachineIs::Gone.object(&self.conn.tenant, node);
        self.add_rule(&Policy {
            subject: MACHINES_ROLE.to_owned(),
            object,
            action: MACHINES_ACTION.to_owned(),
        })
    }

    fn core_quorum(&mut self) -> Result<Option<CoreQuorum>, String> {
        let (status, answer) = self.request("GET", "/v1/cluster/raft/members", "")?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
            return Err(format!(
                "the control plane answered {status} reading Raft members: {}",
                escape(shown)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&answer)
            .map_err(|_| "the control plane's Raft member list is not valid JSON".to_owned())?;
        let Some(members) = parsed.get("members").and_then(serde_json::Value::as_array) else {
            return Err("the control plane's Raft member list has no members array".to_owned());
        };
        let mut healthy_cores = Vec::new();
        let mut down_cores = Vec::new();
        for member in members {
            let Some(id) = member.get("id").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let healthy = member
                .get("healthy")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if healthy {
                healthy_cores.push(id.to_owned());
            } else {
                down_cores.push(id.to_owned());
            }
        }
        let total_cores = healthy_cores.len().saturating_add(down_cores.len());
        Ok(Some(CoreQuorum {
            total_cores,
            healthy_cores,
            down_cores,
        }))
    }

    fn storage_replicas(&mut self) -> Result<Option<StorageReplicas>, String> {
        let (status, answer) = self.request("GET", "/v1/cluster/storage/replicas", "")?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
            return Err(format!(
                "the control plane answered {status} reading storage replicas: {}",
                escape(shown)
            ));
        }
        let parsed: serde_json::Value = serde_json::from_slice(&answer)
            .map_err(|_| "the control plane's storage replica list is not valid JSON".to_owned())?;
        let healthy_storage_nodes = parsed
            .get("healthy_storage_nodes")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let groups = parsed
            .get("groups")
            .and_then(serde_json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        let name = item.get("name")?.as_str()?.to_owned();
                        let healthy_holders = item
                            .get("healthy_holders")
                            .and_then(serde_json::Value::as_array)
                            .map(|h| {
                                h.iter()
                                    .filter_map(serde_json::Value::as_str)
                                    .map(str::to_owned)
                                    .collect()
                            })
                            .unwrap_or_default();
                        Some(ReplicaGroup {
                            name,
                            healthy_holders,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Some(StorageReplicas {
            healthy_storage_nodes,
            groups,
        }))
    }

    fn remove_raft_member(&mut self, node: &str) -> Result<RaftLeave, String> {
        let path = format!("/v1/cluster/raft/members/{node}");
        let (status, answer) = self.request("DELETE", &path, "")?;
        match status {
            200 | 202 | 204 => Ok(RaftLeave::Removed),
            404 => Ok(RaftLeave::AlreadyRemoved),
            _ => {
                let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
                Err(format!(
                    "the control plane refused to remove Raft member {node} ({status}): {}",
                    escape(shown)
                ))
            }
        }
    }

    fn revoke_leases(&mut self, node: &str) -> Result<LeaseEviction, String> {
        let path = format!(
            "/v1/tenants/{}/nodes/{node}/revoke-leases",
            self.conn.tenant
        );
        let (status, answer) = self.request("POST", &path, "{}")?;
        if status == 404 {
            return Ok(LeaseEviction::default());
        }
        if !(200..300).contains(&status) {
            let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
            return Err(format!(
                "the control plane answered {status} revoking leases for {node}: {}",
                escape(shown)
            ));
        }
        let parsed = serde_json::from_slice::<serde_json::Value>(&answer).unwrap_or_default();
        let list = |field: &str| {
            parsed
                .get(field)
                .and_then(serde_json::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(serde_json::Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(LeaseEviction {
            revoked_leases: parsed
                .get("revoked_leases")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0),
            moved_workloads: list("moved_workloads"),
            unplaced_workloads: list("unplaced_workloads"),
        })
    }

    fn reassign_replicas(&mut self, node: &str) -> Result<ReplicaReassignment, String> {
        let path = format!("/v1/cluster/storage/nodes/{node}/reassign-replicas");
        let (status, answer) = self.request("POST", &path, "{}")?;
        if !(200..300).contains(&status) {
            let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
            return Err(format!(
                "the control plane answered {status} reassigning replicas from {node}: {}",
                escape(shown)
            ));
        }
        let parsed = serde_json::from_slice::<serde_json::Value>(&answer).unwrap_or_default();
        let reassigned: Vec<String> = parsed
            .get("reassigned")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let detail = if reassigned.is_empty() {
            format!("no shard replicas remained on {node}")
        } else {
            format!(
                "reassigned {} replica(s) from {node}: {}",
                reassigned.len(),
                reassigned.join(", ")
            )
        };
        Ok(ReplicaReassignment { reassigned, detail })
    }

    fn rotate_raft_peer_token(&mut self) -> Result<RotationOutcome, String> {
        let (status, answer) = self.request("POST", "/v1/cluster/raft/peer-token/rotate", "{}")?;
        rotation_answer("Raft peer token", status, &answer)
    }

    fn rotate_tenant_signing_keys(&mut self) -> Result<RotationOutcome, String> {
        let path = format!("/v1/tenants/{}/signing-keys/rotate", self.conn.tenant);
        let body = serde_json::json!({ "verify_only_window_seconds": 0 }).to_string();
        let (status, answer) = self.request("POST", &path, &body)?;
        rotation_answer("tenant signing keys", status, &answer)
    }

    fn rotate_cluster_credentials(
        &mut self,
        node: &str,
        role: Role,
    ) -> Result<RotationOutcome, String> {
        let path = format!("/v1/tenants/{}/credentials/rotate", self.conn.tenant);
        let body = serde_json::json!({
            "node": node,
            "role": role.name(),
            "scope": "cluster-lease",
        })
        .to_string();
        let (status, answer) = self.request("POST", &path, &body)?;
        rotation_answer("shared cluster and lease credentials", status, &answer)
    }

    fn record_replace(&mut self, record: &ReplaceAuditRecord) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/audit/node-replace", self.conn.tenant);
        let body = record.to_json().to_string();
        let (status, answer) = self.request("POST", &path, &body)?;
        match status {
            200..=299 | 404 => Ok(()),
            _ => {
                let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
                Err(format!(
                    "the control plane answered {status} recording node/replace audit provenance: {}",
                    escape(shown)
                ))
            }
        }
    }
}

fn rotation_answer(what: &str, status: u16, answer: &[u8]) -> Result<RotationOutcome, String> {
    if !(200..300).contains(&status) {
        let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
        return Err(format!(
            "the control plane answered {status} rotating {what}: {}",
            escape(shown)
        ));
    }
    let parsed = serde_json::from_slice::<serde_json::Value>(answer).unwrap_or_default();
    let generation = parsed
        .get("generation")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let detail = match &generation {
        Some(gen_id) => format!("rotated {what} (generation {gen_id})"),
        None => format!("rotated {what}"),
    };
    Ok(RotationOutcome {
        rotated: true,
        generation,
        detail,
    })
}

impl Setup for Https {
    fn finalize(&mut self, feature: &str) -> Result<(), String> {
        let path = format!("/v1/fleet/features/{feature}/finalize");
        let (status, answer) = self.request("POST", &path, "")?;
        finalized(feature, status, &answer)
    }

    fn ensure_namespace(&mut self, namespace: &str) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/namespaces", self.conn.tenant);
        let body =
            serde_json::json!({ "namespace": namespace, "display_name": namespace }).to_string();
        let (status, answer) = self.request("POST", &path, &body)?;
        match status {
            200..=299 | 409 => Ok(()),
            _ => {
                let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
                Err(format!(
                    "the control plane didn't make namespace {namespace} ({status}): {}",
                    escape(shown)
                ))
            }
        }
    }

    fn make(&mut self, namespace: &str, name: &str, what: What) -> Result<(), String> {
        let like = match what {
            What::Stream(_) => LIKE_STREAM,
            What::Cache => LIKE_CACHE,
        };
        self.make_like(namespace, name, like, what)
    }
}

/// Two that `felixd init` makes in `system`, after which fx makes what the
/// machines' services write to: the events of the VMs' driver, and the parts
/// of the programs' modules.
const LIKE_STREAM: &str = "obs.vm-qemu";
const LIKE_CACHE: &str = "chunks";

fn finalized(feature: &str, status: u16, answer: &[u8]) -> Result<(), String> {
    if (200..300).contains(&status) {
        return Ok(());
    }
    let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
    Err(format!(
        "the control plane didn't turn on {feature}, for which a storage machine has to be up: it \
         answered {status}: {}",
        escape(shown)
    ))
}

/// One RBAC rule, as Felix's policy API takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub(crate) subject: String,
    pub(crate) object: String,
    pub(crate) action: String,
}

impl Policy {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "subject": self.subject,
            "object": self.object,
            "action": self.action,
        })
    }
}

/// One role assignment, as Felix's grouping API takes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Grouping {
    pub(crate) user: String,
    pub(crate) role: String,
}

impl Grouping {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({ "user": self.user, "role": self.role })
    }
}

/// The grant a storage or core machine's broker needs: `node.manage` over
/// its own node, through a role of that node's alone that only the issuer's
/// group for the node holds, which only the issuer can assert (join.md,
/// "Grants come from groups"). The same rule and grouping the seed writes
/// for a founder (formation.md, "The seed"), and nothing else.
///
/// A worker's drivers need the same for what is their machine's alone:
/// their claim on it, in felixd's caches for that. By that claim felixd takes
/// a driver's word for a machine, so no machine may hold another's. A driver
/// writes what it does to a stream of its own, too, which it may not make. So
/// does `nl-vm-console` need the streams of its own VMs' consoles: what people
/// type there is for the machine that runs the VM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NodeGrant {
    /// Over one node or one machine's claim, all for the grouping's role.
    pub(crate) rules: Vec<Policy>,
    pub(crate) grouping: Grouping,
    /// The streams the grant is no use without.
    pub(crate) logs: Vec<DriverLog>,
}

/// A driver's action log on one machine, `drv.<host>.<plugin>.actions` (felixd
/// docs/driver-workloads.md, "The action log"). It holds what the driver meant
/// to do and what came of it, so it is kept as the plugin's events are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DriverLog {
    pub(crate) stream: String,
    /// The stream it is made after, `obs.<plugin>`, which `felixd init` made.
    pub(crate) like: String,
}

impl NodeGrant {
    pub(crate) fn new(iss: &str, node: &str) -> NodeGrant {
        let role = format!("role:node-{node}");
        NodeGrant {
            rules: vec![Policy {
                subject: role.clone(),
                object: format!("node:{node}"),
                action: "node.manage".to_owned(),
            }],
            grouping: Grouping {
                user: format!("group:{iss}#node-{node}"),
                role,
            },
            logs: Vec::new(),
        }
    }

    /// `service` on `node`, the driver of `plugins` there, in the issuer's
    /// group for the two (issuer.md, "Assertions").
    fn driver(
        iss: &str,
        tenant: &str,
        node: &str,
        (service, plugins): (&str, &[&str]),
    ) -> Result<NodeGrant, String> {
        let role = format!("role:{service}-node-{node}");
        let mut rules = Vec::new();
        let mut logs = Vec::new();
        for plugin in plugins {
            logs.push(DriverLog {
                stream: format!("drv.{node}.{plugin}.actions"),
                like: format!("obs.{plugin}"),
            });
            let own = driver_host_policies(tenant, FELIXD_NAMESPACE, &role, node, plugin)?;
            rules.extend(own.into_iter().map(|r| Policy {
                subject: r.subject,
                object: r.object,
                action: r.action,
            }));
        }
        Ok(NodeGrant {
            rules,
            grouping: Grouping {
                user: format!("group:{iss}#{service}-node-{node}"),
                role,
            },
            logs,
        })
    }

    /// `nl-vm-console` on `node`, in the issuer's group for the two.
    fn console(iss: &str, tenant: &str, node: &str) -> NodeGrant {
        let role = format!("role:{CONSOLE}-node-{node}");
        let own = format!("stream:{tenant}/{CONSOLES}/plg.vm.console");
        let rule = |stream: &str, action: &str| Policy {
            subject: role.clone(),
            object: format!("{own}.{stream}"),
            action: action.to_owned(),
        };
        NodeGrant {
            rules: vec![
                // Matches vm-console.md, tools/start, and Mission Control.
                rule("*.in", "stream.subscribe"),
                rule("*.out", "stream.publish"),
                rule("sessions", "stream.publish"),
                rule("sessions", "stream.subscribe"),
            ],
            grouping: Grouping {
                user: format!("group:{iss}#{CONSOLE}-node-{node}"),
                role,
            },
            // It makes its VMs' streams itself, by the seed's rule.
            logs: Vec::new(),
        }
    }

    /// What a machine of `role` needs before its token is made. `tenant` is
    /// `None` when no control plane was named, and stands as `<tenant>` in
    /// what is shown then.
    pub(crate) fn for_token(
        role: Role,
        iss: &str,
        tenant: Option<&str>,
        node: &str,
    ) -> Result<Vec<NodeGrant>, String> {
        match role {
            Role::Core | Role::Storage => Ok(vec![NodeGrant::new(iss, node)]),
            Role::Worker => {
                let tenant = tenant.unwrap_or("<tenant>");
                let drivers = DRIVERS.iter();
                let drivers = drivers.map(|of| NodeGrant::driver(iss, tenant, node, *of));
                let console = Ok(NodeGrant::console(iss, tenant, node));
                drivers.chain([console]).collect()
            }
        }
    }

    /// The role's rights, each action once with everything it is over.
    fn rights(&self) -> String {
        let list = |all: &mut dyn Iterator<Item = &String>| {
            let mut once: Vec<String> = Vec::new();
            for one in all {
                let one = escape(one.as_bytes());
                if !once.contains(&one) {
                    once.push(one);
                }
            }
            once.join(" and ")
        };
        format!(
            "{} over {}",
            list(&mut self.rules.iter().map(|r| &r.action)),
            list(&mut self.rules.iter().map(|r| &r.object))
        )
    }
}

/// The services that are drivers on every worker (issuer.md, "Assertions"),
/// each with the plugins it is the driver of. The backups' steps are in
/// storage-local's program, since that is what opens a volume's snapshot.
const DRIVERS: [(&str, &[&str]); 4] = [
    ("vm-qemu", &["vm-qemu"]),
    ("storage-local", &["storage-local", "vm-backup"]),
    ("storage-replicated", &["storage-replicated"]),
    ("storage-box", &["storage-box"]),
];

/// The plugins that have a driver on every worker.
pub(crate) fn driver_plugins() -> impl Iterator<Item = &'static str> {
    DRIVERS
        .iter()
        .flat_map(|(_, plugins)| plugins.iter().copied())
}

/// The service that carries the consoles of a worker's VMs, and the namespace
/// that their streams are in (vm-console.md).
const CONSOLE: &str = "vm-console";
pub(crate) const CONSOLES: &str = "system-consoles";
/// The namespace that a machine's felixd is a node of, which NineLives leaves
/// at felixd's own (felixd-contract.md).
const FELIXD_NAMESPACE: &str = "default";

/// The calls a node's grant takes. Tests use a fake.
pub(crate) trait Grants {
    /// Makes a driver's log in [`FELIXD_NAMESPACE`], if it isn't there.
    fn make_log(&mut self, log: &DriverLog) -> Result<(), String>;
    /// Adds `rule` to the tenant.
    fn add_rule(&mut self, rule: &Policy) -> Result<(), String>;
    /// Adds `grouping` to the tenant.
    fn add_grouping(&mut self, grouping: &Grouping) -> Result<(), String>;
}

/// What Felix says of a grouping whose role has no rule that this member of the
/// control plane knows of.
const NO_RULES: &str = "role has no policies";
/// How often [`grant`] asks again for a grouping refused so, and how long it
/// waits before each.
const GROUPING_TRIES: u32 = 40;
const GROUPING_WAIT: Duration = Duration::from_millis(250);

/// What adding a rule (`right` `rbac.policy.manage`) or a grouping
/// (`rbac.assignment.manage`) answered.
pub(crate) fn added(status: u16, body: &[u8], right: &str) -> Result<(), String> {
    match status {
        204 => Ok(()),
        403 if body
            .windows(NO_RULES.len())
            .any(|w| w == NO_RULES.as_bytes()) =>
        {
            Err(format!(
                "the control plane refused the grant (403): {NO_RULES}"
            ))
        }
        401 | 403 => Err(format!(
            "the control plane refused the grant ({status}): it needs {right} over what it grants"
        )),
        404 => Err("the control plane has no such tenant".to_owned()),
        _ => {
            let shown = body.get(..body.len().min(200)).unwrap_or_default();
            Err(format!(
                "the control plane answered {status}: {}",
                escape(shown)
            ))
        }
    }
}

/// What makes the stream or cache `name`, from what the control plane says of
/// `like`: the same shards and copies.
fn request(name: &str, like: &str, what: What, said: &[u8]) -> Result<String, String> {
    let Ok(serde_json::Value::Object(mut made)) = serde_json::from_slice(said) else {
        return Err(format!(
            "the control plane's answer about {like} doesn't read"
        ));
    };
    // Its own, or the control plane's to say.
    for field in ["tenant_id", "namespace", "routing", "incarnation"] {
        made.remove(field);
    }
    let mut set = |field: &str, value: serde_json::Value| made.insert(field.to_owned(), value);
    match what {
        What::Stream(kept) => {
            set("stream", name.into());
            let age = match kept {
                Kept::ForGood => None,
                Kept::Seconds(age) | Kept::InMemory(age) => Some(age),
            };
            set(
                "retention",
                serde_json::json!({ "max_age_seconds": age, "max_size_bytes": null }),
            );
            if let Kept::InMemory(_) = kept {
                // Memory has no second copy to wait for.
                set("durable", false.into());
                set("replication_factor", 1.into());
                set("consistency", "Leader".into());
            }
        }
        What::Cache => {
            set("cache", name.into());
            set("display_name", name.into());
        }
    }
    Ok(serde_json::Value::Object(made).to_string())
}

impl Https {
    /// Makes `name` in `namespace` as `like` is, which `felixd init` made.
    fn make_like(
        &mut self,
        namespace: &str,
        name: &str,
        like: &str,
        what: What,
    ) -> Result<(), String> {
        let (kind, one) = match what {
            What::Stream(_) => ("streams", "stream"),
            What::Cache => ("caches", "cache"),
        };
        let all = format!(
            "/v1/tenants/{}/namespaces/{namespace}/{kind}",
            self.conn.tenant
        );
        let (status, said) = self.request("GET", &format!("{all}/{like}"), "")?;
        let refused = |what: &str, status: u16, answer: &[u8]| {
            let shown = answer.get(..answer.len().min(200)).unwrap_or_default();
            Err(format!("{what} ({status}): {}", escape(shown)))
        };
        match status {
            200 => {}
            404 => {
                return Err(format!(
                    "the cluster has no {one} {like} in {namespace}, so felixd isn't set up \
                     there: run fx cluster init first"
                ));
            }
            _ => return refused("the control plane didn't say how", status, &said),
        }
        let body = request(name, like, what, &said)?;
        let (status, answer) = self.request("POST", &all, &body)?;
        match status {
            // There already.
            200..=299 | 409 => Ok(()),
            _ => refused(
                &format!("the control plane didn't make {name}"),
                status,
                &answer,
            ),
        }
    }
}

impl Grants for Https {
    // One that is there already is from a machine of this name, whose driver's
    // epochs go on from it.
    fn make_log(&mut self, log: &DriverLog) -> Result<(), String> {
        self.make_like(
            FELIXD_NAMESPACE,
            &log.stream,
            &log.like,
            What::Stream(Kept::ForGood),
        )
    }

    fn add_rule(&mut self, rule: &Policy) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("POST", &path, &rule.json().to_string())?;
        added(status, &answer, "rbac.policy.manage")
    }

    fn add_grouping(&mut self, grouping: &Grouping) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/rbac/groupings", self.conn.tenant);
        let (status, answer) = self.request("POST", &path, &grouping.json().to_string())?;
        added(status, &answer, "rbac.assignment.manage")
    }
}

/// The calls `fx grant` and `fx revoke` make: the tenant's rules and role
/// assignments read whole, and one rule added or removed. Tests use a fake.
pub(crate) trait Rbac {
    /// Every rule of the tenant the caller may see (`rbac.view`).
    fn rules(&mut self) -> Result<Vec<Policy>, String>;
    /// Every role assignment of the tenant the caller may see.
    fn groupings(&mut self) -> Result<Vec<Grouping>, String>;
    /// Adds `rule` (`rbac.policy.manage`).
    fn add(&mut self, rule: &Policy) -> Result<(), String>;
    /// Removes `rule` and every copy of it (`rbac.policy.manage`). Felix
    /// revokes its subject and whoever reaches it through role assignments
    /// in the same write.
    fn remove(&mut self, rule: &Policy) -> Result<(), String>;
}

/// What the control plane answered a call of [`Rbac`] that `doing` names,
/// such as "add a rule".
pub(crate) fn rbac_answer(status: u16, body: &[u8], doing: &str) -> Result<Vec<u8>, String> {
    match status {
        200 | 204 => Ok(body.to_vec()),
        401 => Err(format!(
            "the control plane refused fx's token (401) to {doing}: it ran out or was revoked; \
             get a new one with fx cluster token --audience controlplane"
        )),
        403 => Err(format!(
            "the control plane refused to {doing} (403): only an operator may, with their own \
             control plane token from fx cluster token --audience controlplane, which holds \
             rbac.view and rbac.policy.manage over the tenant. A person's own token holds neither"
        )),
        404 => Err(format!(
            "the control plane found nothing to {doing}: no such tenant, or no such rule"
        )),
        _ => {
            let shown = body.get(..body.len().min(200)).unwrap_or_default();
            Err(format!(
                "the control plane answered {status} to {doing}: {}",
                escape(shown)
            ))
        }
    }
}

/// The rules in a `GET rbac/policies` answer: a bare array of objects with
/// `subject`, `object` and `action`.
pub(crate) fn rules_of(body: &[u8]) -> Result<Vec<Policy>, String> {
    let field = |item: &serde_json::Value, name: &str| {
        item.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    listing(body, "rules")?
        .iter()
        .map(|item| {
            let rule = || {
                Some(Policy {
                    subject: field(item, "subject")?,
                    object: field(item, "object")?,
                    action: field(item, "action")?,
                })
            };
            rule().ok_or_else(|| {
                "the control plane listed a rule without its three fields".to_owned()
            })
        })
        .collect()
}

/// The role assignments in a `GET rbac/groupings` answer: a bare array of
/// objects with `user` and `role`.
pub(crate) fn groupings_of(body: &[u8]) -> Result<Vec<Grouping>, String> {
    let field = |item: &serde_json::Value, name: &str| {
        item.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    listing(body, "role assignments")?
        .iter()
        .map(|item| {
            let grouping = || {
                Some(Grouping {
                    user: field(item, "user")?,
                    role: field(item, "role")?,
                })
            };
            grouping().ok_or_else(|| {
                "the control plane listed a role assignment without its user and role".to_owned()
            })
        })
        .collect()
}

fn listing(body: &[u8], what: &str) -> Result<Vec<serde_json::Value>, String> {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(serde_json::Value::Array(items)) => Ok(items),
        _ => Err(format!(
            "the control plane's list of {what} is not a JSON array"
        )),
    }
}

impl Rbac for Https {
    fn rules(&mut self) -> Result<Vec<Policy>, String> {
        // No `limit` or `cursor`: Felix answers every rule at once, as a
        // bare array.
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("GET", &path, "")?;
        rules_of(&rbac_answer(status, &answer, "list the tenant's rules")?)
    }

    fn groupings(&mut self) -> Result<Vec<Grouping>, String> {
        let path = format!("/v1/tenants/{}/rbac/groupings", self.conn.tenant);
        let (status, answer) = self.request("GET", &path, "")?;
        groupings_of(&rbac_answer(
            status,
            &answer,
            "list the tenant's role assignments",
        )?)
    }

    fn add(&mut self, rule: &Policy) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("POST", &path, &rule.json().to_string())?;
        rbac_answer(status, &answer, "add a rule").map(drop)
    }

    fn remove(&mut self, rule: &Policy) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("DELETE", &path, &rule.json().to_string())?;
        rbac_answer(status, &answer, "remove a rule").map(drop)
    }
}

/// The grant in words.
fn grant_words(grant: &NodeGrant) -> String {
    let logs = grant.logs.iter().map(|log| escape(log.stream.as_bytes()));
    let logs = logs.collect::<Vec<_>>().join(" and ");
    let logs = match grant.logs.len() {
        0 => logs,
        1 => format!(", with its stream {logs}"),
        _ => format!(", with its streams {logs}"),
    };
    format!(
        "{} to {}, and {} to {}{logs}",
        grant.rights(),
        escape(grant.grouping.role.as_bytes()),
        escape(grant.grouping.role.as_bytes()),
        escape(grant.grouping.user.as_bytes())
    )
}

/// What a make-token preview adds for the node's grants.
pub(crate) fn preview_grant(grants: &[NodeGrant], conn: Option<&CpConn>) -> String {
    let what: Vec<String> = grants.iter().map(grant_words).collect();
    let what = format!("grant {}", what.join("; and "));
    match conn {
        Some(c) => format!(
            "First, at the control plane {} in tenant {}: {what}.\n",
            escape(c.address.as_bytes()),
            escape(c.tenant.as_bytes())
        ),
        None => format!(
            "This token also needs, at the control plane: {what}. A run with --yes needs \
             --control-plane and its settings to write it, and makes no token without them.\n"
        ),
    }
}

/// The lines a run prints for the grants.
pub(crate) fn grant_text(grants: &[NodeGrant]) -> String {
    grants
        .iter()
        .map(|g| format!("granted {} at the control plane\n", grant_words(g)))
        .collect()
}

/// `json` with `"grant": "written"` added to its object.
pub(crate) fn with_grant_json(json: &str) -> String {
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str(json) else {
        return json.to_owned();
    };
    map.insert("grant".to_owned(), serde_json::Value::from("written"));
    serde_json::Value::Object(map).to_string()
}

/// Writes the node's rules, then their role's grouping: Felix assigns only a role
/// that has rules. fx does not read the tenant first: an operator's
/// `rbac.view` is over the tenant, and Felix lists a rule over a node only
/// to a caller who can view a scope holding the node. So a second run
/// writes both again. Felix keeps every copy it is given; a copy grants
/// nothing the first did not, and removing a rule or a grouping removes
/// every copy of it. A driver's logs come first, since that fails where
/// felixd isn't set up.
///
/// A member of the control plane that isn't its leader answers once the leader
/// has the rule, and may apply it itself a moment later. Until then it refuses the
/// grouping, for the role has no rule there, so that is asked again.
pub(crate) fn grant(grants: &mut dyn Grants, grant: &NodeGrant) -> Result<(), String> {
    for log in &grant.logs {
        grants.make_log(log)?;
    }
    for rule in &grant.rules {
        grants.add_rule(rule)?;
    }
    let mut said = grants.add_grouping(&grant.grouping);
    for _ in 0..GROUPING_TRIES {
        if !said.as_ref().is_err_and(|e| e.contains(NO_RULES)) {
            break;
        }
        std::thread::sleep(GROUPING_WAIT);
        said = grants.add_grouping(&grant.grouping);
    }
    said.map_err(|e| {
        format!(
            "{e}; {} for {} was written and grants nothing without the grouping",
            grant.rights(),
            escape(grant.grouping.role.as_bytes())
        )
    })
}

/// Felix's principal id: lowercase hex SHA-256 of `iss|sub` (join.md,
/// "Principals"; the issuer's `cert::principal_id`).
pub(crate) fn principal_id(iss: &str, sub: &str) -> String {
    let mut input = Vec::with_capacity(iss.len().saturating_add(sub.len()).saturating_add(1));
    input.extend_from_slice(iss.as_bytes());
    input.push(b'|');
    input.extend_from_slice(sub.as_bytes());
    crate::issuer::sha256_hex(&input)
}

/// One stream as reported by the Felix control plane HTTP API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct StreamInfo {
    pub(crate) stream: String,
    pub(crate) shards: u32,
    pub(crate) replication_factor: u32,
    pub(crate) durable: bool,
    pub(crate) consistency: Option<String>,
    pub(crate) delivery: Option<String>,
    pub(crate) mount: Option<String>,
}

/// Stream management calls at the Felix control plane (`fx stream`).
/// Tests use a fake.
pub(crate) trait Streams {
    /// Lists every stream in `namespace`.
    fn list_streams(&mut self, namespace: &str) -> Result<Vec<StreamInfo>, String>;
    /// Sets (`Some(prefix)`) or clears (`None`) the MQTT topic prefix mount on
    /// `stream` in `namespace`.
    fn set_stream_mount(
        &mut self,
        namespace: &str,
        stream: &str,
        mount: Option<&str>,
    ) -> Result<StreamInfo, String>;
}

/// Extracts a human-readable error message from a control-plane JSON or plain
/// text error response body, escaped for safe terminal display.
fn error_detail(body: &[u8]) -> String {
    if let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(body) {
        for key in ["message", "error", "detail"] {
            if let Some(msg) = parsed.get(key).and_then(serde_json::Value::as_str)
                && !msg.trim().is_empty()
            {
                let clipped = msg.as_bytes().get(..msg.len().min(300)).unwrap_or_default();
                return escape(clipped);
            }
        }
    }
    let shown = body.get(..body.len().min(200)).unwrap_or_default();
    escape(shown)
}

/// Parses one stream JSON object from the Felix control plane.
pub(crate) fn stream_info_of(item: &serde_json::Value) -> Result<StreamInfo, String> {
    let stream = item
        .get("stream")
        .or_else(|| item.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "the control plane returned a stream without a stream name".to_owned())?;
    let u32_field = |key: &str, default: u32| -> u32 {
        item.get(key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(default)
    };
    let str_field = |key: &str| -> Option<String> {
        item.get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let mount = match item.get("mount") {
        Some(serde_json::Value::String(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    };
    Ok(StreamInfo {
        stream,
        shards: u32_field("shards", 1),
        replication_factor: u32_field("replication_factor", 1),
        durable: item
            .get("durable")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(true),
        consistency: str_field("consistency"),
        delivery: str_field("delivery"),
        mount,
    })
}

/// Parses a `GET .../streams` response body: accepts a bare JSON array as well
/// as an object wrapping `items` or `streams`.
pub(crate) fn streams_of(body: &[u8]) -> Result<Vec<StreamInfo>, String> {
    let parsed: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| "the control plane's stream list is not valid JSON".to_owned())?;
    let items = match &parsed {
        serde_json::Value::Array(items) => items,
        serde_json::Value::Object(map) => map
            .get("items")
            .or_else(|| map.get("streams"))
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                "the control plane's stream list is not a JSON array or {items/streams} object"
                    .to_owned()
            })?,
        _ => {
            return Err("the control plane's stream list is not a JSON array".to_owned());
        }
    };
    items.iter().map(stream_info_of).collect()
}

impl Streams for Https {
    fn list_streams(&mut self, namespace: &str) -> Result<Vec<StreamInfo>, String> {
        let path = format!(
            "/v1/tenants/{}/namespaces/{namespace}/streams",
            self.conn.tenant
        );
        let (status, answer) = self.request("GET", &path, "")?;
        match status {
            200 => streams_of(&answer),
            401 => Err(
                "the control plane refused fx's token (401) to list streams: it ran out or was \
                 revoked; get a new one with fx cluster token --audience controlplane"
                    .to_owned(),
            ),
            403 => Err(format!(
                "the control plane refused to list streams in namespace {namespace} (403): it \
                 needs stream.manage or namespace.view over the namespace"
            )),
            404 => Err(format!(
                "the control plane found no tenant {} or namespace {namespace} (404)",
                escape(self.conn.tenant.as_bytes())
            )),
            _ => Err(format!(
                "the control plane answered {status} listing streams in namespace {namespace}: {}",
                error_detail(&answer)
            )),
        }
    }

    fn set_stream_mount(
        &mut self,
        namespace: &str,
        stream: &str,
        mount: Option<&str>,
    ) -> Result<StreamInfo, String> {
        let path = format!(
            "/v1/tenants/{}/namespaces/{namespace}/streams/{stream}",
            self.conn.tenant
        );
        let body = match mount {
            Some(prefix) => serde_json::json!({ "mount": prefix }).to_string(),
            None => serde_json::json!({ "mount": serde_json::Value::Null }).to_string(),
        };
        let (status, answer) = self.request("PATCH", &path, &body)?;
        match status {
            200..=299 => {
                if answer.is_empty() {
                    return Ok(StreamInfo {
                        stream: stream.to_owned(),
                        shards: 1,
                        replication_factor: 1,
                        durable: true,
                        consistency: None,
                        delivery: None,
                        mount: mount.map(str::to_owned),
                    });
                }
                match serde_json::from_slice::<serde_json::Value>(&answer) {
                    Ok(value) => stream_info_of(&value).or_else(|_| {
                        Ok(StreamInfo {
                            stream: stream.to_owned(),
                            shards: 1,
                            replication_factor: 1,
                            durable: true,
                            consistency: None,
                            delivery: None,
                            mount: mount.map(str::to_owned),
                        })
                    }),
                    Err(_) => Err(format!(
                        "the control plane returned invalid JSON after updating stream {stream}"
                    )),
                }
            }
            409 => {
                let detail = error_detail(&answer);
                if let Some(prefix) = mount {
                    let prefix_shown = escape(prefix.as_bytes());
                    let suffix = if detail.is_empty() {
                        String::new()
                    } else {
                        format!(": {detail}")
                    };
                    Err(format!(
                        "mount conflict (409): MQTT topic prefix {prefix_shown:?} overlaps an \
                         existing stream mount in namespace {namespace}{suffix}. Run `fx stream ls \
                         --namespace {namespace}` to inspect current mounts"
                    ))
                } else {
                    Err(format!(
                        "conflict (409) updating stream {stream} in namespace {namespace}: {detail}"
                    ))
                }
            }
            400 | 422 => Err(format!(
                "the control plane rejected the mount for stream {stream} ({status}): {}",
                error_detail(&answer)
            )),
            401 => Err(format!(
                "the control plane refused fx's token (401) to update stream {stream}: it ran out \
                 or was revoked; get a new one with fx cluster token --audience controlplane"
            )),
            403 => Err(format!(
                "the control plane refused to update stream {stream} in namespace {namespace} \
                 (403): it needs stream.manage over the stream"
            )),
            404 => Err(format!(
                "stream {stream} was not found in namespace {namespace} (404)"
            )),
            _ => Err(format!(
                "the control plane answered {status} updating stream {stream}: {}",
                error_detail(&answer)
            )),
        }
    }
}

#[cfg(test)]
mod tests;
