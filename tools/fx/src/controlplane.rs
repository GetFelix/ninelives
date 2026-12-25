//! The Felix control plane's HTTP API, as the person running fx: only the
//! calls fx makes. `fx node replace` revokes principals
//! (`refresh-tokens/revoke`; join.md, revocation step 3; Felix docs/auth.md,
//! "Revoking a principal"), and `fx issuer make-token` grants a storage or
//! core machine's node group `node.manage` over its node (join.md, "Grants
//! come from groups"; issuer.md, Make token), reading the tenant's policies
//! first so that a second run adds nothing.
//!
//! One HTTPS/1.1 request per connection, TLS 1.3, the server checked
//! against `--ca-file`, the person's Felix token as the bearer, and their
//! certificate when one is given. Nothing else is sent.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use crate::render::escape;

/// The most of an answer fx reads: a tenant's whole policy list, unpaged.
const MAX_ANSWER: usize = 1024 * 1024;

/// How to reach the control plane, and as whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CpConn {
    /// `host:port`; the host is the name on the control plane's certificate.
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
        Some((host, port))
            if !host.is_empty()
                && host.parse::<std::net::IpAddr>().is_err()
                && port.parse::<u16>().is_ok() => {}
        _ => {
            return Err(
                "--control-plane is host:port, the host the name on its certificate".to_owned(),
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

/// The calls fx makes. Tests use a fake.
pub(crate) trait ControlPlane {
    /// Revokes one principal of the tenant: its refresh chains and the
    /// broker streams its tokens opened.
    fn revoke(&mut self, principal: &str) -> Result<Revoked, String>;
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
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| before("the control plane's host is not a DNS name".to_owned()))?;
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
}

/// One RBAC rule, as Felix's policy API takes and lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Policy {
    pub(crate) subject: String,
    pub(crate) object: String,
    pub(crate) action: String,
}

impl Policy {
    /// The grant a storage or core machine's broker needs: `node.manage`
    /// over its own node, for the issuer's group of that node, which only
    /// the issuer can assert (join.md, "Grants come from groups").
    pub(crate) fn node(iss: &str, node: &str) -> Policy {
        Policy {
            subject: format!("group:{iss}#node-{node}"),
            object: format!("node:{node}"),
            action: "node.manage".to_owned(),
        }
    }

    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "subject": self.subject,
            "object": self.object,
            "action": self.action,
        })
    }
}

/// The policy calls fx makes. Tests use a fake.
pub(crate) trait Grants {
    /// Whether the tenant holds `rule` already.
    fn has(&mut self, rule: &Policy) -> Result<bool, String>;
    /// Adds `rule` to the tenant.
    fn add(&mut self, rule: &Policy) -> Result<(), String>;
}

/// Whether a policy listing holds `rule`. The listing is a bare array when
/// asked for without paging.
pub(crate) fn listed(status: u16, body: &[u8], rule: &Policy) -> Result<bool, String> {
    match status {
        200 => {}
        401 | 403 => {
            return Err(format!(
                "the control plane refused fx's token ({status}): reading the tenant's policies needs rbac.view"
            ));
        }
        404 => return Err("the control plane has no such tenant".to_owned()),
        _ => {
            return Err(format!(
                "the control plane answered {status} to the policy list"
            ));
        }
    }
    let Ok(serde_json::Value::Array(rules)) = serde_json::from_slice(body) else {
        return Err("the control plane's policy list is not an array".to_owned());
    };
    Ok(rules.iter().any(|r| *r == rule.json()))
}

/// What adding a policy answered.
pub(crate) fn added(status: u16, body: &[u8]) -> Result<(), String> {
    match status {
        204 => Ok(()),
        401 | 403 => Err(format!(
            "the control plane refused the grant ({status}): it needs rbac.policy.manage over the node"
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

impl Grants for Https {
    fn has(&mut self, rule: &Policy) -> Result<bool, String> {
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("GET", &path, "")?;
        listed(status, &answer, rule)
    }

    fn add(&mut self, rule: &Policy) -> Result<(), String> {
        let path = format!("/v1/tenants/{}/rbac/policies", self.conn.tenant);
        let (status, answer) = self.request("POST", &path, &rule.json().to_string())?;
        added(status, &answer)
    }
}

/// What a make-token preview adds for the node grant.
pub(crate) fn preview_grant(rule: &Policy, conn: Option<&CpConn>) -> String {
    let what = format!(
        "grant {} over {} to {}",
        rule.action,
        escape(rule.object.as_bytes()),
        escape(rule.subject.as_bytes())
    );
    match conn {
        Some(c) => format!(
            "First, at the control plane {} in tenant {}: {what}, unless the tenant holds it already.\n",
            escape(c.address.as_bytes()),
            escape(c.tenant.as_bytes())
        ),
        None => format!(
            "This token also needs, at the control plane: {what}. A run with --yes needs \
             --control-plane and its settings to write it, and makes no token without them.\n"
        ),
    }
}

/// How granting a node went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Granted {
    /// Added by this run.
    Added,
    /// The tenant held it already.
    Held,
}

/// The line a run prints for the grant.
pub(crate) fn grant_text(rule: &Policy, done: Granted) -> String {
    let how = match done {
        Granted::Added => "granted",
        Granted::Held => "already granted",
    };
    format!(
        "{how} {} over {} to {} at the control plane\n",
        rule.action,
        escape(rule.object.as_bytes()),
        escape(rule.subject.as_bytes())
    )
}

/// `json` with `"grant": "added"` or `"held"` added to its object.
pub(crate) fn with_grant_json(json: &str, done: Granted) -> String {
    let Ok(serde_json::Value::Object(mut map)) = serde_json::from_str(json) else {
        return json.to_owned();
    };
    let how = match done {
        Granted::Added => "added",
        Granted::Held => "held",
    };
    map.insert("grant".to_owned(), serde_json::Value::from(how));
    serde_json::Value::Object(map).to_string()
}

/// Grants `rule` unless the tenant holds it, so a second run adds no
/// duplicate (Felix keeps every rule it is given).
pub(crate) fn grant(grants: &mut dyn Grants, rule: &Policy) -> Result<Granted, String> {
    if grants.has(rule)? {
        return Ok(Granted::Held);
    }
    grants.add(rule)?;
    Ok(Granted::Added)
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

#[cfg(test)]
mod tests;
