//! The Felix control plane's HTTP API, as the person running fx: only the
//! call `fx node replace` makes, `refresh-tokens/revoke` (join.md,
//! revocation step 3; Felix docs/auth.md, "Revoking a principal").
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

/// The most of an answer fx reads.
const MAX_ANSWER: usize = 64 * 1024;

/// How to reach the control plane, and as whom.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CpConn {
    /// `host:port`; the host is the name on the control plane's certificate.
    pub(crate) address: String,
    pub(crate) tenant: String,
    pub(crate) token_file: PathBuf,
    pub(crate) ca_file: PathBuf,
    pub(crate) identity: Option<(PathBuf, PathBuf)>,
    pub(crate) timeout: Duration,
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
                crate::config::check_private(key)?;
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

    fn post(&self, path: &str, body: &str) -> Result<(u16, Vec<u8>), String> {
        let token = crate::config::read_token(&self.conn.token_file)?;
        let name = ServerName::try_from(self.host.clone())
            .map_err(|_| "the control plane's host is not a DNS name".to_owned())?;
        let addresses = self
            .conn
            .address
            .to_socket_addrs()
            .map_err(|e| format!("{}: {e}", escape(self.conn.address.as_bytes())))?;
        let tcp = connect(addresses, self.conn.timeout)?;
        tcp.set_read_timeout(Some(self.conn.timeout))
            .and_then(|()| tcp.set_write_timeout(Some(self.conn.timeout)))
            .map_err(|e| e.to_string())?;
        let client = rustls::ClientConnection::new(Arc::clone(&self.config), name)
            .map_err(|e| e.to_string())?;
        let mut tls = rustls::StreamOwned::new(client, tcp);
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.conn.address,
            body.len()
        );
        tls.write_all(request.as_bytes())
            .and_then(|()| tls.flush())
            .map_err(|e| format!("the request to the control plane failed: {e}"))?;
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
            return Err(format!("reading the control plane's answer failed: {e}"));
        }
        if answer.len() > MAX_ANSWER {
            return Err("the control plane's answer is too long".to_owned());
        }
        parse_answer(&answer)
    }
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
        let (status, answer) = self.post(&path, &body)?;
        revoked(status, &answer)
    }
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
