//! Minimal mutual-TLS HTTPS client for ensuring per-VM Felix streams exist
//! via the Felix control plane (`POST /v1/tenants/{t}/namespaces/{ns}/streams`).
//!
//! Shared by `nl-vm-console` (for `system-consoles/plg.vm.console.*`) and
//! `nl-guest` (for `system/plg.vm.app.*.{state,log}`).

#![deny(unsafe_code)]

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// Connect/read/write timeout for control-plane calls.
const TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum bytes read from a control-plane response.
const MAX_ANSWER: usize = 64 << 10;
/// Maximum token file size.
const MAX_TOKEN: u64 = 64 << 10;

/// Control-plane connection settings for stream creation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlPlane {
    /// Base URL, e.g. `https://10.77.0.10:8443` or comma-separated URLs.
    pub url: String,
    pub tenant: String,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    pub identity: Option<(PathBuf, PathBuf)>,
}

impl ControlPlane {
    /// Builds a [`ControlPlane`] from environment variables if `FELIX_CONTROLPLANE_URL`
    /// is set. The control-plane bearer token defaults to `FELIX_CONTROL_TOKEN_FILE`,
    /// or `control.jwt` beside `FELIX_AUTH_TOKEN_FILE`.
    pub fn from_env(
        env: impl Fn(&str) -> Option<String>,
        tenant: &str,
        broker_token_file: &Path,
        ca_file: &Path,
        identity: Option<(PathBuf, PathBuf)>,
    ) -> Option<Self> {
        let url = env("FELIX_CONTROLPLANE_URL").filter(|v| !v.trim().is_empty())?;
        let token_file = env("FELIX_CONTROL_TOKEN_FILE")
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                broker_token_file
                    .parent()
                    .map(|p| p.join("control.jwt"))
                    .unwrap_or_else(|| PathBuf::from("control.jwt"))
            });
        Some(Self {
            url,
            tenant: tenant.to_owned(),
            token_file,
            ca_file: ca_file.to_path_buf(),
            identity,
        })
    }

    /// Ensures `stream` exists in `namespace`. Returns `Ok(())` on HTTP 2xx or
    /// 409 (already exists). Tries each comma-separated URL in `self.url`.
    pub fn ensure_stream(
        &self,
        namespace: &str,
        stream: &str,
        durable: bool,
        max_age_seconds: Option<u64>,
    ) -> Result<()> {
        let tls = self.tls_config()?;
        let token = read_token(&self.token_file)?;
        let body = stream_body(stream, durable, max_age_seconds);
        let path = format!("/v1/tenants/{}/namespaces/{namespace}/streams", self.tenant);

        let mut last_err: Option<anyhow::Error> = None;
        for raw_url in self.url.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            match post_stream(&tls, raw_url, &path, &token, &body) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = Some(e),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("FELIX_CONTROLPLANE_URL is empty")))
    }

    fn tls_config(&self) -> Result<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(&self.ca_file)
            .with_context(|| format!("read CA {}", self.ca_file.display()))?
        {
            roots.add(cert.with_context(|| format!("parse CA {}", self.ca_file.display()))?)?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots);
        let cfg = match &self.identity {
            Some((cert_path, key_path)) => {
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
                    .with_context(|| format!("read cert {}", cert_path.display()))?
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .with_context(|| format!("parse cert {}", cert_path.display()))?;
                let key = PrivateKeyDer::from_pem_file(key_path)
                    .with_context(|| format!("read key {}", key_path.display()))?;
                builder.with_client_auth_cert(certs, key)?
            }
            None => builder.with_no_client_auth(),
        };
        Ok(Arc::new(cfg))
    }
}

fn stream_body(stream: &str, durable: bool, max_age_seconds: Option<u64>) -> String {
    let age = match max_age_seconds {
        Some(secs) => secs.to_string(),
        None => "null".to_owned(),
    };
    format!(
        r#"{{"stream":"{stream}","kind":"Stream","shards":1,"replication_factor":1,"retention":{{"max_age_seconds":{age},"max_size_bytes":null}},"consistency":"Leader","delivery":"AtLeastOnce","durable":{durable}}}"#
    )
}

fn parse_https_authority(url: &str) -> Result<(String, u16, String)> {
    let trimmed = url.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("https://")
        .ok_or_else(|| anyhow::anyhow!("control-plane URL must start with https://: {url}"))?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        bail!("empty host in control-plane URL: {url}");
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("unclosed IPv6 literal in {url}"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse::<u16>()
                .with_context(|| format!("bad port in {url}"))?,
            None if after.is_empty() => 443,
            None => bail!("unexpected trailing text in {url}"),
        };
        return Ok((host.to_owned(), port, authority.to_owned()));
    }
    match authority.rsplit_once(':') {
        Some((host, p)) => {
            let port = p
                .parse::<u16>()
                .with_context(|| format!("bad port in {url}"))?;
            Ok((host.to_owned(), port, authority.to_owned()))
        }
        None => Ok((authority.to_owned(), 443, authority.to_owned())),
    }
}

fn post_stream(
    tls: &Arc<ClientConfig>,
    raw_url: &str,
    path: &str,
    token: &str,
    body: &str,
) -> Result<()> {
    let (host, port, host_header) = parse_https_authority(raw_url)?;
    let addr: SocketAddr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => (host.as_str(), port)
            .to_socket_addrs()
            .with_context(|| format!("resolve {host}:{port}"))?
            .next()
            .ok_or_else(|| anyhow::anyhow!("no address for {host}:{port}"))?,
    };
    let server_name: ServerName<'static> = match host.parse::<IpAddr>() {
        Ok(ip) => ServerName::from(ip),
        Err(_) => ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("invalid TLS server name: {host}"))?,
    };
    let tcp =
        TcpStream::connect_timeout(&addr, TIMEOUT).with_context(|| format!("connect {addr}"))?;
    tcp.set_read_timeout(Some(TIMEOUT))?;
    tcp.set_write_timeout(Some(TIMEOUT))?;
    let conn = ClientConnection::new(Arc::clone(tls), server_name)?;
    let mut stream = StreamOwned::new(conn, tcp);
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut raw = Vec::new();
    let limit = u64::try_from(MAX_ANSWER).unwrap_or(65536);
    match (&mut stream).take(limit).read_to_end(&mut raw) {
        Err(e) if e.kind() != ErrorKind::UnexpectedEof => return Err(e.into()),
        _ => {}
    }
    stream.conn.send_close_notify();
    let _ = stream.flush();

    let status = parse_http_status(&raw)?;
    if (200..=299).contains(&status) || status == 409 {
        Ok(())
    } else {
        let preview = String::from_utf8_lossy(raw.get(..raw.len().min(200)).unwrap_or_default());
        bail!("control plane {raw_url} POST {path} returned HTTP {status}: {preview}");
    }
}

fn parse_http_status(raw: &[u8]) -> Result<u16> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(raw.len());
    let line = std::str::from_utf8(raw.get(..end).unwrap_or_default())
        .context("control-plane response status line is not UTF-8")?;
    let code = line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line: {line}"))?;
    code.parse::<u16>()
        .with_context(|| format!("invalid HTTP status code: {code}"))
}

fn read_token(path: &Path) -> Result<String> {
    let meta = std::fs::metadata(path).with_context(|| format!("{}", path.display()))?;
    if meta.len() > MAX_TOKEN {
        bail!("{} is larger than {MAX_TOKEN} bytes", path.display());
    }
    let raw = std::fs::read_to_string(path).with_context(|| format!("{}", path.display()))?;
    let token = raw.trim();
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("{} holds no valid token", path.display());
    }
    Ok(token.to_owned())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parses_ipv4_ipv6_and_hostname_urls() {
        assert_eq!(
            parse_https_authority("https://10.77.0.10:8443").unwrap(),
            ("10.77.0.10".to_owned(), 8443, "10.77.0.10:8443".to_owned())
        );
        assert_eq!(
            parse_https_authority("https://[::1]:8443/").unwrap(),
            ("::1".to_owned(), 8443, "[::1]:8443".to_owned())
        );
        assert_eq!(
            parse_https_authority("https://cp.cluster.local").unwrap(),
            (
                "cp.cluster.local".to_owned(),
                443,
                "cp.cluster.local".to_owned()
            )
        );
        assert!(parse_https_authority("http://10.77.0.10:8443").is_err());
    }

    #[test]
    fn formats_durable_and_ephemeral_stream_bodies() {
        let ephem = stream_body("plg.vm.console.web.in", false, Some(300));
        assert!(ephem.contains(r#""stream":"plg.vm.console.web.in""#));
        assert!(ephem.contains(r#""durable":false"#));
        assert!(ephem.contains(r#""max_age_seconds":300"#));

        let durable = stream_body("plg.vm.console.sessions", true, None);
        assert!(durable.contains(r#""durable":true"#));
        assert!(durable.contains(r#""max_age_seconds":null"#));
    }

    #[test]
    fn parses_http_status_lines() {
        assert_eq!(
            parse_http_status(b"HTTP/1.1 201 Created\r\n\r\n").unwrap(),
            201
        );
        assert_eq!(
            parse_http_status(b"HTTP/1.1 409 Conflict\r\n").unwrap(),
            409
        );
        assert!(parse_http_status(b"garbage").is_err());
    }
}
