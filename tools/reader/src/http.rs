//! Minimal HTTP/HTTPS 1.1 client for OIDC IdP discovery/token endpoints and
//! Felix control-plane RBAC/exchange endpoints.
//!
//! Uses `rustls` (ring provider) for HTTPS; cleartext `http://` is strictly
//! restricted to loopback hosts (`127.0.0.1`, `[::1]`, `localhost`) for local
//! testing and development. Request buffers carrying credentials are zeroized
//! on drop.

use std::io::{Read, Write};
use std::net::{
    IpAddr as StdIpAddr, Ipv4Addr as StdIpv4Addr, Ipv6Addr as StdIpv6Addr, SocketAddr, TcpStream,
    ToSocketAddrs,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, IpAddr, Ipv4Addr, Ipv6Addr, PrivateKeyDer, ServerName};
use zeroize::Zeroizing;

use crate::conn;

/// Maximum response body size read from any endpoint (1 MiB).
const MAX_BODY: usize = 1024 * 1024;
/// Maximum response header size (32 KiB).
const MAX_HEAD: usize = 32 * 1024;

/// Parsed endpoint URL (`scheme://host[:port]/path[?query]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParsedUrl {
    pub(crate) https: bool,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path_and_query: String,
}

impl ParsedUrl {
    /// Parses an HTTP(S) URL and enforces TLS for all non-loopback hosts.
    pub(crate) fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = trimmed.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("URL must begin with https:// (or http:// on loopback)".to_owned());
        };
        if rest.is_empty() || rest.contains('\r') || rest.contains('\n') || rest.contains(' ') {
            return Err("URL contains invalid whitespace or control characters".to_owned());
        }
        let (authority, path_and_query) = match rest.find('/') {
            Some(idx) => (
                rest.get(..idx).unwrap_or_default(),
                rest.get(idx..).unwrap_or("/").to_owned(),
            ),
            None => (rest, "/".to_owned()),
        };
        if authority.contains('@') {
            return Err("URL must not contain userinfo".to_owned());
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = split_authority(authority, default_port)?;
        if !https && !is_loopback_host(&host) {
            return Err(format!(
                "refusing insecure http:// URL to non-loopback host {host}; use https://"
            ));
        }
        Ok(Self {
            https,
            host,
            port,
            path_and_query,
        })
    }

    /// Parses a Felix control-plane target, accepting either `host:port`
    /// (defaults to `https://`), `https://host:port`, or loopback `http://127.0.0.1:port`.
    pub(crate) fn parse_control_plane(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err("control-plane address is empty".to_owned());
        }
        if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
            Self::parse(trimmed)
        } else {
            Self::parse(&format!("https://{trimmed}"))
        }
    }

    /// Host header value (`host` or `host:port`).
    pub(crate) fn host_header(&self) -> String {
        let is_default = (self.https && self.port == 443) || (!self.https && self.port == 80);
        let formatted_host = if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if is_default {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Socket dial address `host:port`.
    pub(crate) fn dial_addr(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Builds a new [`ParsedUrl`] on the same origin with a different path.
    pub(crate) fn with_path(&self, path: &str) -> Self {
        Self {
            https: self.https,
            host: self.host.clone(),
            port: self.port,
            path_and_query: path.to_owned(),
        }
    }
}

fn split_authority(authority: &str, default_port: u16) -> Result<(String, u16), String> {
    if authority.is_empty() {
        return Err("URL has an empty host".to_owned());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return Err("URL IPv6 literal is missing closing ']'".to_owned());
        };
        if ip.parse::<StdIpv6Addr>().is_err() {
            return Err("URL IPv6 literal is invalid".to_owned());
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .ok_or_else(|| "URL has an invalid port".to_owned())?
        } else {
            return Err("URL has unexpected characters after IPv6 literal".to_owned());
        };
        return Ok((ip.to_owned(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() && !host.contains(':') => {
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&n| n != 0)
                .ok_or_else(|| "URL has an invalid port".to_owned())?;
            Ok((host.to_owned(), port))
        }
        None => Ok((authority.to_owned(), default_port)),
        _ => Err("URL host is invalid (wrap IPv6 addresses in brackets)".to_owned()),
    }
}

/// Whether `host` is strictly loopback (`127.0.0.1`, `::1`, or `localhost`).
pub(crate) fn is_loopback_host(host: &str) -> bool {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(ip) = bare.parse::<StdIpAddr>() {
        return ip.is_loopback();
    }
    false
}

/// TLS options for an HTTP(S) request.
pub(crate) struct TlsOptions<'a> {
    pub(crate) ca_file: Option<&'a Path>,
    pub(crate) identity: Option<(&'a Path, &'a Path)>,
    pub(crate) tls13_only: bool,
}

/// One HTTP response: status code and decoded body bytes.
#[derive(Clone, Debug)]
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Executes a single HTTP/HTTPS 1.1 request and returns the status and body.
#[allow(clippy::too_many_arguments)]
pub(crate) fn request(
    method: &str,
    url: &ParsedUrl,
    content_type: Option<&str>,
    bearer: Option<&str>,
    body: &[u8],
    tls: &TlsOptions<'_>,
    timeout: Duration,
) -> Result<Response, String> {
    let dial = url.dial_addr();
    let addrs = dial
        .to_socket_addrs()
        .map_err(|e| format!("could not resolve {dial}: {e}"))?;
    let tcp = connect_first(addrs, timeout)?;
    tcp.set_read_timeout(Some(timeout))
        .and_then(|()| tcp.set_write_timeout(Some(timeout)))
        .map_err(|e| format!("failed to configure socket timeout: {e}"))?;

    let wire = build_request(method, url, content_type, bearer, body);
    let raw = if url.https {
        let cfg = build_tls_config(tls)?;
        let sni = server_name(&url.host)?;
        let client = rustls::ClientConnection::new(cfg, sni)
            .map_err(|e| format!("TLS setup failed: {e}"))?;
        let mut stream = rustls::StreamOwned::new(client, tcp);
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        write_and_read(&mut stream, &wire)?
    } else {
        let mut stream = tcp;
        write_and_read(&mut stream, &wire)?
    };

    parse_response(&raw)
}

fn build_request(
    method: &str,
    url: &ParsedUrl,
    content_type: Option<&str>,
    bearer: Option<&str>,
    body: &[u8],
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(256)));
    out.extend_from_slice(
        format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
            url.path_and_query,
            url.host_header()
        )
        .as_bytes(),
    );
    if let Some(token) = bearer {
        out.extend_from_slice(b"Authorization: Bearer ");
        out.extend_from_slice(token.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if let Some(ct) = content_type {
        out.extend_from_slice(format!("Content-Type: {ct}\r\n").as_bytes());
    }
    if !body.is_empty() || method == "POST" || method == "PUT" {
        out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn write_and_read<S: Read + Write>(stream: &mut S, wire: &[u8]) -> Result<Vec<u8>, String> {
    stream
        .write_all(wire)
        .and_then(|()| stream.flush())
        .map_err(|e| format!("sending HTTP request failed: {e}"))?;
    let limit = u64::try_from(MAX_BODY.saturating_add(MAX_HEAD))
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut raw = Vec::new();
    let res = Read::by_ref(stream).take(limit).read_to_end(&mut raw);
    if let Err(e) = res
        && e.kind() != std::io::ErrorKind::UnexpectedEof
    {
        return Err(format!("reading HTTP response failed: {e}"));
    }
    if raw.len() > MAX_BODY.saturating_add(MAX_HEAD) {
        return Err("HTTP response exceeded maximum allowed size".to_owned());
    }
    Ok(raw)
}

fn connect_first(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream, String> {
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.map_or_else(
        || "address resolved to no endpoints".to_owned(),
        |e| format!("could not connect: {e}"),
    ))
}

fn build_tls_config(tls: &TlsOptions<'_>) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = RootCertStore::empty();
    if let Some(ca_path) = tls.ca_file {
        let certs = CertificateDer::pem_file_iter(ca_path)
            .map_err(|e| format!("{}: {e}", ca_path.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{}: {e}", ca_path.display()))?;
        if certs.is_empty() {
            return Err(format!("{}: no CA certificates found", ca_path.display()));
        }
        for cert in certs {
            roots
                .add(cert)
                .map_err(|e| format!("{}: invalid CA certificate: {e}", ca_path.display()))?;
        }
    } else {
        let native = rustls_native_certs::load_native_certs();
        for cert in native.certs {
            let _ = roots.add(cert);
        }
        if roots.is_empty() {
            return Err("no system root CA certificates available".to_owned());
        }
    }

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if tls.tls13_only {
        &[&rustls::version::TLS13]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots);

    let config = match tls.identity {
        None => builder.with_no_client_auth(),
        Some((cert_path, key_path)) => {
            conn::check_private(key_path)?;
            let chain = CertificateDer::pem_file_iter(cert_path)
                .map_err(|e| format!("{}: {e}", cert_path.display()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("{}: {e}", cert_path.display()))?;
            let key = PrivateKeyDer::from_pem_file(key_path)
                .map_err(|e| format!("{}: {e}", key_path.display()))?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| e.to_string())?
        }
    };
    Ok(Arc::new(config))
}

fn server_name(host: &str) -> Result<ServerName<'static>, String> {
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<StdIpv4Addr>() {
        return Ok(ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from(
            ip.octets(),
        ))));
    }
    if let Ok(ip) = bare.parse::<StdIpv6Addr>() {
        return Ok(ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from(
            ip.segments(),
        ))));
    }
    ServerName::try_from(bare.to_owned())
        .ok()
        .filter(|n| matches!(n, ServerName::DnsName(_)))
        .ok_or_else(|| format!("invalid TLS server name: {host}"))
}

pub(crate) fn parse_response(raw: &[u8]) -> Result<Response, String> {
    let bad = || "response is not valid HTTP/1.1".to_owned();
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(bad)?;
    if end > MAX_HEAD {
        return Err("HTTP response header is too large".to_owned());
    }
    let head_bytes = raw.get(..end).ok_or_else(bad)?;
    let head = std::str::from_utf8(head_bytes).map_err(|_| bad())?;
    let body_raw = raw.get(end.saturating_add(4)..).unwrap_or_default();

    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| {
            l.strip_prefix("HTTP/1.1 ")
                .or_else(|| l.strip_prefix("HTTP/1.0 "))
        })
        .and_then(|l| l.get(..3))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(bad)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            return Err(bad());
        };
        if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            content_length = Some(val.trim().parse::<usize>().map_err(|_| bad())?);
        }
    }

    let body = if chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if len > MAX_BODY {
            return Err("HTTP response body exceeds size limit".to_owned());
        }
        body_raw
            .get(..len)
            .ok_or_else(|| "HTTP response body was truncated".to_owned())?
            .to_vec()
    } else {
        if body_raw.len() > MAX_BODY {
            return Err("HTTP response body exceeds size limit".to_owned());
        }
        body_raw.to_vec()
    };

    Ok(Response { status, body })
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(crlf) = rest.windows(2).position(|w| w == b"\r\n") else {
            return Err("malformed chunked HTTP body".to_owned());
        };
        let size_bytes = rest.get(..crlf).unwrap_or_default();
        let size_str =
            std::str::from_utf8(size_bytes).map_err(|_| "invalid chunk size header".to_owned())?;
        let hex = size_str.split(';').next().unwrap_or_default().trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| "invalid hex chunk size in HTTP body".to_owned())?;
        rest = rest.get(crlf.saturating_add(2)..).unwrap_or_default();
        if len == 0 {
            break;
        }
        if out.len().saturating_add(len) > MAX_BODY {
            return Err("chunked HTTP response exceeded size limit".to_owned());
        }
        let chunk = rest
            .get(..len)
            .ok_or_else(|| "truncated chunk in HTTP body".to_owned())?;
        out.extend_from_slice(chunk);
        rest = rest.get(len..).unwrap_or_default();
        if !rest.starts_with(b"\r\n") {
            return Err("missing CRLF after HTTP chunk".to_owned());
        }
        rest = rest.get(2..).unwrap_or_default();
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_remote_http_and_accepts_https_and_loopback() {
        assert!(
            ParsedUrl::parse("https://login.example.com/.well-known/openid-configuration").is_ok()
        );
        assert!(ParsedUrl::parse("http://127.0.0.1:8080/token").is_ok());
        assert!(ParsedUrl::parse("http://localhost:9000/cb").is_ok());
        assert!(ParsedUrl::parse("http://[::1]:8443/v1").is_ok());
        assert!(ParsedUrl::parse("http://idp.example.com/token").is_err());
        assert!(ParsedUrl::parse("ftp://idp.example.com/x").is_err());
    }

    #[test]
    fn parses_chunked_and_content_length_responses() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let resp = parse_response(raw).ok();
        assert_eq!(resp.as_ref().map(|r| r.status), Some(200));
        assert_eq!(
            resp.as_ref().map(|r| r.body.as_slice()),
            Some(b"hello world".as_slice())
        );

        let raw_cl = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\nnope";
        let resp_cl = parse_response(raw_cl).ok();
        assert_eq!(resp_cl.as_ref().map(|r| r.status), Some(403));
        assert_eq!(
            resp_cl.as_ref().map(|r| r.body.as_slice()),
            Some(b"nope".as_slice())
        );
    }
}
