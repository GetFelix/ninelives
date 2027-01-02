//! VM web software reverse-proxy pass-through (ADR 0030, invariant W8, T133, T135).
//!
//! After the gateway authenticates the caller (unless `who` is `"anyone"`),
//! it rewrites a clean HTTP/1.1 request anew to the VM's leased address and
//! port:
//! - Strips `__Host-nl` and `__Host-nl-login` cookies before forwarding so the
//!   gateway's own cookies never reach the VM, while preserving the VM app's
//!   own cookies.
//! - Drops any upstream `Set-Cookie` attempting to overwrite `__Host-nl*`.
//! - Overwrites `x-forwarded-for`, `x-forwarded-proto: https`, and
//!   `x-forwarded-host: <host>` from the gateway itself.
//! - Never sends caller identity headers to the VM.
//! - Attaches `strict-transport-security` and explicitly sets
//!   `x-ninelives-recorded: false` (ADR 0030 disclosure).

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

use crate::http::{
    HttpRequest, HttpResponse, MAX_HEAD_BYTES, MAX_HEADERS, is_valid_header_name,
    is_valid_header_value,
};
use crate::session::{LOGIN_COOKIE, SESSION_COOKIE};

/// Header attached to every VM pass-through response to disclose ADR 0030.
pub const UNRECORDED_HEADER: (&str, &str) = ("x-ninelives-recorded", "false");
/// Idle timeout for VM upstream connections (5 minutes per `web-gateway.md`).
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(300);
/// Maximum upstream response body read in a single buffered HTTP/1.1 exchange (64 MiB).
const MAX_UPSTREAM_BODY: usize = 64 * 1024 * 1024;

/// Hop-by-hop and gateway-owned headers stripped before rewriting to the VM.
const STRIPPED_REQ_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
    "x-forwarded-for",
    "x-forwarded-proto",
    "x-forwarded-host",
];

/// Rewrites `req` into a clean HTTP/1.1 request, forwards it to `upstream`,
/// and returns the sanitized response with `x-ninelives-recorded: false` and
/// `strict-transport-security`.
pub fn forward_to_vm(
    upstream: SocketAddr,
    open_host: &str,
    client_ip: IpAddr,
    req: &HttpRequest,
) -> Result<HttpResponse, String> {
    let mut stream = TcpStream::connect_timeout(&upstream, Duration::from_secs(10))
        .map_err(|e| format!("connect VM upstream {upstream}: {e}"))?;
    let _ = stream.set_read_timeout(Some(UPSTREAM_TIMEOUT));
    let _ = stream.set_write_timeout(Some(UPSTREAM_TIMEOUT));

    // Rewrite HTTP/1.1 request anew (T133).
    let mut out = format!("{} {} HTTP/1.1\r\n", req.method, req.target);
    let mut has_host = false;
    let mut kept_cookies: Vec<String> = Vec::new();

    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if STRIPPED_REQ_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if lower == "cookie" {
            for part in value.split(';') {
                let trimmed = part.trim();
                let cookie_name = trimmed.split_once('=').map_or(trimmed, |(k, _)| k.trim());
                if cookie_name == SESSION_COOKIE || cookie_name == LOGIN_COOKIE {
                    continue;
                }
                if !trimmed.is_empty() {
                    kept_cookies.push(trimmed.to_owned());
                }
            }
            continue;
        }
        if lower == "host" {
            has_host = true;
            let _ = write!(out, "host: {open_host}\r\n");
            continue;
        }
        if is_valid_header_name(&lower) && is_valid_header_value(value) {
            let _ = write!(out, "{lower}: {value}\r\n");
        }
    }
    if !has_host {
        let _ = write!(out, "host: {open_host}\r\n");
    }
    if !kept_cookies.is_empty() {
        let _ = write!(out, "cookie: {}\r\n", kept_cookies.join("; "));
    }
    let _ = write!(out, "x-forwarded-for: {client_ip}\r\n");
    out.push_str("x-forwarded-proto: https\r\n");
    let _ = write!(out, "x-forwarded-host: {open_host}\r\n");
    let _ = write!(out, "content-length: {}\r\n", req.body.len());
    out.push_str("connection: close\r\n\r\n");

    stream
        .write_all(out.as_bytes())
        .map_err(|e| format!("write VM request head: {e}"))?;
    if !req.body.is_empty() {
        stream
            .write_all(&req.body)
            .map_err(|e| format!("write VM request body: {e}"))?;
    }
    stream
        .flush()
        .map_err(|e| format!("flush VM request: {e}"))?;

    read_upstream_response(&mut stream)
}

fn read_upstream_response(stream: &mut TcpStream) -> Result<HttpResponse, String> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err("VM response headers exceeded limit".to_owned());
        }
        let n = stream
            .read(&mut chunk)
            .map_err(|e| format!("read VM response head: {e}"))?;
        if n == 0 {
            return Err("VM closed connection before sending response headers".to_owned());
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    };

    let head_bytes = buf.get(..head_end).ok_or("VM response head slice failed")?;
    let head_str = std::str::from_utf8(head_bytes).map_err(|_| "VM response head is not UTF-8")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or("VM response missing status line")?;
    let mut parts = status_line.split(' ');
    let version = parts.next().ok_or("VM response missing HTTP version")?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err("VM response has unsupported HTTP version".to_owned());
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .filter(|&code| (100..=599).contains(&code))
        .ok_or("VM response has invalid status code")?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut saw_hsts = false;

    for line in lines {
        if headers.len() >= MAX_HEADERS {
            return Err("VM response had too many headers".to_owned());
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err("VM response had malformed header".to_owned());
        };
        let name = raw_name.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if !is_valid_header_name(&name) || !is_valid_header_value(val) {
            continue;
        }
        if name == "connection" || name == "transfer-encoding" || name == "x-ninelives-recorded" {
            continue;
        }
        if name == "content-length" {
            content_length = val.parse::<usize>().ok();
            continue;
        }
        // Drop any upstream attempt to overwrite gateway session cookies.
        if name == "set-cookie" {
            let cookie_name = val.split_once('=').map_or(val, |(k, _)| k.trim());
            if cookie_name == SESSION_COOKIE || cookie_name == LOGIN_COOKIE {
                continue;
            }
        }
        if name == "strict-transport-security" {
            saw_hsts = true;
            headers.push((name, "max-age=31536000".to_owned()));
            continue;
        }
        headers.push((name, val.to_owned()));
    }

    if !saw_hsts {
        headers.push((
            "strict-transport-security".to_owned(),
            "max-age=31536000".to_owned(),
        ));
    }
    headers.push((
        UNRECORDED_HEADER.0.to_owned(),
        UNRECORDED_HEADER.1.to_owned(),
    ));

    let body_start = head_end.saturating_add(4);
    let already = buf.get(body_start..).unwrap_or_default();
    let mut body = Vec::new();
    if let Some(expected) = content_length {
        if expected > MAX_UPSTREAM_BODY {
            return Err("VM response body exceeded buffer cap".to_owned());
        }
        if already.len() >= expected {
            if let Some(slice) = already.get(..expected) {
                body.extend_from_slice(slice);
            }
        } else {
            body.extend_from_slice(already);
            let remaining = expected.saturating_sub(body.len());
            let mut limited = stream.take(u64::try_from(remaining).unwrap_or(u64::MAX));
            limited
                .read_to_end(&mut body)
                .map_err(|e| format!("read VM response body: {e}"))?;
        }
    } else {
        body.extend_from_slice(already);
        let remaining = MAX_UPSTREAM_BODY.saturating_sub(body.len());
        let mut limited = stream.take(u64::try_from(remaining).unwrap_or(u64::MAX));
        limited
            .read_to_end(&mut body)
            .map_err(|e| format!("read VM response body: {e}"))?;
    }

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}
