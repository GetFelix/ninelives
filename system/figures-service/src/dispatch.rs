//! Webhook (HTTP/HTTPS + optional HMAC-SHA256 signature) and SMTP mail alert
//! dispatcher (#339).
//!
//! Consumes `Out::Message` batches emitted by [`nl_figures::watch::Alerts`] (or
//! direct alert payloads), enforces [`TargetPolicy`] SSRF checks on both URLs
//! and resolved socket IP addresses, delivers the notification with a strict
//! timeout, and produces a structured [`DeliveryRecord`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use nl_figures::notify::{
    DeliveryRecord, NotificationTarget, ParsedWebhookUrl, TargetPolicy, is_forbidden_ip,
    parse_webhook_url,
};
use nl_figures::watch::{Alerts, Out};
use ring::hmac;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::TcpStream as AsyncTcpStream;

/// Signature header sent when a webhook target specifies a `secret_ref`.
pub const SIGNATURE_HEADER: &str = "X-NineLives-Signature";
/// Default network timeout for webhook and SMTP dispatch.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum HTTP response bytes read from a webhook receiver.
const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Resolves a target's `secret_ref` into the secret material (HMAC key for
/// webhooks, or `username:password` for SMTP AUTH PLAIN).
pub trait SecretResolver: Send + Sync {
    fn resolve(&self, secret_ref: &str) -> Option<String>;
}

/// Simple map-backed secret resolver (used by tests and local runners).
#[derive(Debug, Clone, Default)]
pub struct MapSecretResolver {
    secrets: BTreeMap<String, String>,
}

impl MapSecretResolver {
    pub fn new() -> MapSecretResolver {
        MapSecretResolver::default()
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.secrets.insert(key.into(), value.into());
    }
}

impl SecretResolver for MapSecretResolver {
    fn resolve(&self, secret_ref: &str) -> Option<String> {
        self.secrets.get(secret_ref).cloned()
    }
}

/// Computes `sha256=<hex>` HMAC-SHA256 signature over `body` with `secret`.
pub fn sign_hmac_sha256(secret: &[u8], body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, body);
    let mut out = String::with_capacity(7 + 64);
    out.push_str("sha256=");
    for b in tag.as_ref() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Constant-time verification of an `X-NineLives-Signature: sha256=<hex>` header.
pub fn verify_hmac_sha256(secret: &[u8], body: &[u8], header: &str) -> bool {
    let Some(hex_tag) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Some(tag_bytes) = decode_hex(hex_tag) else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, body, &tag_bytes).is_ok()
}

fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    if !hex.len().is_multiple_of(2) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while let (Some(&hi), Some(&lo)) = (bytes.get(i), bytes.get(i.saturating_add(1))) {
        let hi = hex_nibble(hi)?;
        let lo = hex_nibble(lo)?;
        out.push((hi << 4) | lo);
        i = i.saturating_add(2);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// Dispatches firing alert notifications to webhook and SMTP mail targets.
pub struct Dispatcher {
    policy: TargetPolicy,
    timeout: Duration,
    secrets: Arc<dyn SecretResolver>,
    ca_pem: Option<Vec<u8>>,
}

impl Dispatcher {
    pub fn new(
        policy: TargetPolicy,
        timeout: Duration,
        secrets: Arc<dyn SecretResolver>,
    ) -> Dispatcher {
        Dispatcher {
            policy,
            timeout,
            secrets,
            ca_pem: None,
        }
    }

    /// Configures a custom PEM CA bundle for HTTPS webhook verification.
    pub fn with_ca_pem(mut self, ca_pem: Vec<u8>) -> Dispatcher {
        self.ca_pem = Some(ca_pem);
        self
    }

    /// Dispatches every `Out::Message` in `outputs` using the targets stored in
    /// `alerts_engine`, returning one [`DeliveryRecord`] per message batch.
    pub async fn dispatch_outputs(
        &self,
        alerts_engine: &Alerts,
        outputs: &[Out],
        at_ms: u64,
    ) -> Vec<DeliveryRecord> {
        let mut records = Vec::new();
        for out in outputs {
            let Out::Message { tell, value } = out else {
                continue;
            };
            let alerts_list = parse_message_alerts(value);
            let Some(target) = alerts_engine.target(tell) else {
                records.push(DeliveryRecord::failed(
                    tell,
                    "unknown",
                    alerts_list.len(),
                    None,
                    "notification target not configured",
                    at_ms,
                ));
                continue;
            };
            let rec = self.dispatch(tell, target, &alerts_list, at_ms).await;
            records.push(rec);
        }
        records
    }

    /// Dispatches a batch of alert JSON records to a single [`NotificationTarget`].
    pub async fn dispatch(
        &self,
        target_id: &str,
        target: &NotificationTarget,
        alerts: &[Value],
        at_ms: u64,
    ) -> DeliveryRecord {
        match target {
            NotificationTarget::Webhook {
                url,
                secret_ref,
                headers,
            } => {
                self.dispatch_webhook(
                    target_id,
                    url,
                    secret_ref.as_deref(),
                    headers,
                    alerts,
                    at_ms,
                )
                .await
            }
            NotificationTarget::Mail {
                smtp_host,
                port,
                from,
                to,
                secret_ref,
            } => {
                self.dispatch_mail(
                    target_id,
                    smtp_host,
                    *port,
                    from,
                    to,
                    secret_ref.as_deref(),
                    alerts,
                    at_ms,
                )
                .await
            }
        }
    }

    async fn dispatch_webhook(
        &self,
        target_id: &str,
        url: &str,
        secret_ref: Option<&str>,
        headers: &BTreeMap<String, String>,
        alerts: &[Value],
        at_ms: u64,
    ) -> DeliveryRecord {
        let parsed = match parse_webhook_url(url, self.policy) {
            Ok(p) => p,
            Err(why) => {
                return DeliveryRecord::failed(
                    target_id,
                    "webhook",
                    alerts.len(),
                    None,
                    format!("invalid webhook target: {}", why.word()),
                    at_ms,
                );
            }
        };

        let addr = match self.resolve_checked_addr(&parsed.dial_addr()).await {
            Ok(addr) => addr,
            Err(err) => {
                return DeliveryRecord::failed(
                    target_id,
                    "webhook",
                    alerts.len(),
                    None,
                    err,
                    at_ms,
                );
            }
        };

        let payload = json!({
            "format": 1,
            "target": target_id,
            "at_ms": at_ms,
            "alerts": alerts,
        })
        .to_string();
        let body_bytes = payload.into_bytes();

        let signature = match secret_ref {
            Some(ref_name) => match self.secrets.resolve(ref_name) {
                Some(secret) => Some(sign_hmac_sha256(secret.as_bytes(), &body_bytes)),
                None => {
                    return DeliveryRecord::failed(
                        target_id,
                        "webhook",
                        alerts.len(),
                        None,
                        format!("secret_ref {ref_name} not found"),
                        at_ms,
                    );
                }
            },
            None => None,
        };

        let request_bytes = build_http_post(&parsed, headers, signature.as_deref(), &body_bytes);

        let result = if parsed.https {
            let ca_pem = self.ca_pem.clone();
            let host = parsed.host.clone();
            let timeout = self.timeout;
            let joined = tokio::task::spawn_blocking(move || {
                send_https_request(addr, &host, &request_bytes, timeout, ca_pem.as_deref())
            })
            .await;
            match joined {
                Ok(res) => res,
                Err(e) => Err(format!("tls task error: {e}")),
            }
        } else {
            send_http_request(addr, &request_bytes, self.timeout).await
        };

        match result {
            Ok(status) if (200..=299).contains(&status) => {
                DeliveryRecord::delivered(target_id, "webhook", alerts.len(), Some(status), at_ms)
            }
            Ok(status) => DeliveryRecord::failed(
                target_id,
                "webhook",
                alerts.len(),
                Some(status),
                format!("webhook returned HTTP {status}"),
                at_ms,
            ),
            Err(err) => {
                DeliveryRecord::failed(target_id, "webhook", alerts.len(), None, err, at_ms)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_mail(
        &self,
        target_id: &str,
        smtp_host: &str,
        port: u16,
        from: &str,
        to: &[String],
        secret_ref: Option<&str>,
        alerts: &[Value],
        at_ms: u64,
    ) -> DeliveryRecord {
        let dial = if smtp_host.contains(':') && !smtp_host.starts_with('[') {
            format!("[{smtp_host}]:{port}")
        } else {
            format!("{smtp_host}:{port}")
        };
        let addr = match self.resolve_checked_addr(&dial).await {
            Ok(addr) => addr,
            Err(err) => {
                return DeliveryRecord::failed(target_id, "mail", alerts.len(), None, err, at_ms);
            }
        };
        let auth = match secret_ref {
            Some(ref_name) => match self.secrets.resolve(ref_name) {
                Some(creds) => Some(creds),
                None => {
                    return DeliveryRecord::failed(
                        target_id,
                        "mail",
                        alerts.len(),
                        None,
                        format!("secret_ref {ref_name} not found"),
                        at_ms,
                    );
                }
            },
            None => None,
        };

        let subject = format!(
            "[NineLives Alert] {} alert{} for {}",
            alerts.len(),
            if alerts.len() == 1 { "" } else { "s" },
            target_id
        );
        let body = format_mail_body(target_id, alerts, at_ms);
        let res = tokio::time::timeout(
            self.timeout,
            send_smtp(addr, from, to, &subject, &body, auth.as_deref()),
        )
        .await;
        match res {
            Ok(Ok(())) => DeliveryRecord::delivered(target_id, "mail", alerts.len(), None, at_ms),
            Ok(Err(err)) => {
                DeliveryRecord::failed(target_id, "mail", alerts.len(), None, err, at_ms)
            }
            Err(_) => DeliveryRecord::failed(
                target_id,
                "mail",
                alerts.len(),
                None,
                "SMTP dispatch timed out",
                at_ms,
            ),
        }
    }

    async fn resolve_checked_addr(&self, dial: &str) -> Result<SocketAddr, String> {
        let resolved: Vec<SocketAddr> =
            tokio::time::timeout(self.timeout, tokio::net::lookup_host(dial))
                .await
                .map_err(|_| "DNS lookup timed out".to_owned())?
                .map_err(|e| format!("DNS lookup failed: {e}"))?
                .collect();
        if resolved.is_empty() {
            return Err("host resolved to no addresses".to_owned());
        }
        if !self.policy.allow_private_targets
            && resolved.iter().any(|addr| is_forbidden_ip(addr.ip()))
        {
            return Err(
                "ssrf_blocked: resolved address is private, loopback, or metadata".to_owned(),
            );
        }
        resolved
            .into_iter()
            .next()
            .ok_or_else(|| "host resolved to no addresses".to_owned())
    }
}

fn parse_message_alerts(raw: &str) -> Vec<Value> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    val.get("alerts")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}

fn build_http_post(
    url: &ParsedWebhookUrl,
    headers: &BTreeMap<String, String>,
    signature: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: ninelives-alerts/1\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        url.path_and_query,
        url.host_header(),
        body.len()
    );
    if let Some(sig) = signature {
        let _ = write!(head, "{SIGNATURE_HEADER}: {sig}\r\n");
    }
    for (k, v) in headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    let mut req = head.into_bytes();
    req.extend_from_slice(body);
    req
}

async fn send_http_request(
    addr: SocketAddr,
    request: &[u8],
    timeout: Duration,
) -> Result<u16, String> {
    let fut = async {
        let mut stream = AsyncTcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        stream
            .write_all(request)
            .await
            .map_err(|e| format!("write request: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush request: {e}"))?;
        let mut resp = Vec::new();
        let mut buf = [0u8; 2048];
        loop {
            let n = stream
                .read(&mut buf)
                .await
                .map_err(|e| format!("read response: {e}"))?;
            if n == 0 {
                break;
            }
            let take = n.min(MAX_RESPONSE_BYTES.saturating_sub(resp.len()));
            if let Some(slice) = buf.get(..take) {
                resp.extend_from_slice(slice);
            }
            if resp.len() >= MAX_RESPONSE_BYTES {
                break;
            }
        }
        parse_http_status(&resp)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "webhook dispatch timed out".to_owned())?
}

fn send_https_request(
    addr: SocketAddr,
    host: &str,
    request: &[u8],
    timeout: Duration,
    ca_pem: Option<&[u8]>,
) -> Result<u16, String> {
    let mut roots = RootCertStore::empty();
    if let Some(mut pem) = ca_pem {
        for cert in CertificateDer::pem_reader_iter(&mut pem) {
            let cert = cert.map_err(|e| format!("parse CA PEM: {e}"))?;
            roots.add(cert).map_err(|e| format!("add CA cert: {e}"))?;
        }
    }
    if roots.is_empty() {
        return Err("no trusted CA certificates configured for HTTPS webhook".to_owned());
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_name =
        ServerName::try_from(host.to_owned()).map_err(|e| format!("server name {host}: {e}"))?;
    let tcp =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect {addr}: {e}"))?;
    tcp.set_read_timeout(Some(timeout))
        .map_err(|e| format!("read timeout: {e}"))?;
    tcp.set_write_timeout(Some(timeout))
        .map_err(|e| format!("write timeout: {e}"))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| format!("tls client init: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);
    tls.write_all(request)
        .map_err(|e| format!("tls write: {e}"))?;
    tls.flush().map_err(|e| format!("tls flush: {e}"))?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(MAX_RESPONSE_BYTES.saturating_sub(resp.len()));
                if let Some(slice) = buf.get(..take) {
                    resp.extend_from_slice(slice);
                }
                if resp.len() >= MAX_RESPONSE_BYTES {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof && !resp.is_empty() => {
                break;
            }
            Err(err) => return Err(format!("tls read: {err}")),
        }
    }
    parse_http_status(&resp)
}

fn parse_http_status(resp: &[u8]) -> Result<u16, String> {
    let text = std::str::from_utf8(resp).map_err(|_| "non-UTF-8 HTTP response".to_owned())?;
    let status_line = text
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response".to_owned())?;
    let mut parts = status_line.split_ascii_whitespace();
    let proto = parts.next().unwrap_or_default();
    if !proto.starts_with("HTTP/1.") {
        return Err(format!("unexpected HTTP status line: {status_line}"));
    }
    let code_str = parts
        .next()
        .ok_or_else(|| "missing HTTP status code".to_owned())?;
    code_str
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code: {code_str}"))
}

async fn send_smtp(
    addr: SocketAddr,
    from: &str,
    to: &[String],
    subject: &str,
    body: &str,
    auth: Option<&str>,
) -> Result<(), String> {
    let stream = AsyncTcpStream::connect(addr)
        .await
        .map_err(|e| format!("SMTP connect {addr}: {e}"))?;
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader);

    expect_smtp(&mut lines, 220).await?;
    writer
        .write_all(b"EHLO ninelives.local\r\n")
        .await
        .map_err(|e| format!("SMTP EHLO: {e}"))?;
    expect_smtp(&mut lines, 250).await?;

    if let Some(creds) = auth {
        let (user, pass) = creds.split_once(':').unwrap_or((creds, ""));
        let mut raw = Vec::with_capacity(user.len().saturating_add(pass.len()).saturating_add(2));
        raw.push(0);
        raw.extend_from_slice(user.as_bytes());
        raw.push(0);
        raw.extend_from_slice(pass.as_bytes());
        let encoded = encode_base64(&raw);
        let cmd = format!("AUTH PLAIN {encoded}\r\n");
        writer
            .write_all(cmd.as_bytes())
            .await
            .map_err(|e| format!("SMTP AUTH: {e}"))?;
        expect_smtp(&mut lines, 235).await?;
    }

    writer
        .write_all(format!("MAIL FROM:<{from}>\r\n").as_bytes())
        .await
        .map_err(|e| format!("SMTP MAIL FROM: {e}"))?;
    expect_smtp(&mut lines, 250).await?;

    for rcpt in to {
        writer
            .write_all(format!("RCPT TO:<{rcpt}>\r\n").as_bytes())
            .await
            .map_err(|e| format!("SMTP RCPT TO: {e}"))?;
        let code = read_smtp_code(&mut lines).await?;
        if code != 250 && code != 251 {
            return Err(format!("SMTP RCPT TO rejected with code {code}"));
        }
    }

    writer
        .write_all(b"DATA\r\n")
        .await
        .map_err(|e| format!("SMTP DATA: {e}"))?;
    expect_smtp(&mut lines, 354).await?;

    let mut msg = format!(
        "From: <{from}>\r\n\
         To: {}\r\n\
         Subject: {subject}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n",
        to.join(", ")
    );
    for line in body.lines() {
        // RFC 5321 dot-stuffing.
        if line.starts_with('.') {
            msg.push('.');
        }
        msg.push_str(line);
        msg.push_str("\r\n");
    }
    msg.push_str(".\r\n");
    writer
        .write_all(msg.as_bytes())
        .await
        .map_err(|e| format!("SMTP body: {e}"))?;
    expect_smtp(&mut lines, 250).await?;

    let _ = writer.write_all(b"QUIT\r\n").await;
    Ok(())
}

async fn expect_smtp(
    lines: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    expected: u16,
) -> Result<(), String> {
    let code = read_smtp_code(lines).await?;
    if code != expected {
        return Err(format!("expected SMTP {expected}, got {code}"));
    }
    Ok(())
}

async fn read_smtp_code(
    lines: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
) -> Result<u16, String> {
    let mut last_code: Option<u16> = None;
    for _ in 0..32 {
        let mut line = String::new();
        let n = lines
            .read_line(&mut line)
            .await
            .map_err(|e| format!("SMTP read: {e}"))?;
        if n == 0 {
            return Err("SMTP connection closed unexpectedly".to_owned());
        }
        let code_str = line.get(..3).ok_or_else(|| "short SMTP line".to_owned())?;
        let code: u16 = code_str
            .parse()
            .map_err(|_| format!("invalid SMTP status: {line}"))?;
        last_code = Some(code);
        // Multi-line SMTP responses use '-' at byte 3; final line uses ' ' or EOL.
        if line.as_bytes().get(3) != Some(&b'-') {
            return Ok(code);
        }
    }
    last_code.ok_or_else(|| "SMTP reply exceeded line limit".to_owned())
}

fn format_mail_body(target_id: &str, alerts: &[Value], at_ms: u64) -> String {
    let mut out = format!("NineLives alert notification (target: {target_id}, at_ms: {at_ms})\n\n");
    for alert in alerts {
        let rule = alert
            .get("rule")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let of = alert.get("of").and_then(Value::as_str).unwrap_or("unknown");
        let event = alert
            .get("event")
            .and_then(Value::as_str)
            .unwrap_or("start");
        let figure = alert
            .get("figure")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let val = alert
            .get("value")
            .and_then(Value::as_u64)
            .map_or_else(|| "n/a".to_owned(), |v| v.to_string());
        let _ = writeln!(
            out,
            "- [{event}] rule={rule} subject={of} metric={figure} value={val}"
        );
    }
    out
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let mut i = 0usize;
    while i < input.len() {
        let b0 = input.get(i).copied().unwrap_or(0);
        let b1 = input.get(i.saturating_add(1)).copied();
        let b2 = input.get(i.saturating_add(2)).copied();

        let idx0 = usize::from(b0 >> 2);
        let idx1 = usize::from(((b0 & 0x03) << 4) | (b1.unwrap_or(0) >> 4));
        if let Some(&c) = TABLE.get(idx0) {
            out.push(char::from(c));
        }
        if let Some(&c) = TABLE.get(idx1) {
            out.push(char::from(c));
        }
        match (b1, b2) {
            (Some(v1), Some(v2)) => {
                let idx2 = usize::from(((v1 & 0x0f) << 2) | (v2 >> 6));
                let idx3 = usize::from(v2 & 0x3f);
                if let Some(&c) = TABLE.get(idx2) {
                    out.push(char::from(c));
                }
                if let Some(&c) = TABLE.get(idx3) {
                    out.push(char::from(c));
                }
            }
            (Some(v1), None) => {
                let idx2 = usize::from((v1 & 0x0f) << 2);
                if let Some(&c) = TABLE.get(idx2) {
                    out.push(char::from(c));
                }
                out.push('=');
            }
            (None, _) => {
                out.push('=');
                out.push('=');
            }
        }
        i = i.saturating_add(3);
    }
    out
}

#[cfg(test)]
mod tests;
