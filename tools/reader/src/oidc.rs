//! OIDC Authorization Code Flow with PKCE (S256) and Felix Control-Plane
//! Token Exchange (#338, ADR 0016, `docs/components/sign-in.md`).
//!
//! Public client flow (RFC 8252 + RFC 7636):
//! 1. Generate 256-bit CSPRNG `code_verifier`, `state`, and `nonce`; derive
//!    `code_challenge = BASE64URL(SHA-256(code_verifier))` (`S256`).
//! 2. Discover IdP endpoints via `/.well-known/openid-configuration` (HTTPS
//!    required for all non-loopback hosts).
//! 3. Bind an ephemeral loopback callback listener on `127.0.0.1:0` (`/cb`)
//!    and launch the system browser to the authorize URL.
//! 4. Validate `state` in constant time on callback, exchange `code` +
//!    `code_verifier` at `token_endpoint` for an `id_token`, and validate
//!    `iss`, `aud`, `nonce` (constant-time), `sub`, and `exp`.
//! 5. Exchange the `id_token` at Felix's control plane
//!    (`POST /v1/tenants/{tenant}/token/exchange`) for `felix-broker` and
//!    `felix-controlplane` tokens, then drop the `id_token`.
//!
//! Invariant I6: ID tokens and refresh tokens are kept in `Zeroizing` memory
//! only and never logged or written to disk.

use std::fmt;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use zeroize::Zeroizing;

/// Constant-time equality over equal-length secret token slices.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

use crate::access::{TokenClaims, validate_tenant};
use crate::http::{self, ParsedUrl, TlsOptions};

/// Default Felix broker token audience.
pub const AUDIENCE_BROKER: &str = "felix-broker";
/// Default Felix control-plane token audience.
pub const AUDIENCE_CONTROLPLANE: &str = "felix-controlplane";
/// Session max age requested from the IdP (12 hours per `docs/components/sign-in.md`).
pub const MAX_AGE_SECS: u64 = 43_200;
/// Clock skew tolerance when checking ID token `exp` (60 seconds per `sign-in.md`).
const CLOCK_SKEW_SECS: u64 = 60;
/// Maximum HTTP request head accepted on the loopback callback listener.
const CALLBACK_HEAD_MAX: usize = 8 * 1024;
/// Poll interval while waiting for loopback callback or cancellation.
const ACCEPT_POLL: Duration = Duration::from_millis(100);

/// Generated PKCE S256 verifier/challenge along with CSRF `state` and OIDC `nonce`.
#[derive(Clone)]
pub struct PkceChallenge {
    code_verifier: Zeroizing<String>,
    code_challenge: String,
    state: String,
    nonce: String,
}

impl fmt::Debug for PkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PkceChallenge")
            .field("code_verifier", &"<redacted>")
            .field("code_challenge_method", &"S256")
            .field("state_len", &self.state.len())
            .field("nonce_len", &self.nonce.len())
            .finish()
    }
}

impl PkceChallenge {
    /// Generates a fresh PKCE S256 challenge, `state`, and `nonce` from OS CSPRNG.
    pub fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let verifier = random_b64url(&rng, 32)?;
        let state = random_b64url(&rng, 32)?;
        let nonce = random_b64url(&rng, 32)?;
        Ok(Self::from_parts(verifier, state, nonce))
    }

    /// Deterministic constructor for unit tests and RFC 7636 test vectors.
    pub fn from_parts(code_verifier: String, state: String, nonce: String) -> Self {
        let code_challenge = compute_s256_challenge(&code_verifier);
        Self {
            code_verifier: Zeroizing::new(code_verifier),
            code_challenge,
            state,
            nonce,
        }
    }

    pub fn code_verifier(&self) -> &str {
        self.code_verifier.as_str()
    }

    pub fn code_challenge(&self) -> &str {
        &self.code_challenge
    }

    pub fn state(&self) -> &str {
        &self.state
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}

/// Computes `BASE64URL-NOPAD(SHA-256(verifier))` per RFC 7636 §4.2.
pub fn compute_s256_challenge(verifier: &str) -> String {
    let hash = digest(&SHA256, verifier.as_bytes());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(hash.as_ref())
}

fn random_b64url(rng: &SystemRandom, byte_len: usize) -> Result<String, String> {
    let mut buf = Zeroizing::new(vec![0u8; byte_len]);
    rng.fill(&mut buf)
        .map_err(|_| "OS CSPRNG failed to generate PKCE randomness".to_owned())?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf.as_slice()))
}

/// Configuration for an OIDC PKCE sign-in and Felix token exchange.
#[derive(Clone, Debug)]
pub struct OidcConfig {
    /// OIDC issuer URL (e.g. `https://login.getfelix.dev` or loopback `http://127.0.0.1:<port>`).
    pub issuer_url: String,
    /// Public OIDC client ID registered at the IdP (no client secret).
    pub client_id: String,
    /// OAuth/OIDC scopes to request (default: `openid`, `profile`, `email`, `groups`).
    pub scopes: Vec<String>,
    /// Claim in the ID token holding group memberships (default: `"groups"`).
    pub groups_claim: String,
    /// Felix control-plane API target (`host:port`, `https://host:port`, or loopback `http://...`).
    pub control_plane: String,
    /// Felix tenant to exchange tokens for.
    pub tenant: String,
    /// Cluster CA PEM file used to verify the Felix control plane's TLS certificate.
    pub ca_file: Option<PathBuf>,
    /// Optional custom CA PEM file for the OIDC IdP (defaults to system root certificates).
    pub idp_ca_file: Option<PathBuf>,
    /// Optional client certificate and key PEM for mutual TLS to the Felix control plane.
    pub identity: Option<(PathBuf, PathBuf)>,
    /// Optional permission narrowing (`action:object`) requested during Felix exchange.
    pub requested_permissions: Vec<String>,
    /// HTTP timeout for discovery and token exchange requests.
    pub http_timeout: Duration,
    /// Maximum time to wait for the user to complete browser sign-in.
    pub callback_timeout: Duration,
}

impl OidcConfig {
    /// Creates a config with sensible defaults (`openid profile email groups`, 30s HTTP, 5m callback).
    pub fn new(
        issuer_url: String,
        client_id: String,
        control_plane: String,
        tenant: String,
    ) -> Self {
        Self {
            issuer_url,
            client_id,
            scopes: vec![
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "groups".to_owned(),
            ],
            groups_claim: "groups".to_owned(),
            control_plane,
            tenant,
            ca_file: None,
            idp_ca_file: None,
            identity: None,
            requested_permissions: Vec::new(),
            http_timeout: Duration::from_secs(30),
            callback_timeout: Duration::from_secs(300),
        }
    }

    /// Validates all fields before initiating network I/O.
    pub fn validate(&self) -> Result<(), String> {
        let issuer = self.issuer_url.trim();
        if issuer.is_empty() {
            return Err("OIDC issuer URL is required".to_owned());
        }
        let _ = ParsedUrl::parse(issuer)?;
        if self.client_id.trim().is_empty() {
            return Err("OIDC client ID is required".to_owned());
        }
        if self.control_plane.trim().is_empty() {
            return Err("Felix control-plane address is required".to_owned());
        }
        let _ = ParsedUrl::parse_control_plane(&self.control_plane)?;
        validate_tenant(&self.tenant)?;
        Ok(())
    }
}

/// Subset of OIDC Discovery metadata (`/.well-known/openid-configuration`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
}

/// Fetches and validates the IdP's `/.well-known/openid-configuration` document.
pub fn discover(config: &OidcConfig) -> Result<DiscoveryDocument, String> {
    config.validate()?;
    let issuer_clean = config.issuer_url.trim().trim_end_matches('/');
    let discovery_raw = format!("{issuer_clean}/.well-known/openid-configuration");
    let url = ParsedUrl::parse(&discovery_raw)?;
    let tls = TlsOptions {
        ca_file: config.idp_ca_file.as_deref(),
        identity: None,
        tls13_only: false,
    };
    let resp = http::request("GET", &url, None, None, b"", &tls, config.http_timeout)?;
    if resp.status != 200 {
        return Err(format!(
            "OIDC discovery at {discovery_raw} returned HTTP {}",
            resp.status
        ));
    }
    parse_discovery_document(&resp.body, issuer_clean)
}

fn parse_discovery_document(
    body: &[u8],
    expected_issuer: &str,
) -> Result<DiscoveryDocument, String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("OIDC discovery document is not valid JSON: {e}"))?;
    let field = |k: &str| {
        val.get(k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let issuer = field("issuer").ok_or_else(|| "OIDC discovery missing issuer".to_owned())?;
    if issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(format!(
            "OIDC discovery issuer mismatch: expected {expected_issuer}, got {issuer}"
        ));
    }
    let authorization_endpoint = field("authorization_endpoint")
        .ok_or_else(|| "OIDC discovery missing authorization_endpoint".to_owned())?;
    let token_endpoint = field("token_endpoint")
        .ok_or_else(|| "OIDC discovery missing token_endpoint".to_owned())?;
    let _ = ParsedUrl::parse(&authorization_endpoint)?;
    let _ = ParsedUrl::parse(&token_endpoint)?;
    let jwks_uri = field("jwks_uri");
    if let Some(jwks) = &jwks_uri {
        let _ = ParsedUrl::parse(jwks)?;
    }
    Ok(DiscoveryDocument {
        issuer,
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
    })
}

/// Builds the browser authorization URL with PKCE S256, `state`, `nonce`, and `max_age`.
pub fn build_authorize_url(
    discovery: &DiscoveryDocument,
    config: &OidcConfig,
    redirect_uri: &str,
    pkce: &PkceChallenge,
) -> String {
    let scope = if config.scopes.is_empty() {
        "openid".to_owned()
    } else {
        config.scopes.join(" ")
    };
    let sep = if discovery.authorization_endpoint.contains('?') {
        '&'
    } else {
        '?'
    };
    let params = [
        ("response_type", "code"),
        ("client_id", config.client_id.trim()),
        ("redirect_uri", redirect_uri),
        ("scope", &scope),
        ("code_challenge", pkce.code_challenge()),
        ("code_challenge_method", "S256"),
        ("state", pkce.state()),
        ("nonce", pkce.nonce()),
        ("max_age", "43200"),
    ];
    let query = params
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{}{sep}{query}", discovery.authorization_endpoint)
}

/// Ephemeral loopback HTTP listener (`127.0.0.1:0`) for the OAuth2 redirect callback.
pub struct LoopbackListener {
    listener: TcpListener,
    addr: SocketAddr,
}

/// Verified callback parameters extracted from `/cb`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationCallback {
    pub code: String,
    pub state: String,
}

impl LoopbackListener {
    /// Binds on `127.0.0.1:0` (OS-assigned ephemeral port, loopback only).
    pub fn bind() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| format!("could not bind OIDC loopback listener on 127.0.0.1:0: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("could not inspect loopback listener port: {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("could not configure loopback listener: {e}"))?;
        Ok(Self { listener, addr })
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Loopback redirect URI per RFC 8252 §7.3 and `docs/components/sign-in.md`.
    pub fn redirect_uri(&self) -> String {
        format!("http://127.0.0.1:{}/cb", self.addr.port())
    }

    /// Waits for a valid `/cb` callback matching `expected_state`, ignoring unrelated
    /// browser probes (e.g. `/favicon.ico`), until `timeout` elapses or `cancel` is set.
    pub fn wait_for_callback(
        &self,
        expected_state: &str,
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<AuthorizationCallback, String> {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                return Err("OIDC sign-in was cancelled".to_owned());
            }
            if deadline.is_some_and(|end| Instant::now() >= end) {
                return Err("timed out waiting for OIDC sign-in callback in browser".to_owned());
            }
            match self.listener.accept() {
                Ok((mut stream, _peer)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                    match handle_callback_connection(&mut stream, expected_state) {
                        CallbackStep::Completed(cb) => return Ok(cb),
                        CallbackStep::Failed(err) => return Err(err),
                        CallbackStep::Ignore => {}
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(ACCEPT_POLL);
                }
                Err(e) => return Err(format!("OIDC loopback listener error: {e}")),
            }
        }
    }
}

enum CallbackStep {
    Completed(AuthorizationCallback),
    Failed(String),
    Ignore,
}

fn handle_callback_connection(stream: &mut TcpStream, expected_state: &str) -> CallbackStep {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(slice) = chunk.get(..n) {
                    buf.extend_from_slice(slice);
                }
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= CALLBACK_HEAD_MAX {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let head = std::str::from_utf8(&buf).unwrap_or_default();
    let Some(first_line) = head.split("\r\n").next() else {
        send_html(stream, 400, "Bad request", "Invalid HTTP request.");
        return CallbackStep::Ignore;
    };
    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        send_html(stream, 400, "Bad request", "Invalid HTTP request line.");
        return CallbackStep::Ignore;
    };
    if method != "GET" {
        send_html(stream, 405, "Method Not Allowed", "Only GET is accepted.");
        return CallbackStep::Ignore;
    }
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if path != "/cb" {
        send_html(stream, 404, "Not Found", "Not found.");
        return CallbackStep::Ignore;
    }
    let params = parse_query(query);
    if let Some(err_code) = params
        .iter()
        .find(|(k, _)| k == "error")
        .map(|(_, v)| v.as_str())
    {
        let desc = params
            .iter()
            .find(|(k, _)| k == "error_description")
            .map(|(_, v)| v.as_str())
            .unwrap_or("identity provider refused sign-in");
        send_html(
            stream,
            400,
            "Sign-in cancelled or refused",
            "The identity provider did not complete sign-in. You may close this tab and return to NineLives Mission Control.",
        );
        return CallbackStep::Failed(format!("identity provider returned {err_code}: {desc}"));
    }

    let got_state = params
        .iter()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.as_str())
        .unwrap_or_default();
    if got_state.is_empty() || !ct_eq(got_state.as_bytes(), expected_state.as_bytes()) {
        send_html(
            stream,
            400,
            "State check failed",
            "The sign-in state parameter did not match. You may close this tab and try again in NineLives Mission Control.",
        );
        return CallbackStep::Failed(
            "OIDC callback state parameter was missing or mismatched".to_owned(),
        );
    }

    let code = params
        .iter()
        .find(|(k, _)| k == "code")
        .map(|(_, v)| v.clone())
        .filter(|c| !c.is_empty());
    let Some(code) = code else {
        send_html(
            stream,
            400,
            "Missing code",
            "The sign-in callback carried no authorization code. You may close this tab and try again.",
        );
        return CallbackStep::Failed(
            "OIDC callback did not contain an authorization code".to_owned(),
        );
    };

    send_html(
        stream,
        200,
        "Signed in to NineLives",
        "Sign-in received. You may close this tab and return to NineLives Mission Control.",
    );
    CallbackStep::Completed(AuthorizationCallback {
        code,
        state: got_state.to_owned(),
    })
}

fn send_html(stream: &mut TcpStream, status: u16, title: &str, message: &str) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{title}</title></head>\
         <body style=\"font-family:system-ui,sans-serif;max-width:480px;margin:4rem auto;padding:0 1rem\">\
         <h1>{title}</h1><p>{message}</p></body></html>"
    );
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

/// Verified user identity claims extracted from the OIDC ID token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcIdentity {
    pub issuer: String,
    pub sub: String,
    /// Felix principal id: lowercase hex SHA-256 of `iss|sub`.
    pub principal_id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub groups: Vec<String>,
    pub exp: u64,
}

/// Output of exchanging the OAuth authorization code at the IdP's `token_endpoint`.
pub struct OidcTokenResponse {
    pub id_token: Zeroizing<String>,
    pub access_token: Option<Zeroizing<String>>,
    pub identity: OidcIdentity,
}

impl fmt::Debug for OidcTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcTokenResponse")
            .field("id_token", &"<redacted>")
            .field("has_access_token", &self.access_token.is_some())
            .field("identity", &self.identity)
            .finish()
    }
}

/// Exchanges the authorization code + PKCE `code_verifier` at `token_endpoint`
/// and validates the returned `id_token`'s `iss`, `aud`, `nonce`, `sub`, and `exp`.
pub fn exchange_code(
    discovery: &DiscoveryDocument,
    config: &OidcConfig,
    redirect_uri: &str,
    code: &str,
    pkce: &PkceChallenge,
) -> Result<OidcTokenResponse, String> {
    let token_url = ParsedUrl::parse(&discovery.token_endpoint)?;
    let form = Zeroizing::new(format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        percent_encode(code),
        percent_encode(redirect_uri),
        percent_encode(config.client_id.trim()),
        percent_encode(pkce.code_verifier()),
    ));
    let tls = TlsOptions {
        ca_file: config.idp_ca_file.as_deref(),
        identity: None,
        tls13_only: false,
    };
    let resp = http::request(
        "POST",
        &token_url,
        Some("application/x-www-form-urlencoded"),
        None,
        form.as_bytes(),
        &tls,
        config.http_timeout,
    )?;
    if resp.status != 200 {
        let detail = extract_oauth_error(&resp.body);
        return Err(format!(
            "IdP token exchange failed (HTTP {}): {detail}",
            resp.status
        ));
    }
    let val: Value = serde_json::from_slice(&resp.body)
        .map_err(|e| format!("IdP token response is not valid JSON: {e}"))?;
    let id_token = val
        .get("id_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()))
        .ok_or_else(|| "IdP token response did not include an id_token".to_owned())?;
    let access_token = val
        .get("access_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let identity = validate_id_token_claims(
        &id_token,
        &discovery.issuer,
        config.client_id.trim(),
        pkce.nonce(),
        &config.groups_claim,
        now_secs,
    )?;

    Ok(OidcTokenResponse {
        id_token,
        access_token,
        identity,
    })
}

/// Decodes and validates an OIDC ID token's claims (`iss`, `aud`, `nonce`, `sub`, `exp`).
pub fn validate_id_token_claims(
    id_token: &str,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    groups_claim: &str,
    now_secs: u64,
) -> Result<OidcIdentity, String> {
    let mut parts = id_token.trim().split('.');
    let (_header, payload, _sig) = (
        parts.next().ok_or("id_token is not a JWT")?,
        parts.next().ok_or("id_token is not a JWT")?,
        parts.next().ok_or("id_token is not a JWT")?,
    );
    if parts.next().is_some() || payload.is_empty() {
        return Err("id_token is not a compact 3-part JWT".to_owned());
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|_| "id_token payload is not valid base64url".to_owned())?;
    let val: Value = serde_json::from_slice(&decoded)
        .map_err(|_| "id_token payload is not valid JSON".to_owned())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "id_token payload is not a JSON object".to_owned())?;

    let iss = obj
        .get("iss")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "id_token is missing iss claim".to_owned())?;
    if iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(format!(
            "id_token issuer mismatch: expected {expected_issuer}, got {iss}"
        ));
    }

    let aud_ok = match obj.get("aud") {
        Some(Value::String(s)) => s == expected_client_id,
        Some(Value::Array(items)) => items.iter().any(|v| v.as_str() == Some(expected_client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(format!(
            "id_token audience does not contain client_id {expected_client_id}"
        ));
    }

    let nonce = obj.get("nonce").and_then(Value::as_str).unwrap_or_default();
    if nonce.is_empty() || !ct_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err("id_token nonce is missing or does not match sign-in request".to_owned());
    }

    let sub = obj
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "id_token is missing sub claim".to_owned())?;

    let exp = obj
        .get("exp")
        .and_then(Value::as_u64)
        .ok_or_else(|| "id_token is missing numeric exp claim".to_owned())?;
    if exp.saturating_add(CLOCK_SKEW_SECS) <= now_secs {
        return Err("id_token is already expired (check system clock)".to_owned());
    }

    let email = obj
        .get("email")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let name = obj
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let claim_key = if groups_claim.trim().is_empty() {
        "groups"
    } else {
        groups_claim.trim()
    };
    let groups = obj
        .get(claim_key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let principal_id = ninelives_issuer::cert::principal_id(iss, sub);
    Ok(OidcIdentity {
        issuer: iss.to_owned(),
        sub: sub.to_owned(),
        principal_id,
        email,
        name,
        groups,
        exp,
    })
}

/// One Felix access + optional refresh token pair minted by `/token/exchange`.
pub struct FelixTokenPair {
    pub access_token: Zeroizing<String>,
    pub refresh_token: Option<Zeroizing<String>>,
    pub expires_in: Option<u64>,
    pub claims: TokenClaims,
}

impl fmt::Debug for FelixTokenPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FelixTokenPair")
            .field("access_token", &"<redacted>")
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("expires_in", &self.expires_in)
            .field("claims", &self.claims)
            .finish()
    }
}

/// Complete session obtained after OIDC PKCE sign-in and Felix token exchange.
pub struct FelixSession {
    pub tenant: String,
    pub control_plane: String,
    pub identity: OidcIdentity,
    pub broker: FelixTokenPair,
    /// `None` when the user has no control-plane grants (Felix answered 403).
    pub controlplane: Option<FelixTokenPair>,
    /// Merged permissions from both `felix-broker` and `felix-controlplane` tokens.
    pub merged_claims: TokenClaims,
}

impl fmt::Debug for FelixSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FelixSession")
            .field("tenant", &self.tenant)
            .field("control_plane", &self.control_plane)
            .field("identity", &self.identity)
            .field("has_controlplane_token", &self.controlplane.is_some())
            .field("merged_perms", &self.merged_claims.perms.len())
            .finish()
    }
}

/// Exchanges an OIDC `id_token` at Felix's control plane for `felix-broker`
/// and `felix-controlplane` tokens.
///
/// Per `docs/components/sign-in.md`: a 403 from the `felix-controlplane`
/// exchange means the person holds no control-plane grants and is not an error.
pub fn exchange_for_felix_tokens(
    config: &OidcConfig,
    id_token: &str,
    identity: OidcIdentity,
) -> Result<FelixSession, String> {
    config.validate()?;
    let base = ParsedUrl::parse_control_plane(&config.control_plane)?;
    let url = base.with_path(&format!("/v1/tenants/{}/token/exchange", config.tenant));
    let tls = TlsOptions {
        ca_file: config.ca_file.as_deref(),
        identity: config
            .identity
            .as_ref()
            .map(|(c, k)| (c.as_path(), k.as_path())),
        tls13_only: true,
    };

    let broker = exchange_one_audience(
        &url,
        id_token,
        AUDIENCE_BROKER,
        &config.requested_permissions,
        &tls,
        config.http_timeout,
        &config.groups_claim,
    )?;

    let controlplane = match exchange_one_audience(
        &url,
        id_token,
        AUDIENCE_CONTROLPLANE,
        &config.requested_permissions,
        &tls,
        config.http_timeout,
        &config.groups_claim,
    ) {
        Ok(pair) => Some(pair),
        // Per sign-in.md step 4: 403 for control-plane audience means the
        // person has broker access only and no control-plane RBAC grants.
        Err(ExchangeErr::Forbidden(_)) => None,
        Err(ExchangeErr::Fatal(msg)) => return Err(msg),
    };

    let mut merged_claims = broker.claims.clone();
    if let Some(cp) = &controlplane {
        merged_claims.merge_perms(&cp.claims);
    }
    if merged_claims.sub.is_none() {
        merged_claims.sub = Some(identity.principal_id.clone());
    }
    if merged_claims.iss.is_none() {
        merged_claims.iss = Some(identity.issuer.clone());
    }
    if merged_claims.tid.is_none() {
        merged_claims.tid = Some(config.tenant.clone());
    }
    for group in &identity.groups {
        if !merged_claims.groups.contains(group) {
            merged_claims.groups.push(group.clone());
        }
    }

    Ok(FelixSession {
        tenant: config.tenant.clone(),
        control_plane: config.control_plane.clone(),
        identity,
        broker,
        controlplane,
        merged_claims,
    })
}

enum ExchangeErr {
    Forbidden(String),
    Fatal(String),
}

impl From<ExchangeErr> for String {
    fn from(err: ExchangeErr) -> Self {
        match err {
            ExchangeErr::Forbidden(m) | ExchangeErr::Fatal(m) => m,
        }
    }
}

fn exchange_one_audience(
    url: &ParsedUrl,
    id_token: &str,
    audience: &str,
    requested_permissions: &[String],
    tls: &TlsOptions<'_>,
    timeout: Duration,
    groups_claim: &str,
) -> Result<FelixTokenPair, ExchangeErr> {
    let body = if requested_permissions.is_empty() {
        serde_json::json!({ "audience": audience }).to_string()
    } else {
        serde_json::json!({
            "audience": audience,
            "permissions": requested_permissions,
        })
        .to_string()
    };
    let resp = http::request(
        "POST",
        url,
        Some("application/json"),
        Some(id_token),
        body.as_bytes(),
        tls,
        timeout,
    )
    .map_err(ExchangeErr::Fatal)?;

    match resp.status {
        200 => parse_felix_exchange_body(&resp.body).map_err(ExchangeErr::Fatal),
        403 => {
            let detail = extract_oauth_error(&resp.body);
            Err(ExchangeErr::Forbidden(format!(
                "Felix control plane refused token exchange for {audience} (403): {detail}. \
                 Check that your IdP groups claim ({groups_claim}) is mapped to a role in this tenant."
            )))
        }
        401 => {
            let detail = extract_oauth_error(&resp.body);
            Err(ExchangeErr::Fatal(format!(
                "Felix control plane rejected the IdP token (401): {detail}"
            )))
        }
        status => {
            let detail = extract_oauth_error(&resp.body);
            Err(ExchangeErr::Fatal(format!(
                "Felix token exchange for {audience} answered HTTP {status}: {detail}"
            )))
        }
    }
}

fn parse_felix_exchange_body(body: &[u8]) -> Result<FelixTokenPair, String> {
    let val: Value = serde_json::from_slice(body)
        .map_err(|e| format!("Felix token exchange response is not valid JSON: {e}"))?;
    let access_str = val
        .get("felix_token")
        .or_else(|| val.get("access_token"))
        .or_else(|| val.get("token"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Felix token exchange response missing felix_token".to_owned())?;
    let claims = TokenClaims::parse(access_str)
        .ok_or_else(|| "Felix felix_token is not a valid JWT".to_owned())?;
    let refresh_token = val
        .get("refresh_token")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|s| Zeroizing::new(s.to_owned()));
    let expires_in = val.get("expires_in").and_then(Value::as_u64);
    Ok(FelixTokenPair {
        access_token: Zeroizing::new(access_str.to_owned()),
        refresh_token,
        expires_in,
        claims,
    })
}

/// Runs the complete OIDC PKCE flow asynchronously on a worker thread:
/// discovery -> PKCE S256 -> loopback listener (`127.0.0.1:0`) -> calls `on_authorize_url`
/// -> waits for callback -> exchanges authorization code -> exchanges at Felix control plane.
pub async fn sign_in_async(
    config: OidcConfig,
    cancel: Arc<AtomicBool>,
    on_authorize_url: impl FnOnce(String) + Send + 'static,
) -> Result<FelixSession, String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("nl-oidc-signin".to_owned())
        .spawn(move || {
            let result = sign_in_blocking(&config, Some(cancel.as_ref()), on_authorize_url);
            let _ = tx.send(result);
        })
        .map_err(|e| format!("failed to spawn OIDC sign-in worker: {e}"))?;
    rx.await
        .map_err(|_| "OIDC sign-in worker ended unexpectedly".to_owned())?
}

/// Synchronous end-to-end OIDC PKCE -> Felix token exchange flow.
pub fn sign_in_blocking(
    config: &OidcConfig,
    cancel: Option<&AtomicBool>,
    on_authorize_url: impl FnOnce(String),
) -> Result<FelixSession, String> {
    let discovery = discover(config)?;
    let pkce = PkceChallenge::generate()?;
    let listener = LoopbackListener::bind()?;
    let redirect_uri = listener.redirect_uri();
    let authorize_url = build_authorize_url(&discovery, config, &redirect_uri, &pkce);
    on_authorize_url(authorize_url);
    let callback = listener.wait_for_callback(pkce.state(), config.callback_timeout, cancel)?;
    let oidc_tokens = exchange_code(&discovery, config, &redirect_uri, &callback.code, &pkce)?;
    let session = exchange_for_felix_tokens(config, &oidc_tokens.id_token, oidc_tokens.identity)?;
    // Drop ID token and IdP access token immediately after exchange (I6).
    drop(oidc_tokens.id_token);
    drop(oidc_tokens.access_token);
    Ok(session)
}

/// Writes a short-lived Felix broker access token to `path` with strict `0700`
/// parent directory and `0600` atomic temp-file replacement so `conn::check_private`
/// accepts it. Never pass an ID token or refresh token to this function (I6).
#[cfg(unix)]
pub fn write_private_token(path: &Path, token: &str) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("failed to chmod 0700 {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create {}: {e}", tmp.display()))?;
    file.write_all(token.trim().as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("failed to install {}: {e}", path.display()))?;
    Ok(())
}

/// Opens a validated `https://` or loopback `http://` URL in the user's default
/// system browser (RFC 8252: never an embedded webview).
pub fn open_system_browser(url: &str) -> Result<(), String> {
    let _ = ParsedUrl::parse(url)?;
    let cmd = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    std::process::Command::new(cmd)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|e| format!("could not launch system browser via {cmd}: {e}"))
}

fn extract_oauth_error(body: &[u8]) -> String {
    if let Ok(val) = serde_json::from_slice::<Value>(body) {
        let code = val.get("error").and_then(Value::as_str);
        let desc = val
            .get("error_description")
            .or_else(|| val.get("message"))
            .and_then(Value::as_str);
        match (code, desc) {
            (Some(c), Some(d)) => return format!("{c}: {d}"),
            (Some(c), None) => return c.to_owned(),
            (None, Some(d)) => return d.to_owned(),
            (None, None) => {}
        }
    }
    String::from_utf8_lossy(body.get(..body.len().min(160)).unwrap_or_default())
        .trim()
        .to_owned()
}

/// RFC 3986 percent-encoding for query and `application/x-www-form-urlencoded` values.
pub(crate) fn percent_encode(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            let hi = usize::from(b >> 4);
            let lo = usize::from(b & 0x0F);
            if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
                out.push(char::from(h));
                out.push(char::from(l));
            }
        }
    }
    out
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes.get(i) {
            Some(b'+') => {
                out.push(b' ');
                i = i.saturating_add(1);
            }
            Some(b'%') => {
                let hi = bytes.get(i.saturating_add(1)).and_then(|&c| hex_val(c));
                let lo = bytes.get(i.saturating_add(2)).and_then(|&c| hex_val(c));
                if let (Some(h), Some(l)) = (hi, lo) {
                    out.push((h << 4) | l);
                    i = i.saturating_add(3);
                } else {
                    out.push(b'%');
                    i = i.saturating_add(1);
                }
            }
            Some(&b) => {
                out.push(b);
                i = i.saturating_add(1);
            }
            None => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.saturating_sub(b'0')),
        b'a'..=b'f' => Some(b.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(b.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (percent_decode(k), percent_decode(v)),
            None => (percent_decode(pair), String::new()),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7636 Appendix B test vector for PKCE S256.
    #[test]
    fn pkce_s256_matches_rfc7636_test_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(compute_s256_challenge(verifier), expected);
    }

    #[test]
    fn generated_pkce_has_expected_entropy_and_url_safe_chars() {
        let pkce = PkceChallenge::generate().ok();
        assert!(pkce.is_some());
        if let Some(p) = pkce {
            assert_eq!(p.code_verifier().len(), 43);
            assert_eq!(p.code_challenge().len(), 43);
            assert_eq!(p.state().len(), 43);
            assert_eq!(p.nonce().len(), 43);
            assert_eq!(
                compute_s256_challenge(p.code_verifier()),
                p.code_challenge()
            );
            assert_ne!(p.state(), p.nonce());
        }
    }

    #[test]
    fn authorize_url_carries_pkce_state_nonce_and_max_age() {
        let doc = DiscoveryDocument {
            issuer: "https://idp.example".to_owned(),
            authorization_endpoint: "https://idp.example/oauth2/authorize".to_owned(),
            token_endpoint: "https://idp.example/oauth2/token".to_owned(),
            jwks_uri: None,
        };
        let cfg = OidcConfig::new(
            "https://idp.example".to_owned(),
            "mc-desktop".to_owned(),
            "cp.example:8443".to_owned(),
            "getfelix".to_owned(),
        );
        let pkce =
            PkceChallenge::from_parts("v".repeat(43), "st123".to_owned(), "nc456".to_owned());
        let url = build_authorize_url(&doc, &cfg, "http://127.0.0.1:43210/cb", &pkce);
        assert!(url.starts_with("https://idp.example/oauth2/authorize?"));
        assert!(url.contains("response_type=code"));
        assert!(url.contains("client_id=mc-desktop"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains(&format!("code_challenge={}", pkce.code_challenge())));
        assert!(url.contains("state=st123"));
        assert!(url.contains("nonce=nc456"));
        assert!(url.contains("max_age=43200"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A43210%2Fcb"));
    }

    #[test]
    fn id_token_validation_enforces_iss_aud_nonce_and_exp() {
        let make = |payload: &str| {
            let enc = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
            format!(
                "{}.{}.sig",
                enc(br#"{"alg":"ES256"}"#),
                enc(payload.as_bytes())
            )
        };
        let good = make(
            r#"{"iss":"https://idp.example","sub":"u-1","aud":"mc","nonce":"n1","exp":2000,"email":"a@b.dev","name":"Ada","groups":["eng"]}"#,
        );
        let id = validate_id_token_claims(&good, "https://idp.example", "mc", "n1", "groups", 1000);
        assert!(id.is_ok());
        if let Ok(id) = id {
            assert_eq!(
                id.principal_id,
                ninelives_issuer::cert::principal_id("https://idp.example", "u-1")
            );
            assert_eq!(id.groups, vec!["eng"]);
            assert_eq!(id.email.as_deref(), Some("a@b.dev"));
        }
        // Wrong nonce
        assert!(
            validate_id_token_claims(&good, "https://idp.example", "mc", "wrong", "groups", 1000)
                .is_err()
        );
        // Wrong aud
        assert!(
            validate_id_token_claims(&good, "https://idp.example", "other", "n1", "groups", 1000)
                .is_err()
        );
        // Wrong issuer
        assert!(
            validate_id_token_claims(&good, "https://evil.example", "mc", "n1", "groups", 1000)
                .is_err()
        );
        // Expired
        assert!(
            validate_id_token_claims(&good, "https://idp.example", "mc", "n1", "groups", 2100)
                .is_err()
        );
    }
}
