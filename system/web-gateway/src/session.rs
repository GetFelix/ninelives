//! Stateless OIDC session cookie sealing/verification and JWKS Bearer JWT
//! verification (docs/components/web-gateway.md, invariants W2, W5, W7; T129, T130).
//!
//! Zero server-side session state is stored:
//! - Browser sessions use the `__Host-nl` cookie (`Secure; HttpOnly; SameSite=Lax; Path=/`),
//!   authenticated and encrypted with ChaCha20-Poly1305 using the cluster's shared
//!   session key and the host name as Associated Authenticated Data (AAD), so a
//!   cookie minted for host A can never be replayed on host B, and killing one
//!   gateway while hitting a second gateway seamlessly preserves sign-in (W5).
//! - Programmatic callers may pass `Authorization: Bearer <jwt>`, verified against
//!   configured OIDC JWKS public keys (Ed25519 / ES256) with `aud` bound to the host.
//! - Global `ninelives:web/sign-out@1` watermarks invalidate all earlier sessions.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use nl_web_routes::Who;
use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use serde_json::{Value, json};
use zeroize::Zeroizing;

/// Name of the gateway's stateless session cookie (`web-gateway.md`).
pub const SESSION_COOKIE: &str = "__Host-nl";
/// Name of the short-lived sign-in return cookie (`web-gateway.md`).
pub const LOGIN_COOKIE: &str = "__Host-nl-login";
/// Maximum session lifetime (12 hours).
pub const MAX_SESSION_SECS: u64 = 12 * 3600;
/// Maximum age of cached group memberships before re-check (1 hour).
pub const MAX_GROUPS_AGE_SECS: u64 = 3600;
/// Allowed clock skew on `iat` (60 seconds).
const CLOCK_SKEW_SECS: u64 = 60;
/// Cookie format prefix.
const COOKIE_VERSION: &str = "v1.";

/// Claims carried inside a stateless `__Host-nl` session cookie or verified OIDC JWT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionClaims {
    /// Felix principal name, e.g. `"p:okta|ana"`.
    pub sub: String,
    /// Group memberships from the identity provider.
    pub groups: Vec<String>,
    /// The exact open host name this session is bound to (W2).
    pub host: String,
    /// Issued-at Unix timestamp in seconds.
    pub iat: u64,
    /// Expiration Unix timestamp in seconds.
    pub exp: u64,
    /// When group memberships were last verified against the IdP (Unix seconds).
    pub groups_at: u64,
}

impl SessionClaims {
    /// Creates fresh claims valid for up to `ttl_secs` (clamped to [`MAX_SESSION_SECS`]).
    pub fn new(
        sub: impl Into<String>,
        groups: Vec<String>,
        host: impl Into<String>,
        now: u64,
        ttl_secs: u64,
    ) -> Self {
        let ttl = ttl_secs.min(MAX_SESSION_SECS);
        Self {
            sub: sub.into(),
            groups,
            host: host.into(),
            iat: now,
            exp: now.saturating_add(ttl),
            groups_at: now,
        }
    }

    fn to_json_bytes(&self) -> Vec<u8> {
        json!({
            "sub": self.sub,
            "groups": self.groups,
            "host": self.host,
            "iat": self.iat,
            "exp": self.exp,
            "groups_at": self.groups_at,
        })
        .to_string()
        .into_bytes()
    }

    fn from_json_bytes(bytes: &[u8]) -> Result<Self, SessionError> {
        let v: Value =
            serde_json::from_slice(bytes).map_err(|_| SessionError::InvalidToken("bad json"))?;
        let sub = v
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or(SessionError::InvalidToken("missing sub"))?
            .to_owned();
        let host = v
            .get("host")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SessionError::InvalidToken("missing host"))?
            .to_owned();
        let iat = v
            .get("iat")
            .and_then(Value::as_u64)
            .ok_or(SessionError::InvalidToken("missing iat"))?;
        let exp = v
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or(SessionError::InvalidToken("missing exp"))?;
        let groups_at = v.get("groups_at").and_then(Value::as_u64).unwrap_or(iat);
        let groups = match v.get("groups") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Some(_) => return Err(SessionError::InvalidToken("bad groups")),
        };
        Ok(Self {
            sub,
            groups,
            host,
            iat,
            exp,
            groups_at,
        })
    }
}

/// Shared 32-byte symmetric key used across edge gateways to seal and verify
/// stateless `__Host-nl` cookies via ChaCha20-Poly1305. Wiped on drop.
#[derive(Clone)]
pub struct SessionKey {
    bytes: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionKey")
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl SessionKey {
    /// Constructs a session key from raw 32-byte key material.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
        }
    }

    /// Generates a fresh random 32-byte session key from the OS CSPRNG.
    pub fn generate() -> Result<Self, SessionError> {
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| SessionError::Crypto("CSPRNG failed"))?;
        Ok(Self::from_bytes(bytes))
    }

    /// Seals `claims` into a stateless cookie value (`v1.<base64url(nonce || ct+tag)>`),
    /// binding `claims.host` as AEAD Associated Authenticated Data (W2).
    pub fn seal(&self, claims: &SessionClaims) -> Result<String, SessionError> {
        let mut nonce_bytes = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| SessionError::Crypto("CSPRNG failed"))?;
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, self.bytes.as_slice())
            .map_err(|_| SessionError::Crypto("key init failed"))?;
        let key = LessSafeKey::new(unbound);
        let mut in_out = claims.to_json_bytes();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(claims.host.as_bytes()),
            &mut in_out,
        )
        .map_err(|_| SessionError::Crypto("AEAD seal failed"))?;
        let mut raw = Vec::with_capacity(12usize.saturating_add(in_out.len()));
        raw.extend_from_slice(&nonce_bytes);
        raw.extend_from_slice(&in_out);
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw);
        Ok(format!("{COOKIE_VERSION}{encoded}"))
    }

    /// Opens and validates a stateless `__Host-nl` cookie against `expected_host`,
    /// current Unix time `now`, and any global `sign_out_before` cutoff.
    pub fn open(
        &self,
        cookie_value: &str,
        expected_host: &str,
        now: u64,
        sign_out_before: impl Fn(&str) -> Option<u64>,
    ) -> Result<SessionClaims, SessionError> {
        let encoded = cookie_value
            .strip_prefix(COOKIE_VERSION)
            .ok_or(SessionError::InvalidToken("unsupported cookie version"))?;
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SessionError::InvalidToken("bad base64"))?;
        if raw.len() < 28 {
            return Err(SessionError::InvalidToken("cookie too short"));
        }
        let nonce_slice = raw
            .get(..12)
            .ok_or(SessionError::InvalidToken("missing nonce"))?;
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(nonce_slice);
        let mut ct = raw
            .get(12..)
            .ok_or(SessionError::InvalidToken("missing ciphertext"))?
            .to_vec();
        let unbound = UnboundKey::new(&CHACHA20_POLY1305, self.bytes.as_slice())
            .map_err(|_| SessionError::Crypto("key init failed"))?;
        let key = LessSafeKey::new(unbound);
        let plaintext = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(expected_host.as_bytes()),
                &mut ct,
            )
            .map_err(|_| SessionError::InvalidToken("authentication failed or wrong host"))?;
        let claims = SessionClaims::from_json_bytes(plaintext)?;
        validate_claims(&claims, expected_host, now, sign_out_before)?;
        Ok(claims)
    }
}

/// Formats a `Set-Cookie` header value for `__Host-nl` (`Secure; HttpOnly; SameSite=Lax; Path=/`).
pub fn format_set_cookie(cookie_value: &str, max_age_secs: u64) -> String {
    let clamped = max_age_secs.min(MAX_SESSION_SECS);
    format!(
        "{SESSION_COOKIE}={cookie_value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={clamped}"
    )
}

/// Supported JWK public keys for stateless OIDC Bearer JWT verification.
#[derive(Clone, Debug)]
pub enum JwkPublicKey {
    /// Ed25519 public key (32 raw bytes, `alg: "EdDSA"`).
    Ed25519(Vec<u8>),
    /// Uncompressed ECDSA P-256 public key (65 bytes `0x04 || x || y`, `alg: "ES256"`).
    Es256(Vec<u8>),
}

/// Stateless OIDC JWKS verifier for `Authorization: Bearer <jwt>`.
#[derive(Clone, Debug)]
pub struct JwksVerifier {
    pub issuer: String,
    pub keys: BTreeMap<String, JwkPublicKey>,
}

impl JwksVerifier {
    pub fn new(issuer: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            keys: BTreeMap::new(),
        }
    }

    pub fn with_key(mut self, kid: impl Into<String>, key: JwkPublicKey) -> Self {
        self.keys.insert(kid.into(), key);
        self
    }

    /// Verifies a compact JWS (`header.payload.signature`) for `expected_host`
    /// at Unix time `now`.
    pub fn verify_bearer(
        &self,
        jwt: &str,
        expected_host: &str,
        now: u64,
        sign_out_before: impl Fn(&str) -> Option<u64>,
    ) -> Result<SessionClaims, SessionError> {
        let mut parts = jwt.split('.');
        let hdr_b64 = parts
            .next()
            .ok_or(SessionError::InvalidToken("missing jwt header"))?;
        let payload_b64 = parts
            .next()
            .ok_or(SessionError::InvalidToken("missing jwt payload"))?;
        let sig_b64 = parts
            .next()
            .ok_or(SessionError::InvalidToken("missing jwt signature"))?;
        if parts.next().is_some() {
            return Err(SessionError::InvalidToken("extra jwt segments"));
        }

        let hdr_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(hdr_b64)
            .map_err(|_| SessionError::InvalidToken("bad jwt header base64"))?;
        let hdr: Value = serde_json::from_slice(&hdr_bytes)
            .map_err(|_| SessionError::InvalidToken("bad jwt header json"))?;
        let alg = hdr
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(SessionError::InvalidToken("missing alg"))?;
        let kid = hdr
            .get("kid")
            .and_then(Value::as_str)
            .ok_or(SessionError::InvalidToken("missing kid"))?;
        let key = self
            .keys
            .get(kid)
            .ok_or(SessionError::InvalidToken("unknown kid"))?;

        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| SessionError::InvalidToken("bad jwt signature base64"))?;
        let signing_input = format!("{hdr_b64}.{payload_b64}");

        match (alg, key) {
            ("EdDSA", JwkPublicKey::Ed25519(pk)) => {
                UnparsedPublicKey::new(&ED25519, pk)
                    .verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| SessionError::InvalidToken("jwt signature invalid"))?;
            }
            ("ES256", JwkPublicKey::Es256(pk)) => {
                UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pk)
                    .verify(signing_input.as_bytes(), &sig)
                    .map_err(|_| SessionError::InvalidToken("jwt signature invalid"))?;
            }
            _ => return Err(SessionError::InvalidToken("alg/key mismatch")),
        }

        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| SessionError::InvalidToken("bad jwt payload base64"))?;
        let payload: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| SessionError::InvalidToken("bad jwt payload json"))?;

        let iss = payload
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(SessionError::InvalidToken("missing iss"))?;
        if iss != self.issuer {
            return Err(SessionError::InvalidToken("issuer mismatch"));
        }

        // Audience must name this host (either `<host>` or `https://<host>`).
        let expected_https = format!("https://{expected_host}");
        let aud_ok = match payload.get("aud") {
            Some(Value::String(s)) => s == expected_host || s == &expected_https,
            Some(Value::Array(arr)) => arr.iter().any(|item| {
                item.as_str()
                    .is_some_and(|s| s == expected_host || s == expected_https)
            }),
            _ => false,
        };
        if !aud_ok {
            return Err(SessionError::InvalidToken("audience mismatch"));
        }

        let sub = payload
            .get("sub")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or(SessionError::InvalidToken("missing sub"))?
            .to_owned();
        let exp = payload
            .get("exp")
            .and_then(Value::as_u64)
            .ok_or(SessionError::InvalidToken("missing exp"))?;
        let iat = payload.get("iat").and_then(Value::as_u64).unwrap_or(now);
        let groups = match payload.get("groups") {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            _ => Vec::new(),
        };

        let claims = SessionClaims {
            sub,
            groups,
            host: expected_host.to_owned(),
            iat,
            exp,
            groups_at: iat,
        };
        validate_claims(&claims, expected_host, now, sign_out_before)?;
        Ok(claims)
    }
}

fn validate_claims(
    claims: &SessionClaims,
    expected_host: &str,
    now: u64,
    sign_out_before: impl Fn(&str) -> Option<u64>,
) -> Result<(), SessionError> {
    if claims.host != expected_host {
        return Err(SessionError::InvalidToken("session host mismatch"));
    }
    if claims.iat > now.saturating_add(CLOCK_SKEW_SECS) {
        return Err(SessionError::InvalidToken("session issued in the future"));
    }
    if now >= claims.exp {
        return Err(SessionError::Expired);
    }
    if claims.exp.saturating_sub(claims.iat) > MAX_SESSION_SECS {
        return Err(SessionError::InvalidToken("session lifetime exceeds 12h"));
    }
    if now.saturating_sub(claims.groups_at) > MAX_GROUPS_AGE_SECS {
        return Err(SessionError::GroupsStale);
    }
    if let Some(cutoff) = sign_out_before(&claims.sub)
        && claims.iat <= cutoff
    {
        return Err(SessionError::SignedOut);
    }
    Ok(())
}

/// Authenticated caller identity passed to request dispatch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// Felix principal name or `"anyone"`.
    pub principal: String,
    /// Only those groups named by the address's `who` policy.
    pub groups: Vec<String>,
    /// True if authenticated via browser cookie (subject to CSRF Origin check).
    pub via_cookie: bool,
}

/// Why authentication or authorization failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SessionError {
    Missing,
    InvalidToken(&'static str),
    Expired,
    GroupsStale,
    SignedOut,
    Forbidden(&'static str),
    CsrfOriginMismatch,
    Crypto(&'static str),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::Missing => f.write_str("authentication required"),
            SessionError::InvalidToken(why) => write!(f, "invalid session: {why}"),
            SessionError::Expired => f.write_str("session expired"),
            SessionError::GroupsStale => f.write_str("group memberships require refresh"),
            SessionError::SignedOut => f.write_str("session signed out"),
            SessionError::Forbidden(why) => write!(f, "forbidden: {why}"),
            SessionError::CsrfOriginMismatch => f.write_str("Origin header does not match address"),
            SessionError::Crypto(why) => write!(f, "crypto error: {why}"),
        }
    }
}

/// Extracts a specific cookie value from one or more `Cookie` header values.
pub fn extract_cookie<'a>(
    cookie_headers: impl Iterator<Item = &'a str>,
    name: &str,
) -> Option<&'a str> {
    for header in cookie_headers {
        for part in header.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim() == name
            {
                return Some(v.trim());
            }
        }
    }
    None
}

/// Authenticates and authorizes an incoming request for `host` under policy `who`.
#[allow(clippy::too_many_arguments)]
pub fn authenticate(
    host: &str,
    method: &str,
    who: &Who,
    cookie_headers: &[&str],
    auth_header: Option<&str>,
    origin_header: Option<&str>,
    allow_http_origin: bool,
    session_key: Option<&SessionKey>,
    jwks: Option<&JwksVerifier>,
    now: u64,
    sign_out_before: impl Fn(&str) -> Option<u64>,
) -> Result<Caller, SessionError> {
    if matches!(who, Who::Anyone) {
        return Ok(Caller {
            principal: "anyone".to_owned(),
            groups: Vec::new(),
            via_cookie: false,
        });
    }

    // 1. Check Authorization: Bearer <jwt> first if present.
    let (claims, via_cookie) = if let Some(bearer) = auth_header.and_then(|h| {
        h.strip_prefix("Bearer ")
            .or_else(|| h.strip_prefix("bearer "))
    }) {
        let verifier = jwks.ok_or(SessionError::InvalidToken("no JWKS verifier configured"))?;
        let claims = verifier.verify_bearer(bearer.trim(), host, now, &sign_out_before)?;
        (claims, false)
    } else if let Some(cookie_val) = extract_cookie(cookie_headers.iter().copied(), SESSION_COOKIE)
    {
        let key = session_key.ok_or(SessionError::InvalidToken("no session key configured"))?;
        let claims = key.open(cookie_val, host, now, &sign_out_before)?;
        (claims, true)
    } else {
        return Err(SessionError::Missing);
    };

    // 2. CSRF protection for state-changing cookie-authenticated requests (T130).
    if via_cookie && method != "GET" && method != "HEAD" {
        let https_origin = format!("https://{host}");
        let http_origin = format!("http://{host}");
        let ok = origin_header.is_some_and(|origin| {
            origin == https_origin
                || (allow_http_origin
                    && (origin == http_origin
                        || origin
                            .strip_prefix(&format!("{http_origin}:"))
                            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))))
        });
        if !ok {
            return Err(SessionError::CsrfOriginMismatch);
        }
    }

    // 3. Enforce `who` group membership policy and narrow `as_groups` to ONLY
    //    the groups named by the address (`web-gateway.md`).
    let groups = match who {
        Who::Anyone => Vec::new(),
        Who::People => Vec::new(),
        Who::Groups(allowed) => {
            let matched: Vec<String> = claims
                .groups
                .iter()
                .filter(|g| allowed.iter().any(|a| a == *g))
                .cloned()
                .collect();
            if matched.is_empty() {
                return Err(SessionError::Forbidden("caller not in an allowed group"));
            }
            matched
        }
    };

    Ok(Caller {
        principal: claims.sub,
        groups,
        via_cookie,
    })
}

/// Builds a `302 Found` redirect to `sign-in.<domain>` for browser requests
/// when a `sign_in_host` is configured, ensuring the return target is strictly
/// `https://<open_host><path>`.
pub fn sign_in_redirect(sign_in_host: &str, open_host: &str, target: &str) -> String {
    let safe_target = if target.starts_with('/') && target.bytes().all(|b| b.is_ascii_graphic()) {
        target
    } else {
        "/"
    };
    let encoded_to = percent_encode(&format!("https://{open_host}{safe_target}"));
    format!("https://{sign_in_host}/start?to={encoded_to}")
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b));
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use ring::signature::{Ed25519KeyPair, KeyPair as _};

    use super::*;

    #[test]
    fn stateless_cookie_round_trips_and_enforces_host_binding_and_sign_out() {
        let key = SessionKey::generate().unwrap();
        let now = 1_800_000_000;
        let claims = SessionClaims::new(
            "p:okta|ana",
            vec!["accounting".to_owned(), "secret-other".to_owned()],
            "receipts.example.org",
            now,
            3600,
        );
        let sealed = key.seal(&claims).unwrap();

        // Works on the exact host on any gateway sharing `key`.
        let opened = key
            .open(&sealed, "receipts.example.org", now + 10, |_| None)
            .unwrap();
        assert_eq!(opened.sub, "p:okta|ana");

        // Replaying cookie on another host fails AEAD verification (W2).
        assert!(matches!(
            key.open(&sealed, "other.example.org", now + 10, |_| None),
            Err(SessionError::InvalidToken(_))
        ));

        // Expired session fails.
        assert_eq!(
            key.open(&sealed, "receipts.example.org", now + 3600, |_| None),
            Err(SessionError::Expired)
        );

        // Stale groups (> 1 hour) fail even if session is 12h.
        let long_claims = SessionClaims::new(
            "p:okta|ana",
            vec!["accounting".to_owned()],
            "receipts.example.org",
            now,
            MAX_SESSION_SECS,
        );
        let long_sealed = key.seal(&long_claims).unwrap();
        assert_eq!(
            key.open(&long_sealed, "receipts.example.org", now + 3601, |_| None),
            Err(SessionError::GroupsStale)
        );

        // Global sign-out watermark invalidates earlier cookies.
        assert_eq!(
            key.open(&sealed, "receipts.example.org", now + 10, |p| {
                (p == "p:okta|ana").then_some(now)
            }),
            Err(SessionError::SignedOut)
        );
    }

    #[test]
    fn jwks_bearer_ed25519_verification_and_group_narrowing() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let now = 1_800_000_000;

        let hdr = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(br#"{"alg":"EdDSA","kid":"k1"}"#);
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            json!({
                "iss": "https://login.example.org",
                "sub": "p:okta|ben",
                "aud": "receipts.example.org",
                "iat": now,
                "exp": now + 600,
                "groups": ["accounting", "private-hr"]
            })
            .to_string(),
        );
        let input = format!("{hdr}.{payload}");
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(pair.sign(input.as_bytes()).as_ref());
        let jwt = format!("{input}.{sig}");

        let verifier = JwksVerifier::new("https://login.example.org").with_key(
            "k1",
            JwkPublicKey::Ed25519(pair.public_key().as_ref().to_vec()),
        );

        let caller = authenticate(
            "receipts.example.org",
            "POST",
            &Who::Groups(vec!["accounting".to_owned()]),
            &[],
            Some(&format!("Bearer {jwt}")),
            None,
            false,
            None,
            Some(&verifier),
            now + 5,
            |_| None,
        )
        .unwrap();
        assert_eq!(caller.principal, "p:okta|ben");
        // Only groups named by the address are exposed (`private-hr` stripped).
        assert_eq!(caller.groups, vec!["accounting".to_owned()]);

        // Wrong audience is rejected.
        assert!(
            authenticate(
                "other.example.org",
                "GET",
                &Who::People,
                &[],
                Some(&format!("Bearer {jwt}")),
                None,
                false,
                None,
                Some(&verifier),
                now + 5,
                |_| None,
            )
            .is_err()
        );
    }
}
