//! Short-lived OpenSSH Ed25519 user certificates (`ssh-ed25519-cert-v01@openssh.com`),
//! following OpenSSH `PROTOCOL.certkeys` for OpenBao-style VM SSH access backed
//! by a sealed CA key in `nl-credentials`.
//!
//! A VM's cloud-init installs [`SshCa::public_key_openssh`] in `TrustedUserCAKeys`.
//! When an authorized operator requests access to a VM, the cluster issues a
//! short-lived certificate bound to specific Unix principals and a strict
//! validity window (`<= MAX_TTL_S`).

use aws_lc_rs::rand;
use aws_lc_rs::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use zeroize::Zeroizing;

/// OpenSSH key type string for a raw Ed25519 key.
pub const KEY_TYPE_ED25519: &str = "ssh-ed25519";
/// OpenSSH certificate type string for an Ed25519 certificate.
pub const CERT_TYPE_ED25519: &str = "ssh-ed25519-cert-v01@openssh.com";
/// OpenSSH certificate type field value for a user certificate (`SSH_CERT_TYPE_USER`).
const SSH_CERT_TYPE_USER: u32 = 1;
/// Random nonce length in bytes, as `ssh-keygen` generates.
const NONCE_LEN: usize = 32;
/// Maximum lifetime of an issued VM SSH user certificate (24 hours).
pub const MAX_TTL_S: u64 = 24 * 3600;
/// Maximum number of Unix principals on one certificate.
pub const MAX_PRINCIPALS: usize = 8;
/// Maximum length of a single principal or key id.
const MAX_PRINCIPAL_LEN: usize = 64;
const MAX_KEY_ID_LEN: usize = 128;

/// Standard OpenSSH user certificate extensions (sorted lexicographically as
/// required by `PROTOCOL.certkeys`).
pub const DEFAULT_EXTENSIONS: [&str; 3] =
    ["permit-port-forwarding", "permit-pty", "permit-user-rc"];

/// Why signing, parsing, or verifying an SSH certificate failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshError {
    /// Randomness or Ed25519 key derivation failed.
    Crypto,
    /// The request had invalid principals, key id, or validity window.
    InvalidRequest(&'static str),
    /// The certificate or public key wire format is malformed.
    Malformed,
    /// The certificate signature did not verify under the CA key.
    BadSignature,
    /// The certificate is not valid at the current time.
    NotValidNow,
    /// The certificate does not authorize the requested Unix principal.
    PrincipalDenied,
}

impl std::fmt::Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Crypto => f.write_str("SSH CA cryptography error"),
            Self::InvalidRequest(why) => write!(f, "invalid SSH certificate request: {why}"),
            Self::Malformed => f.write_str("malformed OpenSSH key or certificate"),
            Self::BadSignature => f.write_str("SSH certificate signature is not valid for this CA"),
            Self::NotValidNow => f.write_str("SSH certificate is expired or not yet valid"),
            Self::PrincipalDenied => f.write_str("SSH certificate does not allow this principal"),
        }
    }
}

impl std::error::Error for SshError {}

/// An Ed25519 OpenSSH Certificate Authority key pair.
pub struct SshCa {
    pair: Ed25519KeyPair,
}

/// Parameters for issuing a short-lived user certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRequest {
    /// The user's raw 32-byte Ed25519 public key.
    pub user_public_key: [u8; 32],
    /// Monotonic serial number recorded in the audit log.
    pub serial: u64,
    /// Human-readable audit identifier (e.g. `alice@web-1/42`).
    pub key_id: String,
    /// Unix account names allowed on the target VM (1..=8).
    pub principals: Vec<String>,
    /// Start of validity window (Unix seconds, inclusive).
    pub valid_after: u64,
    /// End of validity window (Unix seconds, exclusive).
    pub valid_before: u64,
    /// Extensions to grant (sorted and deduplicated when signed).
    pub extensions: Vec<String>,
}

/// A signed OpenSSH Ed25519 user certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCert {
    /// Raw OpenSSH `PROTOCOL.certkeys` binary blob.
    pub wire: Vec<u8>,
    /// Audit key identifier embedded in the certificate.
    pub key_id: String,
}

/// Decoded metadata from a verified OpenSSH user certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCert {
    pub user_public_key: [u8; 32],
    pub serial: u64,
    pub key_id: String,
    pub principals: Vec<String>,
    pub valid_after: u64,
    pub valid_before: u64,
    pub extensions: Vec<String>,
}

impl SshCa {
    /// Generates a fresh random 32-byte Ed25519 CA seed and key pair.
    pub fn generate() -> Result<(Zeroizing<[u8; 32]>, Self), SshError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::fill(seed.as_mut()).map_err(|_| SshError::Crypto)?;
        let ca = Self::from_seed(&seed)?;
        Ok((seed, ca))
    }

    /// Loads an Ed25519 CA key pair from its 32-byte sealed seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, SshError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| SshError::Crypto)?;
        Ok(Self { pair })
    }

    /// The CA's raw 32-byte Ed25519 public key.
    pub fn public_key_bytes(&self) -> Result<[u8; 32], SshError> {
        self.pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| SshError::Crypto)
    }

    /// The CA public key in OpenSSH `TrustedUserCAKeys` format (`ssh-ed25519 <base64>`).
    pub fn public_key_openssh(&self) -> Result<String, SshError> {
        let key = self.public_key_bytes()?;
        Ok(format_ed25519_openssh_pubkey(&key))
    }

    /// Signs a short-lived OpenSSH Ed25519 user certificate.
    pub fn sign_user_cert(&self, req: &CertRequest) -> Result<SignedCert, SshError> {
        let mut nonce = [0u8; NONCE_LEN];
        rand::fill(&mut nonce).map_err(|_| SshError::Crypto)?;
        self.sign_user_cert_with_nonce(req, &nonce)
    }

    fn sign_user_cert_with_nonce(
        &self,
        req: &CertRequest,
        nonce: &[u8; NONCE_LEN],
    ) -> Result<SignedCert, SshError> {
        validate_request(req)?;
        let ca_pub = self.public_key_bytes()?;
        let mut wire = Vec::with_capacity(512);
        put_str(&mut wire, CERT_TYPE_ED25519)?;
        put_bytes(&mut wire, nonce)?;
        put_bytes(&mut wire, &req.user_public_key)?;
        wire.extend_from_slice(&req.serial.to_be_bytes());
        wire.extend_from_slice(&SSH_CERT_TYPE_USER.to_be_bytes());
        put_str(&mut wire, &req.key_id)?;

        let mut principals_buf = Vec::new();
        for p in &req.principals {
            put_str(&mut principals_buf, p)?;
        }
        put_bytes(&mut wire, &principals_buf)?;

        wire.extend_from_slice(&req.valid_after.to_be_bytes());
        wire.extend_from_slice(&req.valid_before.to_be_bytes());

        // Critical options (empty).
        put_bytes(&mut wire, &[])?;

        // Extensions must be sorted lexicographically per PROTOCOL.certkeys.
        let mut exts = req.extensions.clone();
        exts.sort();
        exts.dedup();
        let mut ext_buf = Vec::new();
        for ext in &exts {
            put_str(&mut ext_buf, ext)?;
            put_bytes(&mut ext_buf, &[])?;
        }
        put_bytes(&mut wire, &ext_buf)?;

        // Reserved (empty).
        put_bytes(&mut wire, &[])?;

        // Signature key (CA public key in OpenSSH wire format).
        let ca_blob = encode_ed25519_pubkey_blob(&ca_pub)?;
        put_bytes(&mut wire, &ca_blob)?;

        // Sign everything written so far with the CA Ed25519 key.
        let sig = self.pair.sign(&wire);
        let mut sig_blob = Vec::with_capacity(96);
        put_str(&mut sig_blob, KEY_TYPE_ED25519)?;
        put_bytes(&mut sig_blob, sig.as_ref())?;
        put_bytes(&mut wire, &sig_blob)?;

        Ok(SignedCert {
            wire,
            key_id: req.key_id.clone(),
        })
    }
}

impl SignedCert {
    /// Formats the certificate as an OpenSSH `*-cert.pub` line.
    #[must_use]
    pub fn openssh_line(&self) -> String {
        format!(
            "{CERT_TYPE_ED25519} {} {}",
            b64_encode(&self.wire),
            self.key_id
        )
    }
}

/// Formats a raw 32-byte Ed25519 public key as `ssh-ed25519 <base64>`.
#[must_use]
pub fn format_ed25519_openssh_pubkey(pubkey: &[u8; 32]) -> String {
    let mut blob = Vec::with_capacity(51);
    let _ = put_str(&mut blob, KEY_TYPE_ED25519);
    let _ = put_bytes(&mut blob, pubkey);
    format!("{KEY_TYPE_ED25519} {}", b64_encode(&blob))
}

/// Parses an OpenSSH `ssh-ed25519 <base64> [comment]` public key line into its
/// raw 32-byte Ed25519 public key.
pub fn parse_ed25519_openssh_pubkey(line: &str) -> Result<[u8; 32], SshError> {
    let mut parts = line.split_whitespace();
    let kind = parts.next().ok_or(SshError::Malformed)?;
    let b64 = parts.next().ok_or(SshError::Malformed)?;
    if kind != KEY_TYPE_ED25519 {
        return Err(SshError::Malformed);
    }
    let blob = b64_decode(b64).ok_or(SshError::Malformed)?;
    decode_ed25519_pubkey_blob(&blob)
}

/// Verifies an OpenSSH `ssh-ed25519-cert-v01@openssh.com` user certificate
/// against `ca_public_key`, `expected_principal`, and `now_s`.
pub fn verify_user_cert(
    cert_wire: &[u8],
    ca_public_key: &[u8; 32],
    expected_principal: &str,
    now_s: u64,
) -> Result<VerifiedCert, SshError> {
    let mut r = Reader::new(cert_wire);
    let cert_type = r.read_str()?;
    if cert_type != CERT_TYPE_ED25519 {
        return Err(SshError::Malformed);
    }
    let nonce = r.read_bytes()?;
    if nonce.is_empty() {
        return Err(SshError::Malformed);
    }
    let user_pub_bytes = r.read_bytes()?;
    let user_public_key: [u8; 32] = user_pub_bytes.try_into().map_err(|_| SshError::Malformed)?;
    let serial = r.read_u64()?;
    let kind = r.read_u32()?;
    if kind != SSH_CERT_TYPE_USER {
        return Err(SshError::Malformed);
    }
    let key_id = r.read_str()?.to_owned();
    let principals_blob = r.read_bytes()?;
    let mut pr = Reader::new(principals_blob);
    let mut principals = Vec::new();
    while !pr.is_empty() {
        principals.push(pr.read_str()?.to_owned());
    }
    let valid_after = r.read_u64()?;
    let valid_before = r.read_u64()?;
    let _critical = r.read_bytes()?;
    let ext_blob = r.read_bytes()?;
    let mut er = Reader::new(ext_blob);
    let mut extensions = Vec::new();
    while !er.is_empty() {
        let name = er.read_str()?.to_owned();
        let _data = er.read_bytes()?;
        extensions.push(name);
    }
    let _reserved = r.read_bytes()?;
    let ca_blob = r.read_bytes()?;
    let embedded_ca = decode_ed25519_pubkey_blob(ca_blob)?;
    if embedded_ca != *ca_public_key {
        return Err(SshError::BadSignature);
    }
    let signed_len = r.pos;
    let sig_blob = r.read_bytes()?;
    if !r.is_empty() {
        return Err(SshError::Malformed);
    }
    let mut sr = Reader::new(sig_blob);
    if sr.read_str()? != KEY_TYPE_ED25519 {
        return Err(SshError::Malformed);
    }
    let sig_bytes = sr.read_bytes()?;
    if !sr.is_empty() {
        return Err(SshError::Malformed);
    }
    let signed_data = cert_wire.get(..signed_len).ok_or(SshError::Malformed)?;
    UnparsedPublicKey::new(&ED25519, ca_public_key)
        .verify(signed_data, sig_bytes)
        .map_err(|_| SshError::BadSignature)?;

    if now_s < valid_after || now_s >= valid_before {
        return Err(SshError::NotValidNow);
    }
    if !principals.iter().any(|p| p == expected_principal) {
        return Err(SshError::PrincipalDenied);
    }
    Ok(VerifiedCert {
        user_public_key,
        serial,
        key_id,
        principals,
        valid_after,
        valid_before,
        extensions,
    })
}

fn validate_request(req: &CertRequest) -> Result<(), SshError> {
    if req.key_id.is_empty()
        || req.key_id.len() > MAX_KEY_ID_LEN
        || !req
            .key_id
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b' ')
    {
        return Err(SshError::InvalidRequest(
            "key_id must be 1 to 128 graphic ASCII characters",
        ));
    }
    if req.principals.is_empty() || req.principals.len() > MAX_PRINCIPALS {
        return Err(SshError::InvalidRequest("1 to 8 principals are required"));
    }
    for p in &req.principals {
        let ok = (1..=MAX_PRINCIPAL_LEN).contains(&p.len())
            && p.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            });
        if !ok {
            return Err(SshError::InvalidRequest(
                "each principal must be 1 to 64 of a-z, 0-9, '-', '_', '.'",
            ));
        }
    }
    let Some(ttl) = req.valid_before.checked_sub(req.valid_after) else {
        return Err(SshError::InvalidRequest(
            "valid_before must be after valid_after",
        ));
    };
    if ttl == 0 || ttl > MAX_TTL_S {
        return Err(SshError::InvalidRequest(
            "certificate lifetime must be 1 second to 24 hours",
        ));
    }
    for ext in &req.extensions {
        if ext.is_empty() || ext.len() > 64 || !ext.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(SshError::InvalidRequest("invalid extension name"));
        }
    }
    Ok(())
}

fn encode_ed25519_pubkey_blob(pubkey: &[u8; 32]) -> Result<Vec<u8>, SshError> {
    let mut out = Vec::with_capacity(51);
    put_str(&mut out, KEY_TYPE_ED25519)?;
    put_bytes(&mut out, pubkey)?;
    Ok(out)
}

fn decode_ed25519_pubkey_blob(blob: &[u8]) -> Result<[u8; 32], SshError> {
    let mut r = Reader::new(blob);
    if r.read_str()? != KEY_TYPE_ED25519 {
        return Err(SshError::Malformed);
    }
    let raw = r.read_bytes()?;
    if !r.is_empty() {
        return Err(SshError::Malformed);
    }
    raw.try_into().map_err(|_| SshError::Malformed)
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), SshError> {
    let len = u32::try_from(bytes.len()).map_err(|_| SshError::Malformed)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_str(out: &mut Vec<u8>, text: &str) -> Result<(), SshError> {
    put_bytes(out, text.as_bytes())
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SshError> {
        let end = self.pos.checked_add(n).ok_or(SshError::Malformed)?;
        let slice = self.buf.get(self.pos..end).ok_or(SshError::Malformed)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u32(&mut self) -> Result<u32, SshError> {
        let raw: [u8; 4] = self.take(4)?.try_into().map_err(|_| SshError::Malformed)?;
        Ok(u32::from_be_bytes(raw))
    }

    fn read_u64(&mut self) -> Result<u64, SshError> {
        let raw: [u8; 8] = self.take(8)?.try_into().map_err(|_| SshError::Malformed)?;
        Ok(u64::from_be_bytes(raw))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], SshError> {
        let len = usize::try_from(self.read_u32()?).map_err(|_| SshError::Malformed)?;
        self.take(len)
    }

    fn read_str(&mut self) -> Result<&'a str, SshError> {
        std::str::from_utf8(self.read_bytes()?).map_err(|_| SshError::Malformed)
    }
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    let (chunks, remainder) = input.as_chunks::<3>();
    for &[a, b, c] in chunks {
        let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
        for shift in [18u32, 12, 6, 0] {
            if let Some(&ch) = B64_TABLE.get(((n >> shift) & 0x3f) as usize) {
                out.push(char::from(ch));
            }
        }
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            for shift in [18u32, 12] {
                if let Some(&ch) = B64_TABLE.get(((n >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
            out.push_str("==");
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            for shift in [18u32, 12, 6] {
                if let Some(&ch) = B64_TABLE.get(((n >> shift) & 0x3f) as usize) {
                    out.push(char::from(ch));
                }
            }
            out.push('=');
        }
        _ => {}
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => b.checked_sub(b'A'),
        b'a'..=b'z' => b.checked_sub(b'a')?.checked_add(26),
        b'0'..=b'9' => b.checked_sub(b'0')?.checked_add(52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return None;
    }
    let (chunks, _) = bytes.as_chunks::<4>();
    let mut out = Vec::with_capacity(chunks.len().saturating_mul(3));
    for (i, &[c0, c1, c2, c3]) in chunks.iter().enumerate() {
        let last = i.checked_add(1)? == chunks.len();
        let a = b64_val(c0)?;
        let b = b64_val(c1)?;
        if c2 == b'=' {
            if !last || c3 != b'=' {
                return None;
            }
            out.push((a << 2) | (b >> 4));
        } else if c3 == b'=' {
            if !last {
                return None;
            }
            let c = b64_val(c2)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        } else {
            let c = b64_val(c2)?;
            let d = b64_val(c3)?;
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
            out.push((c << 6) | d);
        }
    }
    Some(out)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_short_lived_openssh_ed25519_user_cert() {
        let (_ca_seed, ca) = SshCa::generate().unwrap();
        let (_user_seed, user) = SshCa::generate().unwrap();
        let ca_pub = ca.public_key_bytes().unwrap();
        let user_pub = user.public_key_bytes().unwrap();

        // Round-trip OpenSSH public key format.
        let ca_line = ca.public_key_openssh().unwrap();
        assert!(ca_line.starts_with("ssh-ed25519 "));
        assert_eq!(parse_ed25519_openssh_pubkey(&ca_line).unwrap(), ca_pub);

        let req = CertRequest {
            user_public_key: user_pub,
            serial: 42,
            key_id: "alice@web-1/42".to_owned(),
            principals: vec!["ops".to_owned(), "deploy".to_owned()],
            valid_after: 1_700_000_000,
            valid_before: 1_700_003_600,
            extensions: DEFAULT_EXTENSIONS.iter().map(|s| (*s).to_owned()).collect(),
        };
        let signed = ca.sign_user_cert(&req).unwrap();
        let line = signed.openssh_line();
        assert!(line.starts_with("ssh-ed25519-cert-v01@openssh.com "));
        assert!(line.ends_with(" alice@web-1/42"));

        // Verifies inside the window for authorized principals.
        let verified = verify_user_cert(&signed.wire, &ca_pub, "ops", 1_700_001_000).unwrap();
        assert_eq!(verified.serial, 42);
        assert_eq!(verified.user_public_key, user_pub);
        assert_eq!(verified.principals, vec!["ops", "deploy"]);

        // Rejects unauthorized principal, expired/early timestamps, wrong CA, and tampering.
        assert_eq!(
            verify_user_cert(&signed.wire, &ca_pub, "root", 1_700_001_000),
            Err(SshError::PrincipalDenied)
        );
        assert_eq!(
            verify_user_cert(&signed.wire, &ca_pub, "ops", 1_699_999_999),
            Err(SshError::NotValidNow)
        );
        assert_eq!(
            verify_user_cert(&signed.wire, &ca_pub, "ops", 1_700_003_600),
            Err(SshError::NotValidNow)
        );
        assert_eq!(
            verify_user_cert(&signed.wire, &user_pub, "ops", 1_700_001_000),
            Err(SshError::BadSignature)
        );
        let mut tampered = signed.wire.clone();
        tampered[40] ^= 0xff;
        assert_eq!(
            verify_user_cert(&tampered, &ca_pub, "ops", 1_700_001_000),
            Err(SshError::BadSignature)
        );
    }

    #[test]
    fn refuses_long_lived_or_invalid_requests() {
        let (_, ca) = SshCa::generate().unwrap();
        let (_, user) = SshCa::generate().unwrap();
        let base = CertRequest {
            user_public_key: user.public_key_bytes().unwrap(),
            serial: 1,
            key_id: "alice@web-1".to_owned(),
            principals: vec!["ops".to_owned()],
            valid_after: 1_700_000_000,
            valid_before: 1_700_000_000 + MAX_TTL_S + 1,
            extensions: Vec::new(),
        };
        assert!(matches!(
            ca.sign_user_cert(&base),
            Err(SshError::InvalidRequest(_))
        ));

        let bad_principal = CertRequest {
            valid_before: 1_700_000_600,
            principals: vec!["ops;rm -rf /".to_owned()],
            ..base
        };
        assert!(matches!(
            ca.sign_user_cert(&bad_principal),
            Err(SshError::InvalidRequest(_))
        ));
    }
}
