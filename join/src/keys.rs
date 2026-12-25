//! The machine's keys and its proof of holding them (join.md, "The exchange
//! with the issuer", messages 3 and 4, step 7 of "Order of a run", and J3).
//!
//! One ECDSA P-256 key per kind the issuer asks for (0008), generated here
//! from the kernel's `getrandom` with flags 0, which blocks until the pool is
//! ready. The keys are saved to `join/pending/keys` before the Proof goes
//! out, so a retry after a lost answer proves the same keys and gets the same
//! certificates. The issuer only ever sees public keys and signatures.

use std::fmt;

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::records::{self, RecordError};
use crate::state::{self, Data, KEYS, MODE_PENDING, MODE_PENDING_DIR, PENDING, Reason, Stop};
use crate::wire::Kind;

/// The DER prefix of a P-256 public key's SubjectPublicKeyInfo: the
/// `id-ecPublicKey` and `prime256v1` OIDs, then a 66-byte bit string holding
/// the uncompressed point.
pub const SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];
/// A P-256 SubjectPublicKeyInfo: the prefix and the 65-byte point.
pub const SPKI_LEN: usize = 91;
/// A fixed-size P-256 signature, `r || s`.
pub const SIGNATURE_LEN: usize = 64;
/// What every proof signs first, so a signature for anything else never
/// reads as one.
pub const PROOF_LABEL: &[u8; 17] = b"ninelives-join-v1";
/// The label every Renew signature starts with (issuer.md, "Renewal").
pub const RENEW_LABEL: &[u8; 18] = b"ninelives-renew-v1";
/// The bytes both of a Renew entry's signatures sign.
pub const RENEW_MESSAGE_LEN: usize = 18 + 32 + 1 + 16 + SPKI_LEN;

/// The largest saved keys file: six keys of about 140 bytes.
/// The most `join/pending/keys` may hold.
pub const KEYS_FILE_MAX: usize = 4096;
const KEYS_VERSION: u16 = 1;
const TAG_VERSION: u16 = 1;
const TAG_KEY: u16 = 2;

/// One kind's key.
pub struct Key {
    kind: Kind,
    pair: EcdsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Key")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Key {
    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Its public key as a SubjectPublicKeyInfo.
    #[must_use]
    pub fn spki(&self) -> [u8; SPKI_LEN] {
        spki_of_pair(&self.pair)
    }

    /// Its PKCS#8 document, for the key file step 9 writes.
    pub(crate) fn pkcs8(&self) -> &[u8] {
        &self.pkcs8
    }
}

fn spki_of_pair(pair: &EcdsaKeyPair) -> [u8; SPKI_LEN] {
    let mut out = [0u8; SPKI_LEN];
    let (prefix, point) = out.split_at_mut(SPKI_PREFIX.len());
    prefix.copy_from_slice(&SPKI_PREFIX);
    point.copy_from_slice(pair.public_key().as_ref());
    out
}

/// The public key, as a SubjectPublicKeyInfo, of a P-256 PKCS#8 document:
/// how step 9 matches a key it installed earlier to its certificate.
///
/// # Errors
///
/// [`KeyError::BadFile`] if it is not a P-256 PKCS#8 document.
pub fn spki_of_pkcs8(pkcs8: &[u8]) -> Result<[u8; SPKI_LEN], KeyError> {
    let pair = EcdsaKeyPair::from_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        pkcs8,
        &SystemRandom::new(),
    )
    .map_err(|_| KeyError::BadFile)?;
    Ok(spki_of_pair(&pair))
}

/// Why keys could not be made, read or used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// The system's random source failed.
    Random,
    /// No kinds, or kinds out of order.
    BadKinds,
    /// The saved file is not one this join wrote.
    BadFile,
    /// Signing failed.
    Sign,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Random => "the random source failed",
            Self::BadKinds => "kinds empty, repeated or out of order",
            Self::BadFile => "the saved keys are not a keys file",
            Self::Sign => "signing failed",
        })
    }
}

impl std::error::Error for KeyError {}

impl From<RecordError> for KeyError {
    fn from(_: RecordError) -> Self {
        Self::BadFile
    }
}

/// The keys for one join, one per kind, in kind order.
#[derive(Debug)]
pub struct KeySet {
    keys: Vec<Key>,
    rng: SystemRandom,
}

fn ordered(kinds: &[Kind]) -> bool {
    !kinds.is_empty()
        && kinds.len() <= Kind::ALL.len()
        && kinds.windows(2).all(|w| matches!(w, [a, b] if a < b))
}

impl KeySet {
    /// Generates one key per kind.
    ///
    /// # Errors
    ///
    /// The kinds are empty or out of order, or the random source failed.
    pub fn generate(kinds: &[Kind]) -> Result<Self, KeyError> {
        if !ordered(kinds) {
            return Err(KeyError::BadKinds);
        }
        let rng = SystemRandom::new();
        let mut keys = Vec::with_capacity(kinds.len());
        for &kind in kinds {
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| KeyError::Random)?;
            let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                .map_err(|_| KeyError::Random)?;
            keys.push(Key { kind, pair, pkcs8 });
        }
        Ok(Self { keys, rng })
    }

    /// The keys, in kind order.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    /// Their kinds, in order.
    #[must_use]
    pub fn kinds(&self) -> Vec<Kind> {
        self.keys.iter().map(Key::kind).collect()
    }

    /// The saved form: a version record, then one record per key holding
    /// its kind and its PKCS#8 document. Zeroed when dropped.
    ///
    /// # Errors
    ///
    /// None for a set this module made; kept so a too-long record is never
    /// written short.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        // Fixed capacity, so no copy of a key is left in a buffer that grew.
        let mut out = Zeroizing::new(Vec::with_capacity(KEYS_FILE_MAX));
        records::push(&mut out, TAG_VERSION, &KEYS_VERSION.to_be_bytes())?;
        for key in &self.keys {
            let mut content = Zeroizing::new(Vec::with_capacity(key.pkcs8.len().saturating_add(1)));
            content.push(key.kind.wire());
            content.extend_from_slice(&key.pkcs8);
            records::push(&mut out, TAG_KEY, &content)?;
        }
        if out.len() > KEYS_FILE_MAX {
            return Err(KeyError::BadFile);
        }
        Ok(out)
    }

    /// Reads a saved set.
    ///
    /// # Errors
    ///
    /// [`KeyError::BadFile`] for anything but the form [`KeySet::encode`]
    /// writes: version 1, one to six keys, kinds strictly increasing, each a
    /// P-256 PKCS#8 document.
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyError> {
        let rng = SystemRandom::new();
        let records = records::split(bytes, TAG_KEY, &[TAG_KEY])?;
        let (first, rest) = records.split_first().ok_or(KeyError::BadFile)?;
        if first.tag != TAG_VERSION || first.content != KEYS_VERSION.to_be_bytes() {
            return Err(KeyError::BadFile);
        }
        let mut keys = Vec::with_capacity(rest.len());
        for r in rest {
            let (&kind, pkcs8) = r.content.split_first().ok_or(KeyError::BadFile)?;
            let kind = Kind::from_wire(kind).ok_or(KeyError::BadFile)?;
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8, &rng)
                .map_err(|_| KeyError::BadFile)?;
            keys.push(Key {
                kind,
                pair,
                pkcs8: Zeroizing::new(pkcs8.to_vec()),
            });
        }
        let set = Self { keys, rng };
        if !ordered(&set.kinds()) {
            return Err(KeyError::BadFile);
        }
        Ok(set)
    }

    /// A set from installed key files' PKCS#8 documents, in kind order: the
    /// current keys a renewal signs with.
    ///
    /// # Errors
    ///
    /// [`KeyError::BadFile`] if one is not a P-256 PKCS#8 document, or the
    /// kinds are empty or out of order.
    pub fn from_pkcs8(parts: Vec<(Kind, Zeroizing<Vec<u8>>)>) -> Result<Self, KeyError> {
        let rng = SystemRandom::new();
        let mut keys = Vec::with_capacity(parts.len());
        for (kind, pkcs8) in parts {
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                .map_err(|_| KeyError::BadFile)?;
            keys.push(Key { kind, pair, pkcs8 });
        }
        let set = Self { keys, rng };
        if !ordered(&set.kinds()) {
            return Err(KeyError::BadFile);
        }
        Ok(set)
    }

    /// SHA-256 over each key's kind byte and SubjectPublicKeyInfo, in kind
    /// order: what AwaitingApproval carries and the console shows.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.hashed().finalize().into()
    }

    /// An attested core join's fingerprint (attested-join.md, "Version 2
    /// layouts"): [`KeySet::fingerprint`]'s input, then the byte 7 and the
    /// cluster key's `TPMT_PUBLIC`, so the operator approves the TPM's key
    /// as well as the service keys.
    #[must_use]
    pub fn fingerprint_attested(&self, cluster_key: &[u8]) -> [u8; 32] {
        let mut h = self.hashed();
        h.update([7]);
        h.update(cluster_key);
        h.finalize().into()
    }

    fn hashed(&self) -> Sha256 {
        let mut h = Sha256::new();
        for key in &self.keys {
            h.update([key.kind.wire()]);
            h.update(key.spki());
        }
        h
    }

    /// Signs one kind's proof (see [`proof_message`]).
    ///
    /// # Errors
    ///
    /// Signing failed.
    pub fn sign(
        &self,
        key: &Key,
        exporter: &[u8; 32],
        nonce: &[u8; 32],
        token_id: &[u8; 16],
    ) -> Result<[u8; SIGNATURE_LEN], KeyError> {
        let message = proof_message(exporter, nonce, token_id, key.kind, &key.spki());
        let sig = key
            .pair
            .sign(&self.rng, &message)
            .map_err(|_| KeyError::Sign)?;
        sig.as_ref().try_into().map_err(|_| KeyError::Sign)
    }

    /// Signs one kind's renewal (see [`renew_message`]) with `key`, which is
    /// either the new key or the current key of the certificate being
    /// renewed: both sign the same bytes.
    ///
    /// # Errors
    ///
    /// Signing failed.
    pub fn sign_renew(
        &self,
        key: &Key,
        exporter: &[u8; 32],
        serial: &[u8; 16],
        new_spki: &[u8; SPKI_LEN],
    ) -> Result<[u8; SIGNATURE_LEN], KeyError> {
        let message = renew_message(exporter, key.kind, serial, new_spki);
        let sig = key
            .pair
            .sign(&self.rng, &message)
            .map_err(|_| KeyError::Sign)?;
        sig.as_ref().try_into().map_err(|_| KeyError::Sign)
    }
}

/// What one proof signs, every part of a fixed length: the label, the TLS
/// exporter output, the nonce, the token id, the kind byte and the public
/// key's SubjectPublicKeyInfo.
#[must_use]
pub fn proof_message(
    exporter: &[u8; 32],
    nonce: &[u8; 32],
    token_id: &[u8; 16],
    kind: Kind,
    spki: &[u8; SPKI_LEN],
) -> Vec<u8> {
    let mut m = Vec::with_capacity(189);
    m.extend_from_slice(PROOF_LABEL);
    m.extend_from_slice(exporter);
    m.extend_from_slice(nonce);
    m.extend_from_slice(token_id);
    m.push(kind.wire());
    m.extend_from_slice(spki);
    m
}

/// What both of one Renew entry's signatures sign, 158 bytes, every part of
/// a fixed length: the label, the TLS exporter output (label
/// `EXPORTER-ninelives-renew`), the kind byte, the current serial and the
/// new public key's SubjectPublicKeyInfo. The new key's signature proves it
/// is held; the current key's, that the certificate being renewed is.
#[must_use]
pub fn renew_message(
    exporter: &[u8; 32],
    kind: Kind,
    serial: &[u8; 16],
    spki: &[u8; SPKI_LEN],
) -> [u8; RENEW_MESSAGE_LEN] {
    let mut m = [0u8; RENEW_MESSAGE_LEN];
    let parts: [&[u8]; 5] = [RENEW_LABEL, exporter, &[kind.wire()], serial, spki];
    let mut at = 0usize;
    for part in parts {
        let end = at.saturating_add(part.len());
        if let Some(slot) = m.get_mut(at..end) {
            slot.copy_from_slice(part);
        }
        at = end;
    }
    m
}

/// The fingerprint as the console shows it: its first 16 bytes as eight
/// groups of four hex digits.
#[must_use]
pub fn show_fingerprint(fingerprint: &[u8; 32]) -> String {
    let mut out = String::with_capacity(39);
    for (i, [a, b]) in fingerprint.as_chunks::<2>().0.iter().take(8).enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&format!("{a:02x}{b:02x}"));
    }
    out
}

/// Step 7: the keys for the kinds the Challenge asked for. Saved keys are
/// used only if they cover exactly those kinds; otherwise new keys are made
/// and saved, mode 0600, before the caller sends the Proof.
///
/// # Errors
///
/// - [`Stop::Permanent`] with [`Reason::SavedKeys`]: saved keys that are not
///   a keys file, or cover other kinds. A retry would prove other keys under
///   the same token, which the issuer refuses.
/// - [`Stop::Retry`]: the random source failed.
/// - A filesystem error, sorted by [`state::classify`].
pub fn prepare(data: &impl Data, kinds: &[Kind]) -> Result<KeySet, Stop> {
    if !ordered(kinds) {
        return Err(Stop::Permanent(Reason::Protocol));
    }
    if data.exists(KEYS).map_err(|e| state::classify(&e))? {
        let bytes = data
            .read(KEYS, KEYS_FILE_MAX)
            .map_err(|e| state::classify(&e))?;
        let set = KeySet::decode(&bytes).map_err(|_| Stop::Permanent(Reason::SavedKeys))?;
        if set.kinds() != kinds {
            return Err(Stop::Permanent(Reason::SavedKeys));
        }
        return Ok(set);
    }
    let set = KeySet::generate(kinds).map_err(|_| Stop::Retry)?;
    let bytes = set.encode().map_err(|_| Stop::Retry)?;
    data.make_dir(PENDING, MODE_PENDING_DIR)
        .map_err(|e| state::classify(&e))?;
    data.write(KEYS, &bytes, MODE_PENDING)
        .map_err(|e| state::classify(&e))?;
    Ok(set)
}

#[cfg(test)]
mod tests;
