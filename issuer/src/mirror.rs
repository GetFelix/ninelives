//! The registry mirrored to the log as the cluster's security history
//! (docs/components/security-log.md, "Records"): one record per registry
//! entry, with the fields that hold a secret removed, the registry's own
//! chain hash, and the issuer's log-key signature.
//!
//! [`record`] makes one on the issuer, where the log key is. A reader runs
//! [`verify`] on each record and [`Chain`] over all of them from index 0,
//! so a record that was forged, removed, reordered or changed shows.

use std::fmt;

use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, EcdsaKeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records::{self, RecordError};

use crate::entry::{Entry, EntryError, Hash};
use crate::log::GENESIS;

/// What a signature covers before the record's bytes, so a mirror record
/// never reads as another signed document.
pub const DOMAIN: &[u8] = b"ninelives security-log v1\0";
/// The only format this writes and reads.
pub const FORMAT: u8 = 1;
/// The fields that hold a secret, as (entry type, record tag): TokenMade's
/// secret hash and RaftToken's ciphertext (security-log.md, L2).
pub const SECRET_FIELDS: [(u8, u16); 2] = [(2, 3), (11, 4)];

const SIGNATURE_LEN: usize = 64;
const TAG_FORMAT: u16 = 1;
const TAG_INDEX: u16 = 2;
const TAG_ENTRY: u16 = 3;
const TAG_REMOVED: u16 = 4;
const TAG_CHAIN: u16 = 5;
const TAG_PREVIOUS: u16 = 6;
const TAG_KEY: u16 = 7;
const TAG_SIGNATURE: u16 = 8;

/// Why a record cannot be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unmirrorable {
    /// The entry does not encode.
    Entry(EntryError),
    /// A field is too long for a record.
    Record(RecordError),
    /// Signing failed.
    Sign,
}

impl fmt::Display for Unmirrorable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(e) => write!(f, "{e}"),
            Self::Record(e) => write!(f, "{e}"),
            Self::Sign => f.write_str("the log key did not sign"),
        }
    }
}

impl std::error::Error for Unmirrorable {}

/// The entry's body with its secret fields left out, and the tags it left
/// out.
///
/// # Errors
///
/// The entry does not encode.
pub fn redacted(entry: &Entry) -> Result<(Vec<u8>, Vec<u16>), EntryError> {
    let body = entry.encode()?;
    let kind = entry.type_code();
    let mut out = Vec::with_capacity(body.len());
    let mut removed = Vec::new();
    let mut rest = body.as_slice();
    // The body is the issuer's own encoding, so every record reads; a
    // short one ends the loop rather than panicking.
    while let Some((head, after)) = rest.split_first_chunk::<4>() {
        let [t0, t1, l0, l1] = *head;
        let tag = u16::from_be_bytes([t0, t1]);
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let Some((content, next)) = after.split_at_checked(len) else {
            break;
        };
        if SECRET_FIELDS.contains(&(kind, tag)) {
            if !removed.contains(&tag) {
                removed.push(tag);
            }
        } else {
            out.extend_from_slice(head);
            out.extend_from_slice(content);
        }
        rest = next;
    }
    Ok((out, removed))
}

/// The id a reader knows a log key by: SHA-256 of its SubjectPublicKeyInfo.
#[must_use]
pub fn key_id(spki: &[u8; SPKI_LEN]) -> Hash {
    Sha256::digest(spki).into()
}

/// The mirror record for the entry at `index`, sealed with `chain` after
/// `previous`, signed by `key`.
///
/// # Errors
///
/// The entry does not encode, or the key does not sign.
pub fn record(
    index: u64,
    entry: &Entry,
    previous: &Hash,
    chain: &Hash,
    key: &EcdsaKeyPair,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, Unmirrorable> {
    let (body, removed) = redacted(entry).map_err(Unmirrorable::Entry)?;
    let removed: Vec<u8> = removed.iter().flat_map(|t| t.to_be_bytes()).collect();
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(ring::signature::KeyPair::public_key(key).as_ref());
    let spki: [u8; SPKI_LEN] = spki.try_into().map_err(|_| Unmirrorable::Sign)?;

    let mut out = Vec::new();
    let push = |out: &mut Vec<u8>, tag, content: &[u8]| {
        records::push(out, tag, content).map_err(Unmirrorable::Record)
    };
    push(&mut out, TAG_FORMAT, &[FORMAT])?;
    push(&mut out, TAG_INDEX, &index.to_be_bytes())?;
    push(&mut out, TAG_ENTRY, &body)?;
    push(&mut out, TAG_REMOVED, &removed)?;
    push(&mut out, TAG_CHAIN, chain)?;
    push(&mut out, TAG_PREVIOUS, previous)?;
    push(&mut out, TAG_KEY, &key_id(&spki))?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(&out);
    let sig = key.sign(rng, &message).map_err(|_| Unmirrorable::Sign)?;
    push(&mut out, TAG_SIGNATURE, sig.as_ref())?;
    Ok(out)
}

/// One record, verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mirrored {
    /// The entry's index in the registry.
    pub index: u64,
    /// The entry's body, secret fields removed.
    pub entry: Vec<u8>,
    /// The tags removed.
    pub removed: Vec<u16>,
    /// The registry's chain hash for this entry.
    pub chain: Hash,
    /// The previous entry's chain hash.
    pub previous: Hash,
}

/// Why a record is not one the issuer's log key signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// Not records in order, or a field of the wrong size.
    Shape,
    /// Not format 1.
    Format,
    /// Signed by another key.
    Key,
    /// The signature does not verify.
    Signature,
    /// A removed tag is not one of [`SECRET_FIELDS`] for its entry, or a
    /// secret field is still there.
    Redaction,
}

impl fmt::Display for Invalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "the record is malformed",
            Self::Format => "the record is not format 1",
            Self::Key => "the record names another log key",
            Self::Signature => "the record's signature does not verify",
            Self::Redaction => "the record's removed fields are not the secret ones",
        })
    }
}

impl std::error::Error for Invalid {}

/// Checks one record against the issuer's log key.
///
/// # Errors
///
/// The first check that fails, signature before anything is trusted.
pub fn verify(bytes: &[u8], log_key: &[u8; SPKI_LEN]) -> Result<Mirrored, Invalid> {
    let list = records::split(bytes, TAG_SIGNATURE, &[]).map_err(|_| Invalid::Shape)?;
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(Invalid::Shape)
    };
    if list.len() != usize::from(TAG_SIGNATURE) {
        return Err(Invalid::Shape);
    }
    if field(TAG_FORMAT)? != [FORMAT] {
        return Err(Invalid::Format);
    }
    if field(TAG_KEY)? != key_id(log_key) {
        return Err(Invalid::Key);
    }
    let signature = field(TAG_SIGNATURE)?;
    if signature.len() != SIGNATURE_LEN {
        return Err(Invalid::Shape);
    }
    let covered_len = bytes
        .len()
        .checked_sub(SIGNATURE_LEN)
        .and_then(|n| n.checked_sub(4))
        .ok_or(Invalid::Shape)?;
    let covered = bytes.get(..covered_len).ok_or(Invalid::Shape)?;
    let mut message = DOMAIN.to_vec();
    message.extend_from_slice(covered);
    let point = log_key.get(SPKI_PREFIX.len()..).ok_or(Invalid::Shape)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&message, signature)
        .map_err(|_| Invalid::Signature)?;

    let hash =
        |tag| -> Result<Hash, Invalid> { field(tag)?.try_into().map_err(|_| Invalid::Shape) };
    let index = u64::from_be_bytes(field(TAG_INDEX)?.try_into().map_err(|_| Invalid::Shape)?);
    let entry = field(TAG_ENTRY)?.to_vec();
    let removed_bytes = field(TAG_REMOVED)?;
    let (pairs, odd) = removed_bytes.as_chunks::<2>();
    if !odd.is_empty() {
        return Err(Invalid::Shape);
    }
    let removed: Vec<u16> = pairs.iter().copied().map(u16::from_be_bytes).collect();
    // The issuer signed it, but a reader still holds it to L2: the removed
    // tags are exactly the entry type's secret fields.
    let kind = entry.get(4).copied().ok_or(Invalid::Shape)?;
    let expected: Vec<u16> = SECRET_FIELDS
        .iter()
        .filter(|(k, _)| *k == kind)
        .map(|(_, t)| *t)
        .collect();
    if removed != expected {
        return Err(Invalid::Redaction);
    }
    Ok(Mirrored {
        index,
        entry,
        removed,
        chain: hash(TAG_CHAIN)?,
        previous: hash(TAG_PREVIOUS)?,
    })
}

/// A break in the mirrored history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Break {
    /// The record at this position has another index than the next one
    /// expected: a record was removed, repeated out of place, or reordered.
    Index {
        /// The index expected.
        expected: u64,
        /// The index found.
        found: u64,
    },
    /// The record's previous hash is not the chain hash before it.
    Link(u64),
}

/// Follows verified records from index 0, keeping the last chain hash.
/// Records come at least once, so one seen already is skipped.
#[derive(Clone, Debug)]
pub struct Chain {
    next: u64,
    last: Hash,
}

impl Default for Chain {
    fn default() -> Self {
        Self {
            next: 0,
            last: GENESIS,
        }
    }
}

impl Chain {
    /// The index the next record must have.
    #[must_use]
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Takes the next record.
    ///
    /// # Errors
    ///
    /// The record does not follow the last one.
    pub fn push(&mut self, m: &Mirrored) -> Result<(), Break> {
        if m.index < self.next {
            // A duplicate publish: kept by index, the first one wins.
            return Ok(());
        }
        if m.index != self.next {
            return Err(Break::Index {
                expected: self.next,
                found: m.index,
            });
        }
        if m.previous != self.last {
            return Err(Break::Link(m.index));
        }
        self.last = m.chain;
        self.next = self.next.saturating_add(1);
        Ok(())
    }
}

/// What a head's signature covers before its bytes, so a head never reads
/// as an entry's record.
pub const HEAD_DOMAIN: &[u8] = b"ninelives security-head v1\0";
/// How old a head may be before a reader flags the history as stale: three
/// of the relay's 60-second intervals.
pub const HEAD_MAX_AGE_MS: u64 = 180_000;

const HEAD_TAG_NAME: u16 = 1;
const HEAD_TAG_INDEX: u16 = 2;
const HEAD_TAG_CHAIN: u16 = 3;
const HEAD_TAG_TIME: u16 = 4;
const HEAD_TAG_KEY: u16 = 5;
const HEAD_TAG_SIGNATURE: u16 = 6;

/// The issuer's latest entry, as it signs it in every Log answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// The cluster's issuer name.
    pub issuer: String,
    /// The index of the latest entry.
    pub index: u64,
    /// Its chain hash.
    pub chain: Hash,
    /// When the issuer read them, milliseconds since the Unix epoch.
    pub time: u64,
}

impl Head {
    fn fields(&self, key: &Hash) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        records::push(&mut out, HEAD_TAG_NAME, self.issuer.as_bytes())?;
        records::push(&mut out, HEAD_TAG_INDEX, &self.index.to_be_bytes())?;
        records::push(&mut out, HEAD_TAG_CHAIN, &self.chain)?;
        records::push(&mut out, HEAD_TAG_TIME, &self.time.to_be_bytes())?;
        records::push(&mut out, HEAD_TAG_KEY, key)?;
        Ok(out)
    }

    /// The signed head.
    ///
    /// # Errors
    ///
    /// A field is too long, or the key does not sign.
    pub fn sign(
        &self,
        key: &EcdsaKeyPair,
        rng: &dyn SecureRandom,
    ) -> Result<Vec<u8>, Unmirrorable> {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(ring::signature::KeyPair::public_key(key).as_ref());
        let spki: [u8; SPKI_LEN] = spki.try_into().map_err(|_| Unmirrorable::Sign)?;
        let mut out = self.fields(&key_id(&spki)).map_err(Unmirrorable::Record)?;
        let mut message = HEAD_DOMAIN.to_vec();
        message.extend_from_slice(&out);
        let sig = key.sign(rng, &message).map_err(|_| Unmirrorable::Sign)?;
        records::push(&mut out, HEAD_TAG_SIGNATURE, sig.as_ref()).map_err(Unmirrorable::Record)?;
        Ok(out)
    }

    /// Checks a signed head against the issuer's log key.
    ///
    /// # Errors
    ///
    /// The head is malformed, names another key, or does not verify.
    pub fn verify(bytes: &[u8], log_key: &[u8; SPKI_LEN]) -> Result<Head, Invalid> {
        let list = records::split(bytes, HEAD_TAG_SIGNATURE, &[]).map_err(|_| Invalid::Shape)?;
        if list.len() != usize::from(HEAD_TAG_SIGNATURE) {
            return Err(Invalid::Shape);
        }
        let field = |tag: u16| {
            list.iter()
                .find(|r| r.tag == tag)
                .map(|r| r.content)
                .ok_or(Invalid::Shape)
        };
        if field(HEAD_TAG_KEY)? != key_id(log_key) {
            return Err(Invalid::Key);
        }
        let signature = field(HEAD_TAG_SIGNATURE)?;
        let covered_len = bytes
            .len()
            .checked_sub(signature.len())
            .and_then(|n| n.checked_sub(4))
            .ok_or(Invalid::Shape)?;
        let mut message = HEAD_DOMAIN.to_vec();
        message.extend_from_slice(bytes.get(..covered_len).ok_or(Invalid::Shape)?);
        let point = log_key.get(SPKI_PREFIX.len()..).ok_or(Invalid::Shape)?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&message, signature)
            .map_err(|_| Invalid::Signature)?;
        let u64_of = |tag| -> Result<u64, Invalid> {
            Ok(u64::from_be_bytes(
                field(tag)?.try_into().map_err(|_| Invalid::Shape)?,
            ))
        };
        Ok(Head {
            issuer: String::from_utf8(field(HEAD_TAG_NAME)?.to_vec())
                .map_err(|_| Invalid::Shape)?,
            index: u64_of(HEAD_TAG_INDEX)?,
            chain: field(HEAD_TAG_CHAIN)?
                .try_into()
                .map_err(|_| Invalid::Shape)?,
            time: u64_of(HEAD_TAG_TIME)?,
        })
    }
}

/// How a reader's view compares with the issuer's signed head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behind {
    /// The reader has every entry the head names, and the head is fresh.
    Current,
    /// The head is older than [`HEAD_MAX_AGE_MS`]: the relay has stopped.
    StaleHead,
    /// The head names entries the reader has not seen: they are being
    /// withheld or have not arrived.
    Missing(u64),
    /// The reader holds the head's index with another chain hash: the
    /// mirror and the issuer disagree.
    Forked,
}

impl Chain {
    /// The last chain hash taken.
    #[must_use]
    pub fn last(&self) -> Hash {
        self.last
    }

    /// Compares this reader's history with a verified head at `now`.
    #[must_use]
    pub fn against(&self, head: &Head, now: u64) -> Behind {
        if now.saturating_sub(head.time) > HEAD_MAX_AGE_MS {
            return Behind::StaleHead;
        }
        let have = self.next;
        let want = head.index.saturating_add(1);
        if want > have {
            return Behind::Missing(want.saturating_sub(have));
        }
        if want == have && head.chain != self.last {
            return Behind::Forked;
        }
        Behind::Current
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log;
    use crate::testutil::{start, token_made};
    use ninelives_join::state::Role;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, KeyPair};

    fn key() -> (EcdsaKeyPair, [u8; SPKI_LEN]) {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        (pair, spki.try_into().unwrap())
    }

    fn raft_token() -> Entry {
        Entry::RaftToken {
            node: "core-1".into(),
            incarnation: [7; 16],
            ciphertext: vec![0xAB; 40],
            operator: "gabriel".into(),
            time: crate::testutil::NOW,
        }
    }

    /// The entries mirrored, as a reader would get them.
    fn mirror(entries: &[Entry], pair: &EcdsaKeyPair) -> Vec<Vec<u8>> {
        let rng = SystemRandom::new();
        let mut previous = GENESIS;
        let mut out = Vec::new();
        for (i, e) in entries.iter().enumerate() {
            let (_, chain) = log::bytes(&previous, e).unwrap();
            out.push(record(i as u64, e, &previous, &chain, pair, &rng).unwrap());
            previous = chain;
        }
        out
    }

    #[test]
    fn secrets_are_left_out_and_named() {
        let made = token_made(1, Role::Worker, "worker-9");
        let Entry::TokenMade(t) = &made else { panic!() };
        let (body, removed) = redacted(&made).unwrap();
        assert_eq!(removed, vec![3]);
        assert!(!body.windows(32).any(|w| w == t.secret_hash));
        let (body, removed) = redacted(&raft_token()).unwrap();
        assert_eq!(removed, vec![4]);
        assert!(!body.windows(40).any(|w| w == [0xAB; 40]));
        let (body, removed) = redacted(&start()).unwrap();
        assert!(removed.is_empty());
        assert_eq!(body, start().encode().unwrap());
    }

    #[test]
    fn a_reader_follows_the_whole_history() {
        let (pair, spki) = key();
        let entries = [
            start(),
            token_made(1, Role::Worker, "worker-9"),
            raft_token(),
        ];
        let mut chain = Chain::default();
        for r in mirror(&entries, &pair) {
            chain.push(&verify(&r, &spki).unwrap()).unwrap();
        }
        assert_eq!(chain.next(), 3);
    }

    #[test]
    fn a_removed_reordered_or_changed_record_shows() {
        let (pair, spki) = key();
        let entries = [
            start(),
            token_made(1, Role::Worker, "w"),
            token_made(2, Role::Worker, "v"),
        ];
        let records = mirror(&entries, &pair);
        let read = |i: usize| verify(&records[i], &spki).unwrap();

        // Removed: 0 then 2.
        let mut c = Chain::default();
        c.push(&read(0)).unwrap();
        assert_eq!(
            c.push(&read(2)),
            Err(Break::Index {
                expected: 1,
                found: 2
            })
        );
        // A duplicate is skipped, then the history goes on.
        let mut c = Chain::default();
        c.push(&read(0)).unwrap();
        c.push(&read(0)).unwrap();
        c.push(&read(1)).unwrap();
        assert_eq!(c.next(), 2);
        // Changed after signing.
        let mut changed = records[1].clone();
        let mid = changed.len() / 2;
        changed[mid] ^= 1;
        assert!(verify(&changed, &spki).is_err());
        // Signed by another key.
        let (other, other_spki) = key();
        let forged = mirror(&entries, &other);
        assert_eq!(verify(&forged[0], &spki), Err(Invalid::Key));
        assert_eq!(verify(&forged[0], &other_spki).map(|m| m.index), Ok(0));
        // A record whose previous hash is not the one before it: the forger
        // has the key but rewrote entry 1, so entry 2's link breaks.
        let rewritten = [
            start(),
            token_made(9, Role::Worker, "x"),
            entries[2].clone(),
        ];
        let mut mixed = mirror(&rewritten, &pair);
        mixed[2] = records[2].clone();
        let mut c = Chain::default();
        c.push(&verify(&mixed[0], &spki).unwrap()).unwrap();
        c.push(&verify(&mixed[1], &spki).unwrap()).unwrap();
        assert_eq!(
            c.push(&verify(&mixed[2], &spki).unwrap()),
            Err(Break::Link(2))
        );
    }

    #[test]
    fn a_record_with_its_secret_still_in_is_refused() {
        let (pair, spki) = key();
        let made = token_made(1, Role::Worker, "worker-9");
        // Built by hand with the whole body and nothing removed, then signed
        // properly: a reader still refuses it.
        let rng = SystemRandom::new();
        let mut out = Vec::new();
        records::push(&mut out, TAG_FORMAT, &[FORMAT]).unwrap();
        records::push(&mut out, TAG_INDEX, &0u64.to_be_bytes()).unwrap();
        records::push(&mut out, TAG_ENTRY, &made.encode().unwrap()).unwrap();
        records::push(&mut out, TAG_REMOVED, &[]).unwrap();
        records::push(&mut out, TAG_CHAIN, &[1; 32]).unwrap();
        records::push(&mut out, TAG_PREVIOUS, &GENESIS).unwrap();
        records::push(&mut out, TAG_KEY, &key_id(&spki)).unwrap();
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(&out);
        let sig = pair.sign(&rng, &message).unwrap();
        records::push(&mut out, TAG_SIGNATURE, sig.as_ref()).unwrap();
        assert_eq!(verify(&out, &spki), Err(Invalid::Redaction));
    }

    #[test]
    fn the_signed_head_shows_a_stopped_or_withholding_relay() {
        let (pair, spki) = key();
        let entries = [start(), token_made(1, Role::Worker, "w"), raft_token()];
        let records = mirror(&entries, &pair);
        let mut previous = GENESIS;
        let mut chains = Vec::new();
        for e in &entries {
            let (_, chain) = log::bytes(&previous, e).unwrap();
            chains.push(chain);
            previous = chain;
        }
        let rng = SystemRandom::new();
        let now = 1_800_000_000_000u64;
        let head = Head {
            issuer: "issuer.lab.example".into(),
            index: 2,
            chain: chains[2],
            time: now,
        };
        let signed = head.sign(&pair, &rng).unwrap();
        let head = Head::verify(&signed, &spki).unwrap();

        // A reader that has the first two records only: one is withheld.
        let mut c = Chain::default();
        c.push(&verify(&records[0], &spki).unwrap()).unwrap();
        c.push(&verify(&records[1], &spki).unwrap()).unwrap();
        assert_eq!(c.against(&head, now), Behind::Missing(1));
        c.push(&verify(&records[2], &spki).unwrap()).unwrap();
        assert_eq!(c.against(&head, now), Behind::Current);
        // A head that stopped coming.
        assert_eq!(
            c.against(&head, now + HEAD_MAX_AGE_MS + 1),
            Behind::StaleHead
        );
        // A head whose hash is not the one the reader followed.
        let other = Head {
            chain: [9; 32],
            ..head.clone()
        };
        assert_eq!(c.against(&other, now), Behind::Forked);
        // A head signed by another key, or changed, is refused.
        let (stranger, _) = key();
        let forged = head.sign(&stranger, &rng).unwrap();
        assert_eq!(Head::verify(&forged, &spki), Err(Invalid::Key));
        let mut changed = signed.clone();
        let mid = changed.len() / 2;
        changed[mid] ^= 1;
        assert!(Head::verify(&changed, &spki).is_err());
        // An entry's record does not read as a head, and a head not as a record.
        assert!(Head::verify(&records[0], &spki).is_err());
        assert!(verify(&signed, &spki).is_err());
    }
}
