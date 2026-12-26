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
/// The record tags that hold a secret, for each entry type, or `None` for
/// a type this build does not know: TokenMade's secret hash and RaftToken's
/// ciphertext (security-log.md, L2). A reader refuses a type it does not
/// know, and the issuer refuses to mirror one, so a new type is never
/// published until it is listed here.
#[must_use]
pub const fn secret_tags(entry_type: u8) -> Option<&'static [u16]> {
    match entry_type {
        2 => Some(&[3]),
        11 => Some(&[4]),
        1 | 3..=10 | 12..=20 => Some(&[]),
        _ => None,
    }
}

/// The same list from the entry itself, matched on every variant, so a new
/// entry type does not compile until it says which of its fields are
/// secret. [`redacted`] refuses an entry whose two lists differ.
#[must_use]
pub fn secret_tags_of(entry: &Entry) -> &'static [u16] {
    match entry {
        Entry::TokenMade(_) => &[3],
        Entry::RaftToken { .. } => &[4],
        Entry::Start(_)
        | Entry::TokenRevoked { .. }
        | Entry::Held { .. }
        | Entry::Blocked { .. }
        | Entry::Approved { .. }
        | Entry::Joined(_)
        | Entry::Renewed(_)
        | Entry::NodeRevoked { .. }
        | Entry::SerialRefused { .. }
        | Entry::Operators { .. }
        | Entry::KeyActive { .. }
        | Entry::Intermediate { .. }
        | Entry::BreakGlass { .. }
        | Entry::Alert { .. }
        | Entry::ImageAllowed { .. }
        | Entry::ImageRemoved { .. }
        | Entry::AttestationFailed { .. }
        | Entry::Formed { .. } => &[],
    }
}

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
    /// No redaction rule for the entry's type, or the entry's encoding did
    /// not walk as records: nothing is signed.
    Redaction,
}

impl fmt::Display for Unmirrorable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entry(e) => write!(f, "{e}"),
            Self::Record(e) => write!(f, "{e}"),
            Self::Sign => f.write_str("the log key did not sign"),
            Self::Redaction => f.write_str("the entry has no redaction rule or does not walk"),
        }
    }
}

impl std::error::Error for Unmirrorable {}

/// The entry's body with its secret fields left out, and the tags it left
/// out.
///
/// # Errors
///
/// The entry does not encode, its type has no redaction rule, or its
/// encoding does not walk as records. Nothing partial is returned.
pub fn redacted(entry: &Entry) -> Result<(Vec<u8>, Vec<u16>), Unmirrorable> {
    let body = entry.encode().map_err(Unmirrorable::Entry)?;
    let secrets = secret_tags(entry.type_code()).ok_or(Unmirrorable::Redaction)?;
    if secrets != secret_tags_of(entry) {
        return Err(Unmirrorable::Redaction);
    }
    let mut out = Vec::with_capacity(body.len());
    let mut removed = Vec::new();
    for (tag, whole, _) in walk(&body).ok_or(Unmirrorable::Redaction)? {
        if secrets.contains(&tag) {
            if !removed.contains(&tag) {
                removed.push(tag);
            }
        } else {
            out.extend_from_slice(whole);
        }
    }
    Ok((out, removed))
}

/// One record of a body: its tag, the whole record and its content.
type Walked<'a> = (u16, &'a [u8], &'a [u8]);

/// A body's records as (tag, the whole record, its content), or `None` if
/// it does not walk to its end exactly. Tags may repeat, as some entry
/// fields do.
fn walk(body: &[u8]) -> Option<Vec<Walked<'_>>> {
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (head, after) = rest.split_first_chunk::<4>()?;
        let [t0, t1, l0, l1] = *head;
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let (content, next) = after.split_at_checked(len)?;
        let whole = rest.get(..len.checked_add(4)?)?;
        out.push((u16::from_be_bytes([t0, t1]), whole, content));
        rest = next;
    }
    Some(out)
}

/// The id a reader knows a log key by: SHA-256 of its SubjectPublicKeyInfo.
#[must_use]
pub fn key_id(spki: &[u8; SPKI_LEN]) -> Hash {
    Sha256::digest(spki).into()
}

/// The mirror record for the entry at `index`, chained after `previous`,
/// signed by `key`, and the entry's chain hash. The hash is computed here,
/// as the registry's log computes it, so the record cannot carry one that
/// disagrees with its entry.
///
/// # Errors
///
/// The entry does not encode or redact, or the key does not sign.
pub fn record(
    index: u64,
    entry: &Entry,
    previous: &Hash,
    key: &EcdsaKeyPair,
    rng: &dyn SecureRandom,
) -> Result<(Vec<u8>, Hash), Unmirrorable> {
    let (_, chain) = crate::log::bytes(previous, entry).map_err(|e| match e {
        crate::log::Unwritable::Entry(e) => Unmirrorable::Entry(e),
        crate::log::Unwritable::TooLong => Unmirrorable::Redaction,
    })?;
    let chain = &chain;
    let (body, removed) = redacted(entry)?;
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
    Ok((out, *chain))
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
    /// A removed tag is not one of [`secret_tags`] for its entry, or a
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
    // The issuer signed it, but a reader still holds it to L2: the entry
    // walks as records, its first record is its type, the type is one this
    // build knows, no secret tag of that type is still in it, and the
    // removed tags are exactly those secret tags.
    let records = walk(&entry).ok_or(Invalid::Redaction)?;
    let kind = match records.first() {
        Some((1, _, [kind])) => *kind,
        _ => return Err(Invalid::Redaction),
    };
    let secrets = secret_tags(kind).ok_or(Invalid::Redaction)?;
    if records.iter().any(|(tag, _, _)| secrets.contains(tag)) || removed != secrets {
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
    /// mirror and the issuer disagree. Reported before staleness, since it
    /// is the worse finding.
    Forked,
    /// The head is dated more than [`HEAD_MAX_AHEAD_MS`] after the reader's
    /// clock: a head signed while the issuer's clock was ahead would
    /// otherwise never go stale.
    FutureHead,
}

/// How far ahead of the reader's clock a head may be dated.
pub const HEAD_MAX_AHEAD_MS: u64 = 60_000;

impl Chain {
    /// The last chain hash taken.
    #[must_use]
    pub fn last(&self) -> Hash {
        self.last
    }

    /// Compares this reader's history with a verified head at `now`.
    #[must_use]
    pub fn against(&self, head: &Head, now: u64) -> Behind {
        let have = self.next;
        let want = head.index.saturating_add(1);
        if want == have && head.chain != self.last {
            return Behind::Forked;
        }
        if head.time.saturating_sub(now) > HEAD_MAX_AHEAD_MS {
            return Behind::FutureHead;
        }
        if now.saturating_sub(head.time) > HEAD_MAX_AGE_MS {
            return Behind::StaleHead;
        }
        if want > have {
            return Behind::Missing(want.saturating_sub(have));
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
            let (r, chain) = record(i as u64, e, &previous, pair, &rng).unwrap();
            assert_eq!(chain, log::bytes(&previous, e).unwrap().1);
            out.push(r);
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

    /// A record over any entry body and removed list, signed properly, as
    /// a faulty issuer would make it.
    fn signed_by_hand(
        pair: &EcdsaKeyPair,
        spki: &[u8; SPKI_LEN],
        body: &[u8],
        removed: &[u16],
    ) -> Vec<u8> {
        let rng = SystemRandom::new();
        let removed: Vec<u8> = removed.iter().flat_map(|t| t.to_be_bytes()).collect();
        let mut out = Vec::new();
        records::push(&mut out, TAG_FORMAT, &[FORMAT]).unwrap();
        records::push(&mut out, TAG_INDEX, &0u64.to_be_bytes()).unwrap();
        records::push(&mut out, TAG_ENTRY, body).unwrap();
        records::push(&mut out, TAG_REMOVED, &removed).unwrap();
        records::push(&mut out, TAG_CHAIN, &[1; 32]).unwrap();
        records::push(&mut out, TAG_PREVIOUS, &GENESIS).unwrap();
        records::push(&mut out, TAG_KEY, &key_id(spki)).unwrap();
        let mut message = DOMAIN.to_vec();
        message.extend_from_slice(&out);
        let sig = pair.sign(&rng, &message).unwrap();
        records::push(&mut out, TAG_SIGNATURE, sig.as_ref()).unwrap();
        out
    }

    #[test]
    fn a_record_with_its_secret_still_in_is_refused() {
        let (pair, spki) = key();
        let made = token_made(1, Role::Worker, "worker-9");
        let whole = made.encode().unwrap();
        // The whole body, nothing removed.
        let r = signed_by_hand(&pair, &spki, &whole, &[]);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
        // The whole body, secret hash still in, but tag 3 listed as removed:
        // the list alone passed before.
        let r = signed_by_hand(&pair, &spki, &whole, &[3]);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
        // A RaftToken with its ciphertext still in.
        let r = signed_by_hand(&pair, &spki, &raft_token().encode().unwrap(), &[4]);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
        // The properly redacted body passes.
        let (body, removed) = redacted(&made).unwrap();
        let r = signed_by_hand(&pair, &spki, &body, &removed);
        assert_eq!(verify(&r, &spki).map(|m| m.removed), Ok(vec![3]));
    }

    #[test]
    fn a_reader_refuses_a_body_it_cannot_read_or_type() {
        let (pair, spki) = key();
        let (body, removed) = redacted(&start()).unwrap();
        // A body that does not walk to its end.
        let mut short = body.clone();
        short.pop();
        let r = signed_by_hand(&pair, &spki, &short, &removed);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
        // A first record that is not the type.
        let mut no_type = Vec::new();
        records::push(&mut no_type, 2, &[1]).unwrap();
        let r = signed_by_hand(&pair, &spki, &no_type, &[]);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
        // A type this build does not know, with nothing removed.
        let mut unknown = Vec::new();
        records::push(&mut unknown, 1, &[21]).unwrap();
        let r = signed_by_hand(&pair, &spki, &unknown, &[]);
        assert_eq!(verify(&r, &spki), Err(Invalid::Redaction));
    }

    #[test]
    fn every_known_type_has_a_redaction_rule_and_none_else() {
        for code in 1..=20u8 {
            assert!(secret_tags(code).is_some(), "{code}");
        }
        assert_eq!(secret_tags(0), None);
        assert_eq!(secret_tags(21), None);
        for e in [start(), token_made(1, Role::Worker, "w"), raft_token()] {
            assert_eq!(secret_tags(e.type_code()), Some(secret_tags_of(&e)));
        }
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
        // Also when it is old: the fork is the worse finding.
        assert_eq!(c.against(&other, now + HEAD_MAX_AGE_MS + 1), Behind::Forked);
        // A head dated ahead of the reader's clock.
        let ahead = Head {
            time: now + HEAD_MAX_AHEAD_MS + 1,
            ..head.clone()
        };
        assert_eq!(c.against(&ahead, now), Behind::FutureHead);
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
