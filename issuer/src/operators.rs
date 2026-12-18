//! The operator list (issuer.md, "Operators"): who may send Admin, signed
//! by the offline issuer root at the ceremony.
//!
//! A list is records in the join's encoding:
//!
//! | Tag | Field |
//! |---|---|
//! | 1 | The format's version, 2 bytes: `1` |
//! | 2 | The issuer root's P-256 SubjectPublicKeyInfo, 91 bytes |
//! | 3 | The cluster's issuer name, as in Start |
//! | 4 | The sequence number, 8 bytes |
//! | 5 | The expiry, milliseconds since the epoch, 8 bytes |
//! | 6 | One operator, repeated: the SHA-256 of its key's SubjectPublicKeyInfo, 32 bytes, then its name |
//! | 7 | The root's signature `r ‖ s`, 64 bytes |
//!
//! The signature covers [`DOMAIN`] and then every byte before tag 7's
//! record. Names are strictly increasing and each key appears once, so a
//! list has exactly one encoding.
//!
//! This module reads, checks and writes a list. Whether a list may replace
//! the current one is the registry's ([`crate::state`]).

use std::fmt;

use ninelives_join::keys::{SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records::{self, RecordError};
use ninelives_join::wire::admin::MAX_OPERATOR_LIST;
use ring::rand::SecureRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};

use crate::entry::{Hash, Start, valid_dns_name, valid_operator};
use crate::state::key_hash;

/// The one version this issuer reads.
pub const VERSION: u16 = 1;
/// The most operators one list names.
pub const MAX_OPERATORS: usize = 64;
/// What the root's signature covers first, so it can sign nothing else
/// that reads as a list.
pub const DOMAIN: &[u8] = b"ninelives operator list v1\0";
/// The longest a list may run from when it is accepted, in milliseconds:
/// 13 months of 31 days.
pub const MAX_LIFETIME: u64 = 13 * 31 * 24 * 3600 * 1000;

const TAG_VERSION: u16 = 1;
const TAG_ROOT: u16 = 2;
const TAG_ISSUER: u16 = 3;
const TAG_SEQUENCE: u16 = 4;
const TAG_EXPIRY: u16 = 5;
const TAG_OPERATOR: u16 = 6;
const TAG_SIGNATURE: u16 = 7;

/// One listed operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operator {
    /// Its name, as [`valid_operator`] allows.
    pub name: String,
    /// SHA-256 of its key's SubjectPublicKeyInfo.
    pub key: Hash,
}

/// A list's contents, before or without its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsigned {
    /// The cluster's issuer name.
    pub issuer: String,
    /// Higher than every list before it.
    pub sequence: u64,
    /// When it stops letting its operators in, in milliseconds.
    pub expiry: u64,
    /// The operators, names strictly increasing, no key twice.
    pub operators: Vec<Operator>,
}

/// A list that reads and whose signature verifies against the root it
/// names. Whether that root is this cluster's is [`List::check`]'s.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    /// The contents.
    pub contents: Unsigned,
    /// The root that signed it.
    pub root: [u8; SPKI_LEN],
}

/// Why a list was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListError {
    /// Empty, or longer than an Admin message carries.
    Size,
    /// The records do not read.
    Record(RecordError),
    /// A field is missing, repeated or the wrong length (its tag).
    Field(u16),
    /// A version this issuer does not read.
    Version(u16),
    /// The root is not a P-256 key.
    Root,
    /// The issuer name is not a DNS name.
    Issuer,
    /// No operators, more than [`MAX_OPERATORS`], a bad name, names out of
    /// order or a key listed twice.
    Operators,
    /// The signature does not verify.
    Signature,
    /// Signed by another root than this cluster's issuer root.
    WrongRoot,
    /// For another cluster's issuer.
    WrongIssuer,
}

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => write!(f, "operator list empty or over {MAX_OPERATOR_LIST} bytes"),
            Self::Record(e) => write!(f, "operator list: {e}"),
            Self::Field(t) => write!(f, "operator list tag {t} missing, repeated or the wrong length"),
            Self::Version(v) => write!(f, "operator list version {v}, this issuer reads {VERSION}"),
            Self::Root => f.write_str("operator list root is not a P-256 key"),
            Self::Issuer => f.write_str("operator list issuer is not a DNS name"),
            Self::Operators => f.write_str(
                "operator list has no operators, too many, a bad name, names out of order or a key twice",
            ),
            Self::Signature => f.write_str("operator list signature does not verify"),
            Self::WrongRoot => f.write_str("operator list is not signed by this cluster's issuer root"),
            Self::WrongIssuer => f.write_str("operator list is for another issuer"),
        }
    }
}

impl std::error::Error for ListError {}

impl From<RecordError> for ListError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

impl List {
    /// Reads a signed list and verifies its signature against the root it
    /// carries.
    ///
    /// # Errors
    ///
    /// See [`ListError`]; never [`ListError::WrongRoot`] or
    /// [`ListError::WrongIssuer`].
    pub fn read(bytes: &[u8]) -> Result<List, ListError> {
        if !(1..=MAX_OPERATOR_LIST).contains(&bytes.len()) {
            return Err(ListError::Size);
        }
        let recs = records::split(bytes, TAG_SIGNATURE, &[TAG_OPERATOR])?;
        let one = |tag: u16| -> Result<&[u8], ListError> {
            let mut found = recs.iter().filter(|r| r.tag == tag);
            match (found.next(), found.next()) {
                (Some(r), None) => Ok(r.content),
                _ => Err(ListError::Field(tag)),
            }
        };
        let version = u16::from_be_bytes(exact(TAG_VERSION, one(TAG_VERSION)?)?);
        if version != VERSION {
            return Err(ListError::Version(version));
        }
        let root: [u8; SPKI_LEN] = exact(TAG_ROOT, one(TAG_ROOT)?)?;
        if !root.starts_with(&SPKI_PREFIX) {
            return Err(ListError::Root);
        }
        let issuer = std::str::from_utf8(one(TAG_ISSUER)?).map_err(|_| ListError::Issuer)?;
        if issuer.is_empty() || !valid_dns_name(issuer) {
            return Err(ListError::Issuer);
        }
        let sequence = u64::from_be_bytes(exact(TAG_SEQUENCE, one(TAG_SEQUENCE)?)?);
        let expiry = u64::from_be_bytes(exact(TAG_EXPIRY, one(TAG_EXPIRY)?)?);
        let operators = recs
            .iter()
            .filter(|r| r.tag == TAG_OPERATOR)
            .map(|r| {
                let (key, name) = r
                    .content
                    .split_first_chunk::<32>()
                    .ok_or(ListError::Operators)?;
                let name = std::str::from_utf8(name).map_err(|_| ListError::Operators)?;
                Ok(Operator {
                    name: name.to_owned(),
                    key: *key,
                })
            })
            .collect::<Result<Vec<_>, ListError>>()?;
        check_operators(&operators)?;
        let signature: [u8; SIGNATURE_LEN] = exact(TAG_SIGNATURE, one(TAG_SIGNATURE)?)?;
        // The signature's record is the last: split refuses any tag past it.
        let signed_len = bytes
            .len()
            .checked_sub(SIGNATURE_LEN.saturating_add(4))
            .ok_or(ListError::Field(TAG_SIGNATURE))?;
        let signed = bytes
            .get(..signed_len)
            .ok_or(ListError::Field(TAG_SIGNATURE))?;
        let point = root.get(SPKI_PREFIX.len()..).ok_or(ListError::Root)?;
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
            .verify(&[DOMAIN, signed].concat(), &signature)
            .map_err(|_| ListError::Signature)?;
        Ok(List {
            contents: Unsigned {
                issuer: issuer.to_owned(),
                sequence,
                expiry,
                operators,
            },
            root,
        })
    }

    /// Checks the list is this cluster's: signed by the issuer root Start
    /// names, for Start's issuer.
    ///
    /// # Errors
    ///
    /// [`ListError::WrongRoot`] or [`ListError::WrongIssuer`].
    pub fn check(&self, start: &Start) -> Result<(), ListError> {
        if key_hash(&self.root) != start.roots.issuer {
            return Err(ListError::WrongRoot);
        }
        if self.contents.issuer != start.issuer {
            return Err(ListError::WrongIssuer);
        }
        Ok(())
    }

    /// The operator whose key hashes to `key`, if listed.
    #[must_use]
    pub fn by_key(&self, key: &Hash) -> Option<&Operator> {
        self.contents.operators.iter().find(|o| o.key == *key)
    }

    /// The operator named `name`, if listed.
    #[must_use]
    pub fn by_name(&self, name: &str) -> Option<&Operator> {
        self.contents.operators.iter().find(|o| o.name == name)
    }
}

/// Signs `contents` with the issuer root: what the ceremony tool does.
///
/// # Errors
///
/// The contents break a rule [`List::read`] holds a list to, or signing
/// failed.
pub fn sign(
    contents: &Unsigned,
    root: &EcdsaKeyPair,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, ListError> {
    if contents.issuer.is_empty() || !valid_dns_name(&contents.issuer) {
        return Err(ListError::Issuer);
    }
    check_operators(&contents.operators)?;
    let spki = [SPKI_PREFIX.as_slice(), root.public_key().as_ref()].concat();
    if spki.len() != SPKI_LEN {
        return Err(ListError::Root);
    }
    let mut out = Vec::with_capacity(1024);
    records::push(&mut out, TAG_VERSION, &VERSION.to_be_bytes())?;
    records::push(&mut out, TAG_ROOT, &spki)?;
    records::push(&mut out, TAG_ISSUER, contents.issuer.as_bytes())?;
    records::push(&mut out, TAG_SEQUENCE, &contents.sequence.to_be_bytes())?;
    records::push(&mut out, TAG_EXPIRY, &contents.expiry.to_be_bytes())?;
    for o in &contents.operators {
        records::push(
            &mut out,
            TAG_OPERATOR,
            &[o.key.as_slice(), o.name.as_bytes()].concat(),
        )?;
    }
    let signature = root
        .sign(rng, &[DOMAIN, out.as_slice()].concat())
        .map_err(|_| ListError::Signature)?;
    records::push(&mut out, TAG_SIGNATURE, signature.as_ref())?;
    if out.len() > MAX_OPERATOR_LIST {
        return Err(ListError::Size);
    }
    Ok(out)
}

fn check_operators(operators: &[Operator]) -> Result<(), ListError> {
    if !(1..=MAX_OPERATORS).contains(&operators.len())
        || !operators.iter().all(|o| valid_operator(&o.name))
        || operators
            .windows(2)
            .any(|w| matches!(w, [a, b] if a.name >= b.name))
    {
        return Err(ListError::Operators);
    }
    let mut keys: Vec<&Hash> = operators.iter().map(|o| &o.key).collect();
    keys.sort_unstable();
    if keys.windows(2).any(|w| matches!(w, [a, b] if a == b)) {
        return Err(ListError::Operators);
    }
    Ok(())
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], ListError> {
    content.try_into().map_err(|_| ListError::Field(tag))
}

#[cfg(test)]
pub(crate) mod tests;
