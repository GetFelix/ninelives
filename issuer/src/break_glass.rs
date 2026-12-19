//! Break-glass authorizations (issuer.md, "Break-glass"; 0008): the
//! offline issuer root's leave for the issuer to renew certificates that
//! expired, during one window, after every issuer was down too long for
//! machines to renew in time.
//!
//! An authorization is records in the join's encoding:
//!
//! | Tag | Field |
//! |---|---|
//! | 1 | The format's version, 2 bytes: `1` |
//! | 2 | The issuer root's P-256 SubjectPublicKeyInfo, 91 bytes |
//! | 3 | The cluster's issuer name, as in Start |
//! | 4 | When the window opens, milliseconds since the epoch, 8 bytes |
//! | 5 | When it closes, milliseconds since the epoch, 8 bytes |
//! | 6 | The root's signature `r ‖ s`, 64 bytes |
//!
//! The signature covers [`DOMAIN`] and then every byte before tag 6's
//! record, so the root can sign nothing else that reads as one. A window
//! is at most [`MAX_WINDOW`] long. Whether an authorization is this
//! cluster's is [`Authorization::check`]'s; whether it has expired is the
//! Admin command's.

use std::fmt;

use ninelives_join::keys::{SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records::{self, RecordError};
use ninelives_join::wire::admin::MAX_BREAK_GLASS;
use ring::rand::SecureRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair, UnparsedPublicKey};

use crate::entry::{Start, valid_dns_name};
use crate::state::key_hash;

/// The one version this issuer reads.
pub const VERSION: u16 = 1;
/// What the root's signature covers first.
pub const DOMAIN: &[u8] = b"ninelives break-glass v1\0";
/// The longest window one authorization opens, in milliseconds: 72 hours,
/// time to bring an issuer back and let every machine renew once, and
/// short enough that a forgotten window closes by itself.
pub const MAX_WINDOW: u64 = 72 * 3600 * 1000;

const TAG_VERSION: u16 = 1;
const TAG_ROOT: u16 = 2;
const TAG_ISSUER: u16 = 3;
const TAG_OPENS: u16 = 4;
const TAG_CLOSES: u16 = 5;
const TAG_SIGNATURE: u16 = 6;

/// A window, in milliseconds since the epoch: renewals after expiry are
/// allowed from `opens` up to, not including, `closes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// When it opens.
    pub opens: u64,
    /// When it closes, after `opens` and at most [`MAX_WINDOW`] after it.
    pub closes: u64,
}

impl Window {
    /// Whether `now` falls inside it.
    #[must_use]
    pub fn contains(&self, now: u64) -> bool {
        (self.opens..self.closes).contains(&now)
    }
}

/// An authorization's contents, before or without its signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsigned {
    /// The cluster's issuer name.
    pub issuer: String,
    /// The window it opens.
    pub window: Window,
}

/// An authorization that reads and whose signature verifies against the
/// root it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    /// The contents.
    pub contents: Unsigned,
    /// The root that signed it.
    pub root: [u8; SPKI_LEN],
}

/// Why an authorization was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthorizationError {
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
    /// The window closes before it opens, or runs longer than
    /// [`MAX_WINDOW`].
    Window,
    /// The signature does not verify.
    Signature,
    /// Signed by another root than this cluster's issuer root.
    WrongRoot,
    /// For another cluster's issuer.
    WrongIssuer,
}

impl fmt::Display for AuthorizationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Size => write!(
                f,
                "break-glass authorization empty or over {MAX_BREAK_GLASS} bytes"
            ),
            Self::Record(e) => write!(f, "break-glass authorization: {e}"),
            Self::Field(t) => write!(
                f,
                "break-glass authorization tag {t} missing, repeated or the wrong length"
            ),
            Self::Version(v) => write!(
                f,
                "break-glass authorization version {v}, this issuer reads {VERSION}"
            ),
            Self::Root => f.write_str("break-glass authorization root is not a P-256 key"),
            Self::Issuer => f.write_str("break-glass authorization issuer is not a DNS name"),
            Self::Window => {
                f.write_str("break-glass window closes before it opens or is longer than 72 hours")
            }
            Self::Signature => f.write_str("break-glass authorization signature does not verify"),
            Self::WrongRoot => {
                f.write_str("break-glass authorization is not signed by this cluster's issuer root")
            }
            Self::WrongIssuer => f.write_str("break-glass authorization is for another issuer"),
        }
    }
}

impl std::error::Error for AuthorizationError {}

impl From<RecordError> for AuthorizationError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

impl Authorization {
    /// Reads a signed authorization and verifies its signature against the
    /// root it carries.
    ///
    /// # Errors
    ///
    /// See [`AuthorizationError`]; never [`AuthorizationError::WrongRoot`]
    /// or [`AuthorizationError::WrongIssuer`].
    pub fn read(bytes: &[u8]) -> Result<Authorization, AuthorizationError> {
        if !(1..=MAX_BREAK_GLASS).contains(&bytes.len()) {
            return Err(AuthorizationError::Size);
        }
        let recs = records::split(bytes, TAG_SIGNATURE, &[])?;
        let one = |tag: u16| -> Result<&[u8], AuthorizationError> {
            let mut found = recs.iter().filter(|r| r.tag == tag);
            match (found.next(), found.next()) {
                (Some(r), None) => Ok(r.content),
                _ => Err(AuthorizationError::Field(tag)),
            }
        };
        let version = u16::from_be_bytes(exact(TAG_VERSION, one(TAG_VERSION)?)?);
        if version != VERSION {
            return Err(AuthorizationError::Version(version));
        }
        let root: [u8; SPKI_LEN] = exact(TAG_ROOT, one(TAG_ROOT)?)?;
        if !root.starts_with(&SPKI_PREFIX) {
            return Err(AuthorizationError::Root);
        }
        let issuer =
            std::str::from_utf8(one(TAG_ISSUER)?).map_err(|_| AuthorizationError::Issuer)?;
        if issuer.is_empty() || !valid_dns_name(issuer) {
            return Err(AuthorizationError::Issuer);
        }
        let window = Window {
            opens: u64::from_be_bytes(exact(TAG_OPENS, one(TAG_OPENS)?)?),
            closes: u64::from_be_bytes(exact(TAG_CLOSES, one(TAG_CLOSES)?)?),
        };
        check_window(window)?;
        let signature: [u8; SIGNATURE_LEN] = exact(TAG_SIGNATURE, one(TAG_SIGNATURE)?)?;
        // The signature's record is the last: split refuses any tag past it.
        let signed_len = bytes
            .len()
            .checked_sub(SIGNATURE_LEN.saturating_add(4))
            .ok_or(AuthorizationError::Field(TAG_SIGNATURE))?;
        let signed = bytes
            .get(..signed_len)
            .ok_or(AuthorizationError::Field(TAG_SIGNATURE))?;
        let point = root
            .get(SPKI_PREFIX.len()..)
            .ok_or(AuthorizationError::Root)?;
        UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
            .verify(&[DOMAIN, signed].concat(), &signature)
            .map_err(|_| AuthorizationError::Signature)?;
        Ok(Authorization {
            contents: Unsigned {
                issuer: issuer.to_owned(),
                window,
            },
            root,
        })
    }

    /// Checks the authorization is this cluster's: signed by the issuer
    /// root Start names, for Start's issuer.
    ///
    /// # Errors
    ///
    /// [`AuthorizationError::WrongRoot`] or
    /// [`AuthorizationError::WrongIssuer`].
    pub fn check(&self, start: &Start) -> Result<(), AuthorizationError> {
        if key_hash(&self.root) != start.roots.issuer {
            return Err(AuthorizationError::WrongRoot);
        }
        if self.contents.issuer != start.issuer {
            return Err(AuthorizationError::WrongIssuer);
        }
        Ok(())
    }
}

/// Signs `contents` with the issuer root: what the ceremony tool does.
///
/// # Errors
///
/// The contents break a rule [`Authorization::read`] holds one to, or
/// signing failed.
pub fn sign(
    contents: &Unsigned,
    root: &EcdsaKeyPair,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, AuthorizationError> {
    if contents.issuer.is_empty() || !valid_dns_name(&contents.issuer) {
        return Err(AuthorizationError::Issuer);
    }
    check_window(contents.window)?;
    let spki = [SPKI_PREFIX.as_slice(), root.public_key().as_ref()].concat();
    if spki.len() != SPKI_LEN {
        return Err(AuthorizationError::Root);
    }
    let mut out = Vec::with_capacity(320);
    records::push(&mut out, TAG_VERSION, &VERSION.to_be_bytes())?;
    records::push(&mut out, TAG_ROOT, &spki)?;
    records::push(&mut out, TAG_ISSUER, contents.issuer.as_bytes())?;
    records::push(&mut out, TAG_OPENS, &contents.window.opens.to_be_bytes())?;
    records::push(&mut out, TAG_CLOSES, &contents.window.closes.to_be_bytes())?;
    let signature = root
        .sign(rng, &[DOMAIN, out.as_slice()].concat())
        .map_err(|_| AuthorizationError::Signature)?;
    records::push(&mut out, TAG_SIGNATURE, signature.as_ref())?;
    if out.len() > MAX_BREAK_GLASS {
        return Err(AuthorizationError::Size);
    }
    Ok(out)
}

fn check_window(w: Window) -> Result<(), AuthorizationError> {
    if w.closes <= w.opens || w.closes.saturating_sub(w.opens) > MAX_WINDOW {
        return Err(AuthorizationError::Window);
    }
    Ok(())
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], AuthorizationError> {
    content
        .try_into()
        .map_err(|_| AuthorizationError::Field(tag))
}

#[cfg(test)]
mod tests;
