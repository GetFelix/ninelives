//! `nl-people`'s own copy of the operator list (sign-in.md, Open
//! questions): the current root-signed list, as the issuer reads it
//! ([`crate::operators`]), with the operators removed under it.
//!
//! The rules are the issuer's (issuer.md, "Operators"): a new list must be
//! signed by the cluster's issuer root, name the cluster's issuer, carry a
//! higher sequence number than the current one and run out after now and
//! within 13 months; it clears the removals. Any listed operator may remove
//! another, never themselves; a removal holds until the next list. Once a
//! list has run out its operators may send the next one and nothing else.
//!
//! The roster is kept whole in one file, replaced at each change: the list's
//! own bytes, then each removed name.

use std::collections::BTreeSet;
use std::fmt;

use ninelives_join::records;

use crate::entry::Hash;
use crate::operators::{self, List};
use crate::state::{Operators, key_hash};

const TAG_VERSION: u16 = 1;
const TAG_LIST: u16 = 2;
const TAG_REMOVED: u16 = 3;

/// Whose lists are this cluster's: the pinned issuer root and the issuer's
/// name, both from provisioning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cluster {
    /// The cluster's issuer name.
    pub issuer: String,
    /// SHA-256 of the issuer root's SubjectPublicKeyInfo.
    pub issuer_root: Hash,
}

/// The current list, its bytes and its removals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    operators: Operators,
    bytes: Vec<u8>,
}

/// Why a change was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RosterError {
    /// The list does not read or verify, is another cluster's, is not newer
    /// than the current one, or has run out or runs too long.
    List,
    /// A removal of someone not listed, already removed, or of the sender.
    Removal,
    /// The roster file does not read.
    File,
}

impl fmt::Display for RosterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::List => "the operator list is not this cluster's, not newer, or out of date",
            Self::Removal => "no such operator to remove, or the sender themselves",
            Self::File => "the roster file does not read",
        })
    }
}

impl std::error::Error for RosterError {}

impl Roster {
    /// A first roster from the list provisioning wrote, checked as any
    /// later list at `now_ms`.
    ///
    /// # Errors
    ///
    /// [`RosterError::List`].
    pub fn first(cluster: &Cluster, bytes: &[u8], now_ms: u64) -> Result<Roster, RosterError> {
        let list = check(cluster, bytes, None, now_ms)?;
        Ok(Roster {
            operators: Operators {
                list,
                removed: BTreeSet::new(),
            },
            bytes: bytes.to_vec(),
        })
    }

    /// The operator a key belongs to: listed and not removed. Whether the
    /// list has run out is [`Roster::expired`]'s.
    #[must_use]
    pub fn name(&self, key: &Hash) -> Option<&str> {
        self.operators.name(key)
    }

    /// Whether the list has run out at `now_ms`.
    #[must_use]
    pub fn expired(&self, now_ms: u64) -> bool {
        self.operators.expired(now_ms)
    }

    /// The list's sequence number.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.operators.list.contents.sequence
    }

    /// The removed names.
    #[must_use]
    pub fn removed(&self) -> &BTreeSet<String> {
        &self.operators.removed
    }

    /// The roster with `bytes` as its list, if it may replace this one at
    /// `now_ms`: the removals made under the old list end with it.
    ///
    /// # Errors
    ///
    /// [`RosterError::List`].
    pub fn replaced(
        &self,
        cluster: &Cluster,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<Roster, RosterError> {
        let list = check(cluster, bytes, Some(self.sequence()), now_ms)?;
        Ok(Roster {
            operators: Operators {
                list,
                removed: BTreeSet::new(),
            },
            bytes: bytes.to_vec(),
        })
    }

    /// The roster with `name` removed by `sender`.
    ///
    /// # Errors
    ///
    /// [`RosterError::Removal`]: `name` is not listed, already removed, or
    /// is the sender.
    pub fn without(&self, name: &str, sender: &str) -> Result<Roster, RosterError> {
        let mut next = self.clone();
        if name == sender
            || next.operators.list.by_name(name).is_none()
            || !next.operators.removed.insert(name.to_owned())
        {
            return Err(RosterError::Removal);
        }
        Ok(next)
    }

    /// The file's bytes.
    ///
    /// # Errors
    ///
    /// A name or list too long for a record, which a read list never is.
    pub fn encode(&self) -> Result<Vec<u8>, RosterError> {
        let bad = |_| RosterError::File;
        let mut out = Vec::with_capacity(self.bytes.len().saturating_add(256));
        records::push(&mut out, TAG_VERSION, &1u16.to_be_bytes()).map_err(bad)?;
        records::push(&mut out, TAG_LIST, &self.bytes).map_err(bad)?;
        for name in &self.operators.removed {
            records::push(&mut out, TAG_REMOVED, name.as_bytes()).map_err(bad)?;
        }
        Ok(out)
    }

    /// Reads the file. The list is checked against `cluster` again, but not
    /// for its sequence or expiry: it was accepted when written, and one
    /// that has run out since still lets its operators send the next.
    ///
    /// # Errors
    ///
    /// [`RosterError::File`], or [`RosterError::List`] for a list that is
    /// not this cluster's.
    pub fn decode(cluster: &Cluster, bytes: &[u8]) -> Result<Roster, RosterError> {
        let recs =
            records::split(bytes, TAG_REMOVED, &[TAG_REMOVED]).map_err(|_| RosterError::File)?;
        let one = |tag: u16| -> Result<&[u8], RosterError> {
            let mut found = recs.iter().filter(|r| r.tag == tag);
            match (found.next(), found.next()) {
                (Some(r), None) => Ok(r.content),
                _ => Err(RosterError::File),
            }
        };
        if one(TAG_VERSION)? != 1u16.to_be_bytes() {
            return Err(RosterError::File);
        }
        let list_bytes = one(TAG_LIST)?;
        let list = List::read(list_bytes).map_err(|_| RosterError::List)?;
        ours(cluster, &list)?;
        let mut removed = BTreeSet::new();
        for r in recs.iter().filter(|r| r.tag == TAG_REMOVED) {
            let name = std::str::from_utf8(r.content).map_err(|_| RosterError::File)?;
            if list.by_name(name).is_none() || !removed.insert(name.to_owned()) {
                return Err(RosterError::File);
            }
        }
        Ok(Roster {
            operators: Operators { list, removed },
            bytes: list_bytes.to_vec(),
        })
    }
}

fn ours(cluster: &Cluster, list: &List) -> Result<(), RosterError> {
    if key_hash(&list.root) != cluster.issuer_root || list.contents.issuer != cluster.issuer {
        return Err(RosterError::List);
    }
    Ok(())
}

fn check(
    cluster: &Cluster,
    bytes: &[u8],
    current: Option<u64>,
    now_ms: u64,
) -> Result<List, RosterError> {
    let list = List::read(bytes).map_err(|_| RosterError::List)?;
    ours(cluster, &list)?;
    let c = &list.contents;
    let newer = current.is_none_or(|s| c.sequence > s);
    let longest = now_ms.saturating_add(operators::MAX_LIFETIME);
    if !newer || c.expiry <= now_ms || c.expiry > longest {
        return Err(RosterError::List);
    }
    Ok(list)
}

#[cfg(test)]
mod tests;
