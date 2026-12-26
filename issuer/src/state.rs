//! What the registry says, folded from its entries: tokens, nodes, which
//! serial is current for each node and kind, and every key ever seen.
//!
//! [`State::apply`] checks an entry against everything before it and only
//! then changes anything, so a refused entry leaves the state as it was. It
//! holds the invariants that do not depend on the clock: I2 (one current
//! serial per node and kind, one incarnation per node), I3 (one Joined per
//! token), I7 (no key twice) and I8 (a revoked node or refused serial stays
//! so). What does depend on the clock, such as a token's expiry or whether a
//! node's certificates have all run out, is checked by the request that
//! writes the entry, which knows the time.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::ops::Bound;

use ninelives_join::answer::kinds_for;
use ninelives_join::state::Role;
use ninelives_join::wire::Kind;
use sha2::{Digest, Sha256};

use crate::break_glass::{Authorization, Window};
use crate::entry::{
    AttestedJoin, Entry, Founder, Hash, HeldKey, Id, Joined, OperatorChange, Renewed, Source,
    Start, TokenMade,
};
use crate::operators::{self, List};
use crate::rotation::Rotations;
use crate::service::Service;

/// A token, as made and as used since.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// SHA-256 of its secret.
    pub secret_hash: Hash,
    /// The role it joins as.
    pub role: Role,
    /// The node id it joins as.
    pub node: String,
    /// When it stops being redeemable.
    pub expiry: u64,
    /// Where it may be redeemed from.
    pub source: Option<Source>,
    /// Revoked by an operator.
    pub revoked: bool,
    /// The keys a held redemption proved, if one is held.
    pub held: Option<Vec<HeldKey>>,
    /// A second key set reached the held redemption.
    pub blocked: bool,
    /// The fingerprint an operator approved, as the console shows it.
    pub approved: Option<Id>,
    /// Redeemed: its Joined is written.
    pub joined: bool,
    /// For an attested core join, the EK's pin (attested-join.md).
    pub ek: Option<Hash>,
    /// For a held attested redemption, the cluster key it certified.
    pub held_cluster_key: Option<Vec<u8>>,
    /// For a core or storage token, the machine's fixed address
    /// (formation.md).
    pub address: Option<IpAddr>,
}

impl Token {
    /// Whether a Join may still use it, the clock aside.
    #[must_use]
    pub fn open(&self) -> bool {
        !self.revoked && !self.blocked && !self.joined
    }
}

/// One current certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cert {
    /// Its serial.
    pub serial: Id,
    /// SHA-256 of its public key.
    pub key: Hash,
    /// Its `notAfter`.
    pub not_after: u64,
    /// When the entry that recorded it was written: the time it was signed
    /// at, so a re-delivery signs the same certificate again.
    pub signed: u64,
}

/// A node and its current incarnation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Its role.
    pub role: Role,
    /// Its current incarnation.
    pub incarnation: Id,
    /// Revoked by an operator: nothing of it is current again (I8).
    pub revoked: bool,
    /// The current certificate for each of its role's kinds.
    pub certs: BTreeMap<Kind, Cert>,
    /// When its Joined was written: the time its first certificates were
    /// signed at, so a re-delivery signs the same ones again.
    pub since: u64,
    /// The Raft peer token stored for this incarnation, sealed to its Raft
    /// key. A new incarnation starts without one.
    pub raft_token: Option<Vec<u8>>,
    /// For an incarnation that joined attested: its EK pin and cluster key.
    pub attested: Option<AttestedJoin>,
    /// The address its current incarnation's token carried: a core or
    /// storage machine's, from tokens made since formation.md.
    pub address: Option<IpAddr>,
}

impl Node {
    /// Whether the node is active at `now`: not revoked, and holding a
    /// certificate that has not run out. A node whose certificates have all
    /// run out may join again as a new incarnation (0008).
    #[must_use]
    pub fn active(&self, now: u64) -> bool {
        !self.revoked && self.certs.values().any(|c| c.not_after > now)
    }
}

/// What became of a serial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serial {
    /// The current one for its node and kind.
    Current {
        /// The kind.
        kind: Kind,
    },
    /// Replaced by a renewal.
    Superseded {
        /// The kind.
        kind: Kind,
        /// The serial that replaced it.
        by: Id,
    },
    /// Its node joined again as a new incarnation.
    Retired {
        /// The kind.
        kind: Kind,
    },
}

/// Who a public key belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// A held redemption of this token.
    Held(Id),
    /// The certificate with this serial.
    Cert(Id),
}

/// Who may send Admin: the current root-signed list, less the operators
/// removed since it was accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Operators {
    /// The current list.
    pub list: List,
    /// Names removed from it.
    pub removed: BTreeSet<String>,
}

impl Operators {
    /// The name of the operator whose key hashes to `key`, if it is on the
    /// list and not removed. The list's expiry is the caller's to check.
    #[must_use]
    pub fn name(&self, key: &Hash) -> Option<&str> {
        self.list
            .by_key(key)
            .map(|o| o.name.as_str())
            .filter(|n| !self.removed.contains(*n))
    }

    /// Whether the list has run out at `now`.
    #[must_use]
    pub fn expired(&self, now: u64) -> bool {
        now >= self.list.contents.expiry
    }
}

/// Why an entry does not follow from the ones before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The first entry is not Start, or Start comes twice.
    Start,
    /// A token id made twice.
    TokenExists,
    /// No such token.
    NoToken,
    /// The token is revoked, blocked or used.
    TokenClosed,
    /// Held or Approved out of turn: a second Held, Blocked or Approved
    /// without a Held, a second Approved.
    NotHeld,
    /// Approved with a fingerprint that is not the held keys'.
    Fingerprint,
    /// A held token's Joined without approval, or with other keys.
    NotApproved,
    /// Joined for another node or role than the token's.
    TokenMismatch,
    /// A node id revoked, or made a token for after revocation.
    NodeRevoked,
    /// No such node.
    NoNode,
    /// An incarnation seen before.
    Incarnation,
    /// The kinds are not exactly the role's, or not one service's.
    Kinds,
    /// A serial seen before, or a renewed serial that is not current.
    Serial,
    /// A key seen before (I7).
    Key,
    /// A Raft token for a node that is not an active core node, or for an
    /// incarnation it no longer has.
    NotCore,
    /// An operator list that does not read or verify, is not this
    /// cluster's, is not newer than the current one, or has run out or
    /// runs longer than 13 months from the entry's time.
    OperatorList,
    /// A removal with no current list, of a name not on it or already
    /// removed, or of the sender's own name.
    Operator,
    /// A break-glass authorization that does not read, is not this
    /// cluster's or had closed when it was written.
    BreakGlass,
    /// An intermediate step out of 0008's order, or a certificate that does
    /// not read or whose key was used before.
    Intermediate,
    /// An image allowed already with another PCR 11, one more than
    /// [`MAX_IMAGES`], or a removal of one not allowed.
    Image,
    /// A token with an EK pin joined without that EK, an attested join's
    /// cluster key that is not the held one's, or an EK a live node holds.
    Attestation,
    /// A second Formed; a Formed after a core node joined, or naming a node
    /// without an unrevoked core token at the address it records; or a
    /// founder's new token at another address (formation.md). Also an
    /// address on a worker's token.
    Formation,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Start => "start entry missing or repeated",
            Self::TokenExists => "token id already made",
            Self::NoToken => "no such token",
            Self::TokenClosed => "token revoked, blocked or used",
            Self::NotHeld => "no held redemption in that state",
            Self::Fingerprint => "fingerprint is not the held keys'",
            Self::NotApproved => "held redemption not approved for these keys",
            Self::TokenMismatch => "node or role is not the token's",
            Self::NodeRevoked => "node revoked",
            Self::NoNode => "no such node",
            Self::Incarnation => "incarnation seen before",
            Self::Kinds => "kinds are not the role's or one service's",
            Self::Serial => "serial seen before or not current",
            Self::Key => "public key seen before",
            Self::NotCore => "not an active core node at that incarnation",
            Self::OperatorList => "operator list not valid, not this cluster's or not newer",
            Self::Operator => "no such operator to remove, or the sender's own name",
            Self::BreakGlass => "break-glass authorization not valid, not this cluster's or closed",
            Self::Intermediate => "intermediate step out of order, or its certificate not valid",
            Self::Image => "image allowed with another PCR 11, too many images, or none to remove",
            Self::Attestation => {
                "join without the token's EK, with another cluster key, or with a live node's EK"
            }
            Self::Formation => {
                "formed twice, after a core join, or with a node, token or address not its own"
            }
        };
        f.write_str(s)
    }
}

impl std::error::Error for Refusal {}

/// The folded registry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct State {
    start: Option<Start>,
    tokens: BTreeMap<Id, Token>,
    nodes: BTreeMap<String, Node>,
    incarnations: BTreeSet<Id>,
    serials: BTreeMap<Id, (String, Serial)>,
    refused: BTreeSet<Id>,
    keys: BTreeMap<Hash, Owner>,
    operators: Option<Operators>,
    active_key: Option<Id>,
    break_glass: Vec<Window>,
    rotations: Rotations,
    images: BTreeMap<Hash, Image>,
    /// Every image ever allowed, so a second removal is told from one of
    /// an image never allowed.
    images_ever: BTreeSet<Hash>,
    /// The founding set, once Form has written it.
    formed: Option<Vec<Founder>>,
    /// Every core node's Raft member number: the founders', then one for
    /// each core node that joined after Form, in the order they joined.
    /// A number is given once and never reused.
    members: BTreeMap<String, u64>,
}

/// The most images allowed at once (attested-join.md, "Issuer layouts").
pub const MAX_IMAGES: usize = 64;

/// An image allowed for attested joins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The kernel's Authenticode SHA-256, when the firmware measures it
    /// after the UKI.
    pub kernel: Option<Hash>,
    /// Its expected PCR 11.
    pub pcr11: Hash,
    /// Its name.
    pub name: String,
}

/// SHA-256 of a SubjectPublicKeyInfo: how the registry names a key.
#[must_use]
pub fn key_hash(spki: &[u8]) -> Hash {
    Sha256::digest(spki).into()
}

/// SHA-256 over each held key's kind and SubjectPublicKeyInfo, in kind
/// order: what the console shows and an operator approves (the join's
/// `KeySet::fingerprint`).
#[must_use]
pub fn held_fingerprint(keys: &[HeldKey]) -> Hash {
    held_fingerprint_attested(keys, None)
}

/// An attested core join's fingerprint (attested-join.md, "Version 2
/// layouts"): [`held_fingerprint`]'s input, then the byte 7 and the
/// cluster key's `TPMT_PUBLIC`. Without a cluster key it is
/// [`held_fingerprint`].
#[must_use]
pub fn held_fingerprint_attested(keys: &[HeldKey], cluster_key: Option<&[u8]>) -> Hash {
    let mut h = Sha256::new();
    for k in keys {
        h.update([k.kind.wire()]);
        h.update(k.spki);
    }
    if let Some(key) = cluster_key {
        h.update([7]);
        h.update(key);
    }
    h.finalize().into()
}

/// The part of a fingerprint the machine's console shows and an operator
/// approves: its first 16 bytes. Matching 128 bits of SHA-256 with another
/// key set is a second-preimage search, out of reach.
#[must_use]
pub fn shown_fingerprint(fingerprint: &Hash) -> Id {
    *fingerprint.first_chunk::<16>().unwrap_or(&[0; 16])
}

impl State {
    /// The Start entry, once applied.
    #[must_use]
    pub fn start(&self) -> Option<&Start> {
        self.start.as_ref()
    }

    /// A token.
    #[must_use]
    pub fn token(&self, id: &Id) -> Option<&Token> {
        self.tokens.get(id)
    }

    /// The tokens after `after`, or from the first, ids in order.
    pub fn tokens_after(&self, after: Option<&Id>) -> impl Iterator<Item = (&Id, &Token)> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.tokens.range::<Id, _>((from, Bound::Unbounded))
    }

    /// The nodes after `after`, or from the first, ids in order.
    pub fn nodes_after(&self, after: Option<&str>) -> impl Iterator<Item = (&str, &Node)> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.nodes
            .range::<str, _>((from, Bound::Unbounded))
            .map(|(id, n)| (id.as_str(), n))
    }

    /// A node.
    #[must_use]
    pub fn node(&self, id: &str) -> Option<&Node> {
        self.nodes.get(id)
    }

    /// Every node, ids in order.
    pub fn nodes(&self) -> impl Iterator<Item = (&str, &Node)> {
        self.nodes.iter().map(|(id, n)| (id.as_str(), n))
    }

    /// A serial's node and what became of it.
    #[must_use]
    pub fn serial(&self, serial: &Id) -> Option<(&str, Serial)> {
        self.serials.get(serial).map(|(n, s)| (n.as_str(), *s))
    }

    /// Whether an operator refused this serial.
    #[must_use]
    pub fn refused(&self, serial: &Id) -> bool {
        self.refused.contains(serial)
    }

    /// The operator list and its removals, once a list is accepted.
    #[must_use]
    pub fn operators(&self) -> Option<&Operators> {
        self.operators.as_ref()
    }

    /// Whether a break-glass window is open at `now` (0008): renewal may
    /// then take a certificate past its expiry.
    #[must_use]
    pub fn break_glass_open(&self, now: u64) -> bool {
        self.break_glass.iter().any(|w| w.contains(now))
    }

    /// Each CA's intermediates, as the Intermediate entries leave them.
    #[must_use]
    pub fn rotations(&self) -> &Rotations {
        &self.rotations
    }

    /// The assertion key an operator last made active, by id. `None` until
    /// one is: the issuer signs with the key it starts with.
    #[must_use]
    pub fn active_key(&self) -> Option<&Id> {
        self.active_key.as_ref()
    }

    /// An allowed image, by its UKI's hash.
    #[must_use]
    pub fn image(&self, uki: &Hash) -> Option<&Image> {
        self.images.get(uki)
    }

    /// The allowed image whose boot starts exactly these EFI applications,
    /// in order (attested-join.md, check 4): its UKI alone, or its UKI then
    /// its kernel where it has one. A list that only holds the UKI
    /// somewhere matches nothing, since a loader may have run before it.
    #[must_use]
    pub fn image_started(&self, applications: &[Hash]) -> Option<(&Hash, &Image)> {
        let (uki, kernel) = match applications {
            [uki] => (uki, None),
            [uki, kernel] => (uki, Some(*kernel)),
            _ => return None,
        };
        let (uki, image) = self.images.get_key_value(uki)?;
        (image.kernel == kernel).then_some((uki, image))
    }

    /// The allowed images after `after`, or from the first, hashes in
    /// order.
    pub fn images_after(&self, after: Option<&Hash>) -> impl Iterator<Item = (&Hash, &Image)> {
        let from = after.map_or(Bound::Unbounded, Bound::Excluded);
        self.images.range::<Hash, _>((from, Bound::Unbounded))
    }

    /// Whether the image was ever allowed, removed since or not.
    #[must_use]
    pub fn image_ever(&self, uki: &Hash) -> bool {
        self.images_ever.contains(uki)
    }

    /// How many images are allowed.
    #[must_use]
    pub fn image_count(&self) -> usize {
        self.images.len()
    }

    /// The node, other than `except`, whose current incarnation joined
    /// with this EK and is not revoked (A5).
    #[must_use]
    pub fn ek_holder(&self, pin: &Hash, except: &str) -> Option<&str> {
        self.nodes
            .iter()
            .find(|(id, n)| {
                id.as_str() != except
                    && !n.revoked
                    && n.attested.as_ref().is_some_and(|a| a.ek == *pin)
            })
            .map(|(id, _)| id.as_str())
    }

    /// The founding set, member 1 first, once Form has written it.
    #[must_use]
    pub fn formed(&self) -> Option<&[Founder]> {
        self.formed.as_deref()
    }

    /// The founder that is `node`, if it is one.
    #[must_use]
    pub fn founder(&self, node: &str) -> Option<&Founder> {
        self.formed.as_deref()?.iter().find(|f| f.node == node)
    }

    /// A core node's Raft member number: a founder's from Form, or the one
    /// it was given when it first joined after Form.
    #[must_use]
    pub fn member(&self, node: &str) -> Option<u64> {
        self.members.get(node).copied()
    }

    /// Every member number given so far, by node id.
    #[must_use]
    pub fn members(&self) -> &BTreeMap<String, u64> {
        &self.members
    }

    /// The number the next core node to join after Form is given: one past
    /// the highest given, so a number is never reused, even when its node
    /// is revoked. `None` before Form, when no core node is given one.
    #[must_use]
    pub fn next_member(&self) -> Option<u64> {
        self.formed.as_ref()?;
        Some(
            self.members
                .values()
                .max()
                .map_or(1, |n| n.saturating_add(1)),
        )
    }

    /// Who a key belongs to, by its hash.
    #[must_use]
    pub fn key(&self, hash: &Hash) -> Option<Owner> {
        self.keys.get(hash).copied()
    }

    /// Whether a serial is current, the clock and the chain aside: the
    /// current one for its kind on a node that is not revoked, and not
    /// refused (issuer.md, "Which certificates are current").
    #[must_use]
    pub fn is_current(&self, serial: &Id) -> bool {
        match self.serials.get(serial) {
            Some((node, Serial::Current { .. })) => {
                !self.refused.contains(serial) && self.nodes.get(node).is_some_and(|n| !n.revoked)
            }
            _ => false,
        }
    }

    /// Applies one entry, or refuses it and changes nothing.
    ///
    /// # Errors
    ///
    /// The entry does not follow from the ones before it.
    pub fn apply(&mut self, entry: &Entry) -> Result<(), Refusal> {
        if self.start.is_none() != matches!(entry, Entry::Start(_)) {
            return Err(Refusal::Start);
        }
        match entry {
            Entry::Start(s) => {
                self.start = Some((**s).clone());
            }
            Entry::TokenMade(t) => self.token_made(t)?,
            Entry::TokenRevoked { token, .. } => {
                let t = self.open_token(token)?;
                t.revoked = true;
            }
            Entry::Held {
                token,
                keys,
                cluster_key,
                ..
            } => self.held(token, keys, cluster_key.as_deref())?,
            Entry::Blocked { token, .. } => {
                let t = self.open_token(token)?;
                if t.held.is_none() {
                    return Err(Refusal::NotHeld);
                }
                t.blocked = true;
            }
            Entry::Approved {
                token, fingerprint, ..
            } => {
                let t = self.open_token(token)?;
                let held = t.held.as_deref().ok_or(Refusal::NotHeld)?;
                if t.approved.is_some() {
                    return Err(Refusal::NotHeld);
                }
                if shown_fingerprint(&held_fingerprint_attested(
                    held,
                    t.held_cluster_key.as_deref(),
                )) != *fingerprint
                {
                    return Err(Refusal::Fingerprint);
                }
                t.approved = Some(*fingerprint);
            }
            Entry::Joined(j) => self.joined(j)?,
            Entry::Renewed(r) => self.renewed(r)?,
            Entry::NodeRevoked { node, .. } => {
                let n = self.nodes.get_mut(node).ok_or(Refusal::NoNode)?;
                if n.revoked {
                    return Err(Refusal::NodeRevoked);
                }
                n.revoked = true;
            }
            Entry::SerialRefused { serial, .. } => {
                if !self.serials.contains_key(serial) {
                    return Err(Refusal::Serial);
                }
                if !self.refused.insert(*serial) {
                    return Err(Refusal::Serial);
                }
            }
            Entry::RaftToken {
                node,
                incarnation,
                ciphertext,
                time,
                ..
            } => {
                let n = self.nodes.get_mut(node).ok_or(Refusal::NoNode)?;
                if n.role != Role::Core || !n.active(*time) || n.incarnation != *incarnation {
                    return Err(Refusal::NotCore);
                }
                n.raft_token = Some(ciphertext.clone());
            }
            Entry::Operators {
                change,
                operator,
                time,
            } => self.change_operators(change, operator, *time)?,
            Entry::KeyActive { key, .. } => self.active_key = Some(*key),
            Entry::BreakGlass {
                authorization,
                time,
                ..
            } => {
                let start = self.start.as_ref().ok_or(Refusal::Start)?;
                let a = Authorization::read(authorization).map_err(|_| Refusal::BreakGlass)?;
                a.check(start).map_err(|_| Refusal::BreakGlass)?;
                if a.contents.window.closes <= *time {
                    return Err(Refusal::BreakGlass);
                }
                self.break_glass.push(a.contents.window);
            }
            Entry::Intermediate {
                ca,
                certificate,
                stage,
                time,
                ..
            } => self
                .rotations
                .apply(*ca, certificate, *stage, *time)
                .map_err(|_| Refusal::Intermediate)?,
            Entry::Alert { .. } => {}
            Entry::ImageAllowed {
                uki,
                kernel,
                pcr11,
                name,
                ..
            } => match self.images.get(uki) {
                Some(image) if image.pcr11 == *pcr11 && image.kernel == *kernel => {
                    // The same image again: its name is the newest given.
                    if let Some(image) = self.images.get_mut(uki) {
                        image.name.clone_from(name);
                    }
                }
                Some(_) => return Err(Refusal::Image),
                None if self.images.len() >= MAX_IMAGES => return Err(Refusal::Image),
                None => {
                    self.images_ever.insert(*uki);
                    self.images.insert(
                        *uki,
                        Image {
                            kernel: *kernel,
                            pcr11: *pcr11,
                            name: name.clone(),
                        },
                    );
                }
            },
            Entry::ImageRemoved { uki, .. } => {
                if self.images.remove(uki).is_none() {
                    return Err(Refusal::Image);
                }
            }
            Entry::AttestationFailed { token, .. } => {
                let t = self.open_token(token)?;
                if t.ek.is_none() {
                    return Err(Refusal::Attestation);
                }
                t.blocked = true;
            }
            Entry::Formed { members, .. } => self.form(members)?,
        }
        Ok(())
    }

    /// Formed (formation.md, "The founding set"): once, before any core
    /// node has joined, naming only nodes with an unrevoked core token at
    /// the address recorded for them.
    fn form(&mut self, members: &[Founder]) -> Result<(), Refusal> {
        if self.formed.is_some() || self.nodes.values().any(|n| n.role == Role::Core) {
            return Err(Refusal::Formation);
        }
        if !crate::entry::valid_founding_set(members) {
            return Err(Refusal::Formation);
        }
        for m in members {
            if self.nodes.contains_key(&m.node) || self.founder_address(&m.node) != Some(m.address)
            {
                return Err(Refusal::Formation);
            }
        }
        for m in members {
            self.members.insert(m.node.clone(), m.member);
        }
        self.formed = Some(members.to_vec());
        Ok(())
    }

    /// The address a founding node would be formed at: the one every
    /// unrevoked token for it carries, if they are all core tokens and
    /// carry the same. A token of another role for the same node could
    /// still join it as that role, and the founding set could then never
    /// be complete.
    #[must_use]
    pub fn founder_address(&self, node: &str) -> Option<IpAddr> {
        let mut addresses = self
            .tokens
            .values()
            .filter(|t| t.node == node && !t.revoked)
            .map(|t| t.address.filter(|_| t.role == Role::Core));
        let first = addresses.next()??;
        addresses.all(|a| a == Some(first)).then_some(first)
    }

    /// Whether `address` is another machine's than `node`'s: one an
    /// unrevoked node or a founder has, or one an open token would give.
    /// Two machines at one address can't both be reached, and a joined
    /// machine's address is fixed. A revoked node's is free for the machine
    /// that replaces it. Loopback is never taken, for a one-machine cluster
    /// under test. Asked before a token is made, not when its entry is
    /// applied, so a registry written before this still reads.
    #[must_use]
    pub fn address_taken(&self, node: &str, address: IpAddr, now: u64) -> bool {
        if address.is_loopback() {
            return false;
        }
        let other = |id: &str| id != node && self.nodes.get(id).is_none_or(|n| !n.revoked);
        let joined = self
            .nodes
            .iter()
            .any(|(id, n)| other(id) && n.address == Some(address));
        let founding = self
            .formed
            .iter()
            .flatten()
            .any(|f| other(&f.node) && f.address == address);
        let offered = self
            .tokens
            .values()
            .any(|t| other(&t.node) && t.open() && t.expiry > now && t.address == Some(address));
        joined || founding || offered
    }

    fn change_operators(
        &mut self,
        change: &OperatorChange,
        sender: &str,
        time: u64,
    ) -> Result<(), Refusal> {
        match change {
            OperatorChange::List(bytes) => {
                let start = self.start.as_ref().ok_or(Refusal::Start)?;
                let list = List::read(bytes).map_err(|_| Refusal::OperatorList)?;
                list.check(start).map_err(|_| Refusal::OperatorList)?;
                let c = &list.contents;
                let newer = self
                    .operators
                    .as_ref()
                    .is_none_or(|o| c.sequence > o.list.contents.sequence);
                let longest = time.saturating_add(operators::MAX_LIFETIME);
                if !newer || c.expiry <= time || c.expiry > longest {
                    return Err(Refusal::OperatorList);
                }
                self.operators = Some(Operators {
                    list,
                    removed: BTreeSet::new(),
                });
            }
            OperatorChange::Removed(name) => {
                let o = self.operators.as_mut().ok_or(Refusal::Operator)?;
                if name == sender
                    || o.list.by_name(name).is_none()
                    || !o.removed.insert(name.clone())
                {
                    return Err(Refusal::Operator);
                }
            }
        }
        Ok(())
    }

    fn open_token(&mut self, id: &Id) -> Result<&mut Token, Refusal> {
        let t = self.tokens.get_mut(id).ok_or(Refusal::NoToken)?;
        if !t.open() {
            return Err(Refusal::TokenClosed);
        }
        Ok(t)
    }

    fn token_made(&mut self, t: &TokenMade) -> Result<(), Refusal> {
        if self.tokens.contains_key(&t.token) {
            return Err(Refusal::TokenExists);
        }
        if self.nodes.get(&t.node).is_some_and(|n| n.revoked) {
            return Err(Refusal::NodeRevoked);
        }
        if t.ek.is_some() && t.role != Role::Core {
            return Err(Refusal::TokenMismatch);
        }
        if t.address.is_some() && t.role == Role::Worker {
            return Err(Refusal::Formation);
        }
        // A founder keeps the address the founding set fixed for it.
        if self
            .founder(&t.node)
            .is_some_and(|f| t.role != Role::Core || t.address != Some(f.address))
        {
            return Err(Refusal::Formation);
        }
        self.tokens.insert(
            t.token,
            Token {
                secret_hash: t.secret_hash,
                role: t.role,
                node: t.node.clone(),
                expiry: t.expiry,
                source: t.source,
                revoked: false,
                held: None,
                blocked: false,
                approved: None,
                joined: false,
                ek: t.ek,
                held_cluster_key: None,
                address: t.address,
            },
        );
        Ok(())
    }

    fn held(
        &mut self,
        token: &Id,
        keys: &[HeldKey],
        cluster_key: Option<&[u8]>,
    ) -> Result<(), Refusal> {
        let t = self.tokens.get(token).ok_or(Refusal::NoToken)?;
        if !t.open() {
            return Err(Refusal::TokenClosed);
        }
        if t.held.is_some() {
            return Err(Refusal::NotHeld);
        }
        // An attested token is held only with its cluster key, and only it.
        if t.ek.is_some() != cluster_key.is_some() {
            return Err(Refusal::Attestation);
        }
        let kinds: Vec<Kind> = keys.iter().map(|k| k.kind).collect();
        if kinds != kinds_for(t.role) {
            return Err(Refusal::Kinds);
        }
        let hashes: Vec<Hash> = keys.iter().map(|k| key_hash(&k.spki)).collect();
        self.unseen_keys(&hashes)?;
        for h in hashes {
            self.keys.insert(h, Owner::Held(*token));
        }
        if let Some(t) = self.tokens.get_mut(token) {
            t.held = Some(keys.to_vec());
            t.held_cluster_key = cluster_key.map(<[u8]>::to_vec);
        }
        Ok(())
    }

    fn joined(&mut self, j: &Joined) -> Result<(), Refusal> {
        let t = self.tokens.get(&j.token).ok_or(Refusal::NoToken)?;
        if !t.open() {
            return Err(Refusal::TokenClosed);
        }
        if t.node != j.node || t.role != j.role {
            return Err(Refusal::TokenMismatch);
        }
        if let Some(held) = &t.held {
            let held_hashes: Vec<(Kind, Hash)> =
                held.iter().map(|k| (k.kind, key_hash(&k.spki))).collect();
            let joined: Vec<(Kind, Hash)> = j.certs.iter().map(|c| (c.kind, c.key)).collect();
            if t.approved.is_none() || held_hashes != joined {
                return Err(Refusal::NotApproved);
            }
        }
        // A1 in the registry too: a pinned token joins only attested, with
        // its EK, and with the cluster key an operator approved if held.
        match (&t.ek, &j.attested) {
            (None, None) => {}
            (Some(pin), Some(a)) if *pin == a.ek => {
                if t.held_cluster_key
                    .as_ref()
                    .is_some_and(|held| *held != a.cluster_key)
                {
                    return Err(Refusal::Attestation);
                }
                // A5 again: two joins with one EK can both pass the Endorse
                // before either is recorded.
                if self.ek_holder(pin, &j.node).is_some() {
                    return Err(Refusal::Attestation);
                }
            }
            _ => return Err(Refusal::Attestation),
        }
        let old = self.nodes.get(&j.node);
        if old.is_some_and(|n| n.revoked) {
            return Err(Refusal::NodeRevoked);
        }
        if self.incarnations.contains(&j.incarnation) {
            return Err(Refusal::Incarnation);
        }
        let kinds: Vec<Kind> = j.certs.iter().map(|c| c.kind).collect();
        if kinds != kinds_for(j.role) {
            return Err(Refusal::Kinds);
        }
        let serials: Vec<Id> = j.certs.iter().map(|c| c.serial).collect();
        self.unseen_serials(&serials)?;
        for c in &j.certs {
            match self.keys.get(&c.key) {
                None => {}
                Some(Owner::Held(id)) if *id == j.token => {}
                Some(_) => return Err(Refusal::Key),
            }
        }
        if !distinct(j.certs.iter().map(|c| c.key)) {
            return Err(Refusal::Key);
        }

        // Checked; now change.
        let retiring: Vec<(Kind, Id)> = old
            .map(|n| n.certs.iter().map(|(k, c)| (*k, c.serial)).collect())
            .unwrap_or_default();
        for (kind, serial) in retiring {
            if let Some(entry) = self.serials.get_mut(&serial) {
                entry.1 = Serial::Retired { kind };
            }
        }
        let address = self.tokens.get(&j.token).and_then(|t| t.address);
        if let Some(t) = self.tokens.get_mut(&j.token) {
            t.joined = true;
        }
        // A core node joined after Form is given the next member number,
        // once: a later incarnation keeps it.
        if j.role == Role::Core
            && !self.members.contains_key(&j.node)
            && let Some(next) = self.next_member()
        {
            self.members.insert(j.node.clone(), next);
        }
        self.incarnations.insert(j.incarnation);
        let mut certs = BTreeMap::new();
        for c in &j.certs {
            self.serials
                .insert(c.serial, (j.node.clone(), Serial::Current { kind: c.kind }));
            self.keys.insert(c.key, Owner::Cert(c.serial));
            certs.insert(
                c.kind,
                Cert {
                    serial: c.serial,
                    key: c.key,
                    not_after: c.not_after,
                    signed: j.time,
                },
            );
        }
        self.nodes.insert(
            j.node.clone(),
            Node {
                role: j.role,
                incarnation: j.incarnation,
                revoked: false,
                certs,
                since: j.time,
                raft_token: None,
                attested: j.attested.clone(),
                address,
            },
        );
        Ok(())
    }

    fn renewed(&mut self, r: &Renewed) -> Result<(), Refusal> {
        let n = self.nodes.get(&r.node).ok_or(Refusal::NoNode)?;
        if n.revoked {
            return Err(Refusal::NodeRevoked);
        }
        let kinds: Vec<Kind> = r.certs.iter().map(|c| c.kind).collect();
        let service = kinds
            .first()
            .map(|k| Service::of(*k))
            .ok_or(Refusal::Kinds)?;
        if kinds != service.kinds() || !kinds.iter().all(|k| n.certs.contains_key(k)) {
            return Err(Refusal::Kinds);
        }
        for c in &r.certs {
            let current = n.certs.get(&c.kind).map(|cert| cert.serial);
            if current != Some(c.old) || self.refused.contains(&c.old) {
                return Err(Refusal::Serial);
            }
        }
        let new: Vec<Id> = r.certs.iter().map(|c| c.new).collect();
        self.unseen_serials(&new)?;
        let keys: Vec<Hash> = r.certs.iter().map(|c| c.key).collect();
        self.unseen_keys(&keys)?;

        // Checked; now change.
        for c in &r.certs {
            self.serials.insert(
                c.old,
                (
                    r.node.clone(),
                    Serial::Superseded {
                        kind: c.kind,
                        by: c.new,
                    },
                ),
            );
            self.serials
                .insert(c.new, (r.node.clone(), Serial::Current { kind: c.kind }));
            self.keys.insert(c.key, Owner::Cert(c.new));
        }
        if let Some(n) = self.nodes.get_mut(&r.node) {
            for c in &r.certs {
                n.certs.insert(
                    c.kind,
                    Cert {
                        serial: c.new,
                        key: c.key,
                        not_after: c.not_after,
                        signed: r.time,
                    },
                );
            }
        }
        Ok(())
    }

    fn unseen_keys(&self, hashes: &[Hash]) -> Result<(), Refusal> {
        if hashes.iter().any(|h| self.keys.contains_key(h)) || !distinct(hashes.iter().copied()) {
            return Err(Refusal::Key);
        }
        Ok(())
    }

    fn unseen_serials(&self, serials: &[Id]) -> Result<(), Refusal> {
        if serials
            .iter()
            .any(|s| self.serials.contains_key(s) || self.refused.contains(s))
            || !distinct(serials.iter().copied())
        {
            return Err(Refusal::Serial);
        }
        Ok(())
    }
}

fn distinct<T: Ord>(items: impl Iterator<Item = T>) -> bool {
    let mut seen = BTreeSet::new();
    items.into_iter().all(|i| seen.insert(i))
}

#[cfg(test)]
mod tests;
