//! The join exchange on the issuer's side (join.md, "The exchange with the
//! issuer" and "What the issuer checks before it signs"). A Join gets a
//! Challenge, and the Proof that answers it gets Issued, AwaitingApproval
//! or Refused.
//!
//! This is the exchange's logic over the registry, with no network in it.
//! The connection layer runs checks 1 to 3 (no client certificate, the rate
//! limits, the clock before Hello), holds the 10- and 60-second limits, and
//! sends what [`Joins::join`] and [`Joins::proof`] return. Checks 4 to 10
//! are here, and nothing is signed before the Joined entry naming its serial
//! is synced (I1).

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use ninelives_join::answer::{NODE_ID_ENV, kinds_for};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX, proof_message};
use ninelives_join::state::Role;
use ninelives_join::wire::{
    self, Issued, IssuedCert, Kind, MAX_ENV, MAX_ENV_VALUE, Message, ProofEntry, Refusal,
};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use crate::cert::{self, Cas, Leaf, SignError};
use crate::entry::{AlertKind, Entry, Hash, HeldKey, Id, Joined, JoinedCert, Source};
use crate::registry::{CommitError, Disk, Registry};
use crate::state::{self, Owner, State, Token, held_fingerprint, key_hash};

/// The delay every `retry` this module sends asks for.
pub const RETRY: Duration = Duration::from_secs(30);
/// How long after the Challenge its Proof is taken, in milliseconds
/// (check 7).
pub const PROOF_WINDOW: u64 = 30_000;
/// The env name for the storage brokers' seed list.
pub const BROKERS_ENV: &str = "FELIX_BROKERS";

/// The issuer's settings for joins, from its config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    approval: bool,
    broker_port: u16,
    env: Vec<(String, String)>,
}

/// Why a [`Policy`] was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// An env name or value the join would refuse, or a name the issuer
    /// sets itself.
    Env(String),
    /// Env names not strictly increasing, or too many of them.
    Order,
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PolicyError::Env(name) => write!(f, "env value {name} cannot be sent"),
            PolicyError::Order => f.write_str("env names out of order or too many"),
        }
    }
}

impl std::error::Error for PolicyError {}

impl Policy {
    /// Checks and keeps the settings.
    ///
    /// `approval`: core joins wait for an operator (production). Development
    /// and test issuers skip it. `broker_port`: the storage brokers' client
    /// port, for `FELIX_BROKERS`. `env`: the values every machine gets,
    /// names strictly increasing, never `FELIXD_NODE_ID` or `FELIX_BROKERS`,
    /// which the issuer sets per machine.
    ///
    /// # Errors
    ///
    /// See [`PolicyError`].
    pub fn new(
        approval: bool,
        broker_port: u16,
        env: Vec<(String, String)>,
    ) -> Result<Self, PolicyError> {
        for (name, value) in &env {
            if !wire::valid_env_name(name)
                || !wire::valid_env_value(value)
                || name == NODE_ID_ENV
                || name == BROKERS_ENV
            {
                return Err(PolicyError::Env(name.clone()));
            }
        }
        if env.windows(2).any(|w| matches!(w, [a, b] if a.0 >= b.0))
            || env.len() > MAX_ENV.saturating_sub(2)
        {
            return Err(PolicyError::Order);
        }
        Ok(Self {
            approval,
            broker_port,
            env,
        })
    }
}

/// What the connection knows about the request.
#[derive(Clone, Copy, Debug)]
pub struct Request {
    /// The issuer's time, in milliseconds since the epoch.
    pub now: u64,
    /// The address the connection came from.
    pub peer: IpAddr,
    /// The connection's TLS exporter output (label
    /// `EXPORTER-ninelives-join`, empty context).
    pub exporter: [u8; 32],
}

/// A Challenge sent and not yet answered. It holds no secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenged {
    token: Id,
    nonce: [u8; 32],
    at: u64,
    kinds: Vec<Kind>,
}

/// What happened, for the issuer's log line. The wire says only `retry`,
/// `token_refused` or `bad_request`; this says which check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Note {
    /// Certificates signed for a new incarnation.
    Issued,
    /// The same certificates signed again for a lost answer.
    Redelivered,
    /// A core redemption held, or still held, for an operator.
    Awaiting,
    /// Refused, and why.
    Refused(Why),
}

/// Why a join was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// No such token.
    UnknownToken,
    /// The secret is not the token's (alerted).
    WrongSecret,
    /// The connection is outside the token's source range.
    Source,
    /// Revoked by an operator.
    Revoked,
    /// A second key set reached its held redemption.
    Blocked,
    /// Past its expiry.
    Expired,
    /// Used, and redeemed again past its expiry or with other keys
    /// (alerted).
    Reused,
    /// The node id was revoked.
    NodeRevoked,
    /// The node id has an active incarnation.
    NodeActive,
    /// The Proof's kinds are not the Challenge's.
    Kinds,
    /// Two kinds with one key.
    SameKey,
    /// A key the registry has seen before (check 6).
    KeySeen,
    /// A signature that does not verify (check 7).
    BadProof,
    /// The Proof came more than 30 seconds after the Challenge (check 7).
    Late,
    /// No storage broker to list (check 10).
    NoBrokers,
    /// An intermediate not valid now (check 8).
    Intermediate,
    /// The registry could not be written: a full disk, say.
    Disk,
    /// The registry refused the entry this module made: a mismatch between
    /// these checks and the registry's own, which is a bug.
    Registry(state::Refusal),
    /// A recorded certificate that cannot be signed the same way again.
    Changed,
}

/// The issuer must stop with exit 78: a signed certificate failed its
/// read-back (I5), or the registry can no longer be written safely.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// [`SignError::Check`].
    Check,
    /// The registry is poisoned.
    Registry,
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Stop::Check => "a signed certificate is not the one meant (I5)",
            Stop::Registry => "the registry can no longer be written",
        })
    }
}

impl std::error::Error for Stop {}

/// The answer to a Join.
#[derive(Debug)]
pub enum Answer {
    /// Send this Challenge, then read the Proof.
    Challenge(Challenged, Message),
    /// Send this and close.
    Close(Message, Note),
}

/// The issuer's side of joins, over its registry and CAs.
pub struct Joins<'a, D: Disk> {
    /// The registry, which every redemption is written to before it is
    /// answered.
    pub registry: &'a mut Registry<D>,
    /// The three CAs' intermediates and keys.
    pub cas: &'a Cas,
    /// The settings.
    pub policy: &'a Policy,
    /// Randomness for nonces, incarnations, serials and signatures.
    pub rng: &'a dyn SecureRandom,
}

/// The refusal the wire carries for `why`: `retry` for what clears by
/// itself, `bad_request` for Proof kinds that are not the Challenge's, and
/// `token_refused` for the rest.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Late | Why::NoBrokers | Why::Intermediate | Why::Disk => Refusal::Retry(RETRY),
        Why::Kinds => Refusal::BadRequest,
        _ => Refusal::TokenRefused,
    }
}

fn refused(why: Why) -> (Message, Note) {
    (Message::Refused(refusal(why)), Note::Refused(why))
}

/// Constant-time equality of two hashes.
fn same_hash(a: &Hash, b: &Hash) -> bool {
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Whether `peer` is inside the token's source range.
fn allowed(source: Option<Source>, peer: IpAddr) -> bool {
    match (source, peer.to_canonical()) {
        (None, _) => true,
        (Some(Source::V4(net, len)), IpAddr::V4(p)) => in_prefix(&net, &p.octets(), len),
        (Some(Source::V6(net, len)), IpAddr::V6(p)) => in_prefix(&net, &p.octets(), len),
        _ => false,
    }
}

fn in_prefix(net: &[u8], addr: &[u8], len: u8) -> bool {
    let mut left = u32::from(len);
    for (n, a) in net.iter().zip(addr) {
        if left == 0 {
            return true;
        }
        let bits = left.min(8);
        let mask = 0xffu8.checked_shl(8u32.saturating_sub(bits)).unwrap_or(0);
        if (n ^ a) & mask != 0 {
            return false;
        }
        left = left.saturating_sub(bits);
    }
    left == 0
}

/// Check 4 without the secret, and check 5 for a fresh redemption: what a
/// token must still be, at the Join and again at the Proof.
fn usable(state: &State, token: &Token, req: &Request) -> Result<(), Why> {
    if !allowed(token.source, req.peer) {
        return Err(Why::Source);
    }
    if token.revoked {
        return Err(Why::Revoked);
    }
    if token.blocked {
        return Err(Why::Blocked);
    }
    if req.now >= token.expiry {
        return Err(if token.joined {
            Why::Reused
        } else {
            Why::Expired
        });
    }
    if !token.joined
        && let Some(node) = state.node(&token.node)
    {
        if node.revoked {
            return Err(Why::NodeRevoked);
        }
        if node.active(req.now) {
            return Err(Why::NodeActive);
        }
    }
    Ok(())
}

/// Whether the Proof's entries are the Challenge's kinds, one key each.
fn same_kinds(entries: &[ProofEntry], kinds: &[Kind]) -> bool {
    entries.len() == kinds.len() && entries.iter().zip(kinds).all(|(e, k)| e.kind == *k)
}

fn distinct_keys(entries: &[ProofEntry]) -> bool {
    entries.iter().enumerate().all(|(i, e)| {
        entries
            .iter()
            .skip(i.saturating_add(1))
            .all(|o| o.spki != e.spki)
    })
}

/// Check 7's signature: the key signed this connection's exporter, the
/// nonce, the token, the kind and itself.
fn proven(entry: &ProofEntry, exporter: &[u8; 32], ch: &Challenged) -> bool {
    let Some(point) = entry.spki.strip_prefix(SPKI_PREFIX.as_slice()) else {
        return false;
    };
    let message = proof_message(exporter, &ch.nonce, &ch.token, entry.kind, &entry.spki);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&message, &entry.signature)
        .is_ok()
}

/// One certificate to sign: its kind, serial, key and the time it is
/// signed at, in seconds.
struct ToSign {
    kind: Kind,
    serial: Id,
    spki: [u8; SPKI_LEN],
}

impl<D: Disk> Joins<'_, D> {
    /// Answers a Join: checks 4 and 5, then a Challenge for the kinds the
    /// token's role needs. Nothing is committed but an alert.
    ///
    /// # Errors
    ///
    /// The registry is poisoned: stop with exit 78.
    pub fn join(
        &mut self,
        token_id: &Id,
        secret: &[u8; 32],
        req: &Request,
    ) -> Result<Answer, Stop> {
        let close = |why| {
            let (m, n) = refused(why);
            Ok(Answer::Close(m, n))
        };
        let Some(token) = self.registry.state().token(token_id) else {
            return close(Why::UnknownToken);
        };
        let hash: Hash = Sha256::digest(secret).into();
        if !same_hash(&hash, &token.secret_hash) {
            self.alert(AlertKind::WrongSecret, token_id.to_vec(), req.now)?;
            return close(Why::WrongSecret);
        }
        let role = token.role;
        if let Err(why) = usable(self.registry.state(), token, req) {
            if why == Why::Reused {
                self.alert(AlertKind::TokenReuse, token_id.to_vec(), req.now)?;
            }
            return close(why);
        }
        let mut nonce = [0u8; 32];
        if self.rng.fill(&mut nonce).is_err() {
            // The kernel's randomness failed: nothing is sent without it.
            return close(Why::Disk);
        }
        let kinds = kinds_for(role).to_vec();
        let message = Message::Challenge {
            nonce,
            time: Duration::from_millis(req.now),
            kinds: kinds.clone(),
            attest: false,
        };
        Ok(Answer::Challenge(
            Challenged {
                token: *token_id,
                nonce,
                at: req.now,
                kinds,
            },
            message,
        ))
    }

    /// Answers the Proof for `ch`: checks 6 to 10, then one durable Joined,
    /// then the certificates. A used token proving exactly its recorded
    /// keys gets its certificates again (re-delivery).
    ///
    /// # Errors
    ///
    /// A signed certificate failed its read-back, or the registry is
    /// poisoned: stop with exit 78.
    pub fn proof(
        &mut self,
        ch: &Challenged,
        entries: &[ProofEntry],
        req: &Request,
    ) -> Result<(Message, Note), Stop> {
        match self.prove(ch, entries, req) {
            Ok(done) => Ok(done),
            Err(Fail::Why(why)) => Ok(refused(why)),
            Err(Fail::Stop(stop)) => Err(stop),
        }
    }

    fn prove(
        &mut self,
        ch: &Challenged,
        entries: &[ProofEntry],
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        if req.now < ch.at || req.now.saturating_sub(ch.at) > PROOF_WINDOW {
            return Err(Why::Late.into());
        }
        if !same_kinds(entries, &ch.kinds) {
            return Err(Why::Kinds.into());
        }
        let state = self.registry.state();
        let token = state.token(&ch.token).ok_or(Why::UnknownToken)?.clone();
        usable(state, &token, req)?;
        if !distinct_keys(entries) {
            return Err(Why::SameKey.into());
        }
        if !entries.iter().all(|e| proven(e, &req.exporter, ch)) {
            return Err(Why::BadProof.into());
        }
        if token.joined {
            return self.redeliver(ch, &token, entries, req);
        }
        let hashes: Vec<Hash> = entries.iter().map(|e| key_hash(&e.spki)).collect();
        for h in &hashes {
            match state.key(h) {
                None => {}
                Some(Owner::Held(id)) if id == ch.token => {}
                Some(_) => return Err(Why::KeySeen.into()),
            }
        }
        if token.role == Role::Core
            && self.policy.approval
            && !self.approved(ch, &token, entries, req)?
        {
            return Ok((
                Message::AwaitingApproval {
                    fingerprint: held_fingerprint(&held_keys(entries)),
                },
                Note::Awaiting,
            ));
        }
        let env = self.env(&token.node, token.role, req.now)?;
        let now = req.now / 1000;
        let mut incarnation = [0u8; 16];
        self.rng.fill(&mut incarnation).map_err(|_| Why::Disk)?;
        let mut signing = Vec::with_capacity(entries.len());
        let mut certs = Vec::with_capacity(entries.len());
        for (e, key) in entries.iter().zip(hashes) {
            let serial = cert::fresh_serial(self.rng).map_err(|_| Why::Disk)?;
            let (_, not_after) = cert::validity(e.kind, now, self.cas).map_err(sign_failed)?;
            certs.push(JoinedCert {
                kind: e.kind,
                serial,
                key,
                not_after: not_after.saturating_mul(1000),
            });
            signing.push(ToSign {
                kind: e.kind,
                serial,
                spki: e.spki,
            });
        }
        self.commit(&Entry::Joined(Joined {
            token: ch.token,
            node: token.node.clone(),
            role: token.role,
            incarnation,
            certs,
            time: req.now,
        }))?;
        let issued = self.issued(&token, incarnation, now, &signing, env, req)?;
        Ok((Message::Issued(Box::new(issued)), Note::Issued))
    }

    /// Check 9: whether an operator approved exactly these keys. A first
    /// proof is held; a second, different key set blocks the token.
    fn approved(
        &mut self,
        ch: &Challenged,
        token: &Token,
        entries: &[ProofEntry],
        req: &Request,
    ) -> Result<bool, Fail> {
        let keys = held_keys(entries);
        match &token.held {
            None => {
                self.commit(&Entry::Held {
                    token: ch.token,
                    keys,
                    time: req.now,
                })?;
                Ok(false)
            }
            Some(held) if *held == keys => Ok(token.approved.is_some()),
            Some(_) => {
                self.commit(&Entry::Blocked {
                    token: ch.token,
                    time: req.now,
                })?;
                self.alert(AlertKind::TokenBlocked, ch.token.to_vec(), req.now)?;
                Err(Why::Blocked.into())
            }
        }
    }

    /// Re-delivery: a used token proving exactly the keys its Joined
    /// recorded, which are still current, gets the same certificates again,
    /// signed at the same time, and no new entry. Any other key set raises
    /// `token-reuse`.
    fn redeliver(
        &mut self,
        ch: &Challenged,
        token: &Token,
        entries: &[ProofEntry],
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        let state = self.registry.state();
        let recorded = state.node(&token.node).filter(|n| {
            !n.revoked
                && n.role == token.role
                && n.certs.len() == entries.len()
                && entries.iter().all(|e| {
                    n.certs
                        .get(&e.kind)
                        .is_some_and(|c| c.key == key_hash(&e.spki) && state.is_current(&c.serial))
                })
        });
        let Some(node) = recorded.cloned() else {
            self.alert(AlertKind::TokenReuse, ch.token.to_vec(), req.now)?;
            return Err(Why::Reused.into());
        };
        let env = self.env(&token.node, token.role, req.now)?;
        let since = node.since / 1000;
        let mut signing = Vec::with_capacity(entries.len());
        for e in entries {
            let c = node.certs.get(&e.kind).ok_or(Why::Changed)?;
            let (_, not_after) = cert::validity(e.kind, since, self.cas).map_err(sign_failed)?;
            if not_after.saturating_mul(1000) != c.not_after {
                return Err(Why::Changed.into());
            }
            signing.push(ToSign {
                kind: e.kind,
                serial: c.serial,
                spki: e.spki,
            });
        }
        let issued = self.issued(token, node.incarnation, since, &signing, env, req)?;
        Ok((Message::Issued(Box::new(issued)), Note::Redelivered))
    }

    /// Check 10 and the env values: the policy's, the node id, and every
    /// active storage broker as `<node id>:<port>`, counting this machine
    /// when it is one. A storage or worker join with no broker to list
    /// waits; a core join never does.
    fn env(&self, node: &str, role: Role, now: u64) -> Result<Vec<(String, String)>, Why> {
        let state = self.registry.state();
        let mut brokers: Vec<&str> = state
            .nodes()
            .filter(|(id, n)| *id != node && n.role == Role::Storage && n.active(now))
            .map(|(id, _)| id)
            .collect();
        if role == Role::Storage {
            brokers.push(node);
            brokers.sort_unstable();
        }
        let mut list = String::new();
        for id in brokers {
            let item = format!("{id}:{}", self.policy.broker_port);
            let sep = usize::from(!list.is_empty());
            if list.len().saturating_add(sep).saturating_add(item.len()) > MAX_ENV_VALUE {
                break;
            }
            if sep == 1 {
                list.push(',');
            }
            list.push_str(&item);
        }
        if list.is_empty() && role != Role::Core {
            return Err(Why::NoBrokers);
        }
        let mut env = self.policy.env.clone();
        env.push((NODE_ID_ENV.to_owned(), node.to_owned()));
        if !list.is_empty() {
            env.push((BROKERS_ENV.to_owned(), list));
        }
        env.sort();
        Ok(env)
    }

    /// Signs each certificate and builds the answer. Runs only after the
    /// entry naming every serial is synced (I1).
    fn issued(
        &self,
        token: &Token,
        incarnation: Id,
        now: u64,
        signing: &[ToSign],
        env: Vec<(String, String)>,
        req: &Request,
    ) -> Result<Issued, Fail> {
        let start = self
            .registry
            .state()
            .start()
            .ok_or(Why::Registry(state::Refusal::Start))?;
        let mut certs = Vec::with_capacity(signing.len());
        for s in signing {
            let leaf = cert::sign(
                &Leaf {
                    kind: s.kind,
                    role: token.role,
                    node: &token.node,
                    incarnation,
                    serial: s.serial,
                    spki: s.spki,
                    now,
                },
                start,
                self.cas,
                self.rng,
            )
            .map_err(sign_failed)?;
            certs.push(IssuedCert {
                kind: s.kind,
                leaf,
                intermediate: self.cas.for_kind(s.kind).intermediate().to_vec(),
            });
        }
        Ok(Issued {
            node_id: token.node.clone(),
            role: token.role,
            incarnation,
            time: Duration::from_millis(req.now),
            cluster_root: self.cas.cluster.root().to_vec(),
            internal_root: self.cas.internal.root().to_vec(),
            raft_root: self.cas.raft.root().to_vec(),
            certs,
            env,
        })
    }

    fn commit(&mut self, entry: &Entry) -> Result<(), Fail> {
        self.registry.commit(entry).map_err(|e| match e {
            CommitError::Poisoned => Fail::Stop(Stop::Registry),
            CommitError::Refused(r) => Fail::Why(Why::Registry(r)),
            CommitError::Io(_) | CommitError::Unwritable(_) => Fail::Why(Why::Disk),
        })
    }

    /// Writes an alert. One that cannot be written is not a reason to
    /// answer differently, so only a poisoned registry stops anything.
    fn alert(&mut self, kind: AlertKind, subject: Vec<u8>, now: u64) -> Result<(), Stop> {
        match self.registry.commit(&Entry::Alert {
            kind,
            subject,
            time: now,
        }) {
            Err(CommitError::Poisoned) => Err(Stop::Registry),
            _ => Ok(()),
        }
    }
}

fn held_keys(entries: &[ProofEntry]) -> Vec<HeldKey> {
    entries
        .iter()
        .map(|e| HeldKey {
            kind: e.kind,
            spki: e.spki,
        })
        .collect()
}

fn sign_failed(e: SignError) -> Fail {
    match e {
        SignError::Check => Fail::Stop(Stop::Check),
        SignError::Expired | SignError::Values | SignError::Sign => Fail::Why(Why::Intermediate),
    }
}

enum Fail {
    Why(Why),
    Stop(Stop),
}

impl From<Why> for Fail {
    fn from(why: Why) -> Self {
        Fail::Why(why)
    }
}

impl From<Stop> for Fail {
    fn from(stop: Stop) -> Self {
        Fail::Stop(stop)
    }
}

#[cfg(test)]
mod tests;
