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

use ninelives_join::answer::{
    BOOTSTRAP_LISTENER_ENV, BROKER_INTERNAL_PORT, BROKER_NODE_ID_ENV, CLIENT_ADVERTISE_ENV,
    FELIXD_CLAIMS_ALL, FELIXD_CLAIMS_ENV, FELIXD_CLAIMS_SYSTEM, ISSUER_OWN_ENV, JOIN_OWN_ENV,
    NODE_ADVERTISE_ENV, NODE_ID_ENV, RAFT_CLUSTER_ID_ENV, RAFT_EXISTING, RAFT_NEW,
    RAFT_NODE_ID_ENV, RAFT_PEERS_ENV, RAFT_STATE_ENV, kinds_for, raft_peer, socket_address,
    valid_bootstrap_listener, valid_cluster_id,
};
use ninelives_join::felixtoken::TENANT_ENV;
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX, proof_message};
use ninelives_join::leasekeys::LeaseKeys;
use ninelives_join::state::Role;
use ninelives_join::wire::{
    self, Issued, IssuedCert, Kind, MAX_ENV, MAX_ENV_VALUE, Message, ProofEntry, Refusal,
};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};

use crate::cert::{self, Cas, Leaf, Member, SignError};
use ninelives_join::attest::qualifying;
use ninelives_join::tpm::{self, Public, eventlog};

use crate::credential;
use crate::ekca;
use crate::entry::{AlertKind, AttestedJoin, Entry, Hash, HeldKey, Id, Joined, JoinedCert, Source};
use crate::registry::{CommitError, Disk, Registry};
use crate::seed::{self, SeedKey};
use crate::state::{self, Owner, State, Token, held_fingerprint_attested, key_hash};

/// The delay every `retry` this module sends asks for.
pub const RETRY: Duration = Duration::from_secs(30);
/// How long after the Challenge its Proof is taken, in milliseconds
/// (check 7).
pub const PROOF_WINDOW: u64 = 30_000;
pub use ninelives_join::answer::BROKERS_ENV;

/// Whether core machines run user workloads (0018, #72).
///
/// The default is [`CoreWorkloads::Deny`]: core machines' tenant felixd agent
/// receives `FELIXD_CLAIMS=system` and claims only felixd's system workloads.
/// With [`CoreWorkloads::Allow`], it receives `FELIXD_CLAIMS=all`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoreWorkloads {
    /// Core machines run no user workloads (`FELIXD_CLAIMS=system`).
    #[default]
    Deny,
    /// Core machines run user workloads (`FELIXD_CLAIMS=all`).
    Allow,
}

impl CoreWorkloads {
    /// The `FELIXD_CLAIMS` value sent to core machines' tenant felixd.
    #[must_use]
    pub const fn felixd_claims(self) -> &'static str {
        match self {
            Self::Deny => FELIXD_CLAIMS_SYSTEM,
            Self::Allow => FELIXD_CLAIMS_ALL,
        }
    }

    /// Its config name: `"deny"` or `"allow"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow => "allow",
        }
    }

    /// Reads `"deny"` or `"allow"`; anything else is refused (a missing or
    /// unknown value never means `allow`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "deny" => Some(Self::Deny),
            "allow" => Some(Self::Allow),
            _ => None,
        }
    }

    /// Encoded record byte: `0` for `deny`, `1` for `allow`.
    #[must_use]
    pub(crate) const fn wire(self) -> u8 {
        match self {
            Self::Deny => 0,
            Self::Allow => 1,
        }
    }

    /// Decodes a record byte: `0` is `deny`, `1` is `allow`, anything else
    /// is refused.
    #[must_use]
    pub(crate) const fn from_wire(byte: u8) -> Option<Self> {
        match byte {
            0 => Some(Self::Deny),
            1 => Some(Self::Allow),
            _ => None,
        }
    }
}

/// The issuer's settings for joins, from its config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    approval: bool,
    broker_port: u16,
    env: Vec<(String, String)>,
    cluster: Option<String>,
    core_workloads: CoreWorkloads,
    lease_keys: Option<LeaseKeys>,
    ek_cas: Vec<Vec<u8>>,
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
    /// names strictly increasing, never one the issuer sets per machine
    /// (`answer::ISSUER_OWN_ENV`) or the join fills itself
    /// (`answer::JOIN_OWN_ENV`). Its `FELIX_RAFT_CLUSTER_ID`, which core
    /// machines need once the cluster is formed (formation.md),
    /// must be one a certificate's URI can carry, and its
    /// `NINELIVES_BOOTSTRAP_LISTENER`, if it has one, `on` or `off`
    /// (formation.md, "The bootstrap listener after formation"); without
    /// one, the join writes `on`.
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
                || ISSUER_OWN_ENV.contains(&name.as_str())
                || JOIN_OWN_ENV.contains(&name.as_str())
                || (name == RAFT_CLUSTER_ID_ENV && !valid_cluster_id(value))
                || (name == BOOTSTRAP_LISTENER_ENV && !valid_bootstrap_listener(value))
            {
                return Err(PolicyError::Env(name.clone()));
            }
        }
        if env.windows(2).any(|w| matches!(w, [a, b] if a.0 >= b.0))
            || env.len() > MAX_ENV.saturating_sub(ISSUER_OWN_ENV.len())
        {
            return Err(PolicyError::Order);
        }
        let cluster = env
            .iter()
            .find(|(n, _)| n == RAFT_CLUSTER_ID_ENV)
            .map(|(_, v)| v.clone());
        Ok(Self {
            approval,
            broker_port,
            env,
            cluster,
            core_workloads: CoreWorkloads::Deny,
            lease_keys: None,
            ek_cas: Vec::new(),
        })
    }

    /// These settings, with whether core machines run user workloads (0018).
    #[must_use]
    pub fn with_core_workloads(mut self, core_workloads: CoreWorkloads) -> Self {
        self.core_workloads = core_workloads;
        self
    }

    /// Whether core machines run user workloads (0018).
    #[must_use]
    pub fn core_workloads(&self) -> CoreWorkloads {
        self.core_workloads
    }

    /// These settings, with the brokers' lease keys: without them no machine
    /// with a broker joins.
    #[must_use]
    pub fn with_lease_keys(mut self, keys: LeaseKeys) -> Self {
        self.lease_keys = Some(keys);
        self
    }

    /// The brokers' lease keys configured on this issuer, if any.
    #[must_use]
    pub fn lease_keys(&self) -> Option<&LeaseKeys> {
        self.lease_keys.as_ref()
    }

    /// These settings, with trusted EK CA root certificates (DER). When
    /// non-empty, attested joins must present a valid NV EK certificate
    /// binding to the EK public area and chaining to one of these CAs.
    #[must_use]
    pub fn with_ek_cas(mut self, roots: Vec<Vec<u8>>) -> Self {
        self.ek_cas = roots;
        self
    }

    /// The configured trusted EK CA root certificates (DER).
    #[must_use]
    pub fn ek_cas(&self) -> &[Vec<u8>] {
        &self.ek_cas
    }

    /// The cluster's Felix tenant, `FELIX_AUTH_TENANT`, if the env has one.
    #[must_use]
    pub fn tenant(&self) -> Option<&str> {
        let tenant = self.env.iter().find(|(name, _)| name == TENANT_ENV);
        tenant.map(|(_, tenant)| tenant.as_str())
    }

    /// The env values every machine gets, as the config gives them, names
    /// strictly increasing: what List's env table shows.
    #[must_use]
    pub fn env(&self) -> &[(String, String)] {
        &self.env
    }

    /// The Raft group's name, `FELIX_RAFT_CLUSTER_ID`, if the env has one.
    #[must_use]
    pub fn cluster_id(&self) -> Option<&str> {
        self.cluster.as_deref()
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

/// A Challenge sent and not yet answered. Only an attested one holds a
/// secret, the credential's, until its Proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenged {
    token: Id,
    nonce: [u8; 32],
    at: u64,
    kinds: Vec<Kind>,
    attesting: Option<Box<Attesting>>,
}

impl Challenged {
    /// Whether the Challenge asked for attestation: an Endorse comes next.
    #[must_use]
    pub fn attest(&self) -> bool {
        self.attesting.is_some()
    }
}

/// An attested join under way (attested-join.md).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Attesting {
    /// The token's EK pin.
    ek: Hash,
    /// The AK, once the Endorse brought it.
    ak: Option<Public>,
    /// The secret the credential carries, once made.
    secret: Option<[u8; 32]>,
}

/// The answer to an Endorse.
#[derive(Debug)]
pub enum Endorsed {
    /// Send this Activate, then read the Proof.
    Activate(Message),
    /// Send this and close.
    Close(Message, Note),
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
    /// A version 1 Join for a token with an EK pin (alerted; the token
    /// stays open).
    NotAttested,
    /// The Endorse's EK is not the token's (alerted; the token stays
    /// open).
    EkMismatch,
    /// The EK is a live node's (A5; alerted, the token stays open).
    EkInUse,
    /// The EK is not one this issuer makes credentials for: the token
    /// stays open.
    EkUnsupported,
    /// The Endorse's EK certificate is missing (when EK CAs are configured),
    /// does not bind to the EK public area, or does not chain to a configured
    /// EK CA (alerted; the token stays open).
    EkCertificate,
    /// An attested join failed this check (0 the AK, 1 to 6 step 6's);
    /// the token is spent and alerted.
    Attestation(u8),
    /// A core join before Form, on an issuer that needs no approval
    /// (formation.md): `retry`, since it clears once Form is sent.
    NotFormed,
    /// A core join after Form on an issuer whose config has no
    /// `FELIX_RAFT_CLUSTER_ID`, which the Raft certificate names: `retry`,
    /// once an operator fixes the config.
    NoClusterId,
    /// A core node joining after Form, or a storage node, whose token
    /// carries no address: one made before formation.md gave that role one.
    /// A new token is needed.
    NoAddress,
    /// The peer list is longer than one env value, or names an address
    /// twice (two live members at one address).
    PeerList,
    /// The bootstrap seed could not be written: `retry`, since an operator
    /// fixes it.
    Seed,
    /// A machine with a broker, and this issuer was given no lease keys.
    NoLeaseKeys,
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
    /// The assertion keys, active first, for a founding member's seed.
    pub keys: &'a [SeedKey],
    /// Randomness for nonces, incarnations, serials and signatures.
    pub rng: &'a dyn SecureRandom,
}

/// What the Issued answer carries besides the certificates.
struct Parts {
    env: Vec<(String, String)>,
    /// A Raft member's number and address, which its Raft and API
    /// certificates name.
    member: Option<(u64, IpAddr)>,
    /// The machine's fixed address, which its broker's certificates name
    /// (formation.md, "A broker's own address").
    address: Option<IpAddr>,
    seed: Option<Vec<u8>>,
    /// For a machine with a broker.
    lease_keys: Option<LeaseKeys>,
}

/// A core node's place in the Raft group.
struct Raft {
    number: u64,
    address: IpAddr,
    founding: bool,
    peers: String,
}

/// The refusal the wire carries for `why`: `retry` for what clears by
/// itself, `bad_request` for Proof kinds that are not the Challenge's, and
/// `token_refused` for the rest.
#[must_use]
pub fn refusal(why: Why) -> Refusal {
    match why {
        Why::Late
        | Why::NoBrokers
        | Why::Intermediate
        | Why::Disk
        | Why::NotFormed
        | Why::NoClusterId
        | Why::Seed
        | Why::NoLeaseKeys => Refusal::Retry(RETRY),
        Why::Kinds | Why::EkUnsupported => Refusal::BadRequest,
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

/// `FELIX_BROKERS`: every active storage broker as `<address>:<port>`, in
/// node id order, as many as an env value holds. `itself` is a storage
/// machine that is joining, which counts at the address its token gives it.
pub(crate) fn brokers(
    state: &State,
    policy: &Policy,
    itself: Option<(&str, IpAddr)>,
    now: u64,
) -> String {
    let mut brokers: Vec<(&str, IpAddr)> = state
        .nodes()
        .filter(|(_, n)| n.role == Role::Storage && n.active(now))
        .filter(|(id, _)| itself.is_none_or(|(own, _)| own != *id))
        .filter_map(|(id, n)| n.address.map(|a| (id, a)))
        .chain(itself)
        .collect();
    brokers.sort_unstable_by(|a, b| a.0.cmp(b.0));
    let mut list = String::new();
    for (_, at) in brokers {
        let item = socket_address(at, policy.broker_port);
        let sep = usize::from(!list.is_empty());
        if list.len().saturating_add(sep).saturating_add(item.len()) > MAX_ENV_VALUE {
            break;
        }
        if sep == 1 {
            list.push(',');
        }
        list.push_str(&item);
    }
    list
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
        version: u16,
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
        let pin = token.ek;
        if let Err(why) = usable(self.registry.state(), token, req) {
            if why == Why::Reused {
                self.alert(AlertKind::TokenReuse, token_id.to_vec(), req.now)?;
            }
            return close(why);
        }
        // A token with an EK pin joins only attested; one without may use
        // either version, and goes on as version 1 does.
        let attesting = match (pin, version) {
            (Some(ek), wire::ATTESTED_VERSION) => Some(Box::new(Attesting {
                ek,
                ak: None,
                secret: None,
            })),
            (Some(_), _) => {
                self.alert(AlertKind::EkMismatch, token_id.to_vec(), req.now)?;
                return close(Why::NotAttested);
            }
            (None, _) => None,
        };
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
            attest: attesting.is_some(),
        };
        Ok(Answer::Challenge(
            Challenged {
                token: *token_id,
                nonce,
                at: req.now,
                kinds,
                attesting,
            },
            message,
        ))
    }

    /// Answers an Endorse (attested-join.md, steps 3 and 4): the EK against
    /// the token's pin and against live nodes (A5), the AK's attributes,
    /// then a credential for the AK that only that EK can open. The Proof
    /// window starts again at the Activate, since making the AK and the
    /// cluster key can take a slow TPM many seconds.
    ///
    /// # Errors
    ///
    /// The registry is poisoned: stop with exit 78.
    pub fn endorse(
        &mut self,
        ch: &mut Challenged,
        ek: &[u8],
        ak: &[u8],
        ek_certificate: Option<&[u8]>,
        req: &Request,
    ) -> Result<Endorsed, Stop> {
        let close = |why| {
            let (m, n) = refused(why);
            Ok(Endorsed::Close(m, n))
        };
        let Some(pin) = ch.attesting.as_ref().map(|a| a.ek) else {
            return close(Why::Kinds);
        };
        if ch.attesting.as_ref().is_some_and(|a| a.ak.is_some()) {
            return close(Why::Kinds);
        }
        let state = self.registry.state();
        let Some(token) = state.token(&ch.token) else {
            return close(Why::UnknownToken);
        };
        if let Err(why) = usable(state, token, req) {
            return close(why);
        }
        let node = token.node.clone();
        let sent: Hash = Sha256::digest(ek).into();
        if !same_hash(&sent, &pin) {
            self.alert(AlertKind::EkMismatch, ch.token.to_vec(), req.now)?;
            return close(Why::EkMismatch);
        }
        if state.ek_holder(&pin, &node).is_some() {
            self.alert(AlertKind::EkMismatch, ch.token.to_vec(), req.now)?;
            return close(Why::EkInUse);
        }
        let Ok(ek) = Public::parse(ek) else {
            return close(Why::EkUnsupported);
        };
        // When trusted EK CAs are configured, require a valid NV EK certificate
        // chaining to one of them and matching `ek`. Even without configured EK
        // CAs, if an EK certificate is sent, verify that it binds to `ek`.
        if !self.policy.ek_cas.is_empty() {
            let valid = ek_certificate.is_some_and(|cert| {
                ekca::verify(&ek, cert, &self.policy.ek_cas, req.now / 1000).is_ok()
            });
            if !valid {
                self.alert(AlertKind::EkMismatch, ch.token.to_vec(), req.now)?;
                return close(Why::EkCertificate);
            }
        } else if let Some(cert) = ek_certificate
            && ekca::verify_key_match(&ek, cert).is_err()
        {
            self.alert(AlertKind::EkMismatch, ch.token.to_vec(), req.now)?;
            return close(Why::EkCertificate);
        }
        let ak = match Public::parse(ak) {
            Ok(ak) if tpm::check_ak(&ak).is_ok() => ak,
            _ => {
                return self
                    .attestation_failed(ch, 0, req)
                    .map(|(m, n)| Endorsed::Close(m, n));
            }
        };
        let mut secret = [0u8; 32];
        if self.rng.fill(&mut secret).is_err() {
            return close(Why::Disk);
        }
        let made = match credential::make(&ek, &ak.name(), &secret, self.rng) {
            Ok(made) => made,
            Err(credential::Unmade::Ek) => return close(Why::EkUnsupported),
            Err(_) => return close(Why::Disk),
        };
        if let Some(a) = ch.attesting.as_mut() {
            a.ak = Some(ak);
            a.secret = Some(secret);
        }
        ch.at = req.now;
        Ok(Endorsed::Activate(Message::Activate {
            credential: made.blob,
            secret: made.secret,
        }))
    }

    /// Spends the token for a failed attestation check, and alerts.
    fn attestation_failed(
        &mut self,
        ch: &Challenged,
        check: u8,
        req: &Request,
    ) -> Result<(Message, Note), Stop> {
        match self.commit(&Entry::AttestationFailed {
            token: ch.token,
            check,
            time: req.now,
        }) {
            Err(Fail::Stop(stop)) => return Err(stop),
            Err(Fail::Why(Why::Disk)) => return Ok(refused(Why::Disk)),
            _ => {}
        }
        self.alert(AlertKind::Attestation, ch.token.to_vec(), req.now)?;
        Ok(refused(Why::Attestation(check)))
    }

    /// Step 6's checks, in order. The failed check's number, or what the
    /// Joined records.
    fn check_attested(
        &self,
        ch: &Challenged,
        a: &Attesting,
        ev: &wire::Attested,
        req: &Request,
    ) -> Result<AttestedJoin, u8> {
        let (Some(ak), Some(secret)) = (&a.ak, &a.secret) else {
            return Err(1);
        };
        // 1: the credential's secret, so this TPM holds the pinned EK.
        if !same_hash(&ev.secret, secret) {
            return Err(1);
        }
        let q = qualifying(&req.exporter, &ch.nonce, &ch.token);
        // 2 and 3: the quote, TPM-made, by the AK, over this exchange, of
        // exactly PCRs 4, 11, 12 and 13 with the values sent.
        tpm::check_quote(ak, &ev.quote, &ev.quote_signature, &q, &ev.pcrs).map_err(
            |r| match r {
                tpm::Refused::Selection | tpm::Refused::PcrDigest => 3,
                _ => 2,
            },
        )?;
        // 2 and 6: the certify of the cluster key, and the key's attributes.
        let cluster = Public::parse(&ev.cluster_key).map_err(|_| 6u8)?;
        tpm::check_certify(ak, &ev.certify, &ev.certify_signature, &q, &cluster).map_err(|r| {
            match r {
                tpm::Refused::CertifiedName | tpm::Refused::ClusterKey(_) => 6,
                _ => 2,
            }
        })?;
        let [pcr4, pcr11, pcr12, pcr13] = &ev.pcrs;
        // 4: the log replays to PCR 4, and the applications it started are
        // exactly an allowed image's: its UKI, then its kernel where it has one.
        let applications = eventlog::check(&ev.event_log, pcr4).map_err(|_| 4u8)?;
        let (_, image) = self
            .registry
            .state()
            .image_started(&applications)
            .ok_or(4u8)?;
        // 5: nothing loaded beside the UKI, and its PCR 11.
        if *pcr12 != [0; 32] || *pcr13 != [0; 32] || *pcr11 != image.pcr11 {
            return Err(5);
        }
        Ok(AttestedJoin {
            ek: a.ek,
            cluster_key: ev.cluster_key.clone(),
        })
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
        attested: Option<&wire::Attested>,
        req: &Request,
    ) -> Result<(Message, Note), Stop> {
        match self.prove(ch, entries, attested, req) {
            Ok(done) => Ok(done),
            Err(Fail::Why(why)) => Ok(refused(why)),
            Err(Fail::Stop(stop)) => Err(stop),
        }
    }

    fn prove(
        &mut self,
        ch: &Challenged,
        entries: &[ProofEntry],
        attested: Option<&wire::Attested>,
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
        // Attestation was asked for exactly when the evidence must come.
        let attested = match (ch.attesting.as_deref(), attested) {
            (None, None) => None,
            (Some(a), Some(ev)) => match self.check_attested(ch, a, ev, req) {
                Ok(done) => Some(done),
                Err(check) => {
                    let (m, n) = self.attestation_failed(ch, check, req)?;
                    return Ok((m, n));
                }
            },
            _ => return Err(Why::Kinds.into()),
        };
        if token.joined {
            return self.redeliver(ch, &token, entries, attested.as_ref(), req);
        }
        let hashes: Vec<Hash> = entries.iter().map(|e| key_hash(&e.spki)).collect();
        for h in &hashes {
            match state.key(h) {
                None => {}
                Some(Owner::Held(id)) if id == ch.token => {}
                Some(_) => return Err(Why::KeySeen.into()),
            }
        }
        let cluster_key = attested.as_ref().map(|a| a.cluster_key.as_slice());
        // A core join waits for Form as it waits for approval
        // (formation.md, "The founding set"): with approval, it is held and
        // answered AwaitingApproval until both are in, in either order;
        // without, there is nothing to approve, so it is told to retry.
        let formed = state.formed().is_some();
        if token.role == Role::Core && self.policy.approval {
            let approved = self.approved(ch, &token, entries, cluster_key, req)?;
            if !approved || !formed {
                return Ok((
                    Message::AwaitingApproval {
                        fingerprint: held_fingerprint_attested(&held_keys(entries), cluster_key),
                    },
                    Note::Awaiting,
                ));
            }
        } else if token.role == Role::Core && !formed {
            return Err(Why::NotFormed.into());
        }
        let parts = self.parts(&token, req.now)?;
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
            attested,
        }))?;
        let issued = self.issued(&token, incarnation, now, &signing, parts, req)?;
        Ok((Message::Issued(Box::new(issued)), Note::Issued))
    }

    /// Check 9: whether an operator approved exactly these keys. A first
    /// proof is held; a second, different key set blocks the token.
    fn approved(
        &mut self,
        ch: &Challenged,
        token: &Token,
        entries: &[ProofEntry],
        cluster_key: Option<&[u8]>,
        req: &Request,
    ) -> Result<bool, Fail> {
        let keys = held_keys(entries);
        match &token.held {
            None => {
                self.commit(&Entry::Held {
                    token: ch.token,
                    keys,
                    time: req.now,
                    cluster_key: cluster_key.map(<[u8]>::to_vec),
                })?;
                Ok(false)
            }
            // A retry with another cluster key is another key set.
            Some(held) if *held == keys && token.held_cluster_key.as_deref() == cluster_key => {
                Ok(token.approved.is_some())
            }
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
        attested: Option<&AttestedJoin>,
        req: &Request,
    ) -> Result<(Message, Note), Fail> {
        let state = self.registry.state();
        let recorded = state.node(&token.node).filter(|n| {
            !n.revoked
                && n.role == token.role
                && n.attested.as_ref() == attested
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
        let parts = self.parts(token, req.now)?;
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
        let issued = self.issued(token, node.incarnation, since, &signing, parts, req)?;
        Ok((Message::Issued(Box::new(issued)), Note::Redelivered))
    }

    /// Check 10 and the env values: the policy's, the node id, and every
    /// active storage broker as `<address>:<port>`, at the fixed address its
    /// token gave it (formation.md, "A broker's own address"), counting this
    /// machine, at `own`, when it is one. A storage broker with no address,
    /// from a token made before storage tokens carried one, can't be reached
    /// and is left out. A storage or worker join with no broker to list
    /// waits; a core join never does: its machine asks again later, with a
    /// Fetch ([`crate::fetch`]).
    fn env(
        &self,
        node: &str,
        role: Role,
        own: Option<IpAddr>,
        now: u64,
    ) -> Result<Vec<(String, String)>, Why> {
        let itself = own.filter(|_| role == Role::Storage).map(|at| (node, at));
        let list = brokers(self.registry.state(), self.policy, itself, now);
        if list.is_empty() && role != Role::Core {
            return Err(Why::NoBrokers);
        }
        let mut env = self.policy.env.clone();
        env.push((NODE_ID_ENV.to_owned(), node.to_owned()));
        // Always, empty on a core machine that joins before any storage
        // machine: felixd lists it in its `join_env` on every role, and the
        // init refuses a machine's whole join env when a value a service on
        // its role lists is missing, the control plane's included.
        env.push((BROKERS_ENV.to_owned(), list));
        // The broker's node id, on every role that runs one.
        if kinds_for(role).contains(&Kind::BrokerTls) {
            env.push((BROKER_NODE_ID_ENV.to_owned(), node.to_owned()));
        }
        // Core machines' tenant felixd claims system workloads only unless the
        // cluster explicitly sets `core_workloads = allow` (0018, #72).
        if role == Role::Core {
            env.push((
                FELIXD_CLAIMS_ENV.to_owned(),
                self.policy.core_workloads.felixd_claims().to_owned(),
            ));
        }
        env.sort();
        Ok(env)
    }

    /// The env values, the broker's advertised addresses, and for a core
    /// node of a formed cluster its Raft values, its certificates' member
    /// names and, for a founder, the bootstrap seed (formation.md, "What a
    /// core machine is given" and "A broker's own address").
    fn parts(&self, token: &Token, now: u64) -> Result<Parts, Why> {
        let mut env = self.env(&token.node, token.role, token.address, now)?;
        let raft = match token.role {
            Role::Core => self.raft(&token.node, token.address)?,
            Role::Storage | Role::Worker => None,
        };
        // A Raft member's broker is at the address its peers know it by,
        // which Form fixed for a founder; a storage machine's at its
        // token's. A worker runs no broker.
        let address = match (token.role, &raft) {
            (Role::Core, Some(r)) => Some(r.address),
            (Role::Core, None) => token.address,
            (Role::Storage, _) => Some(token.address.ok_or(Why::NoAddress)?),
            (Role::Worker, _) => None,
        };
        let lease_keys = match token.role {
            Role::Core | Role::Storage => {
                Some(self.policy.lease_keys.clone().ok_or(Why::NoLeaseKeys)?)
            }
            Role::Worker => None,
        };
        if let Some(at) = address {
            env.push((
                NODE_ADVERTISE_ENV.to_owned(),
                socket_address(at, BROKER_INTERNAL_PORT),
            ));
            // Only a storage broker serves clients (join.md, "Core machines
            // are internal-only"), at the port FELIX_BROKERS names.
            if token.role == Role::Storage {
                env.push((
                    CLIENT_ADVERTISE_ENV.to_owned(),
                    socket_address(at, self.policy.broker_port),
                ));
            }
            env.sort();
        }
        let Some(raft) = raft else {
            return Ok(Parts {
                env,
                member: None,
                address,
                seed: None,
                lease_keys,
            });
        };
        let state = if raft.founding {
            RAFT_NEW
        } else {
            RAFT_EXISTING
        };
        env.push((RAFT_NODE_ID_ENV.to_owned(), raft.number.to_string()));
        env.push((RAFT_PEERS_ENV.to_owned(), raft.peers));
        env.push((RAFT_STATE_ENV.to_owned(), state.to_owned()));
        env.sort();
        let seed = if raft.founding {
            Some(self.seed()?)
        } else {
            None
        };
        Ok(Parts {
            env,
            member: Some((raft.number, raft.address)),
            address,
            seed,
            lease_keys,
        })
    }

    /// A core node's member number, address and peer list, once Form has
    /// fixed the founding set; `None` before, when no core node joins.
    ///
    /// A founder gets exactly the founding set, so every founder's list is
    /// the same, and `new`. Any other core node gets its number (the one it
    /// was given, or the next, which its Joined gives it), `existing`, and
    /// every member not revoked, at the address Form fixed for a founder
    /// and its token's for the rest, with itself.
    fn raft(&self, node: &str, token_address: Option<IpAddr>) -> Result<Option<Raft>, Why> {
        let state = self.registry.state();
        let Some(formed) = state.formed() else {
            return Ok(None);
        };
        self.policy.cluster_id().ok_or(Why::NoClusterId)?;
        let (number, address, founding, mut peers) = match state.founder(node) {
            Some(f) => (
                f.member,
                f.address,
                true,
                formed.iter().map(|f| (f.member, f.address)).collect(),
            ),
            None => {
                let number = state
                    .member(node)
                    .or_else(|| state.next_member())
                    .ok_or(Why::NotFormed)?;
                let address = token_address.ok_or(Why::NoAddress)?;
                let mut peers: Vec<(u64, IpAddr)> = state
                    .members()
                    .iter()
                    .filter(|(id, _)| id.as_str() != node)
                    .filter(|(id, _)| state.node(id).is_none_or(|n| !n.revoked))
                    .filter_map(|(id, n)| {
                        let at = state
                            .founder(id)
                            .map(|f| f.address)
                            .or_else(|| state.node(id).and_then(|n| n.address))?;
                        Some((*n, at))
                    })
                    .collect();
                peers.push((number, address));
                (number, address, false, peers)
            }
        };
        peers.sort_unstable();
        let twice = peers
            .iter()
            .enumerate()
            .any(|(i, (_, a))| peers.iter().skip(i.saturating_add(1)).any(|(_, b)| a == b));
        let peers = peers
            .iter()
            .map(|(n, a)| raft_peer(*n, *a))
            .collect::<Vec<_>>()
            .join(",");
        if twice || peers.len() > MAX_ENV_VALUE {
            return Err(Why::PeerList);
        }
        Ok(Some(Raft {
            number,
            address,
            founding,
            peers,
        }))
    }

    /// The bootstrap seed, the same for every founder (formation.md, "The
    /// seed").
    fn seed(&self) -> Result<Vec<u8>, Why> {
        let state = self.registry.state();
        let start = state.start().ok_or(Why::Registry(state::Refusal::Start))?;
        let cluster = self.policy.cluster_id().ok_or(Why::NoClusterId)?;
        let founders = state.formed().ok_or(Why::NotFormed)?;
        seed::build(&seed::Inputs {
            display_name: cluster,
            tenant: self.policy.tenant().ok_or(Why::Seed)?,
            issuer: &start.issuer,
            audience: &start.control_plane,
            keys: self.keys,
            founders,
        })
        .map_err(|_| Why::Seed)
    }

    /// Signs each certificate and builds the answer. Runs only after the
    /// entry naming every serial is synced (I1).
    fn issued(
        &self,
        token: &Token,
        incarnation: Id,
        now: u64,
        signing: &[ToSign],
        parts: Parts,
        req: &Request,
    ) -> Result<Issued, Fail> {
        let start = self
            .registry
            .state()
            .start()
            .ok_or(Why::Registry(state::Refusal::Start))?;
        let member = match parts.member {
            Some((number, address)) => Some(Member {
                cluster: self.policy.cluster_id().ok_or(Why::NoClusterId)?,
                number,
                address,
            }),
            None => None,
        };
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
                    member,
                    address: parts.address,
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
            storage_root: self.cas.storage.root().to_vec(),
            credentials_root: self.cas.credentials.root().to_vec(),
            certs,
            env: parts.env,
            seed: parts.seed,
            people_root: self.cas.people_root().map(<[u8]>::to_vec),
            lease_keys: parts.lease_keys,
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

#[cfg(test)]
mod attested_tests;
