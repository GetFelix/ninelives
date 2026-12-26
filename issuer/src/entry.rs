//! The registry's entries (issuer.md, "The registry"): one frame each, in
//! the join's record encoding, tag 1 the entry's type and the fields from
//! tag 2 on.
//!
//! Every type in the design's table is here, 1 to 19, and Formed (20),
//! which the cluster formation design adds (formation.md).
//!
//! [`Entry::encode`] checks what it writes by reading it back, so an entry
//! this module writes always reads, and one it reads always writes the same
//! bytes.

use std::fmt;
use std::net::IpAddr;

use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records::{self, Record, RecordError};
use ninelives_join::state::Role;
use ninelives_join::wire::admin::{
    Ca, FOUNDING_SIZES, MAX_BREAK_GLASS, MAX_INTERMEDIATE, MAX_OPERATOR_LIST, address_bytes,
    address_from_bytes,
};
use ninelives_join::wire::{self, Kind};

/// A token id, a serial or an incarnation: 16 bytes.
pub type Id = [u8; 16];
/// A SHA-256.
pub type Hash = [u8; 32];

/// The registry format's version, in Start.
pub const VERSION: u16 = 1;
/// The longest operator name.
pub const MAX_OPERATOR: usize = 64;
/// The longest DNS name in Start.
pub const MAX_DNS_NAME: usize = 253;
/// The longest alert subject: a node id, or a 16-byte id, or a hash.
pub const MAX_SUBJECT: usize = 64;
/// The longest a token may live, in milliseconds: 60 minutes (0008).
pub const MAX_TOKEN_LIFETIME: u64 = 60 * 60 * 1000;

/// The six roots' SHA-256 fingerprints, over their SubjectPublicKeyInfo.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roots {
    /// The issuer root, which signs the operator list and break-glass.
    pub issuer: Hash,
    /// The cluster CA's root.
    pub cluster: Hash,
    /// The internal CA's root.
    pub internal: Hash,
    /// The Raft CA's root.
    pub raft: Hash,
    /// The storage CA's root (0029).
    pub storage: Hash,
    /// The credentials CA's root (0034).
    pub credentials: Hash,
}

/// Start: the first entry, written once at provisioning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Start {
    /// The cluster's issuer name, the one on `server.pem` and in `iss`.
    pub issuer: String,
    /// The broker's name.
    pub broker: String,
    /// The control plane's name.
    pub control_plane: String,
    /// The roots.
    pub roots: Roots,
    /// When.
    pub time: u64,
    /// Tag 8: the log key's SubjectPublicKeyInfo, which signs the mirror
    /// records and head (security-log.md). Registries provisioned before
    /// it have none, and their issuer answers no Log.
    pub log_key: Option<[u8; SPKI_LEN]>,
    /// Tag 9: the People root's fingerprint (sign-in.md), which the issuer
    /// pins in each join config it makes and sends in Issued. Registries
    /// provisioned before it have none, and their machines' client
    /// listeners trust the cluster root alone (join.md, J5).
    pub people_root: Option<Hash>,
}

/// Where a token may be redeemed from: an IPv4 or IPv6 prefix with no host
/// bits set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An IPv4 prefix: address, length 0 to 32.
    V4([u8; 4], u8),
    /// An IPv6 prefix: address, length 0 to 128.
    V6([u8; 16], u8),
}

/// TokenMade: Make token's record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenMade {
    /// The token's id.
    pub token: Id,
    /// SHA-256 of its secret. The secret is never written (I12).
    pub secret_hash: Hash,
    /// The role it joins as.
    pub role: Role,
    /// The node id it joins as.
    pub node: String,
    /// When it stops being redeemable.
    pub expiry: u64,
    /// Where it may be redeemed from, if limited.
    pub source: Option<Source>,
    /// Who made it.
    pub operator: String,
    /// When.
    pub time: u64,
    /// For an attested core join, the SHA-256 of the EK's `TPMT_PUBLIC`
    /// (attested-join.md). Tag 10, after the time, so older entries read.
    pub ek: Option<Hash>,
    /// For a core or storage token, the machine's fixed address, which its
    /// Raft peers, its broker's peers and a storage broker's clients dial
    /// (formation.md). Tag 11, 4 or 16 bytes; core tokens made before
    /// formation.md, and storage tokens made before storage machines had
    /// one, have none.
    pub address: Option<IpAddr>,
}

/// One member of the founding set a Formed records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Founder {
    /// The core node's id.
    pub node: String,
    /// Its Raft member number: 1 to N in the order Form named them.
    pub member: u64,
    /// Its address, from its token, fixed here so every founder is given
    /// the same peer list.
    pub address: IpAddr,
}

/// One key a held core redemption proved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldKey {
    /// The kind.
    pub kind: Kind,
    /// Its P-256 SubjectPublicKeyInfo.
    pub spki: [u8; SPKI_LEN],
}

/// One certificate a Joined records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinedCert {
    /// The kind.
    pub kind: Kind,
    /// The serial.
    pub serial: Id,
    /// SHA-256 of the public key's SubjectPublicKeyInfo.
    pub key: Hash,
    /// Its `notAfter`.
    pub not_after: u64,
}

/// Joined: a token redeemed, a node's new incarnation and its certificates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Joined {
    /// The token.
    pub token: Id,
    /// The node id.
    pub node: String,
    /// The role.
    pub role: Role,
    /// The new incarnation.
    pub incarnation: Id,
    /// One per kind, kinds strictly increasing.
    pub certs: Vec<JoinedCert>,
    /// When.
    pub time: u64,
    /// For an attested join: tags 8 and 9, after the time.
    pub attested: Option<AttestedJoin>,
}

/// What an attested join records beside its certificates
/// (attested-join.md, "Issuer layouts").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedJoin {
    /// The EK's pin: the SHA-256 of its `TPMT_PUBLIC`.
    pub ek: Hash,
    /// The cluster key's `TPMT_PUBLIC`, for renewals signed by it.
    pub cluster_key: Vec<u8>,
}

/// One certificate a Renewed replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewedCert {
    /// The kind.
    pub kind: Kind,
    /// The serial it replaces.
    pub old: Id,
    /// The new serial.
    pub new: Id,
    /// SHA-256 of the new public key's SubjectPublicKeyInfo.
    pub key: Hash,
    /// The new certificate's `notAfter`.
    pub not_after: u64,
}

/// Renewed: one service's certificates on one node, replaced together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Renewed {
    /// The node id.
    pub node: String,
    /// One per kind, kinds strictly increasing.
    pub certs: Vec<RenewedCert>,
    /// When.
    pub time: u64,
}

/// The alerts (issuer.md, "Alerts"), with their codes in the registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AlertKind {
    /// A used token redeemed again with other keys.
    TokenReuse,
    /// A known token id with the wrong secret.
    WrongSecret,
    /// A second key set reached a held core token.
    TokenBlocked,
    /// A superseded serial presented outside re-delivery.
    SerialSuperseded,
    /// A refused serial, or a revoked node's certificate, presented.
    SerialRefused,
    /// The sixth assertion for one principal in 24 hours.
    Assertions,
    /// An intermediate expires within 90 days.
    IntermediateExpiry,
    /// The operator list expires within 30 days.
    OperatorsExpiry,
    /// A torn final entry was truncated at startup.
    RegistryTorn,
    /// A break-glass renewal was made.
    BreakGlass,
    /// An attested join failed a check after its EK matched; the token is
    /// spent.
    Attestation,
    /// A join for a token with an EK pin came without that EK: another
    /// EK, no attestation, or an EK a live node holds. The token is not
    /// spent.
    EkMismatch,
}

impl AlertKind {
    /// Every alert, in code order.
    pub const ALL: [AlertKind; 12] = [
        AlertKind::TokenReuse,
        AlertKind::WrongSecret,
        AlertKind::TokenBlocked,
        AlertKind::SerialSuperseded,
        AlertKind::SerialRefused,
        AlertKind::Assertions,
        AlertKind::IntermediateExpiry,
        AlertKind::OperatorsExpiry,
        AlertKind::RegistryTorn,
        AlertKind::BreakGlass,
        AlertKind::Attestation,
        AlertKind::EkMismatch,
    ];

    /// Its code in the registry.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            AlertKind::TokenReuse => 1,
            AlertKind::WrongSecret => 2,
            AlertKind::TokenBlocked => 3,
            AlertKind::SerialSuperseded => 4,
            AlertKind::SerialRefused => 5,
            AlertKind::Assertions => 6,
            AlertKind::IntermediateExpiry => 7,
            AlertKind::OperatorsExpiry => 8,
            AlertKind::RegistryTorn => 9,
            AlertKind::BreakGlass => 10,
            AlertKind::Attestation => 11,
            AlertKind::EkMismatch => 12,
        }
    }

    /// The alert with this code.
    #[must_use]
    pub fn from_code(code: u8) -> Option<AlertKind> {
        AlertKind::ALL.into_iter().find(|a| a.code() == code)
    }

    /// Its name, as the issuer's output and the operator tool print it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            AlertKind::TokenReuse => "token-reuse",
            AlertKind::WrongSecret => "wrong-secret",
            AlertKind::TokenBlocked => "token-blocked",
            AlertKind::SerialSuperseded => "serial-superseded",
            AlertKind::SerialRefused => "serial-refused",
            AlertKind::Assertions => "assertions",
            AlertKind::IntermediateExpiry => "intermediate-expiry",
            AlertKind::OperatorsExpiry => "operators-expiry",
            AlertKind::RegistryTorn => "registry-torn",
            AlertKind::BreakGlass => "break-glass",
            AlertKind::Attestation => "attestation",
            AlertKind::EkMismatch => "ek-mismatch",
        }
    }
}

/// What an Operators entry changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperatorChange {
    /// A new root-signed list ([`crate::operators`]), as sent: 1 to
    /// [`MAX_OPERATOR_LIST`] bytes. It replaces the current list and every
    /// removal.
    List(Vec<u8>),
    /// One operator removed from the current list, by name.
    Removed(String),
}

/// One registry entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// Type 1.
    Start(Box<Start>),
    /// Type 2.
    TokenMade(TokenMade),
    /// Type 3.
    TokenRevoked {
        /// The token.
        token: Id,
        /// Who revoked it.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 4: a core redemption waiting for approval.
    Held {
        /// The token.
        token: Id,
        /// The proven keys, one per kind, kinds strictly increasing.
        keys: Vec<HeldKey>,
        /// When.
        time: u64,
        /// For an attested join, tag 5: the certified cluster key's
        /// `TPMT_PUBLIC`, which the approved fingerprint covers.
        cluster_key: Option<Vec<u8>>,
    },
    /// Type 5: a second key set reached a held token.
    Blocked {
        /// The token.
        token: Id,
        /// When.
        time: u64,
    },
    /// Type 6: an operator approved a held redemption.
    Approved {
        /// The token.
        token: Id,
        /// The fingerprint the operator typed: the first 16 bytes of the
        /// held keys' [`crate::state::held_fingerprint`], as the console
        /// shows it.
        fingerprint: Id,
        /// Who approved.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 7.
    Joined(Joined),
    /// Type 8.
    Renewed(Renewed),
    /// Type 9.
    NodeRevoked {
        /// The node id.
        node: String,
        /// Who revoked it.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 10.
    SerialRefused {
        /// The serial.
        serial: Id,
        /// Who refused it.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 11: the Raft peer token, encrypted to a core member's Raft
    /// key, for Fetch to relay.
    RaftToken {
        /// The node id.
        node: String,
        /// The incarnation it is sealed to.
        incarnation: Id,
        /// The HPKE ciphertext, 1 to [`wire::MAX_CIPHERTEXT`] bytes.
        ciphertext: Vec<u8>,
        /// Who stored it.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 12: a new operator list, or one operator removed.
    Operators {
        /// The list, or the name removed.
        change: OperatorChange,
        /// Who sent it: the provisioning step names the ceremony.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 13: an operator made an assertion key the one the issuer
    /// signs with.
    KeyActive {
        /// The key's id: the first 16 bytes of the SHA-256 of its
        /// SubjectPublicKeyInfo, the `kid` before base64url.
        key: Id,
        /// Who.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 14: one step of replacing a CA's intermediate (0008).
    Intermediate {
        /// The CA.
        ca: Ca,
        /// The intermediate the step is about: 1 to [`MAX_INTERMEDIATE`]
        /// bytes of DER.
        certificate: Vec<u8>,
        /// Where the step leaves it.
        stage: Stage,
        /// Who.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 15: an operator opened a break-glass window.
    BreakGlass {
        /// The root-signed authorization ([`crate::break_glass`]), as
        /// sent: 1 to [`MAX_BREAK_GLASS`] bytes.
        authorization: Vec<u8>,
        /// Who sent it.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 16.
    Alert {
        /// Which alert.
        kind: AlertKind,
        /// What it is about: a token id, node id, serial or entry hash.
        subject: Vec<u8>,
        /// When.
        time: u64,
    },
    /// Type 17: an image allowed for attested joins (attested-join.md,
    /// "Allowed images").
    ImageAllowed {
        /// The UKI's Authenticode SHA-256.
        uki: Hash,
        /// The kernel's, when the firmware measures it after the UKI.
        kernel: Option<Hash>,
        /// Its expected PCR 11.
        pcr11: Hash,
        /// Its name, as the build's output gives it.
        name: String,
        /// Who.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 18: an image no longer allowed.
    ImageRemoved {
        /// The UKI's Authenticode SHA-256.
        uki: Hash,
        /// Who.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 20: the founding set of the cluster's Raft group (formation.md),
    /// written once, by Form.
    Formed {
        /// The founders, member 1 first: 1, 3 or 5 of them.
        members: Vec<Founder>,
        /// Who sent Form.
        operator: String,
        /// When.
        time: u64,
    },
    /// Type 19: an attested join failed a check after its EK matched,
    /// which closes the token (attested-join.md, "Issuer layouts").
    AttestationFailed {
        /// The token.
        token: Id,
        /// 0 for the AK at the Endorse, else the check's number in step 6.
        check: u8,
        /// When.
        time: u64,
    },
}

/// The most a cluster key's `TPMT_PUBLIC` may be, as the Proof bounds it.
const MAX_CLUSTER_KEY: usize = ninelives_join::wire::MAX_TPM_PUBLIC;

/// A cluster key's `TPMT_PUBLIC`: one the TPM code reads.
fn cluster_key(tag: u16, bytes: &[u8]) -> Result<Vec<u8>, EntryError> {
    if !(1..=MAX_CLUSTER_KEY).contains(&bytes.len())
        || ninelives_join::tpm::Public::parse(bytes).is_err()
    {
        return Err(EntryError::Field(tag));
    }
    Ok(bytes.to_vec())
}

/// Where an Intermediate entry leaves its certificate, in 0008's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// `1`: installed, unused.
    Prepared,
    /// `2`: signs every new leaf of its CA; the one before is superseded.
    Active,
    /// `3`: superseded, and its key deleted.
    Retired,
}

impl Stage {
    /// The byte the entry holds.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Stage::Prepared => 1,
            Stage::Active => 2,
            Stage::Retired => 3,
        }
    }

    fn from_code(code: u8) -> Option<Stage> {
        [Stage::Prepared, Stage::Active, Stage::Retired]
            .into_iter()
            .find(|s| s.code() == code)
    }
}

/// Why bytes are not an entry this version reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryError {
    /// The records do not split.
    Records(RecordError),
    /// No type, or a type this version does not read.
    Type,
    /// A field is missing, repeated where it may not be, past the type's
    /// last tag, or not a valid value.
    Field(u16),
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Records(e) => write!(f, "entry records: {e}"),
            Self::Type => f.write_str("entry type missing or unknown"),
            Self::Field(t) => write!(f, "entry field {t} missing or invalid"),
        }
    }
}

impl std::error::Error for EntryError {}

impl From<RecordError> for EntryError {
    fn from(e: RecordError) -> Self {
        Self::Records(e)
    }
}

// The highest field tag any entry uses (TokenMade's address) and the tags
// that repeat in some entry: Formed's members (2), Held's and Renewed's keys
// and certificates (3), Joined's certificates (6). Each type then holds its
// own tags to its own rules.
const LAST_TAG: u16 = 11;
const REPEATED: [u16; 3] = [2, 3, 6];

const HELD_KEY_LEN: usize = 1 + SPKI_LEN;
const JOINED_CERT_LEN: usize = 1 + 16 + 32 + 8;
const RENEWED_CERT_LEN: usize = 1 + 16 + 16 + 32 + 8;

impl Entry {
    /// The entry's type code.
    #[must_use]
    pub fn type_code(&self) -> u8 {
        match self {
            Entry::Start(_) => 1,
            Entry::TokenMade(_) => 2,
            Entry::TokenRevoked { .. } => 3,
            Entry::Held { .. } => 4,
            Entry::Blocked { .. } => 5,
            Entry::Approved { .. } => 6,
            Entry::Joined(_) => 7,
            Entry::Renewed(_) => 8,
            Entry::NodeRevoked { .. } => 9,
            Entry::SerialRefused { .. } => 10,
            Entry::RaftToken { .. } => 11,
            Entry::Operators { .. } => 12,
            Entry::KeyActive { .. } => 13,
            Entry::Intermediate { .. } => 14,
            Entry::BreakGlass { .. } => 15,
            Entry::Alert { .. } => 16,
            Entry::ImageAllowed { .. } => 17,
            Entry::ImageRemoved { .. } => 18,
            Entry::AttestationFailed { .. } => 19,
            Entry::Formed { .. } => 20,
        }
    }

    /// When it was written.
    #[must_use]
    pub fn time(&self) -> u64 {
        match self {
            Entry::Start(s) => s.time,
            Entry::TokenMade(t) => t.time,
            Entry::Joined(j) => j.time,
            Entry::Renewed(r) => r.time,
            Entry::TokenRevoked { time, .. }
            | Entry::Held { time, .. }
            | Entry::Blocked { time, .. }
            | Entry::Approved { time, .. }
            | Entry::NodeRevoked { time, .. }
            | Entry::SerialRefused { time, .. }
            | Entry::RaftToken { time, .. }
            | Entry::Operators { time, .. }
            | Entry::KeyActive { time, .. }
            | Entry::Intermediate { time, .. }
            | Entry::BreakGlass { time, .. }
            | Entry::Alert { time, .. }
            | Entry::ImageAllowed { time, .. }
            | Entry::ImageRemoved { time, .. }
            | Entry::AttestationFailed { time, .. }
            | Entry::Formed { time, .. } => *time,
        }
    }

    /// The entry's frame body.
    ///
    /// # Errors
    ///
    /// A field is not valid: what [`Entry::decode`] would refuse.
    pub fn encode(&self) -> Result<Vec<u8>, EntryError> {
        let mut out = Vec::new();
        records::push(&mut out, 1, &[self.type_code()])?;
        match self {
            Entry::Start(s) => {
                records::push(&mut out, 2, &VERSION.to_be_bytes())?;
                records::push(&mut out, 3, s.issuer.as_bytes())?;
                records::push(&mut out, 4, s.broker.as_bytes())?;
                records::push(&mut out, 5, s.control_plane.as_bytes())?;
                let mut roots = Vec::with_capacity(192);
                for h in [
                    s.roots.issuer,
                    s.roots.cluster,
                    s.roots.internal,
                    s.roots.raft,
                    s.roots.storage,
                    s.roots.credentials,
                ] {
                    roots.extend_from_slice(&h);
                }
                records::push(&mut out, 6, &roots)?;
                records::push(&mut out, 7, &s.time.to_be_bytes())?;
                if let Some(key) = &s.log_key {
                    records::push(&mut out, 8, key)?;
                }
                if let Some(people) = &s.people_root {
                    records::push(&mut out, 9, people)?;
                }
            }
            Entry::TokenMade(t) => {
                records::push(&mut out, 2, &t.token)?;
                records::push(&mut out, 3, &t.secret_hash)?;
                records::push(&mut out, 4, t.role.name().as_bytes())?;
                records::push(&mut out, 5, t.node.as_bytes())?;
                records::push(&mut out, 6, &t.expiry.to_be_bytes())?;
                if let Some(source) = t.source {
                    records::push(&mut out, 7, &encode_source(source))?;
                }
                records::push(&mut out, 8, t.operator.as_bytes())?;
                records::push(&mut out, 9, &t.time.to_be_bytes())?;
                if let Some(ek) = &t.ek {
                    records::push(&mut out, 10, ek)?;
                }
                if let Some(address) = t.address {
                    records::push(&mut out, 11, &address_bytes(address))?;
                }
            }
            Entry::TokenRevoked {
                token,
                operator,
                time,
            } => {
                records::push(&mut out, 2, token)?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::Held {
                token,
                keys,
                time,
                cluster_key,
            } => {
                records::push(&mut out, 2, token)?;
                for k in keys {
                    let mut c = Vec::with_capacity(HELD_KEY_LEN);
                    c.push(k.kind.wire());
                    c.extend_from_slice(&k.spki);
                    records::push(&mut out, 3, &c)?;
                }
                records::push(&mut out, 4, &time.to_be_bytes())?;
                if let Some(key) = cluster_key {
                    records::push(&mut out, 5, key)?;
                }
            }
            Entry::Blocked { token, time } => {
                records::push(&mut out, 2, token)?;
                records::push(&mut out, 3, &time.to_be_bytes())?;
            }
            Entry::Approved {
                token,
                fingerprint,
                operator,
                time,
            } => {
                records::push(&mut out, 2, token)?;
                records::push(&mut out, 3, fingerprint)?;
                records::push(&mut out, 4, operator.as_bytes())?;
                records::push(&mut out, 5, &time.to_be_bytes())?;
            }
            Entry::Joined(j) => {
                records::push(&mut out, 2, &j.token)?;
                records::push(&mut out, 3, j.node.as_bytes())?;
                records::push(&mut out, 4, j.role.name().as_bytes())?;
                records::push(&mut out, 5, &j.incarnation)?;
                for c in &j.certs {
                    let mut b = Vec::with_capacity(JOINED_CERT_LEN);
                    b.push(c.kind.wire());
                    b.extend_from_slice(&c.serial);
                    b.extend_from_slice(&c.key);
                    b.extend_from_slice(&c.not_after.to_be_bytes());
                    records::push(&mut out, 6, &b)?;
                }
                records::push(&mut out, 7, &j.time.to_be_bytes())?;
                if let Some(a) = &j.attested {
                    records::push(&mut out, 8, &a.ek)?;
                    records::push(&mut out, 9, &a.cluster_key)?;
                }
            }
            Entry::Renewed(r) => {
                records::push(&mut out, 2, r.node.as_bytes())?;
                for c in &r.certs {
                    let mut b = Vec::with_capacity(RENEWED_CERT_LEN);
                    b.push(c.kind.wire());
                    b.extend_from_slice(&c.old);
                    b.extend_from_slice(&c.new);
                    b.extend_from_slice(&c.key);
                    b.extend_from_slice(&c.not_after.to_be_bytes());
                    records::push(&mut out, 3, &b)?;
                }
                records::push(&mut out, 4, &r.time.to_be_bytes())?;
            }
            Entry::NodeRevoked {
                node,
                operator,
                time,
            } => {
                records::push(&mut out, 2, node.as_bytes())?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::SerialRefused {
                serial,
                operator,
                time,
            } => {
                records::push(&mut out, 2, serial)?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::RaftToken {
                node,
                incarnation,
                ciphertext,
                operator,
                time,
            } => {
                records::push(&mut out, 2, node.as_bytes())?;
                records::push(&mut out, 3, incarnation)?;
                records::push(&mut out, 4, ciphertext)?;
                records::push(&mut out, 5, operator.as_bytes())?;
                records::push(&mut out, 6, &time.to_be_bytes())?;
            }
            Entry::Operators {
                change,
                operator,
                time,
            } => {
                match change {
                    OperatorChange::List(list) => records::push(&mut out, 2, list)?,
                    OperatorChange::Removed(name) => records::push(&mut out, 3, name.as_bytes())?,
                }
                records::push(&mut out, 4, operator.as_bytes())?;
                records::push(&mut out, 5, &time.to_be_bytes())?;
            }
            Entry::KeyActive {
                key,
                operator,
                time,
            } => {
                records::push(&mut out, 2, key)?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::Intermediate {
                ca,
                certificate,
                stage,
                operator,
                time,
            } => {
                records::push(&mut out, 2, &[ca.code()])?;
                records::push(&mut out, 3, certificate)?;
                records::push(&mut out, 4, &[stage.code()])?;
                records::push(&mut out, 5, operator.as_bytes())?;
                records::push(&mut out, 6, &time.to_be_bytes())?;
            }
            Entry::BreakGlass {
                authorization,
                operator,
                time,
            } => {
                records::push(&mut out, 2, authorization)?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::Alert {
                kind,
                subject,
                time,
            } => {
                records::push(&mut out, 2, &[kind.code()])?;
                records::push(&mut out, 3, subject)?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::ImageAllowed {
                uki,
                kernel,
                pcr11,
                name,
                operator,
                time,
            } => {
                records::push(&mut out, 2, uki)?;
                records::push(&mut out, 3, pcr11)?;
                records::push(&mut out, 4, name.as_bytes())?;
                records::push(&mut out, 5, operator.as_bytes())?;
                records::push(&mut out, 6, &time.to_be_bytes())?;
                if let Some(kernel) = kernel {
                    records::push(&mut out, 7, kernel)?;
                }
            }
            Entry::ImageRemoved {
                uki,
                operator,
                time,
            } => {
                records::push(&mut out, 2, uki)?;
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::AttestationFailed { token, check, time } => {
                records::push(&mut out, 2, token)?;
                records::push(&mut out, 3, &[*check])?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
            Entry::Formed {
                members,
                operator,
                time,
            } => {
                for m in members {
                    records::push(&mut out, 2, &encode_founder(m)?)?;
                }
                records::push(&mut out, 3, operator.as_bytes())?;
                records::push(&mut out, 4, &time.to_be_bytes())?;
            }
        }
        // Writing is checked by reading, so the two cannot disagree.
        if Entry::decode(&out)? != *self {
            return Err(EntryError::Type);
        }
        Ok(out)
    }

    /// Reads one frame body.
    ///
    /// # Errors
    ///
    /// The body is not an entry this version reads.
    pub fn decode(body: &[u8]) -> Result<Entry, EntryError> {
        let f = Fields(records::split(body, LAST_TAG, &REPEATED)?);
        let [ty] = f
            .one(1)
            .and_then(|c| exact::<1>(1, c))
            .map_err(|_| EntryError::Type)?;
        let entry = match ty {
            1 => {
                f.last(9)?;
                if u16::from_be_bytes(exact(2, f.one(2)?)?) != VERSION {
                    return Err(EntryError::Field(2));
                }
                let roots: [u8; 192] = exact(6, f.one(6)?)?;
                let (issuer, rest) = roots
                    .split_first_chunk::<32>()
                    .ok_or(EntryError::Field(6))?;
                let (cluster, rest) = rest.split_first_chunk::<32>().ok_or(EntryError::Field(6))?;
                let (internal, rest) =
                    rest.split_first_chunk::<32>().ok_or(EntryError::Field(6))?;
                let (raft, rest) = rest.split_first_chunk::<32>().ok_or(EntryError::Field(6))?;
                let (storage, credentials) =
                    rest.split_first_chunk::<32>().ok_or(EntryError::Field(6))?;
                Entry::Start(Box::new(Start {
                    issuer: dns_name(3, f.one(3)?)?,
                    broker: dns_name(4, f.one(4)?)?,
                    control_plane: dns_name(5, f.one(5)?)?,
                    roots: Roots {
                        issuer: *issuer,
                        cluster: *cluster,
                        internal: *internal,
                        raft: *raft,
                        storage: *storage,
                        credentials: exact(6, credentials)?,
                    },
                    time: time(7, f.one(7)?)?,
                    log_key: f.opt(8)?.map(|c| exact(8, c)).transpose()?,
                    people_root: f.opt(9)?.map(|c| exact(9, c)).transpose()?,
                }))
            }
            2 => {
                f.last(11)?;
                let t = TokenMade {
                    token: exact(2, f.one(2)?)?,
                    secret_hash: exact(3, f.one(3)?)?,
                    role: role(4, f.one(4)?)?,
                    node: node(5, f.one(5)?)?,
                    expiry: time(6, f.one(6)?)?,
                    source: f.opt(7)?.map(|c| decode_source(7, c)).transpose()?,
                    operator: operator(8, f.one(8)?)?,
                    time: time(9, f.one(9)?)?,
                    ek: f.opt(10)?.map(|c| exact(10, c)).transpose()?,
                    address: f
                        .opt(11)?
                        .map(|c| address_from_bytes(c).ok_or(EntryError::Field(11)))
                        .transpose()?,
                };
                // Only a core token is attested, and a worker's address is
                // never fixed. A storage token from before storage machines
                // had addresses reads without one.
                if t.ek.is_some() && t.role != Role::Core {
                    return Err(EntryError::Field(10));
                }
                if t.address.is_some() && t.role == Role::Worker {
                    return Err(EntryError::Field(11));
                }
                let lifetime = t.expiry.checked_sub(t.time).ok_or(EntryError::Field(6))?;
                if lifetime == 0 || lifetime > MAX_TOKEN_LIFETIME {
                    return Err(EntryError::Field(6));
                }
                Entry::TokenMade(t)
            }
            3 => {
                f.last(4)?;
                Entry::TokenRevoked {
                    token: exact(2, f.one(2)?)?,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            4 => {
                f.last(5)?;
                let mut keys = Vec::new();
                for c in f.many(3)? {
                    let (kind, spki) = c.split_first().ok_or(EntryError::Field(3))?;
                    let spki: [u8; SPKI_LEN] = exact(3, spki)?;
                    if !spki.starts_with(&SPKI_PREFIX) {
                        return Err(EntryError::Field(3));
                    }
                    keys.push(HeldKey {
                        kind: kind_of(3, *kind)?,
                        spki,
                    });
                }
                increasing(3, keys.iter().map(|k| k.kind))?;
                Entry::Held {
                    token: exact(2, f.one(2)?)?,
                    keys,
                    time: time(4, f.one(4)?)?,
                    cluster_key: f.opt(5)?.map(|c| cluster_key(5, c)).transpose()?,
                }
            }
            5 => {
                f.last(3)?;
                Entry::Blocked {
                    token: exact(2, f.one(2)?)?,
                    time: time(3, f.one(3)?)?,
                }
            }
            6 => {
                f.last(5)?;
                Entry::Approved {
                    token: exact(2, f.one(2)?)?,
                    fingerprint: exact(3, f.one(3)?)?,
                    operator: operator(4, f.one(4)?)?,
                    time: time(5, f.one(5)?)?,
                }
            }
            7 => {
                f.last(9)?;
                let mut certs = Vec::new();
                for c in f.many(6)? {
                    let b: [u8; JOINED_CERT_LEN] = exact(6, c)?;
                    let (kind, rest) = b.split_first().ok_or(EntryError::Field(6))?;
                    let (serial_bytes, rest) =
                        rest.split_first_chunk::<16>().ok_or(EntryError::Field(6))?;
                    let (key, not_after) =
                        rest.split_first_chunk::<32>().ok_or(EntryError::Field(6))?;
                    certs.push(JoinedCert {
                        kind: kind_of(6, *kind)?,
                        serial: serial(6, *serial_bytes)?,
                        key: *key,
                        not_after: time(6, not_after)?,
                    });
                }
                increasing(6, certs.iter().map(|c| c.kind))?;
                Entry::Joined(Joined {
                    token: exact(2, f.one(2)?)?,
                    node: node(3, f.one(3)?)?,
                    role: role(4, f.one(4)?)?,
                    incarnation: exact(5, f.one(5)?)?,
                    certs,
                    time: time(7, f.one(7)?)?,
                    // Both or neither.
                    attested: match (f.opt(8)?, f.opt(9)?) {
                        (None, None) => None,
                        (Some(ek), Some(key)) => Some(AttestedJoin {
                            ek: exact(8, ek)?,
                            cluster_key: cluster_key(9, key)?,
                        }),
                        (None, Some(_)) => return Err(EntryError::Field(8)),
                        (Some(_), None) => return Err(EntryError::Field(9)),
                    },
                })
            }
            8 => {
                f.last(4)?;
                let mut certs = Vec::new();
                for c in f.many(3)? {
                    let b: [u8; RENEWED_CERT_LEN] = exact(3, c)?;
                    let (kind, rest) = b.split_first().ok_or(EntryError::Field(3))?;
                    let (old, rest) = rest.split_first_chunk::<16>().ok_or(EntryError::Field(3))?;
                    let (new, rest) = rest.split_first_chunk::<16>().ok_or(EntryError::Field(3))?;
                    let (key, not_after) =
                        rest.split_first_chunk::<32>().ok_or(EntryError::Field(3))?;
                    certs.push(RenewedCert {
                        kind: kind_of(3, *kind)?,
                        old: serial(3, *old)?,
                        new: serial(3, *new)?,
                        key: *key,
                        not_after: time(3, not_after)?,
                    });
                }
                increasing(3, certs.iter().map(|c| c.kind))?;
                Entry::Renewed(Renewed {
                    node: node(2, f.one(2)?)?,
                    certs,
                    time: time(4, f.one(4)?)?,
                })
            }
            9 => {
                f.last(4)?;
                Entry::NodeRevoked {
                    node: node(2, f.one(2)?)?,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            10 => {
                f.last(4)?;
                Entry::SerialRefused {
                    serial: serial(2, exact(2, f.one(2)?)?)?,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            11 => {
                f.last(6)?;
                let ciphertext = f.one(4)?;
                if !(1..=wire::MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                    return Err(EntryError::Field(4));
                }
                Entry::RaftToken {
                    node: node(2, f.one(2)?)?,
                    incarnation: exact(3, f.one(3)?)?,
                    ciphertext: ciphertext.to_vec(),
                    operator: operator(5, f.one(5)?)?,
                    time: time(6, f.one(6)?)?,
                }
            }
            12 => {
                f.last(5)?;
                let change = match (f.opt(2)?, f.opt(3)?) {
                    (Some(list), None) => {
                        if !(1..=MAX_OPERATOR_LIST).contains(&list.len()) {
                            return Err(EntryError::Field(2));
                        }
                        OperatorChange::List(list.to_vec())
                    }
                    (None, Some(name)) => OperatorChange::Removed(operator(3, name)?),
                    _ => return Err(EntryError::Field(2)),
                };
                Entry::Operators {
                    change,
                    operator: operator(4, f.one(4)?)?,
                    time: time(5, f.one(5)?)?,
                }
            }
            13 => {
                f.last(4)?;
                Entry::KeyActive {
                    key: exact(2, f.one(2)?)?,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            14 => {
                f.last(6)?;
                let [ca] = exact::<1>(2, f.one(2)?)?;
                let certificate = f.one(3)?;
                if !(1..=MAX_INTERMEDIATE).contains(&certificate.len()) {
                    return Err(EntryError::Field(3));
                }
                let [stage] = exact::<1>(4, f.one(4)?)?;
                Entry::Intermediate {
                    ca: Ca::from_code(ca).ok_or(EntryError::Field(2))?,
                    certificate: certificate.to_vec(),
                    stage: Stage::from_code(stage).ok_or(EntryError::Field(4))?,
                    operator: operator(5, f.one(5)?)?,
                    time: time(6, f.one(6)?)?,
                }
            }
            15 => {
                f.last(4)?;
                let authorization = f.one(2)?;
                if !(1..=MAX_BREAK_GLASS).contains(&authorization.len()) {
                    return Err(EntryError::Field(2));
                }
                Entry::BreakGlass {
                    authorization: authorization.to_vec(),
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            16 => {
                f.last(4)?;
                let [code] = exact::<1>(2, f.one(2)?)?;
                let subject = f.one(3)?;
                if !(1..=MAX_SUBJECT).contains(&subject.len()) {
                    return Err(EntryError::Field(3));
                }
                Entry::Alert {
                    kind: AlertKind::from_code(code).ok_or(EntryError::Field(2))?,
                    subject: subject.to_vec(),
                    time: time(4, f.one(4)?)?,
                }
            }
            17 => {
                f.last(7)?;
                let name = f.one(4)?;
                if !ninelives_join::wire::admin::valid_image_name(name) {
                    return Err(EntryError::Field(4));
                }
                Entry::ImageAllowed {
                    uki: exact(2, f.one(2)?)?,
                    kernel: f.opt(7)?.map(|c| exact(7, c)).transpose()?,
                    pcr11: exact(3, f.one(3)?)?,
                    name: String::from_utf8(name.to_vec()).map_err(|_| EntryError::Field(4))?,
                    operator: operator(5, f.one(5)?)?,
                    time: time(6, f.one(6)?)?,
                }
            }
            18 => {
                f.last(4)?;
                Entry::ImageRemoved {
                    uki: exact(2, f.one(2)?)?,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            19 => {
                f.last(4)?;
                let [check] = exact::<1>(3, f.one(3)?)?;
                if check > 6 {
                    return Err(EntryError::Field(3));
                }
                Entry::AttestationFailed {
                    token: exact(2, f.one(2)?)?,
                    check,
                    time: time(4, f.one(4)?)?,
                }
            }
            20 => {
                f.last(4)?;
                let members = f
                    .many(2)?
                    .into_iter()
                    .map(decode_founder)
                    .collect::<Result<Vec<_>, _>>()?;
                if !valid_founding_set(&members) {
                    return Err(EntryError::Field(2));
                }
                Entry::Formed {
                    members,
                    operator: operator(3, f.one(3)?)?,
                    time: time(4, f.one(4)?)?,
                }
            }
            _ => return Err(EntryError::Type),
        };
        Ok(entry)
    }
}

/// A valid operator name: 1 to 64 bytes of lowercase letters, digits, `.`,
/// `-`, `_` and `@`, so a name or an email address fits and nothing that
/// prints oddly in the issuer's output does.
#[must_use]
pub fn valid_operator(name: &str) -> bool {
    (1..=MAX_OPERATOR).contains(&name.len())
        && name.bytes().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-' | b'_' | b'@')
        })
}

/// A valid DNS name: lowercase labels as [`wire::valid_node_id`], joined by
/// dots, at most 253 bytes.
#[must_use]
pub fn valid_dns_name(name: &str) -> bool {
    name.len() <= MAX_DNS_NAME && name.split('.').all(wire::valid_node_id)
}

/// A valid serial: not zero, top bit clear, so it is a positive DER integer
/// of exactly 16 bytes (issuer.md, "The certificates it signs").
#[must_use]
pub fn valid_serial(serial: &Id) -> bool {
    serial.first().is_some_and(|b| b & 0x80 == 0) && serial.iter().any(|b| *b != 0)
}

struct Fields<'a>(Vec<Record<'a>>);

impl<'a> Fields<'a> {
    fn last(&self, tag: u16) -> Result<(), EntryError> {
        match self.0.iter().find(|r| r.tag > tag) {
            Some(r) => Err(EntryError::Field(r.tag)),
            None => Ok(()),
        }
    }

    fn many(&self, tag: u16) -> Result<Vec<&'a [u8]>, EntryError> {
        let all: Vec<&[u8]> = self
            .0
            .iter()
            .filter(|r| r.tag == tag)
            .map(|r| r.content)
            .collect();
        if all.is_empty() {
            return Err(EntryError::Field(tag));
        }
        Ok(all)
    }

    fn opt(&self, tag: u16) -> Result<Option<&'a [u8]>, EntryError> {
        let mut found = self.0.iter().filter(|r| r.tag == tag);
        let first = found.next().map(|r| r.content);
        if found.next().is_some() {
            return Err(EntryError::Field(tag));
        }
        Ok(first)
    }

    fn one(&self, tag: u16) -> Result<&'a [u8], EntryError> {
        self.opt(tag)?.ok_or(EntryError::Field(tag))
    }
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], EntryError> {
    content.try_into().map_err(|_| EntryError::Field(tag))
}

fn time(tag: u16, content: &[u8]) -> Result<u64, EntryError> {
    Ok(u64::from_be_bytes(exact(tag, content)?))
}

fn text(tag: u16, content: &[u8]) -> Result<&str, EntryError> {
    std::str::from_utf8(content).map_err(|_| EntryError::Field(tag))
}

fn node(tag: u16, content: &[u8]) -> Result<String, EntryError> {
    let s = text(tag, content)?;
    if !wire::valid_node_id(s) {
        return Err(EntryError::Field(tag));
    }
    Ok(s.to_owned())
}

fn operator(tag: u16, content: &[u8]) -> Result<String, EntryError> {
    let s = text(tag, content)?;
    if !valid_operator(s) {
        return Err(EntryError::Field(tag));
    }
    Ok(s.to_owned())
}

fn dns_name(tag: u16, content: &[u8]) -> Result<String, EntryError> {
    let s = text(tag, content)?;
    if !valid_dns_name(s) {
        return Err(EntryError::Field(tag));
    }
    Ok(s.to_owned())
}

fn role(tag: u16, content: &[u8]) -> Result<Role, EntryError> {
    Role::from_name(text(tag, content)?).ok_or(EntryError::Field(tag))
}

fn kind_of(tag: u16, code: u8) -> Result<Kind, EntryError> {
    Kind::from_wire(code).ok_or(EntryError::Field(tag))
}

fn serial(tag: u16, s: Id) -> Result<Id, EntryError> {
    if !valid_serial(&s) {
        return Err(EntryError::Field(tag));
    }
    Ok(s)
}

fn increasing(tag: u16, kinds: impl Iterator<Item = Kind>) -> Result<(), EntryError> {
    let mut previous: Option<Kind> = None;
    for k in kinds {
        if previous.is_some_and(|p| p >= k) {
            return Err(EntryError::Field(tag));
        }
        previous = Some(k);
    }
    Ok(())
}

/// Whether `members` is a founding set as Form makes one: 1, 3 or 5
/// founders numbered 1 to N in order, no node and no address twice. Two
/// founders at one address could never form a group, and Form cannot be
/// sent again.
#[must_use]
pub fn valid_founding_set(members: &[Founder]) -> bool {
    FOUNDING_SIZES.contains(&members.len())
        && (1u64..).zip(members).all(|(n, m)| m.member == n)
        && members.iter().enumerate().all(|(i, m)| {
            !members
                .iter()
                .take(i)
                .any(|o| o.node == m.node || o.address == m.address)
        })
}

/// A Formed member's record: the member number, 8 bytes; the address's
/// length, 4 or 16, then the address; then the node id.
fn encode_founder(m: &Founder) -> Result<Vec<u8>, EntryError> {
    if !wire::valid_node_id(&m.node) {
        return Err(EntryError::Field(2));
    }
    let address = address_bytes(m.address);
    let len = u8::try_from(address.len()).map_err(|_| EntryError::Field(2))?;
    let mut out = Vec::with_capacity(8usize.saturating_add(17).saturating_add(m.node.len()));
    out.extend_from_slice(&m.member.to_be_bytes());
    out.push(len);
    out.extend_from_slice(&address);
    out.extend_from_slice(m.node.as_bytes());
    Ok(out)
}

fn decode_founder(content: &[u8]) -> Result<Founder, EntryError> {
    let (member, rest) = content
        .split_first_chunk::<8>()
        .ok_or(EntryError::Field(2))?;
    let (len, rest) = rest.split_first().ok_or(EntryError::Field(2))?;
    let (address, node_id) = rest
        .split_at_checked(usize::from(*len))
        .ok_or(EntryError::Field(2))?;
    Ok(Founder {
        node: node(2, node_id)?,
        member: u64::from_be_bytes(*member),
        address: address_from_bytes(address).ok_or(EntryError::Field(2))?,
    })
}

fn encode_source(source: Source) -> Vec<u8> {
    let mut out = Vec::with_capacity(18);
    match source {
        Source::V4(addr, len) => {
            out.push(4);
            out.extend_from_slice(&addr);
            out.push(len);
        }
        Source::V6(addr, len) => {
            out.push(6);
            out.extend_from_slice(&addr);
            out.push(len);
        }
    }
    out
}

fn decode_source(tag: u16, content: &[u8]) -> Result<Source, EntryError> {
    let (family, rest) = content.split_first().ok_or(EntryError::Field(tag))?;
    let (len, addr) = rest.split_last().ok_or(EntryError::Field(tag))?;
    let source = match family {
        4 => Source::V4(exact(tag, addr)?, *len),
        6 => Source::V6(exact(tag, addr)?, *len),
        _ => return Err(EntryError::Field(tag)),
    };
    if !valid_source(source) {
        return Err(EntryError::Field(tag));
    }
    Ok(source)
}

/// A valid source range: a prefix length the family allows and no host bits.
#[must_use]
pub fn valid_source(source: Source) -> bool {
    match source {
        Source::V4(addr, len) => len <= 32 && no_host_bits(&addr, len),
        Source::V6(addr, len) => len <= 128 && no_host_bits(&addr, len),
    }
}

fn no_host_bits(addr: &[u8], len: u8) -> bool {
    let mut prefix_left = u32::from(len);
    addr.iter().all(|b| {
        let keep = prefix_left.min(8);
        prefix_left = prefix_left.saturating_sub(8);
        let mask = u8::MAX.checked_shr(keep).unwrap_or(0);
        b & mask == 0
    })
}

#[cfg(test)]
mod tests;
