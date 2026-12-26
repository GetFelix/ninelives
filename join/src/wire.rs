//! Frames and messages between the join and the issuer (join.md, "The
//! exchange with the issuer", and its "Message layout").
//!
//! A frame is a 4-byte big-endian length of 1 to 65536, then that many bytes
//! of records ([`crate::records`]). The first record, tag 1, is one byte
//! naming the message; the rest are that message's fields, each tag at most
//! once, every length exact, nothing a message does not define. The issuer
//! is authenticated before any frame is read, but it is still another
//! machine, so a frame is read as hostile: a wrong one is refused whole.
//!
//! Every message is here, the join's, the later ones a joined machine
//! sends the issuer, an operator's Admin ([`admin`]) (issuer.md,
//! "Frames and records"), an operator's Certify to `nl-people`
//! (sign-in.md, "Operators' certificates") and a person's Person to it
//! (sign-in.md, "`nl-people`"). This module reads and
//! writes their layout only; what an Issued answer must hold to be accepted
//! is [`crate::answer`]'s.

use std::fmt;
use std::io::{self, Read};
use std::time::Duration;

use zeroize::Zeroizing;

use crate::config::TokenSecret;
use crate::keys::{SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
use crate::records::{self, RecordError};
use crate::state::Role;

pub mod admin;

/// The protocol version in Hello and Join.
pub const PROTOCOL_VERSION: u16 = 1;
/// The Join version that picks the attested exchange (attested-join.md,
/// "Version 2 layouts"). Hello stays at [`PROTOCOL_VERSION`].
pub const ATTESTED_VERSION: u16 = 2;
/// The longest TPM public area an Endorse or Proof carries.
pub const MAX_TPM_PUBLIC: usize = 1024;
/// The longest EK certificate an Endorse carries.
pub const MAX_EK_CERT: usize = 4096;
/// The longest credential or encrypted secret an Activate carries.
pub const MAX_CREDENTIAL_PART: usize = 1024;
/// The longest `TPMS_ATTEST` a Proof carries.
pub const MAX_TPM_ATTEST: usize = 2048;
/// The longest `TPMT_SIGNATURE` a Proof carries.
pub const MAX_TPM_SIGNATURE: usize = 256;
/// The longest event log a Proof carries: the Spec ID event and PCR 4's.
pub const MAX_EVENT_LOG: usize = 32 * 1024;
/// The largest frame body.
pub const MAX_FRAME: usize = 64 * 1024;

const TAG_TYPE: u16 = 1;
const LAST_TAG: u16 = 14;
/// Issued's tag for a founding core member's bootstrap seed
/// (formation.md, "The seed").
const TAG_SEED: u16 = 12;
/// Issued's repeatable tags: one record per kind's certificates, and one per
/// env value.
const TAG_CERTS: u16 = 9;
const TAG_ENV: u16 = 10;
/// Issued's storage root (0029), after the env lines.
const TAG_STORAGE_ROOT: u16 = 11;
/// Issued's People root (sign-in.md), after the seed: optional, from an
/// issuer provisioned with it.
const TAG_PEOPLE_ROOT: u16 = 13;
/// Issued's credentials root (0034), last.
const TAG_CREDENTIALS_ROOT: u16 = 14;
/// Renewed's one repeatable tag: one record per kind's certificates.
const TAG_RENEWED_CERTS: u16 = 2;

/// The longest certificate, in DER, that Issued may carry.
pub const MAX_CERT: usize = 4096;
/// The most env values Issued may carry.
pub const MAX_ENV: usize = 32;
/// The longest env name.
pub const MAX_ENV_NAME: usize = 64;
/// The longest env value: under 1 KiB, as the init allows
/// (init.md, "The config").
pub const MAX_ENV_VALUE: usize = 1023;
/// The longest node id: one DNS label.
pub const MAX_NODE_ID: usize = 63;
/// The most kinds one service holds, so the most one Renew or Renewed
/// carries: the broker's three.
pub const MAX_RENEW_KINDS: usize = 3;
/// The longest assertion, in bytes.
pub const MAX_JWT: usize = 2048;
/// The longest Fetched ciphertext.
pub const MAX_CIPHERTEXT: usize = 4096;
/// The longest bootstrap seed an Issued carries: JSON of a few names, two
/// public keys and one grant per founding member.
pub const MAX_SEED: usize = 16 * 1024;

const TYPE_HELLO: u8 = 1;
const TYPE_JOIN: u8 = 2;
const TYPE_CHALLENGE: u8 = 3;
const TYPE_PROOF: u8 = 4;
const TYPE_ISSUED: u8 = 5;
const TYPE_AWAITING_APPROVAL: u8 = 6;
const TYPE_REFUSED: u8 = 7;
const TYPE_RENEW: u8 = 8;
const TYPE_RENEWED: u8 = 9;
const TYPE_ASSERT: u8 = 10;
const TYPE_ASSERTION: u8 = 11;
const TYPE_FETCH: u8 = 12;
const TYPE_FETCHED: u8 = 13;
const TYPE_ADMIN: u8 = 14;
const TYPE_ADMIN_ANSWER: u8 = 15;
const TYPE_ENDORSE: u8 = 16;
const TYPE_ACTIVATE: u8 = 17;
const TYPE_CERTIFY: u8 = 18;
const TYPE_CERTIFIED: u8 = 19;
const TYPE_PERSON: u8 = 20;
const TYPE_NOT_CERTIFIED: u8 = 21;

/// The longest tenant id a Person or an identity provider's Admin command
/// carries.
pub const MAX_TENANT: usize = 64;
/// The longest ID token a Person carries, and the longest `nl-people`
/// reads: 16 KiB. Entra ID puts up to 200 group ids in an ID token before
/// it gives an overage claim instead, about 10 KB once encoded and signed.
pub const MAX_ID_TOKEN: usize = 16 * 1024;
/// A Person's salt: 32 bytes (sign-in.md, "The flow", step 1).
pub const PERSON_SALT_LEN: usize = 32;
/// The longest certificate request a Person carries. A P-256 PKCS#10 with
/// an empty subject is about 200 bytes.
pub const MAX_CSR: usize = 1024;

const FETCH_RAFT_TOKEN: u8 = 1;

const CODE_RETRY: u8 = 1;
const CODE_TOKEN_REFUSED: u8 = 2;
const CODE_BAD_REQUEST: u8 = 3;

/// The longest delay a `retry` may ask for, in seconds.
pub const MAX_RETRY_DELAY: u32 = 3600;

/// A certificate kind (join.md, "Certificates per role"). The values are the
/// wire's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// felixd's client certificate.
    FelixdClient,
    /// The broker's client listener.
    BrokerTls,
    /// The broker's internal certificate.
    BrokerInternal,
    /// The broker's control-plane client.
    BrokerControlPlaneClient,
    /// The control plane's API.
    ControlPlaneApi,
    /// The control plane's Raft certificate.
    ControlPlaneRaft,
    /// The link between a VM disk's two copies (0029).
    StoragePeer,
    /// What a core machine signs its statements on credentials with (0034).
    Credentials,
    /// How the service that keeps credentials reaches Felix.
    CredentialsClient,
    /// How the service that reports a machine's figures reaches Felix.
    FiguresClient,
    /// How the service that keeps the tunnel's peers reaches Felix.
    TunnelClient,
    /// How the driver of a machine's VMs reaches Felix.
    VmQemuClient,
    /// How the driver of a machine's disks for VMs reaches Felix.
    StorageLocalClient,
    /// How the service that answers VMs' DHCP reaches Felix.
    GuestDhcpClient,
}

impl Kind {
    /// Every kind, in wire order.
    pub const ALL: [Kind; 14] = [
        Kind::FelixdClient,
        Kind::BrokerTls,
        Kind::BrokerInternal,
        Kind::BrokerControlPlaneClient,
        Kind::ControlPlaneApi,
        Kind::ControlPlaneRaft,
        Kind::StoragePeer,
        Kind::Credentials,
        Kind::CredentialsClient,
        Kind::FiguresClient,
        Kind::TunnelClient,
        Kind::VmQemuClient,
        Kind::StorageLocalClient,
        Kind::GuestDhcpClient,
    ];

    /// The kind with this wire value.
    #[must_use]
    pub fn from_wire(value: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.wire() == value)
    }

    /// Its wire value.
    #[must_use]
    pub fn wire(self) -> u8 {
        match self {
            Kind::FelixdClient => 1,
            Kind::BrokerTls => 2,
            Kind::BrokerInternal => 3,
            Kind::BrokerControlPlaneClient => 4,
            Kind::ControlPlaneApi => 5,
            Kind::ControlPlaneRaft => 6,
            Kind::StoragePeer => 7,
            Kind::Credentials => 8,
            Kind::CredentialsClient => 9,
            Kind::FiguresClient => 10,
            Kind::TunnelClient => 11,
            Kind::VmQemuClient => 12,
            Kind::StorageLocalClient => 13,
            Kind::GuestDhcpClient => 14,
        }
    }
}

/// Why the issuer refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Try again after this delay: rate limits, the issuer's own clock, or
    /// no brokers yet. Exit 75.
    Retry(Duration),
    /// The token is not good, for a reason only the issuer's log names.
    /// Permanent.
    TokenRefused,
    /// The issuer could not read what the join sent. Permanent.
    BadRequest,
}

/// What a Proof adds in the attested exchange (attested-join.md, "Version 2
/// layouts").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attested {
    /// Tag 3: the secret ActivateCredential returned.
    pub secret: [u8; 32],
    /// Tag 4: the quote's `TPMS_ATTEST`.
    pub quote: Vec<u8>,
    /// Tag 5: its `TPMT_SIGNATURE`.
    pub quote_signature: Vec<u8>,
    /// Tag 6: PCRs 4, 11, 12 and 13, in that order.
    pub pcrs: [[u8; 32]; 4],
    /// Tag 7: the event log, its Spec ID event and PCR 4's.
    pub event_log: Vec<u8>,
    /// Tag 8: the cluster key's `TPMT_PUBLIC`.
    pub cluster_key: Vec<u8>,
    /// Tag 9: its certify's `TPMS_ATTEST`.
    pub certify: Vec<u8>,
    /// Tag 10: that `TPMT_SIGNATURE`.
    pub certify_signature: Vec<u8>,
}

/// One kind's proof in a Proof message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofEntry {
    /// The kind.
    pub kind: Kind,
    /// Its public key, a P-256 SubjectPublicKeyInfo.
    pub spki: [u8; SPKI_LEN],
    /// Its signature over [`crate::keys::proof_message`], `r || s`.
    pub signature: [u8; SIGNATURE_LEN],
}

/// One kind's certificates in Issued, each in DER.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCert {
    /// The kind.
    pub kind: Kind,
    /// The machine's certificate.
    pub leaf: Vec<u8>,
    /// The intermediate that signed it.
    pub intermediate: Vec<u8>,
}

/// The issuer's answer when it has signed. Nothing here is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Issued {
    /// The node id: one lowercase DNS label.
    pub node_id: String,
    /// The role, which the init reads from `join/role`.
    pub role: Role,
    /// This join's incarnation id.
    pub incarnation: [u8; 16],
    /// The issuer's clock.
    pub time: Duration,
    /// The cluster CA's root, in DER.
    pub cluster_root: Vec<u8>,
    /// The internal CA's root, in DER.
    pub internal_root: Vec<u8>,
    /// The Raft CA's root, in DER.
    pub raft_root: Vec<u8>,
    /// The storage CA's root, in DER (0029).
    pub storage_root: Vec<u8>,
    /// The credentials CA's root, in DER (0034).
    pub credentials_root: Vec<u8>,
    /// One entry per kind, kinds strictly increasing.
    pub certs: Vec<IssuedCert>,
    /// `join/env`'s values, names strictly increasing.
    pub env: Vec<(String, String)>,
    /// For a founding core member, the control plane's bootstrap seed:
    /// `credentials/control-plane/seed.json` (formation.md, "The seed").
    /// JSON in printable ASCII, 1 to [`MAX_SEED`] bytes. Tag 12, after
    /// the env values.
    pub seed: Option<Vec<u8>>,
    /// The People CA's root, in DER (sign-in.md), which the join adds to
    /// the client CA bundle beside the cluster root. Tag 13, last; none
    /// from an issuer provisioned before it.
    pub people_root: Option<Vec<u8>>,
}

/// Whether `seed` is one Issued may carry: 1 to [`MAX_SEED`] bytes of
/// printable ASCII, as the issuer writes its JSON.
#[must_use]
pub fn valid_seed(seed: &[u8]) -> bool {
    (1..=MAX_SEED).contains(&seed.len()) && seed.iter().all(|b| (0x20..=0x7e).contains(b))
}

/// The bytes of one [`ProofEntry`] on the wire.
const ENTRY_LEN: usize = 1 + SPKI_LEN + SIGNATURE_LEN;

/// One kind's renewal in a Renew message (issuer.md, "Renewal").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenewEntry {
    /// The kind.
    pub kind: Kind,
    /// The serial of the certificate being renewed.
    pub serial: [u8; 16],
    /// That certificate's public key, a P-256 SubjectPublicKeyInfo. The
    /// issuer keeps only each key's hash, so it needs the key itself to
    /// check the current key's signature.
    pub current_spki: [u8; SPKI_LEN],
    /// The new public key, a P-256 SubjectPublicKeyInfo.
    pub spki: [u8; SPKI_LEN],
    /// The new key's signature over [`crate::keys::renew_message`].
    pub new_signature: [u8; SIGNATURE_LEN],
    /// The current key's signature over the same bytes.
    pub current_signature: [u8; SIGNATURE_LEN],
}

/// The bytes of one [`RenewEntry`] in Renew's tag 2; its current key's
/// signature goes in tag 3.
const RENEW_ENTRY_LEN: usize = 1 + 16 + SPKI_LEN + SPKI_LEN + SIGNATURE_LEN;

/// What a Fetch asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fetch {
    /// The Raft peer token, encrypted to the Raft key (issuer.md, "Fetch:
    /// the Raft peer token").
    RaftToken,
}

/// A message, either way. Not comparable: a Join holds the secret, which is
/// never compared outside constant time.
#[derive(Debug)]
pub enum Message {
    /// Issuer to machine, first: the issuer's time, since the epoch.
    Hello {
        /// The issuer's clock.
        time: Duration,
    },
    /// Machine to issuer: the token.
    Join {
        /// The exchange: [`PROTOCOL_VERSION`], or [`ATTESTED_VERSION`] for
        /// the attested one.
        version: u16,
        /// The token id.
        token_id: [u8; 16],
        /// The token secret, zeroed when the message is dropped.
        secret: TokenSecret,
    },
    /// Issuer to machine: what to prove.
    Challenge {
        /// The nonce every proof signs.
        nonce: [u8; 32],
        /// The issuer's clock.
        time: Duration,
        /// The kinds the token's role needs, in wire order, none twice.
        kinds: Vec<Kind>,
        /// Tag 5: the token holds an EK, so Endorse comes next.
        attest: bool,
    },
    /// Machine to issuer: a public key and its proof for each kind.
    Proof {
        /// One per kind the Challenge asked for, in kind order.
        entries: Vec<ProofEntry>,
        /// Tags 3 to 10, after an Activate.
        attested: Option<Box<Attested>>,
    },
    /// Machine to issuer, after a Challenge with `attest`: the TPM's keys.
    Endorse {
        /// The EK's `TPMT_PUBLIC`.
        ek: Vec<u8>,
        /// The AK's `TPMT_PUBLIC`.
        ak: Vec<u8>,
        /// The EK's certificate from the TPM's NV index, if it has one.
        ek_certificate: Option<Vec<u8>>,
    },
    /// Issuer to machine, after an Endorse: a credential for the AK.
    Activate {
        /// `TPM2B_ID_OBJECT`'s content.
        credential: Vec<u8>,
        /// `TPM2B_ENCRYPTED_SECRET`'s content.
        secret: Vec<u8>,
    },
    /// Issuer to machine: the certificates and values, once signed.
    Issued(Box<Issued>),
    /// Issuer to machine: a core join held for an operator.
    AwaitingApproval {
        /// SHA-256 over the kinds and public keys the issuer holds.
        fingerprint: [u8; 32],
    },
    /// Issuer to machine.
    Refused(Refusal),
    /// Joined machine to issuer: renew every certificate of one service.
    Renew {
        /// One per kind the service holds, in kind order.
        entries: Vec<RenewEntry>,
        /// Tag 4, for a node joined with attestation: the cluster key's
        /// `TPMT_SIGNATURE` over [`crate::tpm::renew_tpm_message`] of this
        /// connection's exporter (attested-join.md, "Renewal layouts").
        tpm_signature: Option<Vec<u8>>,
    },
    /// Issuer to machine: the renewed certificates.
    Renewed {
        /// One per kind renewed, kinds strictly increasing.
        certs: Vec<IssuedCert>,
        /// The issuer's clock.
        time: Duration,
    },
    /// Joined machine to issuer: a Felix assertion for the certificate's
    /// principal.
    Assert,
    /// Issuer to machine: the assertion.
    Assertion {
        /// The JWT: visible ASCII, 1 to [`MAX_JWT`] bytes.
        jwt: String,
        /// The issuer's clock.
        time: Duration,
    },
    /// Joined machine to issuer: a value stored for this node.
    Fetch(Fetch),
    /// Issuer to machine: the stored value.
    Fetched {
        /// The ciphertext, 1 to [`MAX_CIPHERTEXT`] bytes.
        ciphertext: Vec<u8>,
    },
    /// Operator to issuer: a command ([`admin`]).
    Admin(admin::Command),
    /// Issuer to operator: what came of it.
    AdminAnswer(admin::Answer),
    /// Operator to `nl-people`: a People CA certificate for the key of this
    /// connection's client certificate, for the operator's own Felix
    /// principal (sign-in.md, "Operators' certificates"). No fields: the
    /// handshake proved the key, and `nl-people` takes the principal from
    /// its list, never from the request.
    Certify,
    /// `nl-people` to operator or person: the certificate.
    Certified {
        /// The leaf, DER, 1 to [`MAX_CERT`] bytes.
        leaf: Vec<u8>,
        /// The People intermediate it chains to, DER, 1 to [`MAX_CERT`]
        /// bytes.
        intermediate: Vec<u8>,
        /// `nl-people`'s clock.
        time: Duration,
    },
    /// Person to `nl-people`, with no client certificate: a People CA
    /// certificate for the key of `csr`, for the principal of the ID
    /// token's `iss` and `sub` (sign-in.md, "The flow", step 3). Answered
    /// with Certified, or NotCertified with the reason.
    Person(Box<Person>),
    /// `nl-people` to person: why the ID token certified nothing. A wait or
    /// a frame that does not read is Refused, as for any other message.
    NotCertified(PersonRefusal),
}

/// A Person's fields.
#[derive(Clone, PartialEq, Eq)]
pub struct Person {
    /// Tag 2: the tenant, as [`valid_tenant`] has it.
    pub tenant: String,
    /// Tag 3: the ID token, 1 to [`MAX_ID_TOKEN`] bytes of visible ASCII.
    /// Never printed.
    pub token: String,
    /// Tag 4: the salt the nonce commits to.
    pub salt: [u8; PERSON_SALT_LEN],
    /// Tag 5: the PKCS#10 request for the device key, 1 to [`MAX_CSR`]
    /// bytes, read by `nl-people`.
    pub csr: Vec<u8>,
}

impl fmt::Debug for Person {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The ID token is a credential until it expires: its length only.
        f.debug_struct("Person")
            .field("tenant", &self.tenant)
            .field("token_len", &self.token.len())
            .field("csr_len", &self.csr.len())
            .finish_non_exhaustive()
    }
}

/// Why `nl-people` certified nothing for a Person (sign-in.md, Person's
/// checks), each a code on the wire, so a person's client can say what to
/// do: an unknown key, for one, means an operator must run `fx idp keys`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PersonRefusal {
    /// `1`: the tenant does not trust the token's issuer at `nl-people`.
    Unregistered,
    /// `2`: the token does not read.
    Malformed,
    /// `3`: the token names the cluster issuer, which Person never
    /// certifies.
    ClusterIssuer,
    /// `4`: no registered key of the token's `kid` and type.
    Key,
    /// `5`: the signature does not verify.
    Signature,
    /// `6`: `aud` does not hold the registered client id.
    Audience,
    /// `7`: expired, issued too long ago or ahead of `nl-people`'s clock,
    /// or living longer than the provider's bound.
    Time,
    /// `8`: the nonce does not commit to the salt and the request's key.
    Nonce,
    /// `9`: the request does not read, is not P-256, or does not verify.
    Csr,
    /// `10`: the provider's two-factor rule does not hold.
    TwoFactor,
    /// `11`: no `auth_time`, or it is more than 12 hours old.
    AuthTime,
    /// `12`: no `sub`.
    Subject,
}

impl PersonRefusal {
    /// Every reason, in code order.
    pub const ALL: [PersonRefusal; 12] = [
        PersonRefusal::Unregistered,
        PersonRefusal::Malformed,
        PersonRefusal::ClusterIssuer,
        PersonRefusal::Key,
        PersonRefusal::Signature,
        PersonRefusal::Audience,
        PersonRefusal::Time,
        PersonRefusal::Nonce,
        PersonRefusal::Csr,
        PersonRefusal::TwoFactor,
        PersonRefusal::AuthTime,
        PersonRefusal::Subject,
    ];

    /// Its code on the wire.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            PersonRefusal::Unregistered => 1,
            PersonRefusal::Malformed => 2,
            PersonRefusal::ClusterIssuer => 3,
            PersonRefusal::Key => 4,
            PersonRefusal::Signature => 5,
            PersonRefusal::Audience => 6,
            PersonRefusal::Time => 7,
            PersonRefusal::Nonce => 8,
            PersonRefusal::Csr => 9,
            PersonRefusal::TwoFactor => 10,
            PersonRefusal::AuthTime => 11,
            PersonRefusal::Subject => 12,
        }
    }

    /// The reason [`PersonRefusal::code`] names.
    #[must_use]
    pub fn from_code(code: u8) -> Option<PersonRefusal> {
        PersonRefusal::ALL.into_iter().find(|r| r.code() == code)
    }
}

impl fmt::Display for PersonRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unregistered => "the tenant does not trust this identity provider at nl-people",
            Self::Malformed => "the ID token does not read",
            Self::ClusterIssuer => "the ID token names the cluster issuer",
            Self::Key => "the ID token names no registered key: an operator must run fx idp keys",
            Self::Signature => "the ID token's signature does not verify",
            Self::Audience => "the ID token is not for the registered client",
            Self::Time => "the ID token is out of date: is this computer's clock right?",
            Self::Nonce => "the nonce does not commit to this key",
            Self::Csr => "the certificate request does not read or verify",
            Self::TwoFactor => "the ID token shows no second factor",
            Self::AuthTime => "the sign-in is older than 12 hours",
            Self::Subject => "the ID token has no subject",
        })
    }
}

/// A tenant id as `nl-people` and fx take one: 1 to [`MAX_TENANT`] of
/// letters, digits, `-`, `_` and `.`, not starting with `.`. It goes into
/// Felix's request paths as it is.
#[must_use]
pub fn valid_tenant(tenant: &str) -> bool {
    (1..=MAX_TENANT).contains(&tenant.len())
        && !tenant.starts_with('.')
        && tenant
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Why a frame could not be read.
#[derive(Debug)]
pub enum FrameError {
    /// The connection ended before a frame began.
    Closed,
    /// The connection ended inside a frame.
    Truncated,
    /// A frame of length 0.
    Empty,
    /// A frame longer than [`MAX_FRAME`].
    TooLong(u32),
    /// The read failed.
    Io(io::Error),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("the connection closed"),
            Self::Truncated => f.write_str("the connection closed inside a frame"),
            Self::Empty => f.write_str("an empty frame"),
            Self::TooLong(n) => write!(f, "a frame of {n} bytes, over {MAX_FRAME}"),
            Self::Io(e) => write!(f, "reading a frame: {e}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Why a frame is not a message. None carries the frame's bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MessageError {
    /// The records themselves are wrong.
    Record(RecordError),
    /// No type record first.
    NoType,
    /// A type this protocol does not define.
    UnknownType(u8),
    /// A tag the message's type does not define.
    UnexpectedTag {
        /// The message's type.
        message: u8,
        /// The tag.
        tag: u16,
    },
    /// A record's length is not the one its tag allows.
    WrongLength {
        /// The record's tag.
        tag: u16,
        /// Its length.
        length: usize,
    },
    /// A required tag is absent.
    Missing(u16),
    /// A protocol version other than [`PROTOCOL_VERSION`].
    BadVersion(u16),
    /// A kind value that is not a kind.
    BadKind(u8),
    /// Kinds not in strictly increasing order.
    KindsOutOfOrder,
    /// A refusal code that is not one.
    BadCode(u8),
    /// A retry delay of 0 or over [`MAX_RETRY_DELAY`].
    BadDelay(u32),
    /// A delay on a refusal that is not `retry`.
    DelayWithoutRetry,
    /// A public key that is not a P-256 SubjectPublicKeyInfo.
    BadKey,
    /// A node id that is not one lowercase DNS label.
    BadNodeId,
    /// A role code that is not one.
    BadRole(u8),
    /// A certificate record that does not split into a kind, a leaf and an
    /// intermediate of 1 to [`MAX_CERT`] bytes each.
    BadCert,
    /// An env value that is not `NAME=value` with a valid name and a
    /// printable value, names not increasing, or too many.
    BadEnv,
    /// A seed that is empty, too long or not printable ASCII.
    BadSeed,
    /// A delay this side cannot encode.
    Unencodable,
    /// An assertion that is empty, too long, or not visible ASCII.
    BadJwt,
    /// A Renewed with more certificates than one service holds.
    TooManyKinds,
    /// A Fetch for something this protocol does not define.
    BadFetch(u8),
    /// An Admin command this protocol does not define.
    BadCommand(u8),
    /// An AdminAnswer outcome this protocol does not define.
    BadOutcome(u8),
    /// An Intermediate's CA that is not cluster, internal, Raft or storage.
    BadCa(u8),
    /// An Intermediate's step this protocol does not define.
    BadStep(u8),
    /// A token lifetime outside 1 to 60 minutes.
    BadLifetime(u8),
    /// A source range that is not a prefix of its family.
    BadSource,
    /// An operator name that is not 1 to 64 visible ASCII bytes.
    BadOperator,
    /// A List table, or a row in a List's answer, that does not read.
    BadRow,
    /// A Form whose founding set is not 1, 3 or 5 distinct node ids.
    BadFounders,
    /// A machine address that is not 4 or 16 bytes.
    BadAddress,
    /// A tenant id that is not one [`valid_tenant`] takes.
    BadTenant,
    /// A Person refusal code that is not one.
    BadReason(u8),
    /// An identity provider's field that does not read: an issuer, client
    /// id, key set, lifetime or two-factor rule out of its bounds.
    BadIdp,
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Record(e) => e.fmt(f),
            Self::NoType => f.write_str("no message type first"),
            Self::UnknownType(t) => write!(f, "unknown message type {t}"),
            Self::UnexpectedTag { message, tag } => {
                write!(f, "tag {tag} is not part of message type {message}")
            }
            Self::WrongLength { tag, length } => write!(f, "tag {tag} has length {length}"),
            Self::Missing(t) => write!(f, "tag {t} is missing"),
            Self::BadVersion(v) => write!(
                f,
                "protocol version {v}, this join speaks {PROTOCOL_VERSION}"
            ),
            Self::BadKind(k) => write!(f, "unknown certificate kind {k}"),
            Self::KindsOutOfOrder => f.write_str("kinds not in order or repeated"),
            Self::BadCode(c) => write!(f, "unknown refusal code {c}"),
            Self::BadDelay(d) => write!(f, "retry delay {d}s, not 1..={MAX_RETRY_DELAY}"),
            Self::DelayWithoutRetry => f.write_str("a delay on a refusal that is not retry"),
            Self::BadKey => f.write_str("a public key that is not P-256"),
            Self::BadNodeId => f.write_str("a node id that is not a lowercase DNS label"),
            Self::BadRole(r) => write!(f, "unknown role code {r}"),
            Self::BadCert => f.write_str("a certificate record that does not read"),
            Self::BadEnv => f.write_str("an env value that does not read"),
            Self::BadSeed => f.write_str("a seed that does not read"),
            Self::Unencodable => f.write_str("a value that cannot be encoded"),
            Self::TooManyKinds => write!(f, "more than {MAX_RENEW_KINDS} kinds"),
            Self::BadJwt => f.write_str("an assertion that is not 1 to 2048 visible ASCII bytes"),
            Self::BadFetch(w) => write!(f, "unknown fetch {w}"),
            Self::BadCommand(c) => write!(f, "unknown admin command {c}"),
            Self::BadOutcome(o) => write!(f, "unknown admin outcome {o}"),
            Self::BadCa(c) => write!(f, "unknown CA {c}"),
            Self::BadStep(s) => write!(f, "unknown intermediate step {s}"),
            Self::BadLifetime(m) => write!(
                f,
                "token lifetime {m} minutes, not 1..={}",
                admin::MAX_LIFETIME_MINUTES
            ),
            Self::BadSource => f.write_str("a source range with host bits or a bad length"),
            Self::BadOperator => {
                f.write_str("an operator name that is not 1 to 64 visible ASCII bytes")
            }
            Self::BadRow => f.write_str("a list table or row that does not read"),
            Self::BadFounders => {
                f.write_str("a founding set that is not 1, 3 or 5 distinct node ids")
            }
            Self::BadAddress => f.write_str("an address that is not 4 or 16 bytes"),
            Self::BadTenant => f.write_str("a tenant id that does not read"),
            Self::BadReason(r) => write!(f, "unknown person refusal {r}"),
            Self::BadIdp => f.write_str("an identity provider's field that does not read"),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<RecordError> for MessageError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

/// Reads one frame's body.
///
/// # Errors
///
/// See [`FrameError`]. Nothing past the frame is read.
pub fn read_frame(reader: &mut impl Read) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    let got = fill(reader, &mut header)?;
    if got == 0 {
        return Err(FrameError::Closed);
    }
    if got < header.len() {
        return Err(FrameError::Truncated);
    }
    let length = u32::from_be_bytes(header);
    let n = usize::try_from(length).map_err(|_| FrameError::TooLong(length))?;
    if n == 0 {
        return Err(FrameError::Empty);
    }
    if n > MAX_FRAME {
        return Err(FrameError::TooLong(length));
    }
    let mut body = vec![0u8; n];
    if fill(reader, &mut body)? < n {
        return Err(FrameError::Truncated);
    }
    Ok(body)
}

/// Reads until `buf` is full or the reader ends; how much it read.
fn fill(reader: &mut impl Read, buf: &mut [u8]) -> Result<usize, FrameError> {
    let mut got = 0usize;
    while let Some(rest) = buf.get_mut(got..).filter(|r| !r.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => got = got.checked_add(n).ok_or(FrameError::Truncated)?,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(FrameError::Io(e)),
        }
    }
    Ok(got)
}

fn time_bytes(time: Duration) -> Result<[u8; 8], MessageError> {
    let ms = u64::try_from(time.as_millis()).map_err(|_| MessageError::Unencodable)?;
    Ok(ms.to_be_bytes())
}

impl Message {
    fn type_byte(&self) -> u8 {
        match self {
            Message::Hello { .. } => TYPE_HELLO,
            Message::Join { .. } => TYPE_JOIN,
            Message::Challenge { .. } => TYPE_CHALLENGE,
            Message::Proof { .. } => TYPE_PROOF,
            Message::Endorse { .. } => TYPE_ENDORSE,
            Message::Activate { .. } => TYPE_ACTIVATE,
            Message::Issued(_) => TYPE_ISSUED,
            Message::AwaitingApproval { .. } => TYPE_AWAITING_APPROVAL,
            Message::Refused(_) => TYPE_REFUSED,
            Message::Renew { .. } => TYPE_RENEW,
            Message::Renewed { .. } => TYPE_RENEWED,
            Message::Assert => TYPE_ASSERT,
            Message::Assertion { .. } => TYPE_ASSERTION,
            Message::Fetch(_) => TYPE_FETCH,
            Message::Fetched { .. } => TYPE_FETCHED,
            Message::Admin(_) => TYPE_ADMIN,
            Message::AdminAnswer(_) => TYPE_ADMIN_ANSWER,
            Message::Certify => TYPE_CERTIFY,
            Message::Certified { .. } => TYPE_CERTIFIED,
            Message::Person(_) => TYPE_PERSON,
            Message::NotCertified(_) => TYPE_NOT_CERTIFIED,
        }
    }

    /// The whole frame: the length, then the records. Zeroed when dropped,
    /// since a Join holds the secret.
    ///
    /// # Errors
    ///
    /// A value the layout cannot hold: kinds out of order, a delay out of
    /// range, a time past what 8 bytes of milliseconds hold.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, MessageError> {
        // The capacity is fixed up front so a secret is never left behind
        // in a buffer that grew: a Join's token secret fits in 256 bytes,
        // and a Make token's answer reserves room for its config. Nothing
        // else secret is sent.
        let secret_len = match self {
            Message::AdminAnswer(admin::Answer {
                config: Some(config),
                ..
            }) => config.expose().len(),
            _ => 0,
        };
        let mut body = Zeroizing::new(Vec::with_capacity(secret_len.saturating_add(256)));
        records::push(&mut body, TAG_TYPE, &[self.type_byte()])?;
        match self {
            Message::Hello { time } => {
                records::push(&mut body, 2, &PROTOCOL_VERSION.to_be_bytes())?;
                records::push(&mut body, 3, &time_bytes(*time)?)?;
            }
            Message::Join {
                version,
                token_id,
                secret,
            } => {
                if ![PROTOCOL_VERSION, ATTESTED_VERSION].contains(version) {
                    return Err(MessageError::BadVersion(*version));
                }
                records::push(&mut body, 2, &version.to_be_bytes())?;
                records::push(&mut body, 3, token_id)?;
                records::push(&mut body, 4, secret.expose())?;
            }
            Message::Challenge {
                nonce,
                time,
                kinds,
                attest,
            } => {
                let wire: Vec<u8> = kinds.iter().map(|k| k.wire()).collect();
                if wire.is_empty() {
                    return Err(MessageError::Unencodable);
                }
                check_kinds(&wire)?;
                records::push(&mut body, 2, nonce)?;
                records::push(&mut body, 3, &time_bytes(*time)?)?;
                records::push(&mut body, 4, &wire)?;
                if *attest {
                    records::push(&mut body, 5, &[1])?;
                }
            }
            Message::Endorse {
                ek,
                ak,
                ek_certificate,
            } => {
                for (tag, part) in [(2, ek), (3, ak)] {
                    if !(1..=MAX_TPM_PUBLIC).contains(&part.len()) {
                        return Err(MessageError::Unencodable);
                    }
                    records::push(&mut body, tag, part)?;
                }
                if let Some(cert) = ek_certificate {
                    if !(1..=MAX_EK_CERT).contains(&cert.len()) {
                        return Err(MessageError::Unencodable);
                    }
                    records::push(&mut body, 4, cert)?;
                }
            }
            Message::Activate { credential, secret } => {
                for (tag, part) in [(2, credential), (3, secret)] {
                    if !(1..=MAX_CREDENTIAL_PART).contains(&part.len()) {
                        return Err(MessageError::Unencodable);
                    }
                    records::push(&mut body, tag, part)?;
                }
            }
            Message::Proof { entries, attested } => {
                let wire: Vec<u8> = entries.iter().map(|e| e.kind.wire()).collect();
                if wire.is_empty() {
                    return Err(MessageError::Unencodable);
                }
                check_kinds(&wire)?;
                let mut content = Vec::with_capacity(entries.len().saturating_mul(ENTRY_LEN));
                for e in entries {
                    if !e.spki.starts_with(&SPKI_PREFIX) {
                        return Err(MessageError::BadKey);
                    }
                    content.push(e.kind.wire());
                    content.extend_from_slice(&e.spki);
                    content.extend_from_slice(&e.signature);
                }
                records::push(&mut body, 2, &content)?;
                if let Some(a) = attested {
                    encode_attested(&mut body, a)?;
                }
            }
            Message::Issued(issued) => encode_issued(&mut body, issued)?,
            Message::AwaitingApproval { fingerprint } => {
                records::push(&mut body, 2, fingerprint)?;
            }
            Message::Refused(refusal) => match refusal {
                Refusal::Retry(delay) => {
                    let secs = u32::try_from(delay.as_secs())
                        .ok()
                        .filter(|s| (1..=MAX_RETRY_DELAY).contains(s) && delay.subsec_nanos() == 0)
                        .ok_or(MessageError::Unencodable)?;
                    records::push(&mut body, 2, &[CODE_RETRY])?;
                    records::push(&mut body, 3, &secs.to_be_bytes())?;
                }
                Refusal::TokenRefused => records::push(&mut body, 2, &[CODE_TOKEN_REFUSED])?,
                Refusal::BadRequest => records::push(&mut body, 2, &[CODE_BAD_REQUEST])?,
            },
            Message::Renew {
                entries,
                tpm_signature,
            } => {
                encode_renew(&mut body, entries)?;
                if let Some(signature) = tpm_signature {
                    if !(1..=MAX_TPM_SIGNATURE).contains(&signature.len()) {
                        return Err(MessageError::Unencodable);
                    }
                    records::push(&mut body, 4, signature)?;
                }
            }
            Message::Renewed { certs, time } => {
                if !(1..=MAX_RENEW_KINDS).contains(&certs.len()) {
                    return Err(MessageError::Unencodable);
                }
                check_kinds(&certs.iter().map(|c| c.kind.wire()).collect::<Vec<_>>())?;
                for c in certs {
                    records::push(&mut body, TAG_RENEWED_CERTS, &cert_content(c)?)?;
                }
                records::push(&mut body, 3, &time_bytes(*time)?)?;
            }
            Message::Assert => {}
            Message::Assertion { jwt, time } => {
                if !valid_jwt(jwt.as_bytes()) {
                    return Err(MessageError::BadJwt);
                }
                records::push(&mut body, 2, jwt.as_bytes())?;
                records::push(&mut body, 3, &time_bytes(*time)?)?;
            }
            Message::Fetch(Fetch::RaftToken) => {
                records::push(&mut body, 2, &[FETCH_RAFT_TOKEN])?;
            }
            Message::Fetched { ciphertext } => {
                if !(1..=MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                    return Err(MessageError::Unencodable);
                }
                records::push(&mut body, 2, ciphertext)?;
            }
            Message::Admin(command) => admin::encode_command(&mut body, command)?,
            Message::AdminAnswer(answer) => admin::encode_answer(&mut body, answer)?,
            Message::Certify => {}
            Message::Certified {
                leaf,
                intermediate,
                time,
            } => {
                if !cert_len_ok(leaf) || !cert_len_ok(intermediate) {
                    return Err(MessageError::Unencodable);
                }
                records::push(&mut body, 2, leaf)?;
                records::push(&mut body, 3, intermediate)?;
                records::push(&mut body, 4, &time_bytes(*time)?)?;
            }
            Message::Person(person) => {
                if !valid_tenant(&person.tenant) {
                    return Err(MessageError::BadTenant);
                }
                if !valid_id_token(person.token.as_bytes()) || !csr_len_ok(&person.csr) {
                    return Err(MessageError::Unencodable);
                }
                records::push(&mut body, 2, person.tenant.as_bytes())?;
                records::push(&mut body, 3, person.token.as_bytes())?;
                records::push(&mut body, 4, &person.salt)?;
                records::push(&mut body, 5, &person.csr)?;
            }
            Message::NotCertified(reason) => {
                records::push(&mut body, 2, &[reason.code()])?;
            }
        }
        let length = u32::try_from(body.len()).map_err(|_| MessageError::Unencodable)?;
        let mut frame = Zeroizing::new(Vec::with_capacity(body.len().saturating_add(4)));
        frame.extend_from_slice(&length.to_be_bytes());
        frame.extend_from_slice(&body);
        Ok(frame)
    }

    /// Reads a frame's body as a message.
    ///
    /// # Errors
    ///
    /// See [`MessageError`].
    pub fn decode(body: &[u8]) -> Result<Message, MessageError> {
        let records = records::split(body, LAST_TAG, &[TAG_RENEWED_CERTS, TAG_CERTS, TAG_ENV])?;
        let mut fields: [Option<&[u8]>; 12] = [None; 12];
        for r in &records {
            if let Some(slot) = fields.get_mut(usize::from(r.tag)) {
                *slot = Some(r.content);
            }
        }
        let ty = match records.first() {
            Some(r) if r.tag == TAG_TYPE => match r.content {
                [ty] => *ty,
                _ => {
                    return Err(MessageError::WrongLength {
                        tag: TAG_TYPE,
                        length: r.content.len(),
                    });
                }
            },
            _ => return Err(MessageError::NoType),
        };
        let allowed: &[u16] = match ty {
            TYPE_HELLO => &[2, 3],
            TYPE_JOIN | TYPE_ENDORSE => &[2, 3, 4],
            TYPE_CHALLENGE => &[2, 3, 4, 5],
            TYPE_PROOF => &[2, 3, 4, 5, 6, 7, 8, 9, 10],
            TYPE_AWAITING_APPROVAL => &[2],
            TYPE_ACTIVATE => &[2, 3],
            TYPE_REFUSED => &[2, 3],
            TYPE_ISSUED => &[
                2,
                3,
                4,
                5,
                6,
                7,
                8,
                9,
                10,
                TAG_STORAGE_ROOT,
                TAG_SEED,
                TAG_PEOPLE_ROOT,
                TAG_CREDENTIALS_ROOT,
            ],
            TYPE_RENEW => &[2, 3, 4],
            TYPE_RENEWED | TYPE_ASSERTION => &[2, 3],
            TYPE_ASSERT | TYPE_CERTIFY => &[],
            TYPE_CERTIFIED => &[2, 3, 4],
            TYPE_PERSON => &[2, 3, 4, 5],
            TYPE_NOT_CERTIFIED => &[2],
            TYPE_FETCH | TYPE_FETCHED => &[2],
            TYPE_ADMIN => &[2, 3, 4, 5, 6, 7, 8],
            TYPE_ADMIN_ANSWER => &[2, 3, 4, 5, 6, 7],
            _ => return Err(MessageError::UnknownType(ty)),
        };
        // Only Renewed's tag 2 repeats: `split` let it through for any type.
        if ty != TYPE_RENEWED
            && records.windows(2).any(
                |w| matches!(w, [a, b] if a.tag == TAG_RENEWED_CERTS && b.tag == TAG_RENEWED_CERTS),
            )
        {
            return Err(MessageError::Record(RecordError::Duplicate(
                TAG_RENEWED_CERTS,
            )));
        }
        // Issued's tags 9 and 10 repeat; nowhere else does either.
        if ty != TYPE_ISSUED
            && records.windows(2).any(|w| {
                matches!(w, [a, b] if a.tag == b.tag && (a.tag == TAG_CERTS || a.tag == TAG_ENV))
            })
        {
            return Err(MessageError::Record(RecordError::Duplicate(TAG_CERTS)));
        }
        if let Some(r) = records.iter().skip(1).find(|r| !allowed.contains(&r.tag)) {
            return Err(MessageError::UnexpectedTag {
                message: ty,
                tag: r.tag,
            });
        }
        let get = |tag: u16| -> Result<&[u8], MessageError> {
            fields
                .get(usize::from(tag))
                .copied()
                .flatten()
                .ok_or(MessageError::Missing(tag))
        };

        if ty == TYPE_ISSUED {
            return decode_issued(records.get(1..).unwrap_or_default());
        }
        if ty == TYPE_RENEWED {
            return decode_renewed(records.get(1..).unwrap_or_default());
        }
        match ty {
            TYPE_HELLO => {
                version(exact::<2>(2, get(2)?)?)?;
                Ok(Message::Hello {
                    time: time(exact::<8>(3, get(3)?)?),
                })
            }
            TYPE_JOIN => {
                let token_id = exact::<16>(3, get(3)?)?;
                let secret = Zeroizing::new(exact::<32>(4, get(4)?)?);
                let version = u16::from_be_bytes(exact::<2>(2, get(2)?)?);
                if ![PROTOCOL_VERSION, ATTESTED_VERSION].contains(&version) {
                    return Err(MessageError::BadVersion(version));
                }
                Ok(Message::Join {
                    version,
                    token_id,
                    secret: TokenSecret::new(*secret),
                })
            }
            TYPE_CHALLENGE => {
                let nonce = exact::<32>(2, get(2)?)?;
                let time = time(exact::<8>(3, get(3)?)?);
                let wire = get(4)?;
                if !(1..=Kind::ALL.len()).contains(&wire.len()) {
                    return Err(MessageError::WrongLength {
                        tag: 4,
                        length: wire.len(),
                    });
                }
                check_kinds(wire)?;
                let kinds = wire
                    .iter()
                    .map(|&b| Kind::from_wire(b).ok_or(MessageError::BadKind(b)))
                    .collect::<Result<_, _>>()?;
                let attest = match fields.get(5).copied().flatten() {
                    None => false,
                    Some([1]) => true,
                    Some(other) => {
                        return Err(MessageError::WrongLength {
                            tag: 5,
                            length: other.len(),
                        });
                    }
                };
                Ok(Message::Challenge {
                    nonce,
                    time,
                    kinds,
                    attest,
                })
            }
            TYPE_PROOF => {
                let Message::Proof { entries, .. } = decode_proof(get(2)?)? else {
                    return Err(MessageError::NoType);
                };
                Ok(Message::Proof {
                    entries,
                    attested: decode_attested(&fields)?,
                })
            }
            TYPE_ENDORSE => {
                let part = |tag: u16, max: usize| -> Result<Vec<u8>, MessageError> {
                    let bytes = get(tag)?;
                    if !(1..=max).contains(&bytes.len()) {
                        return Err(MessageError::WrongLength {
                            tag,
                            length: bytes.len(),
                        });
                    }
                    Ok(bytes.to_vec())
                };
                Ok(Message::Endorse {
                    ek: part(2, MAX_TPM_PUBLIC)?,
                    ak: part(3, MAX_TPM_PUBLIC)?,
                    ek_certificate: match fields.get(4).copied().flatten() {
                        Some(_) => Some(part(4, MAX_EK_CERT)?),
                        None => None,
                    },
                })
            }
            TYPE_ACTIVATE => {
                let part = |tag: u16| -> Result<Vec<u8>, MessageError> {
                    let bytes = get(tag)?;
                    if !(1..=MAX_CREDENTIAL_PART).contains(&bytes.len()) {
                        return Err(MessageError::WrongLength {
                            tag,
                            length: bytes.len(),
                        });
                    }
                    Ok(bytes.to_vec())
                };
                Ok(Message::Activate {
                    credential: part(2)?,
                    secret: part(3)?,
                })
            }
            TYPE_AWAITING_APPROVAL => Ok(Message::AwaitingApproval {
                fingerprint: exact::<32>(2, get(2)?)?,
            }),
            TYPE_RENEW => {
                let tpm_signature = match fields.get(4).copied().flatten() {
                    Some(s) if (1..=MAX_TPM_SIGNATURE).contains(&s.len()) => Some(s.to_vec()),
                    Some(s) => {
                        return Err(MessageError::WrongLength {
                            tag: 4,
                            length: s.len(),
                        });
                    }
                    None => None,
                };
                decode_renew(get(2)?, get(3)?, tpm_signature)
            }
            TYPE_ASSERT => Ok(Message::Assert),
            TYPE_CERTIFY => Ok(Message::Certify),
            TYPE_CERTIFIED => {
                let cert = |tag: u16| -> Result<Vec<u8>, MessageError> {
                    let der = get(tag)?;
                    if !cert_len_ok(der) {
                        return Err(MessageError::WrongLength {
                            tag,
                            length: der.len(),
                        });
                    }
                    Ok(der.to_vec())
                };
                Ok(Message::Certified {
                    leaf: cert(2)?,
                    intermediate: cert(3)?,
                    time: time(exact::<8>(4, get(4)?)?),
                })
            }
            TYPE_PERSON => {
                let tenant = std::str::from_utf8(get(2)?).map_err(|_| MessageError::BadTenant)?;
                if !valid_tenant(tenant) {
                    return Err(MessageError::BadTenant);
                }
                let token = get(3)?;
                if !valid_id_token(token) {
                    return Err(MessageError::WrongLength {
                        tag: 3,
                        length: token.len(),
                    });
                }
                let csr = get(5)?;
                if !csr_len_ok(csr) {
                    return Err(MessageError::WrongLength {
                        tag: 5,
                        length: csr.len(),
                    });
                }
                Ok(Message::Person(Box::new(Person {
                    tenant: tenant.to_owned(),
                    token: String::from_utf8(token.to_vec())
                        .map_err(|_| MessageError::Unencodable)?,
                    salt: exact::<PERSON_SALT_LEN>(4, get(4)?)?,
                    csr: csr.to_vec(),
                })))
            }
            TYPE_NOT_CERTIFIED => {
                let [code] = exact::<1>(2, get(2)?)?;
                Ok(Message::NotCertified(
                    PersonRefusal::from_code(code).ok_or(MessageError::BadReason(code))?,
                ))
            }
            TYPE_ASSERTION => {
                let jwt = get(2)?;
                if !valid_jwt(jwt) {
                    return Err(MessageError::BadJwt);
                }
                Ok(Message::Assertion {
                    jwt: String::from_utf8(jwt.to_vec()).map_err(|_| MessageError::BadJwt)?,
                    time: time(exact::<8>(3, get(3)?)?),
                })
            }
            TYPE_FETCH => match exact::<1>(2, get(2)?)? {
                [FETCH_RAFT_TOKEN] => Ok(Message::Fetch(Fetch::RaftToken)),
                [other] => Err(MessageError::BadFetch(other)),
            },
            TYPE_FETCHED => {
                let ciphertext = get(2)?;
                if !(1..=MAX_CIPHERTEXT).contains(&ciphertext.len()) {
                    return Err(MessageError::WrongLength {
                        tag: 2,
                        length: ciphertext.len(),
                    });
                }
                Ok(Message::Fetched {
                    ciphertext: ciphertext.to_vec(),
                })
            }
            TYPE_ADMIN => Ok(Message::Admin(admin::decode_command(&fields)?)),
            TYPE_ADMIN_ANSWER => Ok(Message::AdminAnswer(admin::decode_answer(&fields)?)),
            _ => {
                let [code] = exact::<1>(2, get(2)?)?;
                let delay = fields.get(3).copied().flatten();
                let refusal = match code {
                    CODE_RETRY => {
                        let secs = u32::from_be_bytes(exact::<4>(
                            3,
                            delay.ok_or(MessageError::Missing(3))?,
                        )?);
                        if !(1..=MAX_RETRY_DELAY).contains(&secs) {
                            return Err(MessageError::BadDelay(secs));
                        }
                        Refusal::Retry(Duration::from_secs(u64::from(secs)))
                    }
                    CODE_TOKEN_REFUSED | CODE_BAD_REQUEST if delay.is_some() => {
                        return Err(MessageError::DelayWithoutRetry);
                    }
                    CODE_TOKEN_REFUSED => Refusal::TokenRefused,
                    CODE_BAD_REQUEST => Refusal::BadRequest,
                    other => return Err(MessageError::BadCode(other)),
                };
                Ok(Message::Refused(refusal))
            }
        }
    }
}

fn decode_proof(content: &[u8]) -> Result<Message, MessageError> {
    let (chunks, rest) = content.as_chunks::<ENTRY_LEN>();
    if !rest.is_empty() || !(1..=Kind::ALL.len()).contains(&chunks.len()) {
        return Err(MessageError::WrongLength {
            tag: 2,
            length: content.len(),
        });
    }
    let mut entries = Vec::with_capacity(chunks.len());
    let mut kinds = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let (&kind, rest) = chunk.split_first().ok_or(MessageError::BadKey)?;
        let (spki, signature) = rest
            .split_at_checked(SPKI_LEN)
            .ok_or(MessageError::BadKey)?;
        let spki: [u8; SPKI_LEN] = spki.try_into().map_err(|_| MessageError::BadKey)?;
        if !spki.starts_with(&SPKI_PREFIX) {
            return Err(MessageError::BadKey);
        }
        kinds.push(kind);
        entries.push(ProofEntry {
            kind: Kind::from_wire(kind).ok_or(MessageError::BadKind(kind))?,
            spki,
            signature: signature.try_into().map_err(|_| MessageError::BadKey)?,
        });
    }
    check_kinds(&kinds)?;
    Ok(Message::Proof {
        entries,
        attested: None,
    })
}

fn role_wire(role: Role) -> u8 {
    match role {
        Role::Core => 1,
        Role::Storage => 2,
        Role::Worker => 3,
    }
}

fn role_from_wire(code: u8) -> Result<Role, MessageError> {
    [Role::Core, Role::Storage, Role::Worker]
        .into_iter()
        .find(|&r| role_wire(r) == code)
        .ok_or(MessageError::BadRole(code))
}

/// One lowercase DNS label: letters, digits and hyphens, 1 to 63 bytes, not
/// starting or ending with a hyphen. The node id names the machine in
/// certificates (join.md, "Certificates per role").
#[must_use]
pub fn valid_node_id(id: &str) -> bool {
    let b = id.as_bytes();
    (1..=MAX_NODE_ID).contains(&b.len())
        && b.iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
}

/// An env name: an uppercase letter, then uppercase letters, digits and
/// underscores, at most [`MAX_ENV_NAME`] bytes.
#[must_use]
pub fn valid_env_name(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() <= MAX_ENV_NAME
        && b.first().is_some_and(u8::is_ascii_uppercase)
        && b.iter()
            .all(|&c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}

/// An env value as the init takes it: printable ASCII, under 1 KiB.
#[must_use]
pub fn valid_env_value(value: &str) -> bool {
    value.len() <= MAX_ENV_VALUE && value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn cert_len_ok(der: &[u8]) -> bool {
    (1..=MAX_CERT).contains(&der.len())
}

fn encode_issued(body: &mut Vec<u8>, issued: &Issued) -> Result<(), MessageError> {
    if !valid_node_id(&issued.node_id) {
        return Err(MessageError::BadNodeId);
    }
    records::push(body, 2, issued.node_id.as_bytes())?;
    records::push(body, 3, &[role_wire(issued.role)])?;
    records::push(body, 4, &issued.incarnation)?;
    records::push(body, 5, &time_bytes(issued.time)?)?;
    for (tag, root) in [
        (6, &issued.cluster_root),
        (7, &issued.internal_root),
        (8, &issued.raft_root),
    ] {
        if !cert_len_ok(root) {
            return Err(MessageError::BadCert);
        }
        records::push(body, tag, root)?;
    }
    let kinds: Vec<u8> = issued.certs.iter().map(|c| c.kind.wire()).collect();
    if kinds.is_empty() {
        return Err(MessageError::Missing(TAG_CERTS));
    }
    check_kinds(&kinds)?;
    for c in &issued.certs {
        records::push(body, TAG_CERTS, &cert_content(c)?)?;
    }
    check_env(issued.env.iter().map(|(n, v)| (n.as_str(), v.as_str())))?;
    for (name, value) in &issued.env {
        let line = format!("{name}={value}");
        records::push(body, TAG_ENV, line.as_bytes())?;
    }
    if !cert_len_ok(&issued.storage_root) {
        return Err(MessageError::BadCert);
    }
    records::push(body, TAG_STORAGE_ROOT, &issued.storage_root)?;
    if let Some(seed) = &issued.seed {
        if !valid_seed(seed) {
            return Err(MessageError::BadSeed);
        }
        records::push(body, TAG_SEED, seed)?;
    }
    if let Some(people) = &issued.people_root {
        if !cert_len_ok(people) {
            return Err(MessageError::BadCert);
        }
        records::push(body, TAG_PEOPLE_ROOT, people)?;
    }
    if !cert_len_ok(&issued.credentials_root) {
        return Err(MessageError::BadCert);
    }
    records::push(body, TAG_CREDENTIALS_ROOT, &issued.credentials_root)?;
    Ok(())
}

fn check_env<'a>(env: impl Iterator<Item = (&'a str, &'a str)>) -> Result<(), MessageError> {
    let mut previous: Option<&str> = None;
    let mut count = 0usize;
    for (name, value) in env {
        count = count.checked_add(1).ok_or(MessageError::BadEnv)?;
        if count > MAX_ENV
            || !valid_env_name(name)
            || !valid_env_value(value)
            || previous.is_some_and(|p| p >= name)
        {
            return Err(MessageError::BadEnv);
        }
        previous = Some(name);
    }
    Ok(())
}

fn decode_issued(records: &[records::Record<'_>]) -> Result<Message, MessageError> {
    let one = |tag: u16| -> Result<&[u8], MessageError> {
        records
            .iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(MessageError::Missing(tag))
    };
    let node_id = std::str::from_utf8(one(2)?)
        .ok()
        .filter(|id| valid_node_id(id))
        .ok_or(MessageError::BadNodeId)?
        .to_owned();
    let [role] = exact::<1>(3, one(3)?)?;
    let role = role_from_wire(role)?;
    let incarnation = exact::<16>(4, one(4)?)?;
    let time = time(exact::<8>(5, one(5)?)?);
    let root = |tag: u16| -> Result<Vec<u8>, MessageError> {
        let der = one(tag)?;
        if !cert_len_ok(der) {
            return Err(MessageError::WrongLength {
                tag,
                length: der.len(),
            });
        }
        Ok(der.to_vec())
    };
    let (cluster_root, internal_root, raft_root) = (root(6)?, root(7)?, root(8)?);

    let certs = read_certs(records, TAG_CERTS)?;
    if certs.is_empty() {
        return Err(MessageError::Missing(TAG_CERTS));
    }

    let mut env = Vec::new();
    for r in records.iter().filter(|r| r.tag == TAG_ENV) {
        // Before the push: an empty value is 5 bytes here and 48 in the list.
        if env.len() >= MAX_ENV {
            return Err(MessageError::BadEnv);
        }
        let line = std::str::from_utf8(r.content).map_err(|_| MessageError::BadEnv)?;
        let (name, value) = line.split_once('=').ok_or(MessageError::BadEnv)?;
        env.push((name.to_owned(), value.to_owned()));
    }
    check_env(env.iter().map(|(n, v)| (n.as_str(), v.as_str())))?;
    let storage_root = root(TAG_STORAGE_ROOT)?;

    let seed = match records.iter().find(|r| r.tag == TAG_SEED) {
        Some(r) if valid_seed(r.content) => Some(r.content.to_vec()),
        Some(_) => return Err(MessageError::BadSeed),
        None => None,
    };
    let people_root = records
        .iter()
        .any(|r| r.tag == TAG_PEOPLE_ROOT)
        .then(|| root(TAG_PEOPLE_ROOT))
        .transpose()?;
    let credentials_root = root(TAG_CREDENTIALS_ROOT)?;

    Ok(Message::Issued(Box::new(Issued {
        node_id,
        role,
        incarnation,
        time,
        cluster_root,
        internal_root,
        raft_root,
        storage_root,
        credentials_root,
        certs,
        env,
        seed,
        people_root,
    })))
}

/// One kind's certificates as Issued's tag 9 and Renewed's tag 2 carry
/// them: the kind, the leaf's length in 2 bytes, the leaf, the intermediate.
fn cert_content(c: &IssuedCert) -> Result<Vec<u8>, MessageError> {
    if !cert_len_ok(&c.leaf) || !cert_len_ok(&c.intermediate) {
        return Err(MessageError::BadCert);
    }
    let leaf_len = u16::try_from(c.leaf.len()).map_err(|_| MessageError::BadCert)?;
    let mut content = Vec::with_capacity(
        c.leaf
            .len()
            .saturating_add(c.intermediate.len())
            .saturating_add(3),
    );
    content.push(c.kind.wire());
    content.extend_from_slice(&leaf_len.to_be_bytes());
    content.extend_from_slice(&c.leaf);
    content.extend_from_slice(&c.intermediate);
    Ok(content)
}

/// Every `tag` record as one kind's certificates, kinds strictly increasing.
fn read_certs(records: &[records::Record<'_>], tag: u16) -> Result<Vec<IssuedCert>, MessageError> {
    let mut certs = Vec::new();
    let mut kinds = Vec::new();
    for r in records.iter().filter(|r| r.tag == tag) {
        // One more than there are kinds cannot be strictly increasing.
        if kinds.len() >= Kind::ALL.len() {
            return Err(MessageError::KindsOutOfOrder);
        }
        let (&kind, rest) = r.content.split_first().ok_or(MessageError::BadCert)?;
        let (leaf_len, rest) = rest.split_first_chunk::<2>().ok_or(MessageError::BadCert)?;
        let (leaf, intermediate) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*leaf_len)))
            .ok_or(MessageError::BadCert)?;
        if !cert_len_ok(leaf) || !cert_len_ok(intermediate) {
            return Err(MessageError::BadCert);
        }
        kinds.push(kind);
        certs.push(IssuedCert {
            kind: Kind::from_wire(kind).ok_or(MessageError::BadKind(kind))?,
            leaf: leaf.to_vec(),
            intermediate: intermediate.to_vec(),
        });
    }
    check_kinds(&kinds)?;
    Ok(certs)
}

fn decode_renewed(records: &[records::Record<'_>]) -> Result<Message, MessageError> {
    let certs = read_certs(records, TAG_RENEWED_CERTS)?;
    if certs.is_empty() {
        return Err(MessageError::Missing(TAG_RENEWED_CERTS));
    }
    if certs.len() > MAX_RENEW_KINDS {
        return Err(MessageError::TooManyKinds);
    }
    let time = records
        .iter()
        .find(|r| r.tag == 3)
        .ok_or(MessageError::Missing(3))?;
    Ok(Message::Renewed {
        certs,
        time: self::time(exact::<8>(3, time.content)?),
    })
}

fn encode_renew(body: &mut Vec<u8>, entries: &[RenewEntry]) -> Result<(), MessageError> {
    if !(1..=MAX_RENEW_KINDS).contains(&entries.len()) {
        return Err(MessageError::Unencodable);
    }
    check_kinds(&entries.iter().map(|e| e.kind.wire()).collect::<Vec<_>>())?;
    let mut content = Vec::with_capacity(entries.len().saturating_mul(RENEW_ENTRY_LEN));
    let mut signatures = Vec::with_capacity(entries.len().saturating_mul(SIGNATURE_LEN));
    for e in entries {
        if !e.current_spki.starts_with(&SPKI_PREFIX) || !e.spki.starts_with(&SPKI_PREFIX) {
            return Err(MessageError::BadKey);
        }
        content.push(e.kind.wire());
        content.extend_from_slice(&e.serial);
        content.extend_from_slice(&e.current_spki);
        content.extend_from_slice(&e.spki);
        content.extend_from_slice(&e.new_signature);
        signatures.extend_from_slice(&e.current_signature);
    }
    records::push(body, 2, &content)?;
    records::push(body, 3, &signatures)?;
    Ok(())
}

fn decode_renew(
    content: &[u8],
    signatures: &[u8],
    tpm_signature: Option<Vec<u8>>,
) -> Result<Message, MessageError> {
    let (chunks, rest) = content.as_chunks::<RENEW_ENTRY_LEN>();
    if !rest.is_empty() || !(1..=MAX_RENEW_KINDS).contains(&chunks.len()) {
        return Err(MessageError::WrongLength {
            tag: 2,
            length: content.len(),
        });
    }
    let (sigs, rest) = signatures.as_chunks::<SIGNATURE_LEN>();
    if !rest.is_empty() || sigs.len() != chunks.len() {
        return Err(MessageError::WrongLength {
            tag: 3,
            length: signatures.len(),
        });
    }
    let mut entries = Vec::with_capacity(chunks.len());
    let mut kinds = Vec::with_capacity(chunks.len());
    for (chunk, current_signature) in chunks.iter().zip(sigs) {
        let (&kind, rest) = chunk.split_first().ok_or(MessageError::BadKey)?;
        let (serial, rest) = rest.split_first_chunk::<16>().ok_or(MessageError::BadKey)?;
        let (current_spki, rest) = rest
            .split_first_chunk::<SPKI_LEN>()
            .ok_or(MessageError::BadKey)?;
        let (spki, new_signature) = rest
            .split_first_chunk::<SPKI_LEN>()
            .ok_or(MessageError::BadKey)?;
        if !current_spki.starts_with(&SPKI_PREFIX) || !spki.starts_with(&SPKI_PREFIX) {
            return Err(MessageError::BadKey);
        }
        kinds.push(kind);
        entries.push(RenewEntry {
            kind: Kind::from_wire(kind).ok_or(MessageError::BadKind(kind))?,
            serial: *serial,
            current_spki: *current_spki,
            spki: *spki,
            new_signature: new_signature.try_into().map_err(|_| MessageError::BadKey)?,
            current_signature: *current_signature,
        });
    }
    check_kinds(&kinds)?;
    Ok(Message::Renew {
        entries,
        tpm_signature,
    })
}

/// An assertion as the wire carries it: 1 to [`MAX_JWT`] bytes of visible
/// ASCII. A JWT is base64url and dots, so nothing else need pass.
fn valid_jwt(jwt: &[u8]) -> bool {
    (1..=MAX_JWT).contains(&jwt.len()) && jwt.iter().all(u8::is_ascii_graphic)
}

fn valid_id_token(token: &[u8]) -> bool {
    (1..=MAX_ID_TOKEN).contains(&token.len()) && token.iter().all(u8::is_ascii_graphic)
}

fn csr_len_ok(csr: &[u8]) -> bool {
    (1..=MAX_CSR).contains(&csr.len())
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], MessageError> {
    content.try_into().map_err(|_| MessageError::WrongLength {
        tag,
        length: content.len(),
    })
}

fn encode_attested(body: &mut Vec<u8>, a: &Attested) -> Result<(), MessageError> {
    let bounded = |bytes: &[u8], max: usize| (1..=max).contains(&bytes.len());
    if !bounded(&a.quote, MAX_TPM_ATTEST)
        || !bounded(&a.certify, MAX_TPM_ATTEST)
        || !bounded(&a.quote_signature, MAX_TPM_SIGNATURE)
        || !bounded(&a.certify_signature, MAX_TPM_SIGNATURE)
        || !bounded(&a.event_log, MAX_EVENT_LOG)
        || !bounded(&a.cluster_key, MAX_TPM_PUBLIC)
    {
        return Err(MessageError::Unencodable);
    }
    let pcrs = a.pcrs.concat();
    records::push(body, 3, &a.secret)?;
    records::push(body, 4, &a.quote)?;
    records::push(body, 5, &a.quote_signature)?;
    records::push(body, 6, &pcrs)?;
    records::push(body, 7, &a.event_log)?;
    records::push(body, 8, &a.cluster_key)?;
    records::push(body, 9, &a.certify)?;
    records::push(body, 10, &a.certify_signature)?;
    Ok(())
}

/// A Proof's tags 3 to 10: all of them, or none.
fn decode_attested(fields: &[Option<&[u8]>]) -> Result<Option<Box<Attested>>, MessageError> {
    let field = |tag: u16| fields.get(usize::from(tag)).copied().flatten();
    if (3..=10).all(|t| field(t).is_none()) {
        return Ok(None);
    }
    let get = |tag: u16, max: usize| -> Result<Vec<u8>, MessageError> {
        let bytes = field(tag).ok_or(MessageError::Missing(tag))?;
        if !(1..=max).contains(&bytes.len()) {
            return Err(MessageError::WrongLength {
                tag,
                length: bytes.len(),
            });
        }
        Ok(bytes.to_vec())
    };
    // Read in tag order, so the first missing tag is the one named.
    let secret = exact::<32>(3, field(3).ok_or(MessageError::Missing(3))?)?;
    let quote = get(4, MAX_TPM_ATTEST)?;
    let quote_signature = get(5, MAX_TPM_SIGNATURE)?;
    let pcr_bytes = exact::<128>(6, field(6).ok_or(MessageError::Missing(6))?)?;
    let mut pcrs = [[0u8; 32]; 4];
    for (out, chunk) in pcrs.iter_mut().zip(pcr_bytes.as_chunks::<32>().0) {
        *out = *chunk;
    }
    Ok(Some(Box::new(Attested {
        secret,
        quote,
        quote_signature,
        pcrs,
        event_log: get(7, MAX_EVENT_LOG)?,
        cluster_key: get(8, MAX_TPM_PUBLIC)?,
        certify: get(9, MAX_TPM_ATTEST)?,
        certify_signature: get(10, MAX_TPM_SIGNATURE)?,
    })))
}

fn version(bytes: [u8; 2]) -> Result<(), MessageError> {
    match u16::from_be_bytes(bytes) {
        PROTOCOL_VERSION => Ok(()),
        v => Err(MessageError::BadVersion(v)),
    }
}

fn time(bytes: [u8; 8]) -> Duration {
    Duration::from_millis(u64::from_be_bytes(bytes))
}

/// Kinds as wire bytes: each a kind, strictly increasing.
fn check_kinds(wire: &[u8]) -> Result<(), MessageError> {
    if let Some(&b) = wire.iter().find(|&&b| Kind::from_wire(b).is_none()) {
        return Err(MessageError::BadKind(b));
    }
    if wire.windows(2).any(|w| matches!(w, [a, b] if a >= b)) {
        return Err(MessageError::KindsOutOfOrder);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
