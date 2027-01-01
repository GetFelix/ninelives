//! The certificates the issuer signs (issuer.md, "The certificates it
//! signs"): one profile, one code path per field, no options, and every
//! certificate read back and checked field by field before it leaves (I5).
//!
//! The names on each kind come from the registry's Start entry and the node's
//! own record, never from a request (join.md, "Certificates per role").

use std::fmt;
use std::net::IpAddr;

use ninelives_join::answer::{Ca, MAX_LEAF_LIFETIME, ca_for, ekus_for, raft_member_uri};
use ninelives_join::der::{self as join_der, Cert, ECDSA_WITH_SHA256};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::state::Role;
use ninelives_join::wire::Kind;
use ninelives_join::wire::admin::Ca as AdminCa;
use ring::rand::SecureRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use rustls_pki_types::{CertificateDer, ServerName, SignatureVerificationAlgorithm, UnixTime};
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, KeyUsage, VerifiedPath};

use crate::der::{
    self, BIT_STRING, BOOLEAN, DNS_NAME, DerError, EXTENSIONS, INTEGER, IP_ADDRESS, KEY_ID,
    OCTET_STRING, OID, PRINTABLE_STRING, SEQUENCE, SET, URI, UTF8_STRING, VERSION,
};
use crate::entry::{Hash, Id, Start};
use crate::service::Service;

static ALGS: &[&dyn SignatureVerificationAlgorithm] = &[webpki::ring::ECDSA_P256_SHA256];

/// How far before the issuer's time a certificate starts, for clocks a little
/// behind (issuer.md: `notBefore` the issuer's time minus 5 minutes).
pub const BACKDATE: u64 = 5 * 60;
/// The longest a certificate lives from the issuer's time.
pub const LIFETIME: u64 = 24 * 3600;
/// The shortest leaf lifetime a development issuer may be provisioned with,
/// for tests of renewal (renew.md, slice 5): a production issuer has only
/// [`LIFETIME`].
pub const MIN_TEST_LIFETIME: u64 = 600;

pub(crate) const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_SERIAL_NUMBER: &[u8] = &[0x55, 0x04, 0x05];
pub(crate) const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
pub(crate) const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
pub(crate) const OID_EKU: &[u8] = &[0x55, 0x1d, 0x25];
pub(crate) const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
const OID_AKI: &[u8] = &[0x55, 0x1d, 0x23];
pub(crate) const OID_SKI: &[u8] = &[0x55, 0x1d, 0x0e];
/// basicConstraints with `cA` left at its default, false: an empty SEQUENCE.
pub(crate) const BASIC_CONSTRAINTS_LEAF: &[u8] = &[0x30, 0x00];
/// keyUsage `digitalSignature` only: one bit, seven unused.
pub(crate) const KEY_USAGE_DIGITAL_SIGNATURE: &[u8] = &[0x03, 0x02, 0x07, 0x80];
/// The prefix of Felix's principal URI (felix-common's TLS binding).
pub const PRINCIPAL_URI_PREFIX: &str = "felix:principal:";

/// Lowercase hex.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        // Writing to a String cannot fail.
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Felix's principal id: lowercase hex SHA-256 of `iss|sub`
/// (felix-controlplane-service, `auth/principal.rs`).
#[must_use]
pub fn principal_id(iss: &str, sub: &str) -> String {
    let mut h = Sha256::new();
    h.update(iss.as_bytes());
    h.update(b"|");
    h.update(sub.as_bytes());
    hex(&h.finalize())
}

/// A service's principal subject on one incarnation of a node (0009):
/// `nl/<node>/<incarnation hex>/<service>`.
#[must_use]
pub fn subject(node: &str, incarnation: &Id, service: Service) -> String {
    format!("nl/{node}/{}/{}", hex(incarnation), service.name())
}

/// One subject alternative name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Name {
    /// A dNSName.
    Dns(String),
    /// A uniformResourceIdentifier.
    Uri(String),
    /// An iPAddress.
    Ip(IpAddr),
}

/// What a Raft member's certificates name besides the node id
/// (formation.md): its member number in the group the cluster id
/// names, and its fixed address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member<'a> {
    /// `FELIX_RAFT_CLUSTER_ID`, from the cluster's `config` env.
    pub cluster: &'a str,
    /// Its Raft member number.
    pub number: u64,
    /// The address its peers dial.
    pub address: IpAddr,
}

/// The names on a kind's certificate, in order (join.md, "Certificates per
/// role"). A principal's certificate carries its one URI and nothing else.
/// A core node that is a Raft member (`member`) also has its address on
/// the Raft and API certificates, and its member name on the Raft one,
/// which Felix's peer mTLS checks (felix#2802). A machine with a fixed
/// `address` has it on the broker's internal certificate, which its peers
/// dial it at, and a storage machine on the client listener's too, which
/// clients dial it at (formation.md, "A broker's own address").
#[must_use]
pub fn names(
    kind: Kind,
    role: Role,
    node: &str,
    incarnation: &Id,
    start: &Start,
    member: Option<&Member<'_>>,
    address: Option<IpAddr>,
) -> Vec<Name> {
    let principal = || {
        let sub = subject(node, incarnation, Service::of(kind));
        Name::Uri(format!(
            "{PRINCIPAL_URI_PREFIX}{}",
            principal_id(&start.issuer, &sub)
        ))
    };
    let dns = |s: &str| Name::Dns(s.to_owned());
    match kind {
        Kind::FelixdClient
        | Kind::BrokerControlPlaneClient
        | Kind::CredentialsClient
        | Kind::FiguresClient
        | Kind::TunnelClient
        | Kind::VmQemuClient
        | Kind::StorageLocalClient
        | Kind::GuestDhcpClient
        | Kind::FelixdSystemClient
        | Kind::VmConsoleClient
        | Kind::LinksClient
        | Kind::AppsClient
        | Kind::StorageReplicatedClient
        | Kind::StorageBoxClient
        | Kind::VmGuestClient => vec![principal()],
        // A core broker is internal-only and never carries the cluster's
        // broker name, nor the address clients would dial.
        Kind::BrokerTls if role == Role::Storage => {
            [vec![dns(node), dns(&start.broker)], ip(address)].concat()
        }
        Kind::BrokerInternal => [vec![dns(node)], ip(address)].concat(),
        Kind::BrokerTls | Kind::StoragePeer | Kind::Credentials => vec![dns(node)],
        Kind::ControlPlaneRaft => match member {
            Some(m) => vec![
                dns(node),
                Name::Uri(raft_member_uri(m.cluster, m.number)),
                Name::Ip(m.address),
            ],
            None => vec![dns(node)],
        },
        Kind::ControlPlaneApi => match member {
            Some(m) => vec![dns(&start.control_plane), dns(node), Name::Ip(m.address)],
            None => vec![dns(&start.control_plane), dns(node)],
        },
    }
}

/// The iPAddress name for `address`, if there is one.
fn ip(address: Option<IpAddr>) -> Vec<Name> {
    address.into_iter().map(Name::Ip).collect()
}

/// An address as an iPAddress holds it: 4 or 16 bytes.
fn ip_bytes(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// A fresh serial: 16 random bytes, first bit cleared, never zero.
///
/// # Errors
///
/// The system's randomness failed.
pub fn fresh_serial(rng: &dyn SecureRandom) -> Result<Id, ring::error::Unspecified> {
    for _ in 0..4 {
        let mut serial = [0u8; 16];
        rng.fill(&mut serial)?;
        if let Some(first) = serial.first_mut() {
            *first &= 0x7f;
        }
        if serial.iter().any(|b| *b != 0) {
            return Ok(serial);
        }
    }
    Err(ring::error::Unspecified)
}

/// Why a CA's certificates and key were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaError {
    /// The root is not a self-signed P-256 CA, or not the one Start pins.
    Root,
    /// The intermediate is not a P-256 CA signed by the root, or has no
    /// subjectKeyIdentifier.
    Intermediate,
    /// The private key does not read, or is not the intermediate's.
    Key,
}

impl fmt::Display for CaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CaError::Root => "the root is not the pinned self-signed P-256 CA",
            CaError::Intermediate => {
                "the intermediate is not a P-256 CA signed by the root with a key id"
            }
            CaError::Key => "the private key is not the intermediate's",
        })
    }
}

impl std::error::Error for CaError {}

/// One CA's active intermediate and its key, with the root it chains to.
pub struct CaKey {
    pair: EcdsaKeyPair,
    root: Vec<u8>,
    intermediate: Vec<u8>,
    subject: Vec<u8>,
    key_id: Vec<u8>,
    not_before: u64,
    not_after: u64,
}

impl fmt::Debug for CaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaKey")
            .field("key_id", &hex(&self.key_id))
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

fn p256_point(spki: &[u8]) -> Option<&[u8]> {
    if spki.len() != SPKI_LEN {
        return None;
    }
    spki.strip_prefix(&SPKI_PREFIX)
}

fn signed_by(cert: &Cert<'_>, spki: &[u8]) -> bool {
    p256_point(spki).is_some_and(|point| {
        cert.signature_alg == ECDSA_WITH_SHA256
            && UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
                .verify(cert.tbs, cert.signature)
                .is_ok()
    })
}

impl CaKey {
    /// Takes a CA's root, its active intermediate and the intermediate's
    /// PKCS#8 key, after checking that they belong together and that the root
    /// is the one `pin` names.
    ///
    /// # Errors
    ///
    /// [`CaError`], naming the part that is wrong.
    pub fn new(
        pin: &Hash,
        root: &[u8],
        intermediate: &[u8],
        pkcs8: &[u8],
    ) -> Result<Self, CaError> {
        let r = join_der::parse(root).map_err(|_| CaError::Root)?;
        let fingerprint: Hash = Sha256::digest(r.spki).into();
        if &fingerprint != pin
            || r.ca != Some(true)
            || r.issuer != r.subject
            || !signed_by(&r, r.spki)
        {
            return Err(CaError::Root);
        }
        let i = join_der::parse(intermediate).map_err(|_| CaError::Intermediate)?;
        if i.ca != Some(true)
            || i.issuer != r.subject
            || p256_point(i.spki).is_none()
            || !signed_by(&i, r.spki)
        {
            return Err(CaError::Intermediate);
        }
        let key_id = subject_key_id(i.tbs).map_err(|_| CaError::Intermediate)?;
        let pair = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            pkcs8,
            &ring::rand::SystemRandom::new(),
        )
        .map_err(|_| CaError::Key)?;
        if p256_point(i.spki) != Some(pair.public_key().as_ref()) {
            return Err(CaError::Key);
        }
        Ok(Self {
            pair,
            root: root.to_vec(),
            intermediate: intermediate.to_vec(),
            subject: i.subject.to_vec(),
            key_id,
            not_before: i.not_before,
            not_after: i.not_after,
        })
    }

    /// The intermediate's DER, sent with each leaf.
    #[must_use]
    pub fn intermediate(&self) -> &[u8] {
        &self.intermediate
    }

    /// The intermediate's `notAfter`, in seconds since the epoch.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// The root's DER.
    #[must_use]
    pub fn root(&self) -> &[u8] {
        &self.root
    }

    /// The intermediate's `notBefore`, in seconds since the epoch.
    #[must_use]
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// The intermediate's subject, as DER: a leaf's issuer.
    pub(crate) fn subject(&self) -> &[u8] {
        &self.subject
    }

    /// The intermediate's key id, a leaf's authorityKeyIdentifier.
    pub(crate) fn key_id(&self) -> &[u8] {
        &self.key_id
    }

    /// Signs a tbsCertificate with the intermediate's key and wraps it as a
    /// certificate. The caller reads it back and checks it before sending
    /// it (I5).
    pub(crate) fn sign_tbs(
        &self,
        tbs: &[u8],
        rng: &dyn SecureRandom,
    ) -> Result<Vec<u8>, SignError> {
        let signature = self.pair.sign(rng, tbs).map_err(|_| SignError::Sign)?;
        let mut bits = Vec::with_capacity(signature.as_ref().len().saturating_add(1));
        bits.push(0);
        bits.extend_from_slice(signature.as_ref());
        Ok(der::seq(&[
            tbs,
            &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
            &der::tlv(BIT_STRING, &bits)?,
        ])?)
    }

    /// Whether this intermediate signed `cert`, a leaf: its issuer is the
    /// intermediate's subject and the signature verifies with its key. A
    /// leaf of the right root through another of its intermediates is not
    /// this issuer's.
    #[must_use]
    pub fn signed(&self, cert: &[u8]) -> bool {
        let (Ok(c), Ok(i)) = (join_der::parse(cert), join_der::parse(&self.intermediate)) else {
            return false;
        };
        c.ca != Some(true) && c.issuer == self.subject.as_slice() && signed_by(&c, i.spki)
    }
}

/// What a client's certificate says about itself, read before anything
/// in it is trusted (issuer.md, "Which certificates are current").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Presented {
    /// Its serial.
    pub serial: Id,
    /// The node id, its subject's commonName.
    pub node: String,
    /// The incarnation, its subject's serialNumber.
    pub incarnation: Id,
    /// Its public key.
    pub spki: [u8; SPKI_LEN],
    /// Its `notAfter`, in seconds since the epoch.
    pub not_after: u64,
}

/// Reads a certificate in this module's profile: a 16-byte serial, a
/// subject of the node id and the incarnation in hex, a P-256 key.
///
/// `None` if it is not in that shape.
#[must_use]
pub fn presented(cert: &[u8]) -> Option<Presented> {
    read_presented(cert).ok()
}

fn read_presented(cert: &[u8]) -> Result<Presented, DerError> {
    let c = join_der::parse(cert).map_err(|_| DerError)?;
    let t = Tbs::read(c.tbs)?;
    let serial = der::read_unsigned::<16>(t.serial)?;
    let cn = rdn(t.subject)?;
    let sn = rdn(cn.rest)?;
    if cn.oid != OID_CN
        || cn.tag != UTF8_STRING
        || sn.oid != OID_SERIAL_NUMBER
        || sn.tag != PRINTABLE_STRING
        || !sn.rest.is_empty()
    {
        return Err(DerError);
    }
    let node = std::str::from_utf8(cn.value).map_err(|_| DerError)?;
    Ok(Presented {
        serial,
        node: node.to_owned(),
        incarnation: unhex(sn.value)?,
        spki: c.spki.try_into().map_err(|_| DerError)?,
        not_after: c.not_after,
    })
}

/// 32 lowercase hex digits, as [`hex`] writes an incarnation.
fn unhex(text: &[u8]) -> Result<Id, DerError> {
    let digit = |d: u8| match d {
        b'0'..=b'9' => Ok(d.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(d.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(DerError),
    };
    let (pairs, rest) = text.as_chunks::<2>();
    let mut out = [0u8; 16];
    if !rest.is_empty() || pairs.len() != out.len() {
        return Err(DerError);
    }
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = digit(*hi)?.wrapping_shl(4) | digit(*lo)?;
    }
    Ok(out)
}

/// The five CAs' intermediates: the active one of each, which signs, and
/// any a rotation keeps beside it (issuer.md, "Replacing an
/// intermediate").
#[derive(Debug)]
pub struct Cas {
    /// The cluster CA.
    pub cluster: CaKey,
    /// The internal CA.
    pub internal: CaKey,
    /// The Raft CA.
    pub raft: CaKey,
    /// The storage CA (0029).
    pub storage: CaKey,
    /// The credentials CA (0034).
    pub credentials: CaKey,
    /// Each CA's superseded intermediate, until it is retired: its leaves
    /// stay current until they expire.
    superseded: [Option<CaKey>; 5],
    /// Each CA's prepared intermediate, unused until it is activated.
    prepared: [Option<CaKey>; 5],
    /// The People root (sign-in.md), which Issued carries to joining
    /// machines. The issuer holds no key under it, signs nothing with it,
    /// and never trusts it for a client.
    people_root: Option<Vec<u8>>,
    /// How long a leaf is valid: [`LIFETIME`], or a development issuer's
    /// shorter one.
    leaf_lifetime: u64,
}

fn slot(ca: AdminCa) -> usize {
    match ca {
        AdminCa::Cluster => 0,
        AdminCa::Internal => 1,
        AdminCa::Raft => 2,
        AdminCa::Storage => 3,
        AdminCa::Credentials => 4,
    }
}

impl Cas {
    /// The five active intermediates, with nothing kept beside them.
    #[must_use]
    pub fn new(
        cluster: CaKey,
        internal: CaKey,
        raft: CaKey,
        storage: CaKey,
        credentials: CaKey,
    ) -> Self {
        Self {
            cluster,
            internal,
            raft,
            storage,
            credentials,
            superseded: [None, None, None, None, None],
            prepared: [None, None, None, None, None],
            people_root: None,
            leaf_lifetime: LIFETIME,
        }
    }

    /// These CAs, signing leaves valid for `seconds`: from
    /// [`MIN_TEST_LIFETIME`] to [`LIFETIME`], or [`LIFETIME`].
    #[must_use]
    pub fn with_leaf_lifetime(mut self, seconds: u64) -> Self {
        self.leaf_lifetime = seconds.clamp(MIN_TEST_LIFETIME, LIFETIME);
        self
    }

    /// How long the leaves these CAs sign are valid.
    #[must_use]
    pub fn leaf_lifetime(&self) -> u64 {
        self.leaf_lifetime
    }

    /// These CAs, with the People root Issued carries.
    #[must_use]
    pub fn with_people_root(mut self, root: Vec<u8>) -> Self {
        self.people_root = Some(root);
        self
    }

    /// The People root Issued carries, if Start pins one.
    #[must_use]
    pub fn people_root(&self) -> Option<&[u8]> {
        self.people_root.as_deref()
    }

    /// The CA that signs `kind`.
    #[must_use]
    pub fn for_kind(&self, kind: Kind) -> &CaKey {
        match ca_for(kind) {
            Ca::Cluster => &self.cluster,
            Ca::Internal => &self.internal,
            Ca::Raft => &self.raft,
            Ca::Storage => &self.storage,
            Ca::Credentials => &self.credentials,
        }
    }

    /// A CA's active intermediate.
    #[must_use]
    pub fn get(&self, ca: AdminCa) -> &CaKey {
        match ca {
            AdminCa::Cluster => &self.cluster,
            AdminCa::Internal => &self.internal,
            AdminCa::Raft => &self.raft,
            AdminCa::Storage => &self.storage,
            AdminCa::Credentials => &self.credentials,
        }
    }

    fn get_mut(&mut self, ca: AdminCa) -> &mut CaKey {
        match ca {
            AdminCa::Cluster => &mut self.cluster,
            AdminCa::Internal => &mut self.internal,
            AdminCa::Raft => &mut self.raft,
            AdminCa::Storage => &mut self.storage,
            AdminCa::Credentials => &mut self.credentials,
        }
    }

    /// A CA's superseded intermediate, until it is retired.
    #[must_use]
    pub fn superseded(&self, ca: AdminCa) -> Option<&CaKey> {
        self.superseded.get(slot(ca)).and_then(Option::as_ref)
    }

    /// A CA's prepared intermediate, until it is activated.
    #[must_use]
    pub fn prepared(&self, ca: AdminCa) -> Option<&CaKey> {
        self.prepared.get(slot(ca)).and_then(Option::as_ref)
    }

    /// Whether `cert`, a leaf of `kind`, was signed by its CA's active
    /// intermediate or by the one that superseded intermediate before it,
    /// whose leaves stay current until they expire (0008's taint step).
    #[must_use]
    pub fn signed(&self, kind: Kind, cert: &[u8]) -> bool {
        let ca = crate::rotation::wire_ca(ca_for(kind));
        self.get(ca).signed(cert) || self.superseded(ca).is_some_and(|k| k.signed(cert))
    }

    /// Keeps `key` as the CA's prepared intermediate.
    pub(crate) fn prepare(&mut self, ca: AdminCa, key: CaKey) {
        if let Some(p) = self.prepared.get_mut(slot(ca)) {
            *p = Some(key);
        }
    }

    /// Makes the prepared intermediate the active one, keeping the old one
    /// as superseded. Nothing prepared changes nothing.
    pub(crate) fn activate(&mut self, ca: AdminCa) {
        let Some(next) = self.prepared.get_mut(slot(ca)).and_then(Option::take) else {
            return;
        };
        let old = std::mem::replace(self.get_mut(ca), next);
        if let Some(s) = self.superseded.get_mut(slot(ca)) {
            *s = Some(old);
        }
    }

    /// Drops the superseded intermediate.
    pub(crate) fn retire(&mut self, ca: AdminCa) {
        if let Some(s) = self.superseded.get_mut(slot(ca)) {
            *s = None;
        }
    }

    /// Puts back what the registry says a CA keeps beside its active one.
    pub(crate) fn restore(
        &mut self,
        ca: AdminCa,
        superseded: Option<CaKey>,
        prepared: Option<CaKey>,
    ) {
        if let Some(s) = self.superseded.get_mut(slot(ca)) {
            *s = superseded;
        }
        if let Some(p) = self.prepared.get_mut(slot(ca)) {
            *p = prepared;
        }
    }
}

/// One certificate to sign.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leaf<'a> {
    /// Its kind.
    pub kind: Kind,
    /// The node's role.
    pub role: Role,
    /// The node id.
    pub node: &'a str,
    /// The node's incarnation.
    pub incarnation: Id,
    /// A serial from [`fresh_serial`].
    pub serial: Id,
    /// The proven P-256 key.
    pub spki: [u8; SPKI_LEN],
    /// The issuer's time, seconds since the epoch.
    pub now: u64,
    /// A core node's Raft membership, once the cluster is formed; `None`
    /// for every other node, and for a core node that joined before.
    pub member: Option<Member<'a>>,
    /// The machine's fixed address, for a core or storage node whose token
    /// gave one (formation.md); `None` for a worker.
    pub address: Option<IpAddr>,
}

/// Why a certificate was not signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// The intermediate is not valid now. Nothing to send; an operator
    /// rotates it.
    Expired,
    /// The values do not fit the profile: a serial that is zero or has its
    /// first bit set, or a field too long to encode.
    Values,
    /// The signing failed.
    Sign,
    /// The certificate read back is not the one meant (I5). The issuer stops
    /// with exit 78.
    Check,
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SignError::Expired => "the intermediate is not valid now",
            SignError::Values => "the values do not fit the certificate profile",
            SignError::Sign => "signing failed",
            SignError::Check => "the signed certificate is not the one meant (I5)",
        })
    }
}

impl std::error::Error for SignError {}

impl From<DerError> for SignError {
    fn from(_: DerError) -> Self {
        SignError::Values
    }
}

/// What the certificate should say, worked out once and used both to write
/// it and to check what was written.
struct Plan {
    kind: Kind,
    serial: Id,
    node: String,
    incarnation: String,
    spki: [u8; SPKI_LEN],
    not_before: u64,
    not_after: u64,
    names: Vec<Name>,
}

/// The validity of a leaf of `kind` signed at `now`: `notBefore` and
/// `notAfter`, in seconds since the epoch. `notAfter` is cut to the
/// intermediate's (join check 8), so the registry can record it before
/// anything is signed (I1).
///
/// # Errors
///
/// [`SignError::Expired`]: the intermediate is not valid at `now`.
/// [`SignError::Values`]: `now` is too close to either end of time.
pub fn validity(kind: Kind, now: u64, cas: &Cas) -> Result<(u64, u64), SignError> {
    window(now, cas.for_kind(kind), cas.leaf_lifetime)
}

fn window(now: u64, ca: &CaKey, lifetime: u64) -> Result<(u64, u64), SignError> {
    if now < ca.not_before || now >= ca.not_after {
        return Err(SignError::Expired);
    }
    let not_before = now.checked_sub(BACKDATE).ok_or(SignError::Values)?;
    let not_after = now
        .checked_add(lifetime)
        .ok_or(SignError::Values)?
        .min(ca.not_after);
    Ok((not_before, not_after))
}

fn plan(leaf: &Leaf<'_>, start: &Start, ca: &CaKey, lifetime: u64) -> Result<Plan, SignError> {
    let (not_before, not_after) = window(leaf.now, ca, lifetime)?;
    if leaf.serial.first().is_none_or(|b| b & 0x80 != 0) || leaf.serial.iter().all(|b| *b == 0) {
        return Err(SignError::Values);
    }
    Ok(Plan {
        kind: leaf.kind,
        serial: leaf.serial,
        node: leaf.node.to_owned(),
        incarnation: hex(&leaf.incarnation),
        spki: leaf.spki,
        not_before,
        not_after,
        names: names(
            leaf.kind,
            leaf.role,
            leaf.node,
            &leaf.incarnation,
            start,
            leaf.member.as_ref(),
            leaf.address,
        ),
    })
}

pub(crate) fn extension(oid: &[u8], critical: bool, value: &[u8]) -> Result<Vec<u8>, DerError> {
    let oid = der::tlv(OID, oid)?;
    let value = der::tlv(OCTET_STRING, value)?;
    if critical {
        der::seq(&[&oid, &der::tlv(BOOLEAN, &[0xff])?, &value])
    } else {
        der::seq(&[&oid, &value])
    }
}

fn subject_name(node: &str, incarnation: &str) -> Result<Vec<u8>, DerError> {
    let rdn = |oid: &[u8], tag: u8, value: &str| -> Result<Vec<u8>, DerError> {
        let atv = der::seq(&[&der::tlv(OID, oid)?, &der::tlv(tag, value.as_bytes())?])?;
        der::tlv(SET, &atv)
    };
    der::seq(&[
        &rdn(OID_CN, UTF8_STRING, node)?,
        &rdn(OID_SERIAL_NUMBER, PRINTABLE_STRING, incarnation)?,
    ])
}

fn tbs(plan: &Plan, ca: &CaKey) -> Result<Vec<u8>, DerError> {
    let alg = der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?;
    let ekus = ekus_for(plan.kind)
        .iter()
        .map(|e| der::tlv(OID, e))
        .collect::<Result<Vec<_>, _>>()?;
    let ekus: Vec<&[u8]> = ekus.iter().map(Vec::as_slice).collect();
    let names = plan
        .names
        .iter()
        .map(|n| match n {
            Name::Dns(d) => der::tlv(DNS_NAME, d.as_bytes()),
            Name::Uri(u) => der::tlv(URI, u.as_bytes()),
            Name::Ip(a) => der::tlv(IP_ADDRESS, &ip_bytes(*a)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    let extensions = der::seq(&[
        &extension(OID_BASIC_CONSTRAINTS, true, BASIC_CONSTRAINTS_LEAF)?,
        &extension(OID_KEY_USAGE, true, KEY_USAGE_DIGITAL_SIGNATURE)?,
        &extension(OID_EKU, false, &der::seq(&ekus)?)?,
        &extension(OID_SAN, false, &der::seq(&names)?)?,
        &extension(
            OID_AKI,
            false,
            &der::seq(&[&der::tlv(KEY_ID, &ca.key_id)?])?,
        )?,
    ])?;
    der::seq(&[
        &der::tlv(VERSION, &der::tlv(INTEGER, &[2])?)?,
        &der::unsigned(&plan.serial)?,
        &alg,
        &ca.subject,
        &der::seq(&[&der::time(plan.not_before)?, &der::time(plan.not_after)?])?,
        &subject_name(&plan.node, &plan.incarnation)?,
        &plan.spki,
        &der::tlv(EXTENSIONS, &extensions)?,
    ])
}

/// Signs one certificate, then reads it back and checks it field by field
/// before handing it out (I5).
///
/// # Errors
///
/// [`SignError`]. [`SignError::Check`] means the encoder wrote something
/// other than the profile, and the issuer must stop.
pub fn sign(
    leaf: &Leaf<'_>,
    start: &Start,
    cas: &Cas,
    rng: &dyn SecureRandom,
) -> Result<Vec<u8>, SignError> {
    let ca = cas.for_kind(leaf.kind);
    let plan = plan(leaf, start, ca, cas.leaf_lifetime)?;
    let tbs = tbs(&plan, ca)?;
    let signature = ca.pair.sign(rng, &tbs).map_err(|_| SignError::Sign)?;
    let mut bits = Vec::with_capacity(signature.as_ref().len().saturating_add(1));
    bits.push(0);
    bits.extend_from_slice(signature.as_ref());
    let cert = der::seq(&[
        &tbs,
        &der::tlv(SEQUENCE, ECDSA_WITH_SHA256)?,
        &der::tlv(BIT_STRING, &bits)?,
    ])?;
    check(&cert, &plan, ca).map_err(|()| SignError::Check)?;
    Ok(cert)
}

/// The keyIdentifier in a CA certificate's subjectKeyIdentifier.
fn subject_key_id(tbs: &[u8]) -> Result<Vec<u8>, DerError> {
    let fields = Tbs::read(tbs)?;
    let mut found = None;
    for ext in fields.extensions {
        if ext.oid == OID_SKI {
            if found.is_some() || ext.critical {
                return Err(DerError);
            }
            let id = der::only(ext.value, OCTET_STRING)?;
            if id.is_empty() {
                return Err(DerError);
            }
            found = Some(id.to_vec());
        }
    }
    found.ok_or(DerError)
}

/// One extension, read.
struct Extension<'a> {
    oid: &'a [u8],
    critical: bool,
    /// The OCTET STRING's content.
    value: &'a [u8],
}

/// The parts of a tbsCertificate the join's reader does not hand back.
struct Tbs<'a> {
    version: &'a [u8],
    serial: &'a [u8],
    subject: &'a [u8],
    extensions: Vec<Extension<'a>>,
}

impl<'a> Tbs<'a> {
    fn read(tbs: &'a [u8]) -> Result<Self, DerError> {
        let body = der::only(tbs, SEQUENCE)?;
        let version = der::expect(body, VERSION)?;
        let serial = der::expect(version.rest, INTEGER)?;
        let alg = der::expect(serial.rest, SEQUENCE)?;
        let issuer = der::expect(alg.rest, SEQUENCE)?;
        let validity = der::expect(issuer.rest, SEQUENCE)?;
        let subject = der::expect(validity.rest, SEQUENCE)?;
        let spki = der::expect(subject.rest, SEQUENCE)?;
        let extensions = der::only(spki.rest, EXTENSIONS)?;
        let list = der::only(extensions, SEQUENCE)?;
        let extensions = der::all(list)?
            .into_iter()
            .map(|e| {
                if e.tag != SEQUENCE {
                    return Err(DerError);
                }
                let oid = der::expect(e.content, OID)?;
                let (critical, value) = match der::read(oid.rest)? {
                    t if t.tag == BOOLEAN => {
                        if t.content != [0xff] {
                            // DER leaves a false `critical` out.
                            return Err(DerError);
                        }
                        (true, der::only(t.rest, OCTET_STRING)?)
                    }
                    t if t.tag == OCTET_STRING && t.rest.is_empty() => (false, t.content),
                    _ => return Err(DerError),
                };
                Ok(Extension {
                    oid: oid.content,
                    critical,
                    value,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Tbs {
            version: der::only(version.content, INTEGER)?,
            serial: serial.content,
            subject: subject.content,
            extensions,
        })
    }
}

/// One relative distinguished name of one attribute, read.
struct Rdn<'a> {
    oid: &'a [u8],
    tag: u8,
    value: &'a [u8],
    rest: &'a [u8],
}

fn rdn(input: &[u8]) -> Result<Rdn<'_>, DerError> {
    let set = der::expect(input, SET)?;
    let atv = der::only(set.content, SEQUENCE)?;
    let oid = der::expect(atv, OID)?;
    let value = der::read(oid.rest)?;
    if !value.rest.is_empty() {
        return Err(DerError);
    }
    Ok(Rdn {
        oid: oid.content,
        tag: value.tag,
        value: value.content,
        rest: set.rest,
    })
}

fn check_subject(subject: &[u8], plan: &Plan) -> Result<(), DerError> {
    let cn = rdn(subject)?;
    if cn.oid != OID_CN || cn.tag != UTF8_STRING || cn.value != plan.node.as_bytes() {
        return Err(DerError);
    }
    let sn = rdn(cn.rest)?;
    if sn.oid != OID_SERIAL_NUMBER
        || sn.tag != PRINTABLE_STRING
        || sn.value != plan.incarnation.as_bytes()
        || sn.value.len() != 32
        || !sn.rest.is_empty()
    {
        return Err(DerError);
    }
    Ok(())
}

fn check_extensions(extensions: &[Extension<'_>], plan: &Plan, ca: &CaKey) -> Result<(), DerError> {
    let [bc, ku, eku, san, aki] = extensions else {
        return Err(DerError);
    };
    if bc.oid != OID_BASIC_CONSTRAINTS || !bc.critical || bc.value != BASIC_CONSTRAINTS_LEAF {
        return Err(DerError);
    }
    if ku.oid != OID_KEY_USAGE || !ku.critical || ku.value != KEY_USAGE_DIGITAL_SIGNATURE {
        return Err(DerError);
    }
    // The EKUs themselves are compared through the join's reader.
    if eku.oid != OID_EKU || eku.critical {
        return Err(DerError);
    }
    if san.oid != OID_SAN || san.critical {
        return Err(DerError);
    }
    let read: Vec<Name> = der::all(der::only(san.value, SEQUENCE)?)?
        .into_iter()
        .map(|t| {
            if t.tag == IP_ADDRESS {
                return match t.content.len() {
                    4 => <[u8; 4]>::try_from(t.content)
                        .map(|a| Name::Ip(IpAddr::from(a)))
                        .map_err(|_| DerError),
                    16 => <[u8; 16]>::try_from(t.content)
                        .map(|a| Name::Ip(IpAddr::from(a)))
                        .map_err(|_| DerError),
                    _ => Err(DerError),
                };
            }
            let text = std::str::from_utf8(t.content).map_err(|_| DerError)?;
            if !text.is_ascii() {
                return Err(DerError);
            }
            match t.tag {
                DNS_NAME => Ok(Name::Dns(text.to_owned())),
                URI => Ok(Name::Uri(text.to_owned())),
                _ => Err(DerError),
            }
        })
        .collect::<Result<_, _>>()?;
    // A principal's certificate is its URI alone: Felix reads the
    // principal from the one URI SAN.
    let principal = Service::principal(plan.kind).is_some();
    let only_uri = matches!(read.as_slice(), [Name::Uri(_)]);
    if read.is_empty() || read != plan.names || principal != only_uri {
        return Err(DerError);
    }
    if aki.oid != OID_AKI || aki.critical {
        return Err(DerError);
    }
    let id = der::only(der::only(aki.value, SEQUENCE)?, KEY_ID)?;
    if id != ca.key_id.as_slice() {
        return Err(DerError);
    }
    Ok(())
}

fn check(cert: &[u8], plan: &Plan, ca: &CaKey) -> Result<(), ()> {
    // The join's reader: the fields the joining machine itself will read.
    let c = join_der::parse(cert).map_err(|_| ())?;
    if c.signature_alg != ECDSA_WITH_SHA256
        || c.issuer != ca.subject.as_slice()
        || c.not_before != plan.not_before
        || c.not_after != plan.not_after
        || c.not_after.saturating_sub(c.not_before) > MAX_LEAF_LIFETIME
        || c.spki != plan.spki.as_slice()
        || c.ca != Some(false)
        || c.ekus.as_deref() != Some(ekus_for(plan.kind))
    {
        return Err(());
    }

    // The issuer's own reader: what the join's does not hand back.
    let t = Tbs::read(c.tbs).map_err(|_| ())?;
    if t.version != [2] {
        return Err(());
    }
    if der::read_unsigned::<16>(t.serial).map_err(|_| ())? != plan.serial {
        return Err(());
    }
    check_subject(t.subject, plan).map_err(|_| ())?;
    check_extensions(&t.extensions, plan, ca).map_err(|_| ())?;

    // The signature, by the intermediate's key.
    let point = p256_point(join_der::parse(&ca.intermediate).map_err(|_| ())?.spki).ok_or(())?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(c.tbs, c.signature)
        .map_err(|_| ())?;

    // The chain, as the join and every TLS peer will check it.
    let root = CertificateDer::from(ca.root.as_slice());
    let anchors = [webpki::anchor_from_trusted_cert(&root).map_err(|_| ())?];
    let leaf = CertificateDer::from(cert);
    let ee = EndEntityCert::try_from(&leaf).map_err(|_| ())?;
    let intermediates = [CertificateDer::from(ca.intermediate.as_slice())];
    let through_intermediate = |path: &VerifiedPath<'_>| {
        if path.intermediate_certificates().count() == 1 {
            Ok(())
        } else {
            Err(webpki::Error::UnknownIssuer)
        }
    };
    let now = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        plan.not_before.saturating_add(BACKDATE),
    ));
    for &eku in ekus_for(plan.kind) {
        ee.verify_for_usage(
            ALGS,
            &anchors,
            &intermediates,
            now,
            KeyUsage::required_if_present(eku),
            None,
            Some(&through_intermediate),
        )
        .map_err(|_| ())?;
    }
    for name in &plan.names {
        let server = match name {
            Name::Dns(d) => ServerName::try_from(d.as_str()).map_err(|_| ())?,
            Name::Ip(a) => ServerName::IpAddress((*a).into()),
            Name::Uri(_) => continue,
        };
        ee.verify_is_valid_for_subject_name(&server)
            .map_err(|_| ())?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
