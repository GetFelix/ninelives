//! Provisioning an issuer (issuer.md, "Provisioning an issuer"): the
//! ceremony's request, the keys the issuer makes for it, the block of
//! public keys it shows, and the ceremony's signed answer, checked against
//! both.
//!
//! The request and the answer travel through the issuer's config
//! partition in the join config's raw layout: an 8-byte magic, a 2-byte
//! version, 2 bytes of flags, a 4-byte body length, the body, the SHA-256
//! of everything before it, then zeros to the partition's end. Only the
//! magic and the body's limit differ.
//!
//! This module makes and checks; writing the files and the registry is
//! the binary's.

use std::fmt;
use std::net::SocketAddr;

use ninelives_join::config::PARTITION_SIZE;
use ninelives_join::der as join_der;
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::leasekeys::{LEASE_KEY_LEN, LeaseKeys};
use ninelives_join::records::{self, Record, RecordError};
use ring::rand::SecureRandom;
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING,
    EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use webpki::{EndEntityCert, KeyUsage};
use zeroize::Zeroizing;

use crate::cert::{CaError, CaKey};
use crate::entry::{Hash, Roots, Start, valid_dns_name};
use crate::join::CoreWorkloads;
use crate::operators::{self, List, ListError};

/// The request's magic.
pub const REQUEST_MAGIC: [u8; 8] = *b"NLISSU01";
/// The answer's magic.
pub const ANSWER_MAGIC: [u8; 8] = *b"NLISSA01";
/// The one version of both.
pub const VERSION: u16 = 1;
/// The longest request body: names, fingerprints and a few env values.
pub const MAX_REQUEST: usize = 4096;
/// The longest answer body: fourteen certificates of under 1 KiB each and an
/// operator list of up to 16 KiB.
pub const MAX_ANSWER: usize = 64 * 1024;
/// The first line of the block the issuer shows.
pub const BLOCK_HEADER: &str = "nl-issuer provisioning block v1";
/// Characters of base64url per line of the block.
const BLOCK_LINE: usize = 64;
/// The longest an issuer certificate may run, in seconds: 0008's year,
/// with a month to spare for a late ceremony.
pub const MAX_ISSUER_LIFETIME: u64 = 400 * 24 * 3600;

const HEADER_LEN: usize = 16;
const DIGEST_LEN: usize = 32;

/// A one-time code: names one provisioning, so an answer meant for another
/// request, or an old one, is refused.
pub type Code = [u8; 16];

/// What the ceremony asks the issuer to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The cluster's issuer name: the server certificate's DNS name.
    pub issuer: String,
    /// The broker name.
    pub broker: String,
    /// The control-plane name, the assertions' audience.
    pub control_plane: String,
    /// The six roots' fingerprints.
    pub roots: Roots,
    /// The one-time code.
    pub code: Code,
    /// The storage brokers' Felix client port, for `FELIX_BROKERS`.
    pub broker_port: u16,
    /// A development issuer: core joins need no approval and `core-dev`
    /// tokens are made.
    pub development: bool,
    /// The env values every machine gets, names strictly increasing.
    pub env: Vec<(String, String)>,
    /// The addresses machines reach this issuer at, 1 to 4, in the order
    /// they try them: what every join config Make token writes carries.
    pub addresses: Vec<SocketAddr>,
    /// The People root's fingerprint (sign-in.md): the issuer neither
    /// holds nor uses its key, and only passes the root on to joining
    /// machines for their client CA bundle (join.md, J5).
    pub people_root: Hash,
    /// A development issuer's shorter leaf lifetime, in seconds, for tests
    /// of renewal: [`crate::cert::MIN_TEST_LIFETIME`] to
    /// [`crate::cert::LIFETIME`]. A production request has none.
    pub leaf_lifetime: Option<u32>,
    /// Whether core machines run user workloads (0018, #72): `deny` by
    /// default, or `allow` when explicitly chosen at cluster creation.
    pub core_workloads: CoreWorkloads,
}

/// Why a request or an answer was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionError {
    /// The partition is not the size it should be, or its magic, version,
    /// flags, length, digest or padding is wrong.
    Layout,
    /// The body's records do not read.
    Record(RecordError),
    /// A field is missing, repeated, the wrong length or not a valid value
    /// (its tag).
    Field(u16),
    /// The answer names another request's code.
    Code,
    /// A certificate is not for a key this issuer made, not under the root
    /// the request pins, or does not check (its tag).
    Certificate(u16),
    /// The operator list does not verify or is not this cluster's.
    Operators(ListError),
    /// A key could not be made.
    Key,
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Layout => f.write_str("provisioning partition layout is wrong"),
            Self::Record(e) => write!(f, "provisioning records: {e}"),
            Self::Field(t) => write!(f, "provisioning field {t} missing or invalid"),
            Self::Code => f.write_str("the answer is for another provisioning request"),
            Self::Certificate(t) => write!(f, "provisioning certificate {t} does not check"),
            Self::Operators(e) => write!(f, "provisioning: {e}"),
            Self::Key => f.write_str("a key could not be made"),
        }
    }
}

impl std::error::Error for ProvisionError {}

impl From<RecordError> for ProvisionError {
    fn from(e: RecordError) -> Self {
        Self::Record(e)
    }
}

/// Request tags.
mod tag {
    pub(super) const ISSUER: u16 = 1;
    pub(super) const BROKER: u16 = 2;
    pub(super) const CONTROL_PLANE: u16 = 3;
    pub(super) const ISSUER_ROOT: u16 = 4;
    pub(super) const CLUSTER_ROOT: u16 = 5;
    pub(super) const INTERNAL_ROOT: u16 = 6;
    pub(super) const RAFT_ROOT: u16 = 7;
    pub(super) const CODE: u16 = 8;
    pub(super) const BROKER_PORT: u16 = 9;
    pub(super) const DEVELOPMENT: u16 = 10;
    pub(super) const ENV: u16 = 11;
    pub(super) const ADDRESS: u16 = 12;
    pub(super) const STORAGE_ROOT: u16 = 13;
    pub(super) const PEOPLE_ROOT: u16 = 14;
    pub(super) const CREDENTIALS_ROOT: u16 = 15;
    /// Optional: a development issuer's leaf lifetime.
    pub(super) const LEAF_LIFETIME: u16 = 16;
    /// Optional and last: whether core machines run user workloads (0018).
    pub(super) const CORE_WORKLOADS: u16 = 17;
}

/// Answer tags.
mod answer_tag {
    pub(super) const CODE: u16 = 1;
    pub(super) const SERVER: u16 = 2;
    pub(super) const ISSUER_ROOT: u16 = 3;
    pub(super) const CLUSTER_INTERMEDIATE: u16 = 4;
    pub(super) const CLUSTER_ROOT: u16 = 5;
    pub(super) const INTERNAL_INTERMEDIATE: u16 = 6;
    pub(super) const INTERNAL_ROOT: u16 = 7;
    pub(super) const RAFT_INTERMEDIATE: u16 = 8;
    pub(super) const RAFT_ROOT: u16 = 9;
    pub(super) const OPERATORS: u16 = 10;
    pub(super) const STORAGE_INTERMEDIATE: u16 = 11;
    pub(super) const STORAGE_ROOT: u16 = 12;
    pub(super) const PEOPLE_ROOT: u16 = 13;
    pub(super) const CREDENTIALS_INTERMEDIATE: u16 = 14;
    pub(super) const CREDENTIALS_ROOT: u16 = 15;
}

/// Block tags.
mod block_tag {
    pub(super) const CODE: u16 = 1;
    pub(super) const SERVER: u16 = 2;
    pub(super) const CLUSTER: u16 = 3;
    pub(super) const INTERNAL: u16 = 4;
    pub(super) const RAFT: u16 = 5;
    pub(super) const ASSERTION: u16 = 6;
    pub(super) const STORAGE: u16 = 7;
    pub(super) const CREDENTIALS: u16 = 8;
}

/// Wraps `body` in the partition layout under `magic`, padded with zeros
/// to [`PARTITION_SIZE`].
///
/// # Errors
///
/// The body is empty or longer than `max`.
pub fn frame(magic: [u8; 8], body: &[u8], max: usize) -> Result<Vec<u8>, ProvisionError> {
    if !(1..=max).contains(&body.len()) {
        return Err(ProvisionError::Layout);
    }
    let len = u32::try_from(body.len()).map_err(|_| ProvisionError::Layout)?;
    let mut out = Vec::with_capacity(PARTITION_SIZE);
    out.extend_from_slice(&magic);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(&digest);
    out.resize(PARTITION_SIZE, 0);
    Ok(out)
}

/// The body of a partition in the layout under `magic`.
///
/// # Errors
///
/// [`ProvisionError::Layout`].
pub fn unframe(magic: [u8; 8], partition: &[u8], max: usize) -> Result<&[u8], ProvisionError> {
    let bad = ProvisionError::Layout;
    if partition.len() != PARTITION_SIZE {
        return Err(bad);
    }
    let (header, rest) = partition.split_first_chunk::<HEADER_LEN>().ok_or(bad)?;
    let (got, rest_h) = header.split_first_chunk::<8>().ok_or(bad)?;
    let (version, rest_h) = rest_h.split_first_chunk::<2>().ok_or(bad)?;
    let (flags, len) = rest_h.split_first_chunk::<2>().ok_or(bad)?;
    let len: [u8; 4] = len.try_into().map_err(|_| bad)?;
    let len = usize::try_from(u32::from_be_bytes(len)).map_err(|_| bad)?;
    if *got != magic
        || u16::from_be_bytes(*version) != VERSION
        || *flags != [0, 0]
        || !(1..=max).contains(&len)
    {
        return Err(bad);
    }
    let body = rest.get(..len).ok_or(bad)?;
    let digest = rest.get(len..len.saturating_add(DIGEST_LEN)).ok_or(bad)?;
    let signed = partition.get(..HEADER_LEN.saturating_add(len)).ok_or(bad)?;
    if Sha256::digest(signed).as_slice() != digest {
        return Err(bad);
    }
    let padding = rest.get(len.saturating_add(DIGEST_LEN)..).ok_or(bad)?;
    if padding.iter().any(|&b| b != 0) {
        return Err(bad);
    }
    Ok(body)
}

/// Splits a body's records and takes them by tag.
struct Fields<'a>(Vec<Record<'a>>);

impl<'a> Fields<'a> {
    fn read(body: &'a [u8], last: u16, repeated: &[u16]) -> Result<Self, ProvisionError> {
        Ok(Self(records::split(body, last, repeated)?))
    }

    fn one(&self, tag: u16) -> Result<&'a [u8], ProvisionError> {
        let mut found = self.0.iter().filter(|r| r.tag == tag);
        match (found.next(), found.next()) {
            (Some(r), None) => Ok(r.content),
            _ => Err(ProvisionError::Field(tag)),
        }
    }

    fn many(&self, tag: u16) -> impl Iterator<Item = &'a [u8]> + '_ {
        self.0
            .iter()
            .filter(move |r| r.tag == tag)
            .map(|r| r.content)
    }
}

fn exact<const N: usize>(tag: u16, content: &[u8]) -> Result<[u8; N], ProvisionError> {
    content.try_into().map_err(|_| ProvisionError::Field(tag))
}

fn dns(tag: u16, content: &[u8]) -> Result<String, ProvisionError> {
    let name = std::str::from_utf8(content).map_err(|_| ProvisionError::Field(tag))?;
    if name.is_empty() || !valid_dns_name(name) {
        return Err(ProvisionError::Field(tag));
    }
    Ok(name.to_owned())
}

/// The request's leaf lifetime: none, or once, on a development issuer, in
/// range.
fn leaf_lifetime(f: &Fields<'_>, development: bool) -> Result<Option<u32>, ProvisionError> {
    let bad = ProvisionError::Field(tag::LEAF_LIFETIME);
    if f.many(tag::LEAF_LIFETIME).next().is_none() {
        return Ok(None);
    }
    let seconds = u32::from_be_bytes(exact(tag::LEAF_LIFETIME, f.one(tag::LEAF_LIFETIME)?)?);
    let range = crate::cert::MIN_TEST_LIFETIME..=crate::cert::LIFETIME;
    if !development || !range.contains(&u64::from(seconds)) {
        return Err(bad);
    }
    Ok(Some(seconds))
}

/// The request's core workloads policy: absent or `0` is `deny`, `1` is
/// `allow`, anything else is refused (0018).
fn core_workloads(f: &Fields<'_>) -> Result<CoreWorkloads, ProvisionError> {
    if f.many(tag::CORE_WORKLOADS).next().is_none() {
        return Ok(CoreWorkloads::Deny);
    }
    let [byte] = exact::<1>(tag::CORE_WORKLOADS, f.one(tag::CORE_WORKLOADS)?)?;
    CoreWorkloads::from_wire(byte).ok_or(ProvisionError::Field(tag::CORE_WORKLOADS))
}

impl Request {
    /// Reads a request from the config partition.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn read(partition: &[u8]) -> Result<Request, ProvisionError> {
        let body = unframe(REQUEST_MAGIC, partition, MAX_REQUEST)?;
        let f = Fields::read(body, tag::CORE_WORKLOADS, &[tag::ENV, tag::ADDRESS])?;
        let [development] = exact::<1>(tag::DEVELOPMENT, f.one(tag::DEVELOPMENT)?)?;
        let development = match development {
            0 => false,
            1 => true,
            _ => return Err(ProvisionError::Field(tag::DEVELOPMENT)),
        };
        let broker_port = u16::from_be_bytes(exact(tag::BROKER_PORT, f.one(tag::BROKER_PORT)?)?);
        if broker_port == 0 {
            return Err(ProvisionError::Field(tag::BROKER_PORT));
        }
        let env = f
            .many(tag::ENV)
            .map(|c| {
                let text = std::str::from_utf8(c).map_err(|_| ProvisionError::Field(tag::ENV))?;
                let (name, value) = text
                    .split_once('=')
                    .ok_or(ProvisionError::Field(tag::ENV))?;
                Ok((name.to_owned(), value.to_owned()))
            })
            .collect::<Result<Vec<_>, ProvisionError>>()?;
        let addresses = f
            .many(tag::ADDRESS)
            .map(|c| {
                std::str::from_utf8(c)
                    .ok()
                    .and_then(|a| a.parse::<SocketAddr>().ok())
                    .filter(|a| a.to_string().as_bytes() == c)
                    .ok_or(ProvisionError::Field(tag::ADDRESS))
            })
            .collect::<Result<Vec<_>, ProvisionError>>()?;
        // The join config's own rules: one to four, each usable, none twice.
        crate::admin::Maker::new(addresses.clone())
            .map_err(|_| ProvisionError::Field(tag::ADDRESS))?;
        let request = Request {
            issuer: dns(tag::ISSUER, f.one(tag::ISSUER)?)?,
            broker: dns(tag::BROKER, f.one(tag::BROKER)?)?,
            control_plane: dns(tag::CONTROL_PLANE, f.one(tag::CONTROL_PLANE)?)?,
            roots: Roots {
                issuer: exact(tag::ISSUER_ROOT, f.one(tag::ISSUER_ROOT)?)?,
                cluster: exact(tag::CLUSTER_ROOT, f.one(tag::CLUSTER_ROOT)?)?,
                internal: exact(tag::INTERNAL_ROOT, f.one(tag::INTERNAL_ROOT)?)?,
                raft: exact(tag::RAFT_ROOT, f.one(tag::RAFT_ROOT)?)?,
                storage: exact(tag::STORAGE_ROOT, f.one(tag::STORAGE_ROOT)?)?,
                credentials: exact(tag::CREDENTIALS_ROOT, f.one(tag::CREDENTIALS_ROOT)?)?,
            },
            code: exact(tag::CODE, f.one(tag::CODE)?)?,
            broker_port,
            development,
            env,
            addresses,
            people_root: exact(tag::PEOPLE_ROOT, f.one(tag::PEOPLE_ROOT)?)?,
            leaf_lifetime: leaf_lifetime(&f, development)?,
            core_workloads: core_workloads(&f)?,
        };
        // The join's policy holds the env values to its rules.
        crate::join::Policy::new(!development, broker_port, request.env.clone())
            .map_err(|_| ProvisionError::Field(tag::ENV))?;
        Ok(request)
    }

    /// The request as the ceremony tool writes it to the partition.
    ///
    /// # Errors
    ///
    /// A field breaks a rule [`Request::read`] holds it to.
    pub fn write(&self) -> Result<Vec<u8>, ProvisionError> {
        let mut body = Vec::new();
        records::push(&mut body, tag::ISSUER, self.issuer.as_bytes())?;
        records::push(&mut body, tag::BROKER, self.broker.as_bytes())?;
        records::push(&mut body, tag::CONTROL_PLANE, self.control_plane.as_bytes())?;
        records::push(&mut body, tag::ISSUER_ROOT, &self.roots.issuer)?;
        records::push(&mut body, tag::CLUSTER_ROOT, &self.roots.cluster)?;
        records::push(&mut body, tag::INTERNAL_ROOT, &self.roots.internal)?;
        records::push(&mut body, tag::RAFT_ROOT, &self.roots.raft)?;
        records::push(&mut body, tag::CODE, &self.code)?;
        records::push(&mut body, tag::BROKER_PORT, &self.broker_port.to_be_bytes())?;
        records::push(&mut body, tag::DEVELOPMENT, &[u8::from(self.development)])?;
        for (name, value) in &self.env {
            records::push(&mut body, tag::ENV, format!("{name}={value}").as_bytes())?;
        }
        for address in &self.addresses {
            records::push(&mut body, tag::ADDRESS, address.to_string().as_bytes())?;
        }
        records::push(&mut body, tag::STORAGE_ROOT, &self.roots.storage)?;
        records::push(&mut body, tag::PEOPLE_ROOT, &self.people_root)?;
        records::push(&mut body, tag::CREDENTIALS_ROOT, &self.roots.credentials)?;
        if let Some(seconds) = self.leaf_lifetime {
            records::push(&mut body, tag::LEAF_LIFETIME, &seconds.to_be_bytes())?;
        }
        if self.core_workloads == CoreWorkloads::Allow {
            records::push(
                &mut body,
                tag::CORE_WORKLOADS,
                &[self.core_workloads.wire()],
            )?;
        }
        let partition = frame(REQUEST_MAGIC, &body, MAX_REQUEST)?;
        if Request::read(&partition)? != *self {
            return Err(ProvisionError::Layout);
        }
        Ok(partition)
    }

    /// The Start entry this request makes, at `time`, naming the log key
    /// that signs the registry's mirror records (security-log.md).
    #[must_use]
    pub fn start(&self, time: u64, log_key: [u8; SPKI_LEN]) -> Start {
        Start {
            issuer: self.issuer.clone(),
            broker: self.broker.clone(),
            control_plane: self.control_plane.clone(),
            roots: self.roots,
            time,
            log_key: Some(log_key),
            people_root: Some(self.people_root),
        }
    }
}

/// The keys the issuer makes for one provisioning, as PKCS#8.
pub struct Made {
    /// The server key, for its TLS certificate.
    pub server: Zeroizing<Vec<u8>>,
    /// The cluster intermediate's key.
    pub cluster: Zeroizing<Vec<u8>>,
    /// The internal intermediate's key.
    pub internal: Zeroizing<Vec<u8>>,
    /// The Raft intermediate's key.
    pub raft: Zeroizing<Vec<u8>>,
    /// The storage intermediate's key (0029).
    pub storage: Zeroizing<Vec<u8>>,
    /// The credentials intermediate's key (0034).
    pub credentials: Zeroizing<Vec<u8>>,
    /// The first assertion key.
    pub assertion: Zeroizing<Vec<u8>>,
    /// The log key, which signs the registry's mirror records and head
    /// (security-log.md). The ceremony does not certify it: its public key
    /// is in Start, which an operator reads from the issuer to pin it.
    pub log: Zeroizing<Vec<u8>>,
    /// The brokers' lease key, which Issued gives to every machine with a
    /// broker. The ceremony neither certifies nor sees it.
    pub lease: LeaseKeys,
}

impl fmt::Debug for Made {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Made { .. }")
    }
}

/// A P-256 public key as a SubjectPublicKeyInfo.
pub(crate) fn spki(
    pkcs8: &[u8],
    alg: &'static ring::signature::EcdsaSigningAlgorithm,
) -> Option<[u8; SPKI_LEN]> {
    let pair = EcdsaKeyPair::from_pkcs8(alg, pkcs8, &ring::rand::SystemRandom::new()).ok()?;
    [SPKI_PREFIX.as_slice(), pair.public_key().as_ref()]
        .concat()
        .try_into()
        .ok()
}

impl Made {
    /// Makes the nine keys.
    ///
    /// # Errors
    ///
    /// [`ProvisionError::Key`].
    pub fn generate(rng: &dyn SecureRandom) -> Result<Made, ProvisionError> {
        let make = |alg| {
            EcdsaKeyPair::generate_pkcs8(alg, rng)
                .map(|d| Zeroizing::new(d.as_ref().to_vec()))
                .map_err(|_| ProvisionError::Key)
        };
        let mut lease = Zeroizing::new([0u8; LEASE_KEY_LEN]);
        rng.fill(lease.as_mut_slice())
            .map_err(|_| ProvisionError::Key)?;
        Ok(Made {
            lease: LeaseKeys::new(lease.as_slice()).ok_or(ProvisionError::Key)?,
            server: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            cluster: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            internal: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            raft: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            storage: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            credentials: make(&ECDSA_P256_SHA256_ASN1_SIGNING)?,
            assertion: make(&ECDSA_P256_SHA256_FIXED_SIGNING)?,
            log: make(&ECDSA_P256_SHA256_FIXED_SIGNING)?,
        })
    }

    /// The log key's public half.
    ///
    /// # Errors
    ///
    /// It does not read: [`ProvisionError::Key`].
    pub fn log_spki(&self) -> Result<[u8; SPKI_LEN], ProvisionError> {
        spki(&self.log, &ECDSA_P256_SHA256_FIXED_SIGNING).ok_or(ProvisionError::Key)
    }

    /// The block the issuer shows for `code`: what the ceremony signs.
    ///
    /// # Errors
    ///
    /// A key does not read: [`ProvisionError::Key`].
    pub fn block(&self, code: &Code) -> Result<Block, ProvisionError> {
        let asn1 = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let key = |pkcs8: &[u8], alg| spki(pkcs8, alg).ok_or(ProvisionError::Key);
        Ok(Block {
            code: *code,
            server: key(&self.server, asn1)?,
            cluster: key(&self.cluster, asn1)?,
            internal: key(&self.internal, asn1)?,
            raft: key(&self.raft, asn1)?,
            assertion: key(&self.assertion, &ECDSA_P256_SHA256_FIXED_SIGNING)?,
            storage: key(&self.storage, asn1)?,
            credentials: key(&self.credentials, asn1)?,
        })
    }
}

/// The public half of a provisioning: the code and the seven public keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The request's code.
    pub code: Code,
    /// The server key.
    pub server: [u8; SPKI_LEN],
    /// The cluster intermediate's key.
    pub cluster: [u8; SPKI_LEN],
    /// The internal intermediate's key.
    pub internal: [u8; SPKI_LEN],
    /// The Raft intermediate's key.
    pub raft: [u8; SPKI_LEN],
    /// The first assertion key.
    pub assertion: [u8; SPKI_LEN],
    /// The storage intermediate's key (0029).
    pub storage: [u8; SPKI_LEN],
    /// The credentials intermediate's key (0034).
    pub credentials: [u8; SPKI_LEN],
}

impl Block {
    /// The block's records.
    fn records(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(512);
        // Every length is fixed and far below a record's limit.
        for (tag, content) in [
            (block_tag::CODE, self.code.as_slice()),
            (block_tag::SERVER, self.server.as_slice()),
            (block_tag::CLUSTER, self.cluster.as_slice()),
            (block_tag::INTERNAL, self.internal.as_slice()),
            (block_tag::RAFT, self.raft.as_slice()),
            (block_tag::ASSERTION, self.assertion.as_slice()),
            (block_tag::STORAGE, self.storage.as_slice()),
            (block_tag::CREDENTIALS, self.credentials.as_slice()),
        ] {
            let _ = records::push(&mut out, tag, content);
        }
        out
    }

    /// The first 16 bytes of the SHA-256 of the block's records, in hex
    /// groups of four: what the operator compares between the console and
    /// the ceremony tool.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        let digest = Sha256::digest(self.records());
        let hex: Vec<String> = digest
            .get(..16)
            .unwrap_or_default()
            .chunks(2)
            .map(|c| c.iter().map(|b| format!("{b:02x}")).collect())
            .collect();
        hex.join("-")
    }

    /// The block as the console shows it: a header line, the records in
    /// base64url, 64 characters to a line, and the fingerprint.
    #[must_use]
    pub fn text(&self) -> String {
        let encoded = crate::assertion::base64url(&self.records());
        let mut out = String::with_capacity(encoded.len().saturating_add(128));
        out.push_str(BLOCK_HEADER);
        out.push('\n');
        for line in encoded.as_bytes().chunks(BLOCK_LINE) {
            out.push_str(std::str::from_utf8(line).unwrap_or_default());
            out.push('\n');
        }
        out.push_str("fingerprint ");
        out.push_str(&self.fingerprint());
        out.push('\n');
        out
    }
}

/// The ceremony's answer, read but not yet checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The request's code.
    pub code: Code,
    /// The server leaf, signed by the issuer root.
    pub server: Vec<u8>,
    /// The issuer root's certificate.
    pub issuer_root: Vec<u8>,
    /// The cluster intermediate and root.
    pub cluster: (Vec<u8>, Vec<u8>),
    /// The internal intermediate and root.
    pub internal: (Vec<u8>, Vec<u8>),
    /// The Raft intermediate and root.
    pub raft: (Vec<u8>, Vec<u8>),
    /// The first operator list.
    pub operators: Vec<u8>,
    /// The storage intermediate and root (0029).
    pub storage: (Vec<u8>, Vec<u8>),
    /// The credentials intermediate and root (0034).
    pub credentials: (Vec<u8>, Vec<u8>),
    /// The People root (sign-in.md), alone: its intermediate is
    /// `nl-people`'s, never the issuer's.
    pub people_root: Vec<u8>,
}

/// An answer that checked: what the issuer writes and serves with.
pub struct Checked {
    /// The five CAs, each with its key.
    pub cas: crate::cert::Cas,
    /// The first operator list.
    pub operators: List,
}

impl fmt::Debug for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Checked { .. }")
    }
}

impl Answer {
    /// Reads an answer from the config partition.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn read(partition: &[u8]) -> Result<Answer, ProvisionError> {
        use answer_tag as t;
        let body = unframe(ANSWER_MAGIC, partition, MAX_ANSWER)?;
        let f = Fields::read(body, t::CREDENTIALS_ROOT, &[])?;
        let cert = |tag: u16| -> Result<Vec<u8>, ProvisionError> {
            let c = f.one(tag)?;
            join_der::parse(c).map_err(|_| ProvisionError::Field(tag))?;
            Ok(c.to_vec())
        };
        Ok(Answer {
            code: exact(t::CODE, f.one(t::CODE)?)?,
            server: cert(t::SERVER)?,
            issuer_root: cert(t::ISSUER_ROOT)?,
            cluster: (cert(t::CLUSTER_INTERMEDIATE)?, cert(t::CLUSTER_ROOT)?),
            internal: (cert(t::INTERNAL_INTERMEDIATE)?, cert(t::INTERNAL_ROOT)?),
            raft: (cert(t::RAFT_INTERMEDIATE)?, cert(t::RAFT_ROOT)?),
            operators: f.one(t::OPERATORS)?.to_vec(),
            storage: (cert(t::STORAGE_INTERMEDIATE)?, cert(t::STORAGE_ROOT)?),
            credentials: (
                cert(t::CREDENTIALS_INTERMEDIATE)?,
                cert(t::CREDENTIALS_ROOT)?,
            ),
            people_root: cert(t::PEOPLE_ROOT)?,
        })
    }

    /// The answer as the ceremony tool writes it to the partition.
    ///
    /// # Errors
    ///
    /// A field breaks a rule [`Answer::read`] holds it to.
    pub fn write(&self) -> Result<Vec<u8>, ProvisionError> {
        use answer_tag as t;
        let mut body = Vec::new();
        records::push(&mut body, t::CODE, &self.code)?;
        records::push(&mut body, t::SERVER, &self.server)?;
        records::push(&mut body, t::ISSUER_ROOT, &self.issuer_root)?;
        records::push(&mut body, t::CLUSTER_INTERMEDIATE, &self.cluster.0)?;
        records::push(&mut body, t::CLUSTER_ROOT, &self.cluster.1)?;
        records::push(&mut body, t::INTERNAL_INTERMEDIATE, &self.internal.0)?;
        records::push(&mut body, t::INTERNAL_ROOT, &self.internal.1)?;
        records::push(&mut body, t::RAFT_INTERMEDIATE, &self.raft.0)?;
        records::push(&mut body, t::RAFT_ROOT, &self.raft.1)?;
        records::push(&mut body, t::OPERATORS, &self.operators)?;
        records::push(&mut body, t::STORAGE_INTERMEDIATE, &self.storage.0)?;
        records::push(&mut body, t::STORAGE_ROOT, &self.storage.1)?;
        records::push(&mut body, t::PEOPLE_ROOT, &self.people_root)?;
        records::push(&mut body, t::CREDENTIALS_INTERMEDIATE, &self.credentials.0)?;
        records::push(&mut body, t::CREDENTIALS_ROOT, &self.credentials.1)?;
        let partition = frame(ANSWER_MAGIC, &body, MAX_ANSWER)?;
        if Answer::read(&partition)? != *self {
            return Err(ProvisionError::Layout);
        }
        Ok(partition)
    }

    /// Checks the answer against the request and the keys this issuer
    /// made, at `now` (seconds): the code; each certificate for one of
    /// those keys, under the root the request pins, valid now and for at
    /// most [`MAX_ISSUER_LIFETIME`]; the server leaf for the issuer's
    /// name; and the operator list, this cluster's and unexpired at `now`.
    ///
    /// # Errors
    ///
    /// See [`ProvisionError`].
    pub fn check(
        &self,
        request: &Request,
        made: &Made,
        now: u64,
    ) -> Result<Checked, ProvisionError> {
        use answer_tag as t;
        if self.code != request.code {
            return Err(ProvisionError::Code);
        }
        let block = made.block(&request.code)?;
        check_root(&self.issuer_root, &request.roots.issuer, t::ISSUER_ROOT)?;
        check_root(&self.people_root, &request.people_root, t::PEOPLE_ROOT)?;
        check_server(
            &self.server,
            &self.issuer_root,
            &block.server,
            &request.issuer,
            now,
        )?;
        let ca = |(i, r): &(Vec<u8>, Vec<u8>),
                  pin: &Hash,
                  key: &[u8],
                  tags: (u16, u16)|
         -> Result<CaKey, ProvisionError> {
            check_root(r, pin, tags.1)?;
            check_dates(i, now, tags.0)?;
            CaKey::new(pin, r, i, key).map_err(|e| match e {
                CaError::Root => ProvisionError::Certificate(tags.1),
                _ => ProvisionError::Certificate(tags.0),
            })
        };
        let cas = crate::cert::Cas::new(
            ca(
                &self.cluster,
                &request.roots.cluster,
                &made.cluster,
                (t::CLUSTER_INTERMEDIATE, t::CLUSTER_ROOT),
            )?,
            ca(
                &self.internal,
                &request.roots.internal,
                &made.internal,
                (t::INTERNAL_INTERMEDIATE, t::INTERNAL_ROOT),
            )?,
            ca(
                &self.raft,
                &request.roots.raft,
                &made.raft,
                (t::RAFT_INTERMEDIATE, t::RAFT_ROOT),
            )?,
            ca(
                &self.storage,
                &request.roots.storage,
                &made.storage,
                (t::STORAGE_INTERMEDIATE, t::STORAGE_ROOT),
            )?,
            ca(
                &self.credentials,
                &request.roots.credentials,
                &made.credentials,
                (t::CREDENTIALS_INTERMEDIATE, t::CREDENTIALS_ROOT),
            )?,
        );
        let list = List::read(&self.operators).map_err(ProvisionError::Operators)?;
        list.check(&request.start(now.saturating_mul(1000), made.log_spki()?))
            .map_err(ProvisionError::Operators)?;
        let now_ms = now.saturating_mul(1000);
        if list.contents.expiry <= now_ms
            || list.contents.expiry > now_ms.saturating_add(operators::MAX_LIFETIME)
        {
            return Err(ProvisionError::Operators(ListError::Field(5)));
        }
        Ok(Checked {
            cas,
            operators: list,
        })
    }
}

/// A root: self-signed, a CA, with the pinned key.
pub(crate) fn check_root(der: &[u8], pin: &Hash, tag: u16) -> Result<(), ProvisionError> {
    let bad = ProvisionError::Certificate(tag);
    let r = join_der::parse(der).map_err(|_| bad)?;
    let fingerprint: Hash = Sha256::digest(r.spki).into();
    if &fingerprint != pin || r.ca != Some(true) || r.issuer != r.subject {
        return Err(bad);
    }
    let point = r.spki.strip_prefix(&SPKI_PREFIX).ok_or(bad)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
        .verify(r.tbs, r.signature)
        .map_err(|_| bad)
}

/// Valid at `now` and for no longer than [`MAX_ISSUER_LIFETIME`].
pub(crate) fn check_dates(der: &[u8], now: u64, tag: u16) -> Result<(), ProvisionError> {
    let c = join_der::parse(der).map_err(|_| ProvisionError::Certificate(tag))?;
    if !(c.not_before..c.not_after).contains(&now)
        || c.not_after.saturating_sub(c.not_before) > MAX_ISSUER_LIFETIME
    {
        return Err(ProvisionError::Certificate(tag));
    }
    Ok(())
}

/// The server leaf: for the made server key, signed by the issuer root,
/// a server certificate for the issuer's name, valid now.
fn check_server(
    der: &[u8],
    root: &[u8],
    key: &[u8; SPKI_LEN],
    name: &str,
    now: u64,
) -> Result<(), ProvisionError> {
    check_server_leaf(der, root, key, name, now, answer_tag::SERVER)
}

/// A server leaf under the issuer root: for `key`, signed by the root
/// directly, a server certificate for `name`, valid now; `tag` names it in
/// the error. `nl-people`'s provisioning checks its own leaf with it.
pub(crate) fn check_server_leaf(
    der: &[u8],
    root: &[u8],
    key: &[u8; SPKI_LEN],
    name: &str,
    now: u64,
    tag: u16,
) -> Result<(), ProvisionError> {
    let bad = ProvisionError::Certificate(tag);
    let c = join_der::parse(der).map_err(|_| bad)?;
    if c.spki != key.as_slice() || c.ca == Some(true) {
        return Err(bad);
    }
    check_dates(der, now, tag)?;
    let root = CertificateDer::from(root);
    let anchors = [webpki::anchor_from_trusted_cert(&root).map_err(|_| bad)?];
    let leaf = CertificateDer::from(der);
    let ee = EndEntityCert::try_from(&leaf).map_err(|_| bad)?;
    let time = UnixTime::since_unix_epoch(std::time::Duration::from_secs(now));
    ee.verify_for_usage(
        &[webpki::ring::ECDSA_P256_SHA256],
        &anchors,
        &[],
        time,
        KeyUsage::server_auth(),
        None,
        None,
    )
    .map_err(|_| bad)?;
    let server = ServerName::try_from(name).map_err(|_| bad)?;
    ee.verify_is_valid_for_subject_name(&server)
        .map_err(|_| bad)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
