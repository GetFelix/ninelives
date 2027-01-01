//! Per-boot conformance and privilege-drop records on `security.boots`
//! (docs/components/security-log.md, slice 4, #269).
//!
//! Each machine publishes one record per boot to `security.boots` (keyed by
//! node id), chained by SHA-256 to that same node's previous boot record
//! (or zeros for the first boot after a join), and signed by the machine's
//! `report` certificate key (L4).
//!
//! A `report` certificate carries an extended key usage (`EKU_BOOT_REPORT`)
//! solely for signing boot records — never `clientAuth` or `serverAuth` — so
//! the boot reporter cannot impersonate `felixd` or any other service.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ninelives_issuer::entry::{Hash, Id};
use ninelives_issuer::log::GENESIS;
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::records::{self, RecordError};
use ring::rand::SecureRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED, EcdsaKeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256};

/// Namespace that holds `security.registry`, `security.head`, and `security.boots`.
pub const SECURITY_NAMESPACE: &str = "security";
/// Stream holding mirrored issuer registry entries.
pub const STREAM_REGISTRY: &str = "security.registry";
/// Stream holding the issuer's periodic signed head.
pub const STREAM_HEAD: &str = "security.head";
/// Stream holding per-boot conformance and privilege-drop records, keyed by node id.
pub const STREAM_BOOTS: &str = "security.boots";

/// Domain separator prefixed to tags 1..=7 before signing a boot record so it
/// can never read as a mirror record, head, or other signed NineLives document.
pub const BOOT_DOMAIN: &[u8] = b"ninelives security-boot v1\0";
/// The only boot record format this build writes and verifies.
pub const BOOT_FORMAT: u8 = 1;

/// Canonical certificate kind name for boot-record signing (security-log.md).
pub const REPORT_CERT_KIND: &str = "report";

/// DER-encoded OID content for the NineLives boot-report EKU
/// (`1.3.6.1.4.1.61909.1.4`). A `report` certificate carries this EKU alone
/// — never `id-kp-clientAuth` or `id-kp-serverAuth`.
pub const EKU_BOOT_REPORT: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xe3, 0x55, 0x01, 0x04];

const SERIAL_LEN: usize = 16;
const SIGNATURE_LEN: usize = 64;
const SIG_FIELD_LEN: usize = SERIAL_LEN + SIGNATURE_LEN;

const TAG_FORMAT: u16 = 1;
const TAG_IDENTITY: u16 = 2;
const TAG_IMAGE: u16 = 3;
const TAG_KERNEL: u16 = 4;
const TAG_FILTERS: u16 = 5;
const TAG_PRIVILEGE: u16 = 6;
const TAG_PREVIOUS: u16 = 7;
const TAG_SIGNATURE: u16 = 8;

const ID_TAG_NODE: u16 = 1;
const ID_TAG_INCARNATION: u16 = 2;
const ID_TAG_BOOT_ID: u16 = 3;
const ID_TAG_TIME: u16 = 4;

const IMAGE_TAG_VERSION: u16 = 1;
const IMAGE_TAG_UKI_HASH: u16 = 2;

const KERNEL_TAG_CONFIG_HASH: u16 = 1;
const KERNEL_TAG_CMDLINE_HASH: u16 = 2;

const FILTER_TAG_ITEM: u16 = 1;
const FILTER_ITEM_KIND: u16 = 1;
const FILTER_ITEM_NAME: u16 = 2;
const FILTER_ITEM_HASH: u16 = 3;

const PRIV_TAG_NO_ROOT: u16 = 1;
const PRIV_TAG_PID1_CAPS: u16 = 2;
const PRIV_TAG_SECUREBITS: u16 = 3;
const PRIV_TAG_PTRACE_SCOPE: u16 = 4;

/// Certificate kind checked against L4 when verifying a boot reporter's
/// certificate. Only [`ReportCertKind::Report`] with [`EKU_BOOT_REPORT`] alone
/// may sign boot records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReportCertKind {
    /// Dedicated `report` certificate issued at join and renewed like the others.
    Report,
    /// Any other certificate kind (e.g., `felixd`, `broker`, `control-plane`).
    Other,
}

impl ReportCertKind {
    /// Parses the certificate kind name.
    #[must_use]
    pub fn from_name(name: &str) -> Self {
        if name == REPORT_CERT_KIND {
            Self::Report
        } else {
            Self::Other
        }
    }

    /// Canonical name for `report`, or `"other"`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Report => REPORT_CERT_KIND,
            Self::Other => "other",
        }
    }

    /// The exact EKU set required for this kind to sign boot records.
    #[must_use]
    pub const fn required_ekus(self) -> Option<&'static [&'static [u8]]> {
        match self {
            Self::Report => Some(&[EKU_BOOT_REPORT]),
            Self::Other => None,
        }
    }
}

/// Status of an issued certificate in [`ReportCertRegistry`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertStatus {
    Active,
    Superseded,
    Revoked,
}

/// An issued certificate record tracked for L4 verification of `security.boots`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportCert {
    /// Certificate serial (16 bytes).
    pub serial: Id,
    /// Node id the certificate was issued to.
    pub node: String,
    /// Node incarnation the certificate belongs to.
    pub incarnation: Id,
    /// Certificate kind (must be [`ReportCertKind::Report`]).
    pub kind: ReportCertKind,
    /// DER-encoded EKU OIDs carried by the certificate.
    pub ekus: Vec<Vec<u8>>,
    /// P-256 SubjectPublicKeyInfo bytes.
    pub spki: [u8; SPKI_LEN],
    /// Validity start, milliseconds since the Unix epoch.
    pub not_before: u64,
    /// Validity end, milliseconds since the Unix epoch.
    pub not_after: u64,
    /// Current lifecycle state.
    pub status: CertStatus,
}

impl ReportCert {
    /// Constructs an active `report` certificate with [`EKU_BOOT_REPORT`] alone.
    #[must_use]
    pub fn new_report(
        serial: Id,
        node: String,
        incarnation: Id,
        spki: [u8; SPKI_LEN],
        not_before: u64,
        not_after: u64,
    ) -> Self {
        Self {
            serial,
            node,
            incarnation,
            kind: ReportCertKind::Report,
            ekus: vec![EKU_BOOT_REPORT.to_vec()],
            spki,
            not_before,
            not_after,
            status: CertStatus::Active,
        }
    }

    /// Whether this certificate is strictly a `report` certificate carrying
    /// [`EKU_BOOT_REPORT`] and no other EKU.
    #[must_use]
    pub fn is_valid_report_eku(&self) -> bool {
        self.kind == ReportCertKind::Report
            && self.ekus.len() == 1
            && self
                .ekus
                .first()
                .is_some_and(|eku| eku.as_slice() == EKU_BOOT_REPORT)
    }
}

/// Tracks issued `report` certificates across join, renewal, node revocation,
/// and serial refusal so readers can enforce invariant L4.
#[derive(Clone, Debug, Default)]
pub struct ReportCertRegistry {
    by_serial: BTreeMap<Id, ReportCert>,
}

impl ReportCertRegistry {
    /// Registers an issued certificate (e.g., from a `Joined` entry).
    pub fn register(&mut self, cert: ReportCert) {
        self.by_serial.insert(cert.serial, cert);
    }

    /// Records a renewal: marks `old_serial` superseded (if present) and
    /// registers `new_cert`.
    pub fn renew(&mut self, old_serial: &Id, new_cert: ReportCert) {
        if let Some(old) = self.by_serial.get_mut(old_serial) {
            old.status = CertStatus::Superseded;
        }
        self.by_serial.insert(new_cert.serial, new_cert);
    }

    /// Marks every certificate issued to `node` as revoked.
    pub fn revoke_node(&mut self, node: &str) {
        for cert in self.by_serial.values_mut() {
            if cert.node == node {
                cert.status = CertStatus::Revoked;
            }
        }
    }

    /// Marks a specific certificate serial as revoked/refused.
    pub fn refuse_serial(&mut self, serial: &Id) {
        if let Some(cert) = self.by_serial.get_mut(serial) {
            cert.status = CertStatus::Revoked;
        }
    }

    /// Returns whether no certificates are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_serial.is_empty()
    }

    /// Number of tracked certificates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_serial.len()
    }

    /// Looks up `serial` and checks every L4 condition for `(node, incarnation)`
    /// at `at_ms`.
    ///
    /// # Errors
    ///
    /// Returns the specific [`BootInvalid`] reason if the certificate is unknown,
    /// not a `report` cert, has the wrong EKU, belongs to another node or
    /// incarnation, was revoked/superseded, or is outside its validity window.
    pub fn lookup_valid(
        &self,
        serial: &Id,
        node: &str,
        incarnation: &Id,
        at_ms: u64,
    ) -> Result<&ReportCert, BootInvalid> {
        let cert = self.by_serial.get(serial).ok_or(BootInvalid::UnknownCert)?;
        if !cert.is_valid_report_eku() {
            return Err(BootInvalid::WrongCertKind);
        }
        if cert.node != node || &cert.incarnation != incarnation {
            return Err(BootInvalid::CertSubjectMismatch);
        }
        match cert.status {
            CertStatus::Active => {}
            CertStatus::Superseded => return Err(BootInvalid::CertSuperseded),
            CertStatus::Revoked => return Err(BootInvalid::CertRevoked),
        }
        if at_ms < cert.not_before || at_ms > cert.not_after {
            return Err(BootInvalid::CertExpired);
        }
        Ok(cert)
    }
}

/// Which kind of kernel filter or rule set a [`FilterHash`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FilterKind {
    /// A compiled seccomp BPF filter loaded by PID 1.
    Seccomp,
    /// A firewall rule set loaded by PID 1.
    Firewall,
}

impl FilterKind {
    const fn wire(self) -> u8 {
        match self {
            Self::Seccomp => 1,
            Self::Firewall => 2,
        }
    }

    const fn from_wire(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Seccomp),
            2 => Some(Self::Firewall),
            _ => None,
        }
    }
}

/// SHA-256 of one loaded seccomp filter or firewall rule set (Tag 5).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FilterHash {
    pub kind: FilterKind,
    pub name: String,
    pub sha256: Hash,
}

/// Privilege-drop state reported by PID 1 after its drop (Tag 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrivilegeState {
    /// True when no uid 0 or gid 0 process exists outside kernel threads.
    pub no_root_outside_kthreads: bool,
    /// Bitmask of capabilities kept by PID 1.
    pub pid1_kept_caps: u64,
    /// Locked kernel securebits mask.
    pub securebits: u32,
    /// Kernel `yama.ptrace_scope` value.
    pub ptrace_scope: u8,
}

/// One machine's per-boot conformance and privilege-drop record (tags 1..=7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootRecord {
    /// Node id.
    pub node: String,
    /// Node incarnation (from the join).
    pub incarnation: Id,
    /// Kernel boot id (16 bytes).
    pub boot_id: Id,
    /// Boot timestamp in milliseconds since the Unix epoch.
    pub time_ms: u64,
    /// Image version string (e.g., from `/etc/os-release`).
    pub image_version: String,
    /// SHA-256 of the booted UKI.
    pub uki_sha256: Hash,
    /// SHA-256 of the booted kernel `.config`.
    pub kernel_config_sha256: Hash,
    /// SHA-256 of the kernel command line.
    pub cmdline_sha256: Hash,
    /// SHA-256 of each loaded seccomp filter and firewall rule set, sorted by `(kind, name)`.
    pub filters: Vec<FilterHash>,
    /// Privilege-drop state reported by PID 1.
    pub privilege: PrivilegeState,
    /// SHA-256 of this node's previous boot record, or [`GENESIS`] (zeros) for
    /// the first boot after a join.
    pub previous: Hash,
}

/// Why a boot record could not be encoded or signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootSignError {
    /// A field is empty, invalid, or violates canonical filter ordering.
    InvalidField,
    /// A field exceeded the record length limit.
    Record(RecordError),
    /// Signing failed.
    Sign,
}

impl fmt::Display for BootSignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField => f.write_str("boot record field is empty or not canonical"),
            Self::Record(e) => write!(f, "{e}"),
            Self::Sign => f.write_str("the report key did not sign"),
        }
    }
}

impl std::error::Error for BootSignError {}

/// Why a boot record failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootInvalid {
    /// Malformed records, wrong lengths, unsorted/duplicate filters, or bad UTF-8.
    Shape,
    /// Not format 1.
    Format,
    /// Signature did not verify under the expected key.
    Signature,
    /// Reporter certificate serial is not in the issuer's certificate registry.
    UnknownCert,
    /// Reporter certificate is not of kind `report` or does not carry `EKU_BOOT_REPORT` alone.
    WrongCertKind,
    /// Reporter certificate belongs to another node or incarnation.
    CertSubjectMismatch,
    /// Reporter certificate has been revoked or refused.
    CertRevoked,
    /// Reporter certificate has been superseded by a renewal.
    CertSuperseded,
    /// Reporter certificate was not valid at the boot record's timestamp.
    CertExpired,
}

impl fmt::Display for BootInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Shape => "the boot record is malformed",
            Self::Format => "the boot record is not format 1",
            Self::Signature => "the boot record's signature does not verify",
            Self::UnknownCert => "the reporter certificate serial is unknown",
            Self::WrongCertKind => "the reporter certificate is not a valid report certificate",
            Self::CertSubjectMismatch => "the reporter certificate does not match node/incarnation",
            Self::CertRevoked => "the reporter certificate is revoked",
            Self::CertSuperseded => "the reporter certificate was superseded",
            Self::CertExpired => "the reporter certificate was not valid at the boot time",
        })
    }
}

impl std::error::Error for BootInvalid {}

/// A verified `security.boots` record together with its signer serial and SHA-256 hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBoot {
    /// Decoded boot record (tags 1..=7).
    pub record: BootRecord,
    /// Serial of the `report` certificate that signed tag 8.
    pub serial: Id,
    /// SHA-256 of the complete signed boot record bytes (used as `previous` by the next boot).
    pub hash: Hash,
}

/// SHA-256 digest over a complete signed boot record.
#[must_use]
pub fn record_hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

impl BootRecord {
    /// Encodes tags 1..=7 in canonical order.
    fn encode_unsigned(&self) -> Result<Vec<u8>, BootSignError> {
        if self.node.is_empty() || self.image_version.is_empty() {
            return Err(BootSignError::InvalidField);
        }
        let mut identity = Vec::new();
        records::push(&mut identity, ID_TAG_NODE, self.node.as_bytes())
            .map_err(BootSignError::Record)?;
        records::push(&mut identity, ID_TAG_INCARNATION, &self.incarnation)
            .map_err(BootSignError::Record)?;
        records::push(&mut identity, ID_TAG_BOOT_ID, &self.boot_id)
            .map_err(BootSignError::Record)?;
        records::push(&mut identity, ID_TAG_TIME, &self.time_ms.to_be_bytes())
            .map_err(BootSignError::Record)?;

        let mut image = Vec::new();
        records::push(&mut image, IMAGE_TAG_VERSION, self.image_version.as_bytes())
            .map_err(BootSignError::Record)?;
        records::push(&mut image, IMAGE_TAG_UKI_HASH, &self.uki_sha256)
            .map_err(BootSignError::Record)?;

        let mut kernel = Vec::new();
        records::push(
            &mut kernel,
            KERNEL_TAG_CONFIG_HASH,
            &self.kernel_config_sha256,
        )
        .map_err(BootSignError::Record)?;
        records::push(&mut kernel, KERNEL_TAG_CMDLINE_HASH, &self.cmdline_sha256)
            .map_err(BootSignError::Record)?;

        // Filters must be strictly sorted by (kind, name) with no duplicates.
        let mut filters_sorted = self.filters.clone();
        filters_sorted.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
        let mut prev_key: Option<(FilterKind, &str)> = None;
        let mut filters = Vec::new();
        for item in &filters_sorted {
            if item.name.is_empty() {
                return Err(BootSignError::InvalidField);
            }
            let key = (item.kind, item.name.as_str());
            if prev_key == Some(key) {
                return Err(BootSignError::InvalidField);
            }
            prev_key = Some(key);
            let mut sub = Vec::new();
            records::push(&mut sub, FILTER_ITEM_KIND, &[item.kind.wire()])
                .map_err(BootSignError::Record)?;
            records::push(&mut sub, FILTER_ITEM_NAME, item.name.as_bytes())
                .map_err(BootSignError::Record)?;
            records::push(&mut sub, FILTER_ITEM_HASH, &item.sha256)
                .map_err(BootSignError::Record)?;
            records::push(&mut filters, FILTER_TAG_ITEM, &sub).map_err(BootSignError::Record)?;
        }

        let mut privilege = Vec::new();
        records::push(
            &mut privilege,
            PRIV_TAG_NO_ROOT,
            &[u8::from(self.privilege.no_root_outside_kthreads)],
        )
        .map_err(BootSignError::Record)?;
        records::push(
            &mut privilege,
            PRIV_TAG_PID1_CAPS,
            &self.privilege.pid1_kept_caps.to_be_bytes(),
        )
        .map_err(BootSignError::Record)?;
        records::push(
            &mut privilege,
            PRIV_TAG_SECUREBITS,
            &self.privilege.securebits.to_be_bytes(),
        )
        .map_err(BootSignError::Record)?;
        records::push(
            &mut privilege,
            PRIV_TAG_PTRACE_SCOPE,
            &[self.privilege.ptrace_scope],
        )
        .map_err(BootSignError::Record)?;

        let mut out = Vec::new();
        records::push(&mut out, TAG_FORMAT, &[BOOT_FORMAT]).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_IDENTITY, &identity).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_IMAGE, &image).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_KERNEL, &kernel).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_FILTERS, &filters).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_PRIVILEGE, &privilege).map_err(BootSignError::Record)?;
        records::push(&mut out, TAG_PREVIOUS, &self.previous).map_err(BootSignError::Record)?;
        Ok(out)
    }

    /// Encodes and signs this boot record with `key` and certificate `serial`,
    /// returning `(signed_bytes, record_sha256)`.
    ///
    /// # Errors
    ///
    /// Returns [`BootSignError`] if a field is invalid/too long or signing fails.
    pub fn sign(
        &self,
        serial: Id,
        key: &EcdsaKeyPair,
        rng: &dyn SecureRandom,
    ) -> Result<(Vec<u8>, Hash), BootSignError> {
        let mut out = self.encode_unsigned()?;
        let mut message = BOOT_DOMAIN.to_vec();
        message.extend_from_slice(&out);
        let sig = key.sign(rng, &message).map_err(|_| BootSignError::Sign)?;
        if sig.as_ref().len() != SIGNATURE_LEN {
            return Err(BootSignError::Sign);
        }
        let mut tag8 = Vec::with_capacity(SIG_FIELD_LEN);
        tag8.extend_from_slice(&serial);
        tag8.extend_from_slice(sig.as_ref());
        records::push(&mut out, TAG_SIGNATURE, &tag8).map_err(BootSignError::Record)?;
        let hash = record_hash(&out);
        Ok((out, hash))
    }
}

struct ParsedEnvelope<'a> {
    covered: &'a [u8],
    serial: Id,
    signature: &'a [u8],
    record: BootRecord,
}

/// Decodes tags 1..=8 and returns the parsed envelope.
fn parse_envelope(bytes: &[u8]) -> Result<ParsedEnvelope<'_>, BootInvalid> {
    let list = records::split(bytes, TAG_SIGNATURE, &[]).map_err(|_| BootInvalid::Shape)?;
    if list.len() != usize::from(TAG_SIGNATURE) {
        return Err(BootInvalid::Shape);
    }
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(BootInvalid::Shape)
    };
    if field(TAG_FORMAT)? != [BOOT_FORMAT] {
        return Err(BootInvalid::Format);
    }
    let sig_field = field(TAG_SIGNATURE)?;
    if sig_field.len() != SIG_FIELD_LEN {
        return Err(BootInvalid::Shape);
    }
    let serial: Id = sig_field
        .get(..SERIAL_LEN)
        .ok_or(BootInvalid::Shape)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    let signature = sig_field.get(SERIAL_LEN..).ok_or(BootInvalid::Shape)?;
    let covered_len = bytes
        .len()
        .checked_sub(SIG_FIELD_LEN)
        .and_then(|n| n.checked_sub(4))
        .ok_or(BootInvalid::Shape)?;
    let covered = bytes.get(..covered_len).ok_or(BootInvalid::Shape)?;

    let (node, incarnation, boot_id, time_ms) = parse_identity(field(TAG_IDENTITY)?)?;
    let (image_version, uki_sha256) = parse_image(field(TAG_IMAGE)?)?;
    let (kernel_config_sha256, cmdline_sha256) = parse_kernel(field(TAG_KERNEL)?)?;
    let filters = parse_filters(field(TAG_FILTERS)?)?;
    let privilege = parse_privilege(field(TAG_PRIVILEGE)?)?;
    let previous: Hash = field(TAG_PREVIOUS)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;

    Ok(ParsedEnvelope {
        covered,
        serial,
        signature,
        record: BootRecord {
            node,
            incarnation,
            boot_id,
            time_ms,
            image_version,
            uki_sha256,
            kernel_config_sha256,
            cmdline_sha256,
            filters,
            privilege,
            previous,
        },
    })
}

fn parse_identity(bytes: &[u8]) -> Result<(String, Id, Id, u64), BootInvalid> {
    let list = records::split(bytes, ID_TAG_TIME, &[]).map_err(|_| BootInvalid::Shape)?;
    if list.len() != usize::from(ID_TAG_TIME) {
        return Err(BootInvalid::Shape);
    }
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(BootInvalid::Shape)
    };
    let node = String::from_utf8(field(ID_TAG_NODE)?.to_vec()).map_err(|_| BootInvalid::Shape)?;
    if node.is_empty() {
        return Err(BootInvalid::Shape);
    }
    let incarnation: Id = field(ID_TAG_INCARNATION)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    let boot_id: Id = field(ID_TAG_BOOT_ID)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    let time_ms = u64::from_be_bytes(
        field(ID_TAG_TIME)?
            .try_into()
            .map_err(|_| BootInvalid::Shape)?,
    );
    Ok((node, incarnation, boot_id, time_ms))
}

fn parse_image(bytes: &[u8]) -> Result<(String, Hash), BootInvalid> {
    let list = records::split(bytes, IMAGE_TAG_UKI_HASH, &[]).map_err(|_| BootInvalid::Shape)?;
    if list.len() != usize::from(IMAGE_TAG_UKI_HASH) {
        return Err(BootInvalid::Shape);
    }
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(BootInvalid::Shape)
    };
    let version =
        String::from_utf8(field(IMAGE_TAG_VERSION)?.to_vec()).map_err(|_| BootInvalid::Shape)?;
    if version.is_empty() {
        return Err(BootInvalid::Shape);
    }
    let uki: Hash = field(IMAGE_TAG_UKI_HASH)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    Ok((version, uki))
}

fn parse_kernel(bytes: &[u8]) -> Result<(Hash, Hash), BootInvalid> {
    let list =
        records::split(bytes, KERNEL_TAG_CMDLINE_HASH, &[]).map_err(|_| BootInvalid::Shape)?;
    if list.len() != usize::from(KERNEL_TAG_CMDLINE_HASH) {
        return Err(BootInvalid::Shape);
    }
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(BootInvalid::Shape)
    };
    let config: Hash = field(KERNEL_TAG_CONFIG_HASH)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    let cmdline: Hash = field(KERNEL_TAG_CMDLINE_HASH)?
        .try_into()
        .map_err(|_| BootInvalid::Shape)?;
    Ok((config, cmdline))
}

fn parse_filters(bytes: &[u8]) -> Result<Vec<FilterHash>, BootInvalid> {
    let list = records::split(bytes, FILTER_TAG_ITEM, &[FILTER_TAG_ITEM])
        .map_err(|_| BootInvalid::Shape)?;
    let mut out = Vec::with_capacity(list.len());
    let mut prev: Option<(FilterKind, String)> = None;
    for rec in list {
        let sub =
            records::split(rec.content, FILTER_ITEM_HASH, &[]).map_err(|_| BootInvalid::Shape)?;
        if sub.len() != usize::from(FILTER_ITEM_HASH) {
            return Err(BootInvalid::Shape);
        }
        let field = |tag: u16| {
            sub.iter()
                .find(|r| r.tag == tag)
                .map(|r| r.content)
                .ok_or(BootInvalid::Shape)
        };
        let [kind_byte] = *field(FILTER_ITEM_KIND)? else {
            return Err(BootInvalid::Shape);
        };
        let kind = FilterKind::from_wire(kind_byte).ok_or(BootInvalid::Shape)?;
        let name =
            String::from_utf8(field(FILTER_ITEM_NAME)?.to_vec()).map_err(|_| BootInvalid::Shape)?;
        if name.is_empty() {
            return Err(BootInvalid::Shape);
        }
        let sha256: Hash = field(FILTER_ITEM_HASH)?
            .try_into()
            .map_err(|_| BootInvalid::Shape)?;
        // Enforce strictly ascending (kind, name) order with no duplicates.
        if let Some((prev_kind, prev_name)) = &prev
            && (kind, name.as_str()) <= (*prev_kind, prev_name.as_str())
        {
            return Err(BootInvalid::Shape);
        }
        prev = Some((kind, name.clone()));
        out.push(FilterHash { kind, name, sha256 });
    }
    Ok(out)
}

fn parse_privilege(bytes: &[u8]) -> Result<PrivilegeState, BootInvalid> {
    let list = records::split(bytes, PRIV_TAG_PTRACE_SCOPE, &[]).map_err(|_| BootInvalid::Shape)?;
    if list.len() != usize::from(PRIV_TAG_PTRACE_SCOPE) {
        return Err(BootInvalid::Shape);
    }
    let field = |tag: u16| {
        list.iter()
            .find(|r| r.tag == tag)
            .map(|r| r.content)
            .ok_or(BootInvalid::Shape)
    };
    let no_root_outside_kthreads = match field(PRIV_TAG_NO_ROOT)? {
        [0] => false,
        [1] => true,
        _ => return Err(BootInvalid::Shape),
    };
    let pid1_kept_caps = u64::from_be_bytes(
        field(PRIV_TAG_PID1_CAPS)?
            .try_into()
            .map_err(|_| BootInvalid::Shape)?,
    );
    let securebits = u32::from_be_bytes(
        field(PRIV_TAG_SECUREBITS)?
            .try_into()
            .map_err(|_| BootInvalid::Shape)?,
    );
    let [ptrace_scope] = *field(PRIV_TAG_PTRACE_SCOPE)? else {
        return Err(BootInvalid::Shape);
    };
    Ok(PrivilegeState {
        no_root_outside_kthreads,
        pid1_kept_caps,
        securebits,
        ptrace_scope,
    })
}

fn verify_ecdsa(
    covered: &[u8],
    signature: &[u8],
    spki: &[u8; SPKI_LEN],
) -> Result<(), BootInvalid> {
    let mut message = BOOT_DOMAIN.to_vec();
    message.extend_from_slice(covered);
    let point = spki.get(SPKI_PREFIX.len()..).ok_or(BootInvalid::Shape)?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&message, signature)
        .map_err(|_| BootInvalid::Signature)
}

/// Verifies a signed boot record directly against a known `report` public key.
///
/// # Errors
///
/// Returns [`BootInvalid`] if the record is malformed, wrong format, or the
/// signature does not verify under `report_spki`.
pub fn verify(bytes: &[u8], report_spki: &[u8; SPKI_LEN]) -> Result<VerifiedBoot, BootInvalid> {
    let ParsedEnvelope {
        covered,
        serial,
        signature,
        record,
    } = parse_envelope(bytes)?;
    verify_ecdsa(covered, signature, report_spki)?;
    Ok(VerifiedBoot {
        record,
        serial,
        hash: record_hash(bytes),
    })
}

/// Verifies a signed boot record against `certs` (enforcing L4: `report` kind,
/// `EKU_BOOT_REPORT`, node & incarnation binding, not revoked/superseded, valid
/// at boot time, and valid ECDSA P-256 signature).
///
/// # Errors
///
/// Returns [`BootInvalid`] on any malformed encoding, L4 certificate violation,
/// or signature failure.
pub fn verify_with_registry(
    bytes: &[u8],
    certs: &ReportCertRegistry,
) -> Result<VerifiedBoot, BootInvalid> {
    let ParsedEnvelope {
        covered,
        serial,
        signature,
        record,
    } = parse_envelope(bytes)?;
    let cert = certs.lookup_valid(&serial, &record.node, &record.incarnation, record.time_ms)?;
    verify_ecdsa(covered, signature, &cert.spki)?;
    Ok(VerifiedBoot {
        record,
        serial,
        hash: record_hash(bytes),
    })
}

/// Decodes a boot record's structure without verifying its signature (for
/// displaying an unverified / broken-signature entry in audit alerts).
///
/// # Errors
///
/// Returns [`BootInvalid::Shape`] or [`BootInvalid::Format`] if the envelope is
/// structurally invalid.
pub fn decode_unverified(bytes: &[u8]) -> Result<VerifiedBoot, BootInvalid> {
    let ParsedEnvelope { serial, record, .. } = parse_envelope(bytes)?;
    Ok(VerifiedBoot {
        record,
        serial,
        hash: record_hash(bytes),
    })
}

/// How a verified boot record linked into its node's boot chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootLink {
    /// First boot observed for this node after a join (`previous == GENESIS`).
    Genesis,
    /// Subsequent boot whose `previous` matches the prior boot's SHA-256.
    Chained,
    /// Wiped and rejoined node: new incarnation starting cleanly at `GENESIS`.
    Rejoined,
    /// Exact duplicate of a boot record already seen for this node (at-least-once delivery).
    Duplicate,
}

/// A hash-chain break in `security.boots` for a specific node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BootBreak {
    /// First boot for a node (or new incarnation) did not start at `GENESIS` zeros.
    UnexpectedPrevious {
        node: String,
        expected: Hash,
        found: Hash,
    },
    /// Subsequent boot's `previous` hash did not match the node's prior boot record hash.
    ChainBreak {
        node: String,
        expected: Hash,
        found: Hash,
    },
    /// Same `boot_id` appeared twice for a node with different record content.
    DuplicateBootId { node: String, boot_id: Id },
}

impl fmt::Display for BootBreak {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedPrevious { node, .. } => write!(
                f,
                "node {node}: first boot of incarnation did not start from zeros"
            ),
            Self::ChainBreak { node, .. } => write!(
                f,
                "node {node}: boot record previous hash does not match prior boot"
            ),
            Self::DuplicateBootId { node, .. } => {
                write!(f, "node {node}: conflicting records for the same boot id")
            }
        }
    }
}

impl std::error::Error for BootBreak {}

/// Per-node state maintained by [`BootChain`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeBootState {
    pub incarnation: Id,
    pub last_hash: Hash,
    pub last_boot_id: Id,
    pub boots_seen: u64,
    seen_boots: BTreeMap<Id, Hash>,
}

/// Verifies per-node hash-chain continuity across boots on `security.boots`.
#[derive(Clone, Debug, Default)]
pub struct BootChain {
    nodes: BTreeMap<String, NodeBootState>,
}

impl BootChain {
    /// Checks and records one verified boot record into its node's chain.
    ///
    /// # Errors
    ///
    /// Returns [`BootBreak`] when `previous` does not match [`GENESIS`] (for
    /// the first boot of an incarnation) or the node's previous boot record
    /// hash, or when a `boot_id` is reused with conflicting bytes.
    pub fn push(&mut self, boot: &VerifiedBoot) -> Result<BootLink, BootBreak> {
        let node = &boot.record.node;
        if let Some(state) = self.nodes.get_mut(node) {
            if let Some(existing_hash) = state.seen_boots.get(&boot.record.boot_id) {
                if *existing_hash == boot.hash {
                    return Ok(BootLink::Duplicate);
                }
                return Err(BootBreak::DuplicateBootId {
                    node: node.clone(),
                    boot_id: boot.record.boot_id,
                });
            }
            if boot.record.incarnation != state.incarnation {
                // Wiped and rejoined machine: must restart from GENESIS zeros.
                if boot.record.previous != GENESIS {
                    return Err(BootBreak::UnexpectedPrevious {
                        node: node.clone(),
                        expected: GENESIS,
                        found: boot.record.previous,
                    });
                }
                state.incarnation = boot.record.incarnation;
                state.last_hash = boot.hash;
                state.last_boot_id = boot.record.boot_id;
                state.boots_seen = state.boots_seen.saturating_add(1);
                state.seen_boots.insert(boot.record.boot_id, boot.hash);
                return Ok(BootLink::Rejoined);
            }
            if boot.record.previous != state.last_hash {
                return Err(BootBreak::ChainBreak {
                    node: node.clone(),
                    expected: state.last_hash,
                    found: boot.record.previous,
                });
            }
            state.last_hash = boot.hash;
            state.last_boot_id = boot.record.boot_id;
            state.boots_seen = state.boots_seen.saturating_add(1);
            state.seen_boots.insert(boot.record.boot_id, boot.hash);
            Ok(BootLink::Chained)
        } else {
            if boot.record.previous != GENESIS {
                return Err(BootBreak::UnexpectedPrevious {
                    node: node.clone(),
                    expected: GENESIS,
                    found: boot.record.previous,
                });
            }
            let mut seen_boots = BTreeMap::new();
            seen_boots.insert(boot.record.boot_id, boot.hash);
            self.nodes.insert(
                node.clone(),
                NodeBootState {
                    incarnation: boot.record.incarnation,
                    last_hash: boot.hash,
                    last_boot_id: boot.record.boot_id,
                    boots_seen: 1,
                    seen_boots,
                },
            );
            Ok(BootLink::Genesis)
        }
    }

    /// Returns the chain state for `node`, if any boot record was seen.
    #[must_use]
    pub fn node(&self, node: &str) -> Option<&NodeBootState> {
        self.nodes.get(node)
    }

    /// Every node id that has reported at least one verified boot.
    #[must_use]
    pub fn reported_nodes(&self) -> BTreeSet<String> {
        self.nodes.keys().cloned().collect()
    }
}

/// Persisted cross-boot chain anchor stored on the machine's data partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistedBootAnchor {
    pub incarnation: Id,
    pub last_hash: Hash,
}

/// Persistence interface for the boot reporter's previous-boot hash.
pub trait BootStateStore {
    /// Loads the previous boot's anchor, or `None` on first boot after join.
    ///
    /// # Errors
    ///
    /// Returns an error string if the stored anchor exists but cannot be read
    /// or parsed.
    fn load(&self) -> Result<Option<PersistedBootAnchor>, String>;

    /// Atomically persists `anchor` so the next boot chains to this boot.
    ///
    /// # Errors
    ///
    /// Returns an error string if writing or syncing fails.
    fn save(&mut self, anchor: PersistedBootAnchor) -> Result<(), String>;
}

/// Atomic file-backed [`BootStateStore`]: stores 48 raw bytes
/// (`incarnation[16] || last_hash[32]`) via temp-file + `sync_all` + rename.
#[derive(Clone, Debug)]
pub struct FileBootStateStore {
    path: PathBuf,
}

impl FileBootStateStore {
    /// Creates a store backed by `path`.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Path to the anchor file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl BootStateStore for FileBootStateStore {
    fn load(&self) -> Result<Option<PersistedBootAnchor>, String> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                if bytes.len() != 48 {
                    return Err(format!(
                        "{}: expected 48-byte boot anchor, got {}",
                        self.path.display(),
                        bytes.len()
                    ));
                }
                let incarnation: Id = bytes
                    .get(..16)
                    .ok_or_else(|| "truncated incarnation".to_owned())?
                    .try_into()
                    .map_err(|_| "invalid incarnation".to_owned())?;
                let last_hash: Hash = bytes
                    .get(16..48)
                    .ok_or_else(|| "truncated hash".to_owned())?
                    .try_into()
                    .map_err(|_| "invalid hash".to_owned())?;
                Ok(Some(PersistedBootAnchor {
                    incarnation,
                    last_hash,
                }))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", self.path.display())),
        }
    }

    fn save(&mut self, anchor: PersistedBootAnchor) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let tmp = self.path.with_extension("tmp");
        let mut buf = [0u8; 48];
        if let Some(dst) = buf.get_mut(..16) {
            dst.copy_from_slice(&anchor.incarnation);
        }
        if let Some(dst) = buf.get_mut(16..48) {
            dst.copy_from_slice(&anchor.last_hash);
        }
        let mut file = fs::File::create(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        file.write_all(&buf)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        file.sync_all()
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        fs::rename(&tmp, &self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        Ok(())
    }
}

/// Sink that publishes signed boot records to `security.boots`, keyed by node id.
pub trait BootSink {
    /// Publishes `record` to `security.boots` under partition key `node`.
    ///
    /// # Errors
    ///
    /// Returns an error string if publishing failed.
    fn publish_boot(&mut self, node: &str, record: &[u8]) -> Result<(), String>;
}

/// Unchained per-boot observation gathered after PID 1's privilege drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootObservation {
    pub node: String,
    pub incarnation: Id,
    pub boot_id: Id,
    pub time_ms: u64,
    pub image_version: String,
    pub uki_sha256: Hash,
    pub kernel_config_sha256: Hash,
    pub cmdline_sha256: Hash,
    pub filters: Vec<FilterHash>,
    pub privilege: PrivilegeState,
}

/// Result of running one boot report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootReported {
    /// Signed bytes published to `security.boots`.
    pub bytes: Vec<u8>,
    /// SHA-256 of `bytes` (now persisted for the next boot).
    pub hash: Hash,
    /// The `previous` hash linked into this record (`GENESIS` on first boot after join).
    pub previous: Hash,
}

/// Runs the per-boot reporting flow: loads the prior boot's hash from `store`,
/// builds and signs the [`BootRecord`] with the machine's `report` key,
/// publishes it to `sink` keyed by `node`, and persists the new hash for the
/// next boot only after publication succeeds.
///
/// # Errors
///
/// Returns a descriptive error string if loading state, signing, publishing, or
/// persisting the new anchor fails.
pub fn report_boot(
    observation: BootObservation,
    serial: Id,
    key: &EcdsaKeyPair,
    rng: &dyn SecureRandom,
    store: &mut dyn BootStateStore,
    sink: &mut dyn BootSink,
) -> Result<BootReported, String> {
    let previous = match store.load()? {
        Some(anchor) if anchor.incarnation == observation.incarnation => anchor.last_hash,
        // First boot after a join, or new incarnation after a wipe & rejoin.
        _ => GENESIS,
    };
    let record = BootRecord {
        node: observation.node.clone(),
        incarnation: observation.incarnation,
        boot_id: observation.boot_id,
        time_ms: observation.time_ms,
        image_version: observation.image_version,
        uki_sha256: observation.uki_sha256,
        kernel_config_sha256: observation.kernel_config_sha256,
        cmdline_sha256: observation.cmdline_sha256,
        filters: observation.filters,
        privilege: observation.privilege,
        previous,
    };
    let (bytes, hash) = record
        .sign(serial, key, rng)
        .map_err(|e| format!("sign boot record: {e}"))?;
    sink.publish_boot(&observation.node, &bytes)?;
    store.save(PersistedBootAnchor {
        incarnation: observation.incarnation,
        last_hash: hash,
    })?;
    Ok(BootReported {
        bytes,
        hash,
        previous,
    })
}

#[cfg(test)]
mod tests;
