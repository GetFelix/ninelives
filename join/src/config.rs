//! The join config partition (docs/components/join.md, "The config partition").
//!
//! The partition is 1 MiB of raw bytes, no filesystem. On a machine taken from
//! its owner it is the attacker's (X7, T21), so [`parse`] reads it as hostile
//! input: one strict layout, every length and count checked, and any doubt
//! rejects the whole config. There is no "ignore unknown": a new field is a new
//! version.
//!
//! ```text
//! offset  size  field
//! 0       8     magic "NLJOIN01"
//! 8       2     version, 1
//! 10      2     flags, 0
//! 12      4     body length n, 1..=4096
//! 16      n     body: records of tag (2), length (2), content
//! 16+n    32    SHA-256 of bytes 0..16+n
//! 48+n    rest  padding, every byte zero, to 1 MiB
//! ```
//!
//! All integers are big-endian. A partition that is all zeros is empty.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::records::{self, RecordError};

/// The partition's size: 2048 sectors of 512 bytes.
pub const PARTITION_SIZE: usize = 1 << 20;
/// The first eight bytes of a config.
pub const MAGIC: [u8; 8] = *b"NLJOIN01";
/// The one version this join reads.
pub const VERSION: u16 = 1;
/// The largest body.
pub const MAX_BODY: usize = 4096;

const HEADER: usize = 16;
const DIGEST: usize = 32;

/// Record tags, in the order they must appear.
const TAG_TOKEN_ID: u16 = 1;
const TAG_TOKEN_SECRET: u16 = 2;
const TAG_ISSUER_ADDRESS: u16 = 3;
const TAG_ISSUER_NAME: u16 = 4;
const TAG_ISSUER_ROOT: u16 = 5;
const TAG_CLUSTER_ROOT: u16 = 6;
const TAG_INTERNAL_ROOT: u16 = 7;
const TAG_RAFT_ROOT: u16 = 8;
const TAG_STORAGE_ROOT: u16 = 9;
/// Optional: the People root (sign-in.md), from an issuer provisioned with
/// it (join.md, "The config partition").
const TAG_PEOPLE_ROOT: u16 = 10;
/// The credentials root (0034), after the People root.
const TAG_CREDENTIALS_ROOT: u16 = 11;
const LAST_TAG: u16 = TAG_CREDENTIALS_ROOT;

/// The only tag that may repeat, in consecutive records, at most this often.
const MAX_ISSUER_ADDRESSES: usize = 4;
const ADDRESS_LENGTH: std::ops::RangeInclusive<usize> = 7..=47;
const NAME_LENGTH: std::ops::RangeInclusive<usize> = 1..=253;
const LABEL_LENGTH: std::ops::RangeInclusive<usize> = 1..=63;

/// What the partition holds.
#[derive(Debug)]
pub enum Source {
    /// Every byte is zero: nothing was written. On a cloud image (M5) this
    /// means metadata; anywhere else the join has nothing to do.
    Empty,
    /// A config that passed every check.
    Config(Box<JoinConfig>),
}

/// A join config that passed every check in [`parse`].
pub struct JoinConfig {
    token_id: [u8; 16],
    token_secret: TokenSecret,
    issuer_addresses: Vec<SocketAddr>,
    issuer_name: String,
    issuer_root: [u8; 32],
    cluster_root: [u8; 32],
    internal_root: [u8; 32],
    raft_root: [u8; 32],
    storage_root: [u8; 32],
    credentials_root: [u8; 32],
    people_root: Option<[u8; 32]>,
}

impl JoinConfig {
    /// Names the token at the issuer and in logs. Not secret.
    #[must_use]
    pub fn token_id(&self) -> &[u8; 16] {
        &self.token_id
    }

    /// The token's secret. Only for the redemption, inside TLS to an issuer
    /// the join has authenticated.
    #[must_use]
    pub fn token_secret(&self) -> &TokenSecret {
        &self.token_secret
    }

    /// One to four literal addresses, in the order the config gives them, no
    /// two alike.
    #[must_use]
    pub fn issuer_addresses(&self) -> &[SocketAddr] {
        &self.issuer_addresses
    }

    /// The DNS name the issuer's certificate must carry.
    #[must_use]
    pub fn issuer_name(&self) -> &str {
        &self.issuer_name
    }

    /// SHA-256 of the issuer root's SubjectPublicKeyInfo.
    #[must_use]
    pub fn issuer_root(&self) -> &[u8; 32] {
        &self.issuer_root
    }

    /// SHA-256 of the cluster CA's SubjectPublicKeyInfo.
    #[must_use]
    pub fn cluster_root(&self) -> &[u8; 32] {
        &self.cluster_root
    }

    /// SHA-256 of the internal CA's SubjectPublicKeyInfo.
    #[must_use]
    pub fn internal_root(&self) -> &[u8; 32] {
        &self.internal_root
    }

    /// SHA-256 of the Raft CA's SubjectPublicKeyInfo.
    #[must_use]
    pub fn raft_root(&self) -> &[u8; 32] {
        &self.raft_root
    }

    /// SHA-256 of the storage CA's SubjectPublicKeyInfo (0029).
    #[must_use]
    pub fn storage_root(&self) -> &[u8; 32] {
        &self.storage_root
    }

    /// SHA-256 of the credentials CA's SubjectPublicKeyInfo (0034).
    #[must_use]
    pub fn credentials_root(&self) -> &[u8; 32] {
        &self.credentials_root
    }

    /// SHA-256 of the People CA's SubjectPublicKeyInfo, when the issuer
    /// that made the token was provisioned with it (sign-in.md).
    #[must_use]
    pub fn people_root(&self) -> Option<&[u8; 32]> {
        self.people_root.as_ref()
    }
}

// By hand, so the secret never reaches a log.
impl fmt::Debug for JoinConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JoinConfig")
            .field("token_id", &Hex(&self.token_id))
            .field("token_secret", &self.token_secret)
            .field("issuer_addresses", &self.issuer_addresses)
            .field("issuer_name", &self.issuer_name)
            .field("issuer_root", &Hex(&self.issuer_root))
            .field("cluster_root", &Hex(&self.cluster_root))
            .field("internal_root", &Hex(&self.internal_root))
            .field("raft_root", &Hex(&self.raft_root))
            .field("storage_root", &Hex(&self.storage_root))
            .field("credentials_root", &Hex(&self.credentials_root))
            .field(
                "people_root",
                &self.people_root.as_ref().map(|r| Hex(r.as_slice())),
            )
            .finish()
    }
}

/// The token's 32-byte secret. Not `Clone`, never printed, and zeroed when
/// dropped (join.md, "The token": in the join's memory, zeroed after use).
pub struct TokenSecret([u8; 32]);

impl TokenSecret {
    /// Takes the secret's bytes. The caller zeroes its own copy.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The secret's bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for TokenSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for TokenSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenSecret(..)")
    }
}

struct Hex<'a>(&'a [u8]);

impl fmt::Debug for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// Why a partition was refused. Every one is a permanent failure: the join
/// never falls back to another source (join.md, "Which source wins").
///
/// None carries the config's bytes, so an error can be logged as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// The partition is not exactly [`PARTITION_SIZE`] bytes.
    WrongSize(usize),
    /// The first eight bytes are not [`MAGIC`].
    BadMagic,
    /// A version other than [`VERSION`].
    BadVersion(u16),
    /// A flag bit is set.
    BadFlags(u16),
    /// The body length is outside `1..=4096`.
    BadBodyLength(u32),
    /// The digest does not match: a torn write, or the wrong disk.
    BadDigest,
    /// A byte after the digest is not zero.
    PaddingNotZero,
    /// A record's header or content runs past the body.
    Truncated,
    /// A tag this version does not define.
    UnknownTag(u16),
    /// A tag after a higher one.
    OutOfOrder(u16),
    /// A tag that may appear once appears again.
    Duplicate(u16),
    /// More than four issuer addresses.
    TooManyAddresses,
    /// A record's length is not the one its tag allows.
    WrongLength {
        /// The record's tag.
        tag: u16,
        /// Its length.
        length: usize,
    },
    /// A required tag is absent.
    Missing(u16),
    /// The issuer address with this index (from 0) is not a usable literal
    /// address written one way.
    BadAddress(usize),
    /// The issuer address with this index repeats an earlier one.
    DuplicateAddress(usize),
    /// The issuer name is not lowercase LDH labels.
    BadName,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSize(n) => write!(f, "the partition is {n} bytes, not {PARTITION_SIZE}"),
            Self::BadMagic => f.write_str("not a join config: wrong magic"),
            Self::BadVersion(v) => write!(f, "config version {v}, this join reads {VERSION}"),
            Self::BadFlags(v) => write!(f, "config flags {v:#06x} set, none are defined"),
            Self::BadBodyLength(n) => write!(f, "body length {n}, not 1..={MAX_BODY}"),
            Self::BadDigest => f.write_str("corrupt config: the digest does not match"),
            Self::PaddingNotZero => {
                f.write_str("corrupt config: bytes after the digest are not zero")
            }
            Self::Truncated => f.write_str("a record runs past the end of the body"),
            Self::UnknownTag(t) => write!(f, "unknown record tag {t}"),
            Self::OutOfOrder(t) => write!(f, "record tag {t} out of order"),
            Self::Duplicate(t) => write!(f, "record tag {t} appears twice"),
            Self::TooManyAddresses => {
                write!(f, "more than {MAX_ISSUER_ADDRESSES} issuer addresses")
            }
            Self::WrongLength { tag, length } => write!(f, "record tag {tag} has length {length}"),
            Self::Missing(t) => write!(f, "record tag {t} is missing"),
            Self::BadAddress(i) => write!(f, "issuer address {i} is not a literal address:port"),
            Self::DuplicateAddress(i) => write!(f, "issuer address {i} repeats an earlier one"),
            Self::BadName => f.write_str("the issuer name is not lowercase DNS labels"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl From<RecordError> for ConfigError {
    fn from(e: RecordError) -> Self {
        match e {
            RecordError::Truncated | RecordError::TooLong(_) => Self::Truncated,
            RecordError::UnknownTag(t) => Self::UnknownTag(t),
            RecordError::OutOfOrder(t) => Self::OutOfOrder(t),
            RecordError::Duplicate(t) => Self::Duplicate(t),
        }
    }
}

/// Reads the whole partition, as the join gets it from fd 3.
///
/// The bytes hold the token secret. The caller zeroes its buffer once this
/// returns, whatever it returns.
///
/// # Errors
///
/// Any departure from the layout in the module docs, in the header, the
/// digest, the padding or any record.
pub fn parse(partition: &[u8]) -> Result<Source, ConfigError> {
    if partition.len() != PARTITION_SIZE {
        return Err(ConfigError::WrongSize(partition.len()));
    }
    if partition.iter().all(|&b| b == 0) {
        return Ok(Source::Empty);
    }

    let (header, after_header) = partition
        .split_first_chunk::<HEADER>()
        .ok_or(ConfigError::WrongSize(partition.len()))?;
    let (magic, fields) = header
        .split_first_chunk::<8>()
        .ok_or(ConfigError::BadMagic)?;
    if *magic != MAGIC {
        return Err(ConfigError::BadMagic);
    }
    let (version, fields) = fields
        .split_first_chunk::<2>()
        .ok_or(ConfigError::BadMagic)?;
    let version = u16::from_be_bytes(*version);
    if version != VERSION {
        return Err(ConfigError::BadVersion(version));
    }
    let (flags, length) = fields
        .split_first_chunk::<2>()
        .ok_or(ConfigError::BadMagic)?;
    let flags = u16::from_be_bytes(*flags);
    if flags != 0 {
        return Err(ConfigError::BadFlags(flags));
    }
    let length = <[u8; 4]>::try_from(length).map_err(|_| ConfigError::BadMagic)?;
    let length = u32::from_be_bytes(length);
    let n = usize::try_from(length).map_err(|_| ConfigError::BadBodyLength(length))?;
    if !(1..=MAX_BODY).contains(&n) {
        return Err(ConfigError::BadBodyLength(length));
    }

    // n is at most 4096, so these fit well inside the 1 MiB partition.
    let (body, after_body) = after_header
        .split_at_checked(n)
        .ok_or(ConfigError::BadBodyLength(length))?;
    let (digest, padding) = after_body
        .split_first_chunk::<DIGEST>()
        .ok_or(ConfigError::BadBodyLength(length))?;
    let signed = partition
        .get(
            ..HEADER
                .checked_add(n)
                .ok_or(ConfigError::BadBodyLength(length))?,
        )
        .ok_or(ConfigError::BadBodyLength(length))?;
    if Sha256::digest(signed).as_slice() != digest.as_slice() {
        return Err(ConfigError::BadDigest);
    }
    if padding.iter().any(|&b| b != 0) {
        return Err(ConfigError::PaddingNotZero);
    }

    parse_body(body).map(Source::Config)
}

/// The fields as they are read, before every required one is known present.
#[derive(Default)]
struct Fields {
    token_id: Option<[u8; 16]>,
    token_secret: Option<TokenSecret>,
    issuer_addresses: Vec<SocketAddr>,
    issuer_name: Option<String>,
    issuer_root: Option<[u8; 32]>,
    cluster_root: Option<[u8; 32]>,
    internal_root: Option<[u8; 32]>,
    raft_root: Option<[u8; 32]>,
    storage_root: Option<[u8; 32]>,
    credentials_root: Option<[u8; 32]>,
    people_root: Option<[u8; 32]>,
}

fn parse_body(body: &[u8]) -> Result<Box<JoinConfig>, ConfigError> {
    let mut fields = Fields::default();
    for record in records::split(body, LAST_TAG, &[TAG_ISSUER_ADDRESS])? {
        read_record(&mut fields, record.tag, record.content)?;
    }

    let missing = ConfigError::Missing;
    let issuer_addresses = fields.issuer_addresses;
    if issuer_addresses.is_empty() {
        return Err(missing(TAG_ISSUER_ADDRESS));
    }
    Ok(Box::new(JoinConfig {
        token_id: fields.token_id.ok_or(missing(TAG_TOKEN_ID))?,
        token_secret: fields.token_secret.ok_or(missing(TAG_TOKEN_SECRET))?,
        issuer_addresses,
        issuer_name: fields.issuer_name.ok_or(missing(TAG_ISSUER_NAME))?,
        issuer_root: fields.issuer_root.ok_or(missing(TAG_ISSUER_ROOT))?,
        cluster_root: fields.cluster_root.ok_or(missing(TAG_CLUSTER_ROOT))?,
        internal_root: fields.internal_root.ok_or(missing(TAG_INTERNAL_ROOT))?,
        raft_root: fields.raft_root.ok_or(missing(TAG_RAFT_ROOT))?,
        storage_root: fields.storage_root.ok_or(missing(TAG_STORAGE_ROOT))?,
        credentials_root: fields
            .credentials_root
            .ok_or(missing(TAG_CREDENTIALS_ROOT))?,
        people_root: fields.people_root,
    }))
}

fn read_record(fields: &mut Fields, tag: u16, content: &[u8]) -> Result<(), ConfigError> {
    let wrong = || ConfigError::WrongLength {
        tag,
        length: content.len(),
    };
    match tag {
        TAG_TOKEN_ID => fields.token_id = Some(content.try_into().map_err(|_| wrong())?),
        TAG_TOKEN_SECRET => {
            let mut secret = TokenSecret([0; 32]);
            if content.len() != secret.0.len() {
                return Err(wrong());
            }
            secret.0.copy_from_slice(content);
            fields.token_secret = Some(secret);
        }
        TAG_ISSUER_ADDRESS => {
            if !ADDRESS_LENGTH.contains(&content.len()) {
                return Err(wrong());
            }
            let index = fields.issuer_addresses.len();
            if index >= MAX_ISSUER_ADDRESSES {
                return Err(ConfigError::TooManyAddresses);
            }
            let address = parse_address(content).ok_or(ConfigError::BadAddress(index))?;
            if fields.issuer_addresses.contains(&address) {
                return Err(ConfigError::DuplicateAddress(index));
            }
            fields.issuer_addresses.push(address);
        }
        TAG_ISSUER_NAME => {
            if !NAME_LENGTH.contains(&content.len()) {
                return Err(wrong());
            }
            fields.issuer_name = Some(parse_name(content).ok_or(ConfigError::BadName)?);
        }
        TAG_ISSUER_ROOT => fields.issuer_root = Some(content.try_into().map_err(|_| wrong())?),
        TAG_CLUSTER_ROOT => fields.cluster_root = Some(content.try_into().map_err(|_| wrong())?),
        TAG_INTERNAL_ROOT => fields.internal_root = Some(content.try_into().map_err(|_| wrong())?),
        TAG_RAFT_ROOT => fields.raft_root = Some(content.try_into().map_err(|_| wrong())?),
        TAG_STORAGE_ROOT => fields.storage_root = Some(content.try_into().map_err(|_| wrong())?),
        TAG_CREDENTIALS_ROOT => {
            fields.credentials_root = Some(content.try_into().map_err(|_| wrong())?)
        }
        TAG_PEOPLE_ROOT => fields.people_root = Some(content.try_into().map_err(|_| wrong())?),
        _ => return Err(ConfigError::UnknownTag(tag)),
    }
    Ok(())
}

/// `a.b.c.d:port` or `[v6]:port`, literal only: the join does no DNS.
///
/// Beyond join.md's table, an address must be written the one way Rust
/// writes it back (no leading zeros, RFC 5952 for IPv6, no zone), and must be
/// one a connection can go to: not port 0, not unspecified, multicast or
/// broadcast. One spelling per address keeps the duplicate check and the logs
/// honest.
pub(crate) fn parse_address(content: &[u8]) -> Option<SocketAddr> {
    let text = std::str::from_utf8(content).ok().filter(|t| t.is_ascii())?;
    let address = if text.starts_with('[') {
        let v6: SocketAddrV6 = text.parse().ok()?;
        if v6.scope_id() != 0 || v6.flowinfo() != 0 || !usable_v6(*v6.ip()) {
            return None;
        }
        SocketAddr::V6(v6)
    } else {
        let v4: SocketAddrV4 = text.parse().ok()?;
        if !usable_v4(*v4.ip()) {
            return None;
        }
        SocketAddr::V4(v4)
    };
    (address.port() != 0 && address.to_string() == text).then_some(address)
}

fn usable_v4(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast())
}

fn usable_v6(ip: Ipv6Addr) -> bool {
    match ip.to_ipv4_mapped() {
        Some(v4) => usable_v4(v4),
        None => !(ip.is_unspecified() || ip.is_multicast()),
    }
}

/// Lowercase LDH labels: `a-z`, `0-9` and `-`, a hyphen at neither end of a
/// label, 1 to 63 bytes a label, no trailing dot. The last label is not all
/// digits, so the name cannot read as an IPv4 address when the join checks
/// the issuer's certificate against it.
fn parse_name(content: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    let labels_ok = text.split('.').all(|label| {
        let bytes = label.as_bytes();
        LABEL_LENGTH.contains(&bytes.len())
            && bytes
                .iter()
                .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-')
    });
    let last_not_numeric = text
        .rsplit('.')
        .next()
        .is_some_and(|label| !label.bytes().all(|b| b.is_ascii_digit()));
    (labels_ok && last_not_numeric).then(|| text.to_owned())
}

/// The root fingerprints a config pins: SHA-256 of each root's
/// SubjectPublicKeyInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roots {
    /// The issuer root.
    pub issuer: [u8; 32],
    /// The cluster CA.
    pub cluster: [u8; 32],
    /// The internal CA.
    pub internal: [u8; 32],
    /// The Raft CA.
    pub raft: [u8; 32],
    /// The storage CA (0029).
    pub storage: [u8; 32],
    /// The credentials CA (0034).
    pub credentials: [u8; 32],
    /// The People CA (sign-in.md): none from an issuer provisioned before
    /// it, whose machines' client listeners then trust the cluster root
    /// alone.
    pub people: Option<[u8; 32]>,
}

impl JoinConfig {
    /// A config from its fields, held to every rule [`parse`] holds a
    /// partition to. This is how the operator's provisioning tool, and the
    /// tests, make one to [`encode`].
    ///
    /// # Errors
    ///
    /// The error [`parse`] would give for the encoded config: no address or
    /// more than four, an address that is not usable or repeats, or a name
    /// that is not lowercase LDH labels.
    pub fn new(
        token_id: [u8; 16],
        token_secret: TokenSecret,
        issuer_addresses: Vec<SocketAddr>,
        issuer_name: String,
        roots: Roots,
    ) -> Result<Box<Self>, ConfigError> {
        let candidate = Self {
            token_id,
            token_secret,
            issuer_addresses,
            issuer_name,
            issuer_root: roots.issuer,
            cluster_root: roots.cluster,
            internal_root: roots.internal,
            raft_root: roots.raft,
            storage_root: roots.storage,
            credentials_root: roots.credentials,
            people_root: roots.people,
        };
        // One set of rules: encode without checks, then read it back.
        let bytes = encode_unchecked(&candidate)?;
        match parse(&bytes)? {
            // The text form of an address drops an IPv6 flow label; refuse
            // one rather than hand back a different address than was given.
            Source::Config(config) => match candidate
                .issuer_addresses
                .iter()
                .zip(config.issuer_addresses())
                .position(|(given, read)| given != read)
            {
                Some(index) => Err(ConfigError::BadAddress(index)),
                None => Ok(config),
            },
            // A config always has records, so it is never all zeros.
            Source::Empty => Err(ConfigError::BadBodyLength(0)),
        }
    }

    /// The root fingerprints: six, and the People root's when pinned.
    #[must_use]
    pub fn roots(&self) -> Roots {
        Roots {
            issuer: self.issuer_root,
            cluster: self.cluster_root,
            internal: self.internal_root,
            raft: self.raft_root,
            storage: self.storage_root,
            credentials: self.credentials_root,
            people: self.people_root,
        }
    }
}

/// The whole 1 MiB partition for a config, the one encoding [`parse`]
/// accepts for it. The result holds the token secret and is zeroed when
/// dropped.
///
/// # Errors
///
/// None for a config from [`parse`] or [`JoinConfig::new`], which both
/// checked that it encodes; the error is kept rather than an empty partition
/// that would read as "nothing written".
pub fn encode(config: &JoinConfig) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    encode_unchecked(config)
}

/// [`encode`]'s bytes without the zeros after the digest: the header, the
/// body and the digest, at most 16 + [`MAX_BODY`] + 32 bytes. This is what
/// the issuer's Make token sends; the operator tool pads it to the
/// partition's size. Zeroed when dropped, as [`encode`]'s.
///
/// # Errors
///
/// As [`encode`].
pub fn encode_unpadded(config: &JoinConfig) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    unpadded(config)
}

fn encode_unchecked(config: &JoinConfig) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    let mut out = unpadded(config)?;
    out.resize(PARTITION_SIZE, 0);
    Ok(out)
}

fn unpadded(config: &JoinConfig) -> Result<Zeroizing<Vec<u8>>, ConfigError> {
    let mut body = Zeroizing::new(Vec::with_capacity(1024));
    let mut record = |tag: u16, content: &[u8]| -> Result<(), ConfigError> {
        records::push(&mut body, tag, content).map_err(|_| ConfigError::WrongLength {
            tag,
            length: content.len(),
        })
    };
    record(TAG_TOKEN_ID, &config.token_id)?;
    record(TAG_TOKEN_SECRET, config.token_secret.expose())?;
    for address in &config.issuer_addresses {
        record(TAG_ISSUER_ADDRESS, address.to_string().as_bytes())?;
    }
    record(TAG_ISSUER_NAME, config.issuer_name.as_bytes())?;
    record(TAG_ISSUER_ROOT, &config.issuer_root)?;
    record(TAG_CLUSTER_ROOT, &config.cluster_root)?;
    record(TAG_INTERNAL_ROOT, &config.internal_root)?;
    record(TAG_RAFT_ROOT, &config.raft_root)?;
    record(TAG_STORAGE_ROOT, &config.storage_root)?;
    if let Some(people) = &config.people_root {
        record(TAG_PEOPLE_ROOT, people)?;
    }
    record(TAG_CREDENTIALS_ROOT, &config.credentials_root)?;

    let length = u32::try_from(body.len()).map_err(|_| ConfigError::BadBodyLength(u32::MAX))?;
    if body.len() > MAX_BODY {
        return Err(ConfigError::BadBodyLength(length));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(PARTITION_SIZE));
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(&body);
    let digest = Sha256::digest(out.as_slice());
    out.extend_from_slice(digest.as_slice());
    Ok(out)
}

#[cfg(test)]
mod tests;
