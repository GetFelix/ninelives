//! The issuer's files under `$DATA` (issuer.md, "Where it runs"), and the
//! two steps that make them: provisioning from the config partition, and
//! loading them to serve.
//!
//! | Path | Holds |
//! |---|---|
//! | `issuer/keys/server.key`, `cluster.key`, `internal.key`, `raft.key`, `storage.key`, `credentials.key`, `assert-<kid>.key` | The keys, PKCS#8 in PEM, made here and never sent anywhere |
//! | `issuer/keys/server.pem` | The server leaf, then the issuer root |
//! | `issuer/request` | A provisioning request's body, while its answer is awaited |
//! | `issuer/ca.pem` | Each CA's intermediate then its root: cluster, internal, Raft, storage, credentials |
//! | `issuer/people.pem` | The People root alone, for Issued; absent on an issuer provisioned before it |
//! | `issuer/config` | What the request set: [`Config`] |
//! | `issuer/registry` | The registry, made last: its presence means provisioned |
//!
//! Provisioning runs over one config partition at a time ([`step`]): a
//! request makes the keys once and shows the block; the answer, checked,
//! writes the certificates and config, then the registry, then removes the
//! request and zeroes the partition. Each write is whole or absent, so a
//! power cut at any point leaves a state the next [`step`] carries on from.

use std::fmt;
use std::io;
use std::net::SocketAddr;

use ninelives_join::config::PARTITION_SIZE;
use ninelives_join::leasekeys::LeaseKeys;
use ninelives_join::partition::{self, Device};
use ninelives_join::pem;
use ninelives_join::records;
use ninelives_join::state::Data;
use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use crate::entry::{Entry, OperatorChange};
use crate::join::CoreWorkloads;
use crate::people;
use crate::provision::{
    ANSWER_MAGIC, Answer, Block, MAX_REQUEST, Made, ProvisionError, REQUEST_MAGIC, Request, frame,
    unframe,
};
use crate::registry::{CommitError, Disk, Registry};
use crate::rotation::{self, Keys, Provisioned};
use crate::state::State;

/// The keys' directory, beneath `$DATA`.
pub const CREDENTIALS: &str = "issuer/keys";
/// The issuer's own directory, beneath `$DATA`.
pub const ISSUER: &str = "issuer";
/// The registry's path, beneath `$DATA`.
pub const REGISTRY: &str = "issuer/registry";
/// Who the provisioning's Operators entry names.
pub const CEREMONY: &str = "ceremony";

/// The block, while provisioning waits for the answer, in the exact form
/// [`Block::text`] gives, for the init to show on the console.
pub const BLOCK: &str = "issuer/block";
/// The most the init reads of [`BLOCK`]. The keys' types are fixed, so the
/// block is always the same size, 755 bytes.
pub const MAX_BLOCK: usize = 1024;
const REQUEST: &str = "issuer/request";
const CA_PEM: &str = "issuer/ca.pem";
/// The People root (sign-in.md), which Issued carries to joining machines
/// for their client CA bundle. Never among the issuer's own client roots.
const PEOPLE_PEM: &str = "issuer/people.pem";
const CONFIG: &str = "issuer/config";
const SERVER_PEM: &str = "issuer/keys/server.pem";
const SERVER_KEY: &str = "issuer/keys/server.key";
const CLUSTER_KEY: &str = "issuer/keys/cluster.key";
const INTERNAL_KEY: &str = "issuer/keys/internal.key";
const RAFT_KEY: &str = "issuer/keys/raft.key";
const STORAGE_KEY: &str = "issuer/keys/storage.key";
const CREDENTIALS_KEY: &str = "issuer/keys/credentials.key";
/// The log key (security-log.md). An issuer provisioned before it has none.
const LOG_KEY: &str = "issuer/keys/log.key";
/// The brokers' lease keys, the signing one first.
const LEASE_KEYS: &str = "issuer/keys/lease.keys";
const KEY_LABEL: &str = "PRIVATE KEY";
const LEASE_LABEL: &str = "LEASE KEYS";
const CERT_LABEL: &str = "CERTIFICATE";
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
/// [`BLOCK`]'s mode: the init reads it after its privilege drop, through
/// group init, which owns the setgid `issuer/` directory (init.md, "The
/// provisioning block on the console"), as it reads the join's
/// fingerprint. Everything else here stays the issuer's alone.
const BLOCK_MODE: u32 = 0o640;
/// The longest file this module reads.
const MAX_FILE: usize = 64 * 1024;

/// What the ceremony set, kept for every start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The storage brokers' Felix client port.
    pub broker_port: u16,
    /// A development issuer.
    pub development: bool,
    /// The env every machine gets.
    pub env: Vec<(String, String)>,
    /// The addresses machines reach this issuer at.
    pub addresses: Vec<SocketAddr>,
    /// The assertion keys' ids, the first the one signed with until an
    /// operator activates another.
    pub assertion_keys: Vec<[u8; 16]>,
    /// A development issuer's leaf lifetime, as its request asked.
    pub leaf_lifetime: Option<u32>,
    /// Whether core machines run user workloads (0018, #72): `deny` by
    /// default (including on an issuer provisioned before this setting).
    pub core_workloads: CoreWorkloads,
}

mod config_tag {
    pub(super) const VERSION: u16 = 1;
    pub(super) const BROKER_PORT: u16 = 2;
    pub(super) const DEVELOPMENT: u16 = 3;
    pub(super) const ENV: u16 = 4;
    pub(super) const ADDRESS: u16 = 5;
    pub(super) const ASSERTION_KEY: u16 = 6;
    pub(super) const LEAF_LIFETIME: u16 = 7;
    pub(super) const CORE_WORKLOADS: u16 = 8;
}

impl Config {
    /// The file's bytes: records, as everything else the issuer keeps.
    ///
    /// # Errors
    ///
    /// A value too long for a record.
    pub fn encode(&self) -> Result<Vec<u8>, InstallError> {
        use config_tag as t;
        let mut out = Vec::new();
        records::push(&mut out, t::VERSION, &1u16.to_be_bytes())?;
        records::push(&mut out, t::BROKER_PORT, &self.broker_port.to_be_bytes())?;
        records::push(&mut out, t::DEVELOPMENT, &[u8::from(self.development)])?;
        for (name, value) in &self.env {
            records::push(&mut out, t::ENV, format!("{name}={value}").as_bytes())?;
        }
        for a in &self.addresses {
            records::push(&mut out, t::ADDRESS, a.to_string().as_bytes())?;
        }
        for k in &self.assertion_keys {
            records::push(&mut out, t::ASSERTION_KEY, k)?;
        }
        if let Some(seconds) = self.leaf_lifetime {
            records::push(&mut out, t::LEAF_LIFETIME, &seconds.to_be_bytes())?;
        }
        if self.core_workloads == CoreWorkloads::Allow {
            records::push(&mut out, t::CORE_WORKLOADS, &[self.core_workloads.wire()])?;
        }
        Ok(out)
    }

    /// Reads the file.
    ///
    /// # Errors
    ///
    /// [`InstallError::Config`].
    pub fn decode(bytes: &[u8]) -> Result<Config, InstallError> {
        use config_tag as t;
        let bad = || InstallError::Config;
        let recs = records::split(
            bytes,
            t::CORE_WORKLOADS,
            &[t::ENV, t::ADDRESS, t::ASSERTION_KEY],
        )
        .map_err(|_| bad())?;
        let one = |tag| {
            let mut found = recs.iter().filter(|r| r.tag == tag);
            match (found.next(), found.next()) {
                (Some(r), None) => Ok(r.content),
                _ => Err(bad()),
            }
        };
        let many = |tag| recs.iter().filter(move |r| r.tag == tag).map(|r| r.content);
        if one(t::VERSION)? != 1u16.to_be_bytes() {
            return Err(bad());
        }
        let port: [u8; 2] = one(t::BROKER_PORT)?.try_into().map_err(|_| bad())?;
        let development = match one(t::DEVELOPMENT)? {
            [0] => false,
            [1] => true,
            _ => return Err(bad()),
        };
        let text = |c: &[u8]| std::str::from_utf8(c).map(str::to_owned).map_err(|_| bad());
        let env = many(t::ENV)
            .map(|c| {
                let s = text(c)?;
                let (n, v) = s.split_once('=').ok_or_else(bad)?;
                Ok((n.to_owned(), v.to_owned()))
            })
            .collect::<Result<Vec<_>, InstallError>>()?;
        let addresses = many(t::ADDRESS)
            .map(|c| text(c)?.parse().map_err(|_| bad()))
            .collect::<Result<Vec<_>, InstallError>>()?;
        let assertion_keys = many(t::ASSERTION_KEY)
            .map(|c| c.try_into().map_err(|_| bad()))
            .collect::<Result<Vec<_>, InstallError>>()?;
        if !(1..=2).contains(&assertion_keys.len()) {
            return Err(bad());
        }
        let leaf_lifetime = match recs.iter().filter(|r| r.tag == t::LEAF_LIFETIME).count() {
            0 => None,
            _ => {
                let s = u32::from_be_bytes(one(t::LEAF_LIFETIME)?.try_into().map_err(|_| bad())?);
                let range = crate::cert::MIN_TEST_LIFETIME..=crate::cert::LIFETIME;
                if !development || !range.contains(&u64::from(s)) {
                    return Err(bad());
                }
                Some(s)
            }
        };
        let core_workloads = match recs.iter().filter(|r| r.tag == t::CORE_WORKLOADS).count() {
            0 => CoreWorkloads::Deny,
            _ => {
                let [byte]: [u8; 1] = one(t::CORE_WORKLOADS)?.try_into().map_err(|_| bad())?;
                CoreWorkloads::from_wire(byte).ok_or_else(bad)?
            }
        };
        Ok(Config {
            broker_port: u16::from_be_bytes(port),
            development,
            env,
            addresses,
            assertion_keys,
            leaf_lifetime,
            core_workloads,
        })
    }
}

/// Why provisioning or loading stopped.
#[derive(Debug)]
pub enum InstallError {
    /// The partition holds neither a request nor an answer, and nothing is
    /// awaited.
    NoRequest,
    /// A request other than the one whose keys were made: start again from
    /// an empty `$DATA`.
    OtherRequest,
    /// An answer, but no request was made on this machine.
    NoPending,
    /// The partition holds `nl-people`'s request or answer: the ceremony
    /// wrote the two provisioning partitions the wrong way round.
    Swapped,
    /// The request or answer was refused.
    Provision(ProvisionError),
    /// A file the issuer wrote does not read back.
    Config,
    /// The partition could not be read or zeroed.
    Partition(partition::PartitionError),
    /// A file could not be read or written.
    Io(io::Error),
    /// The registry could not be made.
    Registry(CommitError),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRequest => f.write_str("the config partition holds no provisioning request"),
            Self::OtherRequest => f.write_str(
                "the config partition holds another provisioning request than the one under way",
            ),
            Self::NoPending => f.write_str("a provisioning answer, but no request under way here"),
            Self::Swapped => f.write_str(
                "the config partition holds nl-people's provisioning, not the issuer's: \
                 the issuer's is on ninelives-config, nl-people's on ninelives-people",
            ),
            Self::Provision(e) => write!(f, "{e}"),
            Self::Config => f.write_str("an issuer file does not read"),
            Self::Partition(e) => write!(f, "the config partition: {e}"),
            Self::Io(e) => write!(f, "an issuer file: {e}"),
            Self::Registry(e) => write!(f, "the registry: {e}"),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<ProvisionError> for InstallError {
    fn from(e: ProvisionError) -> Self {
        Self::Provision(e)
    }
}

impl From<records::RecordError> for InstallError {
    fn from(_: records::RecordError) -> Self {
        Self::Config
    }
}

impl From<io::Error> for InstallError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<partition::PartitionError> for InstallError {
    fn from(e: partition::PartitionError) -> Self {
        Self::Partition(e)
    }
}

/// Where provisioning stands after one [`step`].
#[derive(Debug)]
pub enum Step {
    /// The registry exists: serve.
    Provisioned,
    /// The keys are made: show this block and wait for the answer.
    Waiting(Box<Block>),
}

/// One provisioning step over the config partition.
///
/// - Provisioned already: a partition left holding the answer (a power cut
///   after the registry was made) is zeroed, and nothing else happens.
/// - A request: the keys are made and the request kept, once; the same
///   request again shows the same block.
/// - An answer: checked against the kept request and keys at `now`
///   (seconds), then the certificates and config are written, the registry
///   is made with Start and Operators in a new file from `registry`, which
///   `publish` then moves to [`REGISTRY`], so the registry never exists
///   without its first operator list; then the request is removed and the
///   partition zeroed.
///
/// # Errors
///
/// See [`InstallError`].
pub fn step<D: Disk>(
    device: &impl Device,
    data: &impl Data,
    rng: &dyn SecureRandom,
    now: u64,
    registry: impl FnOnce() -> io::Result<D>,
    publish: impl FnOnce() -> io::Result<()>,
) -> Result<Step, InstallError> {
    let part = partition::read(device)?;
    let magic = part.get(..8);
    if data.exists(REGISTRY)? {
        if magic == Some(ANSWER_MAGIC.as_slice()) {
            partition::wipe(device)?;
        }
        data.remove(BLOCK)?;
        return Ok(Step::Provisioned);
    }
    // nl-people's partition handed here would be refused below as no
    // request; named, so the console's crash loop has its reason, and
    // never read or zeroed.
    if magic == Some(people::provision::REQUEST_MAGIC.as_slice())
        || magic == Some(people::provision::ANSWER_MAGIC.as_slice())
    {
        return Err(InstallError::Swapped);
    }
    let pending = pending(data)?;
    if magic == Some(REQUEST_MAGIC.as_slice()) {
        let request = Request::read(&part)?;
        let (kept, made) = match pending {
            Some((kept, made)) => (kept, made),
            None => {
                let made = Made::generate(rng)?;
                make_dirs(data)?;
                write_keys(data, &made)?;
                // Kept last: its presence means the keys are all there.
                let body = unframe(REQUEST_MAGIC, &part, MAX_REQUEST)?;
                data.write(REQUEST, body, FILE_MODE)?;
                (request.clone(), made)
            }
        };
        if kept != request {
            return Err(InstallError::OtherRequest);
        }
        return waiting(data, &made, &request);
    }
    let Some((request, made)) = pending else {
        return Err(if magic == Some(ANSWER_MAGIC.as_slice()) {
            InstallError::NoPending
        } else {
            InstallError::NoRequest
        });
    };
    if magic != Some(ANSWER_MAGIC.as_slice()) {
        // Nothing new: the answer has not been written yet.
        return waiting(data, &made, &request);
    }
    let answer = Answer::read(&part)?;
    let checked = answer.check(&request, &made, now)?;
    let mut server = Vec::new();
    pem::push(&mut server, CERT_LABEL, &answer.server);
    pem::push(&mut server, CERT_LABEL, &answer.issuer_root);
    data.write(SERVER_PEM, &server, FILE_MODE)?;
    let mut ca = Vec::new();
    for (intermediate, root) in [
        &answer.cluster,
        &answer.internal,
        &answer.raft,
        &answer.storage,
        &answer.credentials,
    ] {
        pem::push(&mut ca, CERT_LABEL, intermediate);
        pem::push(&mut ca, CERT_LABEL, root);
    }
    data.write(CA_PEM, &ca, FILE_MODE)?;
    let mut people = Vec::new();
    pem::push(&mut people, CERT_LABEL, &answer.people_root);
    data.write(PEOPLE_PEM, &people, FILE_MODE)?;
    let kid = made_kid(&made)?;
    let config = Config {
        broker_port: request.broker_port,
        development: request.development,
        env: request.env.clone(),
        addresses: request.addresses.clone(),
        assertion_keys: vec![kid],
        leaf_lifetime: request.leaf_lifetime,
        core_workloads: request.core_workloads,
    };
    data.write(CONFIG, &config.encode()?, FILE_MODE)?;
    data.sync()?;
    let time = now.saturating_mul(1000);
    let log_key = made.log_spki()?;
    let mut reg = Registry::create(registry()?, request.start(time, log_key))
        .map_err(InstallError::Registry)?;
    reg.commit(&Entry::Operators {
        change: OperatorChange::List(answer.operators.clone()),
        operator: CEREMONY.into(),
        time,
    })
    .map_err(InstallError::Registry)?;
    drop(reg);
    publish()?;
    drop(checked);
    data.remove(REQUEST)?;
    data.remove(BLOCK)?;
    data.sync()?;
    partition::wipe(device)?;
    Ok(Step::Provisioned)
}

/// Writes the block to [`BLOCK`] for the console and returns it.
fn waiting(data: &impl Data, made: &Made, request: &Request) -> Result<Step, InstallError> {
    let block = made.block(&request.code)?;
    data.write(BLOCK, block.text().as_bytes(), BLOCK_MODE)?;
    Ok(Step::Waiting(Box::new(block)))
}

/// Makes `issuer/` only where it is not there. Under the init it is the
/// provisioning service's state directory, made 2750 with group init so PID
/// 1 can read `block`, and making it here would set its mode to 0700 (the
/// real `make_dir` sets the mode of one already there).
fn make_dirs(data: &impl Data) -> io::Result<()> {
    if !data.exists(ISSUER)? {
        data.make_dir(ISSUER, DIR_MODE)?;
    }
    data.make_dir(CREDENTIALS, DIR_MODE)
}

fn assertion_path(kid: &[u8; 16]) -> String {
    let hex: String = kid.iter().map(|b| format!("{b:02x}")).collect();
    format!("{CREDENTIALS}/assert-{hex}.key")
}

fn made_kid(made: &Made) -> Result<[u8; 16], InstallError> {
    let key = crate::assertion::Key::from_pkcs8(&made.assertion, &ring::rand::SystemRandom::new())
        .map_err(|_| InstallError::Config)?;
    Ok(key.kid())
}

fn write_keys(data: &impl Data, made: &Made) -> Result<(), InstallError> {
    let kid = made_kid(made)?;
    let assertion = assertion_path(&kid);
    for (path, der) in [
        (SERVER_KEY, &made.server),
        (CLUSTER_KEY, &made.cluster),
        (INTERNAL_KEY, &made.internal),
        (RAFT_KEY, &made.raft),
        (STORAGE_KEY, &made.storage),
        (CREDENTIALS_KEY, &made.credentials),
        (assertion.as_str(), &made.assertion),
        (LOG_KEY, &made.log),
    ] {
        let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(der.len())));
        pem::push(&mut text, KEY_LABEL, der);
        data.write(path, &text, FILE_MODE)?;
    }
    let seeds = made.lease.seeds();
    let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(seeds.len())));
    pem::push(&mut text, LEASE_LABEL, seeds);
    data.write(LEASE_KEYS, &text, FILE_MODE)?;
    data.sync()?;
    Ok(())
}

fn read_key(data: &impl Data, path: &str) -> Result<Zeroizing<Vec<u8>>, InstallError> {
    let text = data.read(path, MAX_FILE)?;
    pem::decode(KEY_LABEL, &text).ok_or(InstallError::Config)
}

fn read_lease_keys(data: &impl Data) -> Result<LeaseKeys, InstallError> {
    let text = data.read(LEASE_KEYS, MAX_FILE)?;
    pem::decode(LEASE_LABEL, &text)
        .and_then(|seeds| LeaseKeys::new(&seeds))
        .ok_or(InstallError::Config)
}

/// The request and keys of a provisioning under way, if one is.
fn pending(data: &impl Data) -> Result<Option<(Request, Made)>, InstallError> {
    if !data.exists(REQUEST)? {
        return Ok(None);
    }
    let body = data.read(REQUEST, MAX_REQUEST)?;
    let request = Request::read(&frame(REQUEST_MAGIC, &body, MAX_REQUEST)?)
        .map_err(|_| InstallError::Config)?;
    let assertion = assertion_key_path(data)?;
    let made = Made {
        server: read_key(data, SERVER_KEY)?,
        cluster: read_key(data, CLUSTER_KEY)?,
        internal: read_key(data, INTERNAL_KEY)?,
        raft: read_key(data, RAFT_KEY)?,
        storage: read_key(data, STORAGE_KEY)?,
        credentials: read_key(data, CREDENTIALS_KEY)?,
        assertion: read_key(data, &assertion)?,
        log: read_key(data, LOG_KEY)?,
        lease: read_lease_keys(data)?,
    };
    Ok(Some((request, made)))
}

/// The one assertion key a provisioning under way made.
fn assertion_key_path(data: &impl Data) -> Result<String, InstallError> {
    let names: Vec<String> = data
        .list(CREDENTIALS)?
        .into_iter()
        .filter(|n| n.starts_with("assert-") && n.ends_with(".key"))
        .collect();
    match names.as_slice() {
        [one] => Ok(format!("{CREDENTIALS}/{one}")),
        _ => Err(InstallError::Config),
    }
}

/// Every PEM block with `label` in `text`, in order.
fn certificates(text: &[u8]) -> Result<Vec<Vec<u8>>, InstallError> {
    let end = format!("-----END {CERT_LABEL}-----\n");
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let at = rest
            .windows(end.len())
            .position(|w| w == end.as_bytes())
            .ok_or(InstallError::Config)?
            .saturating_add(end.len());
        let (block, tail) = rest.split_at(at);
        out.push(
            pem::decode(CERT_LABEL, block)
                .ok_or(InstallError::Config)?
                .to_vec(),
        );
        rest = tail;
    }
    Ok(out)
}

/// What the issuer serves with, read back from its files.
pub struct Loaded {
    /// The server leaf then the issuer root.
    pub server_chain: Vec<Vec<u8>>,
    /// The server key, PKCS#8.
    pub server_key: Zeroizing<Vec<u8>>,
    /// The four CAs.
    pub cas: crate::cert::Cas,
    /// The cluster, internal, Raft and storage roots, for client
    /// certificates. Never the People root: a person's or an operator's
    /// People certificate completes no handshake here (sign-in.md, I7).
    pub client_roots: Vec<Vec<u8>>,
    /// What the ceremony set.
    pub config: Config,
    /// The assertion keys, in the config's order, PKCS#8.
    pub assertion_keys: Vec<Zeroizing<Vec<u8>>>,
    /// The log key, PKCS#8, when Start names one.
    pub log_key: Option<Zeroizing<Vec<u8>>>,
    /// The brokers' lease keys. A new one in place of a lost file would
    /// split the cluster's brokers, so a missing file is an error.
    pub lease_keys: LeaseKeys,
}

impl fmt::Debug for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Loaded { .. }")
    }
}

/// Reads the issuer's files for the registry's `state`: its Start, whose
/// roots each CA's root must match, and its intermediate rotations, which
/// say which intermediates the CAs hold, their keys from `keys`.
///
/// # Errors
///
/// A file is missing or does not read: [`InstallError`].
pub fn load(data: &impl Data, keys: &dyn Keys, state: &State) -> Result<Loaded, InstallError> {
    let start = state.start().ok_or(InstallError::Config)?;
    let server_chain = certificates(&data.read(SERVER_PEM, MAX_FILE)?)?;
    if server_chain.len() != 2 {
        return Err(InstallError::Config);
    }
    let ca = certificates(&data.read(CA_PEM, MAX_FILE)?)?;
    let [ci, cr, ii, ir, ri, rr, si, sr, pi, pr] = ca.as_slice() else {
        return Err(InstallError::Config);
    };
    let provisioned = |intermediate: &Vec<u8>, root: &Vec<u8>| Provisioned {
        intermediate: intermediate.clone(),
        root: root.clone(),
    };
    let cas = rotation::load(
        keys,
        start,
        state.rotations(),
        [
            provisioned(ci, cr),
            provisioned(ii, ir),
            provisioned(ri, rr),
            provisioned(si, sr),
            provisioned(pi, pr),
        ],
    )
    .map_err(|e| match e {
        rotation::LoadError::Io(e) => InstallError::Io(e),
        _ => InstallError::Config,
    })?;
    let config = Config::decode(&data.read(CONFIG, MAX_FILE)?)?;
    let assertion_keys = config
        .assertion_keys
        .iter()
        .map(|kid| read_key(data, &assertion_path(kid)))
        .collect::<Result<Vec<_>, InstallError>>()?;
    // Only the key Start names: a file that holds another would sign
    // records no reader can check.
    let log_key = match &start.log_key {
        None => None,
        Some(named) => {
            let key = read_key(data, LOG_KEY)?;
            if crate::provision::spki(&key, &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING)
                .as_ref()
                != Some(named)
            {
                return Err(InstallError::Config);
            }
            Some(key)
        }
    };
    // Only the root Start pins, and only when it pins one: an issuer
    // provisioned before the People root sends none.
    let people_root = match &start.people_root {
        None => None,
        Some(pin) => {
            let [root] = <[Vec<u8>; 1]>::try_from(certificates(&data.read(PEOPLE_PEM, MAX_FILE)?)?)
                .map_err(|_| InstallError::Config)?;
            crate::provision::check_root(&root, pin, 0).map_err(|_| InstallError::Config)?;
            Some(root)
        }
    };
    let cas = match people_root {
        Some(root) => cas.with_people_root(root),
        None => cas,
    };
    let cas = match config.leaf_lifetime {
        Some(seconds) => cas.with_leaf_lifetime(u64::from(seconds)),
        None => cas,
    };
    Ok(Loaded {
        server_chain,
        server_key: read_key(data, SERVER_KEY)?,
        cas,
        client_roots: vec![cr.clone(), ir.clone(), rr.clone(), sr.clone()],
        config,
        assertion_keys,
        log_key,
        lease_keys: read_lease_keys(data)?,
    })
}

/// The partition size, for a caller that makes a device.
pub const PARTITION: usize = PARTITION_SIZE;

#[cfg(test)]
pub(crate) mod tests;
