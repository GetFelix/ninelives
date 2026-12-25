//! `nl-people`'s files under `$DATA/people/` (sign-in.md, "`nl-people`"),
//! and the two steps that make and read them: provisioning from a
//! partition, and loading them to serve.
//!
//! | Path | Holds |
//! |---|---|
//! | `people/keys/server.key`, `intermediate.key` | The keys, PKCS#8 in PEM, made here and never sent anywhere |
//! | `people/server.pem` | The server leaf, then the issuer root |
//! | `people/ca.pem` | The People intermediate, then the People root |
//! | `people/roster` | The operator list and its removals ([`Roster`]) |
//! | `people/idps` | The identity provider registry ([`Idps`]), once an operator trusts one |
//! | `people/request` | A provisioning request's body, while its answer is awaited |
//! | `people/block` | The block, while the answer is awaited |
//! | `people/config` | The request's body, written last: its presence means provisioned |
//!
//! Every file is the service's own, 0600, in directories 0700: nothing on
//! the machine but `nl-people`'s uid reads them, and `nl-people` reads
//! nothing of `nl-issuer`'s.

use std::fmt;
use std::io;

use ninelives_join::partition::{self, Device};
use ninelives_join::pem;
use ninelives_join::state::Data;
use ring::rand::SecureRandom;
use zeroize::Zeroizing;

use super::idps::{self, Idps};
use super::provision::{ANSWER_MAGIC, Answer, Block, MAX_REQUEST, Made, REQUEST_MAGIC, Request};
use super::roster::{Roster, RosterError};
use crate::cert::CaKey;
use crate::provision::{self as issuer_provision, ProvisionError, unframe};

/// `nl-people`'s directory, beneath `$DATA`.
pub const PEOPLE: &str = "people";
/// Its keys' directory.
pub const KEYS: &str = "people/keys";
/// The provisioned configuration: its presence means provisioned.
pub const CONFIG: &str = "people/config";
/// The roster.
pub const ROSTER: &str = "people/roster";
/// The identity provider registry.
pub const IDPS: &str = "people/idps";
/// The block while the answer is awaited.
pub const BLOCK: &str = "people/block";
const REQUEST: &str = "people/request";
const SERVER_PEM: &str = "people/server.pem";
const CA_PEM: &str = "people/ca.pem";
const SERVER_KEY: &str = "people/keys/server.key";
const INTERMEDIATE_KEY: &str = "people/keys/intermediate.key";
const KEY_LABEL: &str = "PRIVATE KEY";
const CERT_LABEL: &str = "CERTIFICATE";
const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
/// [`BLOCK`]'s mode: the init reads it after its privilege drop, through
/// group init, which owns the setgid `people/` directory it made for this
/// service (init.md, "The provisioning block on the console"), as it reads
/// the issuer's. Everything else here stays `nl-people`'s alone.
const BLOCK_MODE: u32 = 0o640;
const MAX_FILE: usize = 64 * 1024;

/// Why provisioning or loading failed.
#[derive(Debug)]
pub enum InstallError {
    /// The partition holds no request, and none is under way.
    NoRequest,
    /// The partition holds another request than the one under way.
    OtherRequest,
    /// An answer, with no request under way here.
    NoPending,
    /// The partition holds the issuer's request or answer: the ceremony
    /// wrote the two provisioning partitions the wrong way round.
    Swapped,
    /// The request or answer was refused.
    Provision(ProvisionError),
    /// A file of `nl-people`'s does not read.
    File,
    /// The partition could not be read or zeroed.
    Partition(partition::PartitionError),
    /// A file could not be read or written.
    Io(io::Error),
}

impl fmt::Display for InstallError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRequest => f.write_str("the partition holds no nl-people provisioning request"),
            Self::OtherRequest => {
                f.write_str("the partition holds another request than the one under way")
            }
            Self::NoPending => f.write_str("a provisioning answer, but no request under way here"),
            Self::Swapped => f.write_str(
                "the partition holds the issuer's provisioning, not nl-people's: \
                 nl-people's is on ninelives-people, the issuer's on ninelives-config",
            ),
            Self::Provision(e) => write!(f, "{e}"),
            Self::File => f.write_str("an nl-people file does not read"),
            Self::Partition(e) => write!(f, "the partition: {e}"),
            Self::Io(e) => write!(f, "an nl-people file: {e}"),
        }
    }
}

impl std::error::Error for InstallError {}

impl From<ProvisionError> for InstallError {
    fn from(e: ProvisionError) -> Self {
        Self::Provision(e)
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

impl From<RosterError> for InstallError {
    fn from(_: RosterError) -> Self {
        Self::File
    }
}

/// Where one provisioning step left things.
#[derive(Debug)]
pub enum Step {
    /// Provisioned: serving may start.
    Provisioned,
    /// The keys are made and the block is shown; the answer is awaited.
    Waiting(Box<Block>),
}

/// One provisioning step over the partition `device` holds, at `now`
/// (seconds). A request makes the keys once and shows the block; the
/// answer, checked, writes the certificates, the roster and last the
/// config, then removes the request and the block and zeroes the
/// partition. Each write is whole or absent, so a cut at any point leaves
/// a state the next step carries on from.
///
/// # Errors
///
/// See [`InstallError`].
pub fn step(
    device: &impl Device,
    data: &impl Data,
    rng: &dyn SecureRandom,
    now: u64,
) -> Result<Step, InstallError> {
    let part = partition::read(device)?;
    let magic = part.get(..8);
    if data.exists(CONFIG)? {
        if magic == Some(ANSWER_MAGIC.as_slice()) {
            partition::wipe(device)?;
        }
        data.remove(BLOCK)?;
        return Ok(Step::Provisioned);
    }
    // The issuer's partition handed here would be refused below as no
    // request; named, so the console's crash loop has its reason, and
    // never read or zeroed.
    if magic == Some(issuer_provision::REQUEST_MAGIC.as_slice())
        || magic == Some(issuer_provision::ANSWER_MAGIC.as_slice())
    {
        return Err(InstallError::Swapped);
    }
    let pending = pending(data)?;
    if magic == Some(REQUEST_MAGIC.as_slice()) {
        let request = Request::read(&part)?;
        let (kept, made) = match pending {
            Some(p) => p,
            None => {
                let made = Made::generate(rng)?;
                make_dirs(data)?;
                write_key(data, SERVER_KEY, &made.server)?;
                write_key(data, INTERMEDIATE_KEY, &made.intermediate)?;
                data.sync()?;
                // Kept last: its presence means both keys are there.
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
        return waiting(data, &made, &request);
    }
    let answer = Answer::read(&part)?;
    let checked = answer.check(&request, &made, now)?;
    let mut server = Vec::new();
    pem::push(&mut server, CERT_LABEL, &answer.server);
    pem::push(&mut server, CERT_LABEL, &answer.issuer_root);
    data.write(SERVER_PEM, &server, FILE_MODE)?;
    let mut ca = Vec::new();
    pem::push(&mut ca, CERT_LABEL, &answer.intermediate);
    pem::push(&mut ca, CERT_LABEL, &answer.people_root);
    data.write(CA_PEM, &ca, FILE_MODE)?;
    data.write(ROSTER, &checked.roster.encode()?, FILE_MODE)?;
    data.sync()?;
    data.write(CONFIG, &request.body()?, FILE_MODE)?;
    data.remove(REQUEST)?;
    data.remove(BLOCK)?;
    data.sync()?;
    partition::wipe(device)?;
    Ok(Step::Provisioned)
}

fn waiting(data: &impl Data, made: &Made, request: &Request) -> Result<Step, InstallError> {
    let block = made.block(&request.code)?;
    data.write(BLOCK, block.text().as_bytes(), BLOCK_MODE)?;
    Ok(Step::Waiting(Box::new(block)))
}

/// Makes `people/` only where it is not there. Under the init it is the
/// provisioning service's state directory, made 2750 with group init so PID
/// 1 can read `block`, and making it here would set its mode to 0700 (the
/// real `make_dir` sets the mode of one already there).
fn make_dirs(data: &impl Data) -> io::Result<()> {
    if !data.exists(PEOPLE)? {
        data.make_dir(PEOPLE, DIR_MODE)?;
    }
    data.make_dir(KEYS, DIR_MODE)
}

fn write_key(data: &impl Data, path: &str, der: &[u8]) -> io::Result<()> {
    let mut text = Zeroizing::new(Vec::with_capacity(pem::capacity(der.len())));
    pem::push(&mut text, KEY_LABEL, der);
    data.write(path, &text, FILE_MODE)
}

fn read_key(data: &impl Data, path: &str) -> Result<Zeroizing<Vec<u8>>, InstallError> {
    let text = data.read(path, MAX_FILE)?;
    pem::decode(KEY_LABEL, &text).ok_or(InstallError::File)
}

fn pending(data: &impl Data) -> Result<Option<(Request, Made)>, InstallError> {
    if !data.exists(REQUEST)? {
        return Ok(None);
    }
    let body = data.read(REQUEST, MAX_REQUEST)?;
    let request = Request::from_body(&body).map_err(|_| InstallError::File)?;
    Ok(Some((
        request,
        Made {
            server: read_key(data, SERVER_KEY)?,
            intermediate: read_key(data, INTERMEDIATE_KEY)?,
        },
    )))
}

/// What `nl-people` serves with.
pub struct Loaded {
    /// What provisioning set.
    pub config: Request,
    /// The People CA and its key.
    pub ca: CaKey,
    /// The server leaf, then the issuer root.
    pub server_chain: Vec<Vec<u8>>,
    /// The server key, PKCS#8.
    pub server_key: Zeroizing<Vec<u8>>,
    /// The roster as last written.
    pub roster: Roster,
    /// The identity provider registry, empty until an operator trusts one.
    pub idps: Idps,
}

impl fmt::Debug for Loaded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loaded")
            .field("issuer", &self.config.issuer)
            .finish_non_exhaustive()
    }
}

fn certificates(text: &[u8]) -> Result<Vec<Vec<u8>>, InstallError> {
    pem::decode_all(CERT_LABEL, text).ok_or(InstallError::File)
}

/// Reads the provisioned files and checks they belong together: the CA
/// against the pinned People root and its key, the server chain's root
/// against the pinned issuer root, the roster against the cluster.
///
/// # Errors
///
/// [`InstallError::Io`] for a read that failed, [`InstallError::File`] for
/// anything that does not read or check.
pub fn load(data: &impl Data) -> Result<Loaded, InstallError> {
    let config =
        Request::from_body(&data.read(CONFIG, MAX_FILE)?).map_err(|_| InstallError::File)?;
    let ca = certificates(&data.read(CA_PEM, MAX_FILE)?)?;
    let [intermediate, root] = ca.as_slice() else {
        return Err(InstallError::File);
    };
    let key = read_key(data, INTERMEDIATE_KEY)?;
    let ca = CaKey::new(&config.people_root, root, intermediate, &key)
        .map_err(|_| InstallError::File)?;
    let server_chain = certificates(&data.read(SERVER_PEM, MAX_FILE)?)?;
    let [_, issuer_root] = server_chain.as_slice() else {
        return Err(InstallError::File);
    };
    crate::provision::check_root(issuer_root, &config.issuer_root, 0)
        .map_err(|_| InstallError::File)?;
    let roster = Roster::decode(&config.cluster(), &data.read(ROSTER, MAX_FILE)?)?;
    let idps = if data.exists(IDPS)? {
        Idps::read(&data.read(IDPS, idps::MAX_FILE)?, &config.issuer)
            .map_err(|_| InstallError::File)?
    } else {
        Idps::default()
    };
    Ok(Loaded {
        idps,
        server_key: read_key(data, SERVER_KEY)?,
        config,
        ca,
        server_chain,
        roster,
    })
}

/// Writes the identity provider registry whole: the old file with one
/// entry more, in one rename.
///
/// # Errors
///
/// It could not be written.
pub fn save_idps(data: &dyn Data, idps: &Idps) -> Result<(), InstallError> {
    data.write(IDPS, idps.bytes(), FILE_MODE)?;
    Ok(())
}

/// Writes the roster whole.
///
/// # Errors
///
/// It could not be encoded or written.
pub fn save_roster(data: &dyn Data, roster: &Roster) -> Result<(), InstallError> {
    data.write(ROSTER, &roster.encode()?, FILE_MODE)?;
    Ok(())
}

#[cfg(test)]
mod tests;
