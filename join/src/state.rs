//! The join's files under `$DATA` and the parts of a run that only touch
//! them (docs/components/join.md, "Files the join writes"): steps 1 to 3,
//! which decide whether to start, resume or stop, and steps 10 to 12, which
//! finish a join whose credentials are installed. The exchange with the
//! issuer (steps 6 to 8, [`crate::exchange`]) and the credential writes
//! (step 9, [`crate::install`]) plug in between [`start`] and [`finish`].
//!
//! Every run ends in one of three exit statuses ([`Exit`]). A permanent
//! failure writes `join/failed` first, so every later run stops at step 1
//! without contacting anything (J11).

use std::fmt;
use std::io;

use zeroize::Zeroizing;

use crate::partition::{self, Device, PartitionError};

/// `join/failed`: the reason for a permanent failure, one line.
pub const FAILED: &str = "join/failed";
/// `join/pending/`: the join's own crash-recovery state.
pub const PENDING: &str = "join/pending";
/// `join/pending/keys`: the private keys, until they are installed.
pub const KEYS: &str = "join/pending/keys";
/// `join/pending/issuer-root`: the issuer root the connection was pinned
/// to, DER. The answer does not carry it, and step 9 installs it as
/// `trust/issuer.pem`, so it is saved before `issued`.
pub const ISSUER_ROOT: &str = "join/pending/issuer-root";
/// `join/pending/issued`: the issuer's answer, verbatim.
pub const ISSUED: &str = "join/pending/issued";
/// `join/pending/issuers`: the issuer's addresses and name from the config
/// as `join/env` lines, for the renewal helpers (renew.md), saved at step 8
/// since the config partition is zeroed before the run ends.
pub const ISSUERS: &str = "join/pending/issuers";
/// `join/env`: `NAME=value` lines from the answer.
pub const ENV: &str = "join/env";
/// `join/role`: the role name, written last.
pub const ROLE: &str = "join/role";
/// `join/fingerprint`: a core join's key fingerprint as the console shows
/// it, one line, written while it waits for an operator. The init reads it
/// after each run that exits 75 and puts it on the console (init.md, "The
/// fingerprint on the console"). The fingerprint is not secret.
pub const FINGERPRINT: &str = "join/fingerprint";
/// `credentials/`: one directory per service, made by the init.
pub const CREDENTIALS: &str = "credentials";
/// `trust/`: the four roots.
pub const TRUST: &str = "trust";
/// `trust/client-ca.pem`: the client CA bundle of the two listeners that
/// take people's and operators' certificates, brokers' client listeners and
/// the control-plane API: the cluster root, then the People root when the
/// issuer sent one (sign-in.md, I7). No other setting reads it.
pub const CLIENT_CA: &str = "trust/client-ca.pem";

/// Mode of the key and certificate files in `credentials/<service>/`
/// (group service, from the setgid directory).
pub const MODE_CREDENTIAL: u32 = 0o640;
/// Mode of the root files in `trust/`.
pub const MODE_TRUST: u32 = 0o644;

/// Mode of `join/failed`, `join/env`, `join/role` and `join/fingerprint`
/// (group init).
pub const MODE_SHARED: u32 = 0o640;
/// Mode of `join/pending/` (J6).
pub const MODE_PENDING_DIR: u32 = 0o700;
/// Mode of the files in `join/pending/` (J6).
pub const MODE_PENDING: u32 = 0o600;

/// The most a directory listing may hold. The init made these directories
/// and only the join writes them, so a longer one is not the join's.
pub const LIST_MAX: usize = 256;

/// What the join needs from `$DATA`. Paths are relative to it, made of
/// lowercase names (see [`check_path`]). The real one, in [`crate`]'s
/// `data` module, opens everything beneath `$DATA` without following links;
/// tests give a fake.
pub trait Data {
    /// Whether there is an entry at `path`, of any type, not following a
    /// link. A missing parent directory means no entry.
    ///
    /// # Errors
    ///
    /// Any error but the entry or its parent being absent.
    fn exists(&self, path: &str) -> io::Result<bool>;

    /// The content of the regular file at `path`, at most `limit` bytes.
    ///
    /// # Errors
    ///
    /// It is absent, not a regular file, longer than `limit`, or unreadable.
    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>>;

    /// Replaces the file at `path` with `bytes`, mode `mode`: written to a
    /// temporary name in the same directory, `fsync`ed, renamed into place,
    /// and the directory `fsync`ed (J6). A crash leaves the old file or the
    /// new one, never a torn one.
    ///
    /// # Errors
    ///
    /// Any step's error.
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()>;

    /// Removes the file at `path`; nothing to remove is not an error.
    ///
    /// # Errors
    ///
    /// Any other error.
    fn remove(&self, path: &str) -> io::Result<()>;

    /// Makes the directory at `path`, mode `mode`; an existing directory is
    /// not an error.
    ///
    /// # Errors
    ///
    /// Something other than a directory is there, or any other error.
    fn make_dir(&self, path: &str, mode: u32) -> io::Result<()>;

    /// Removes the empty directory at `path`; nothing to remove is not an
    /// error.
    ///
    /// # Errors
    ///
    /// It is not empty, or any other error.
    fn remove_dir(&self, path: &str) -> io::Result<()>;

    /// The names in the directory at `path`, without `.` and `..`.
    ///
    /// # Errors
    ///
    /// It is not a directory, holds more than [`LIST_MAX`] entries, or any
    /// other error.
    fn list(&self, path: &str) -> io::Result<Vec<String>>;

    /// Points the link at `path` to `target`, a bare name in the same
    /// directory: a new link is made at a temporary name and renamed over
    /// the old one, and the directory `fsync`ed, so a crash leaves the old
    /// target or the new one (trust-updater.md, "Atomic").
    ///
    /// # Errors
    ///
    /// `target` is not a bare name, or any step's error. A fake that never
    /// links says so.
    fn point(&self, path: &str, target: &str) -> io::Result<()> {
        let _ = (path, target);
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// The target of the link at `path`, or `None` when nothing is there.
    ///
    /// # Errors
    ///
    /// Something other than a link is there, or any other error.
    fn pointed(&self, path: &str) -> io::Result<Option<String>> {
        let _ = path;
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// `syncfs` on `$DATA`.
    ///
    /// # Errors
    ///
    /// The system call's error.
    fn sync(&self) -> io::Result<()>;
}

/// Why a relative path is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadPath;

impl fmt::Display for BadPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a path the join writes")
    }
}

/// A path the join may name under `$DATA`: one to eight names joined by
/// `/`, each 1 to 64 bytes of `a`-`z`, `0`-`9`, `-`, `_` and `.`, not
/// starting with `.`. No `..`, no absolute path, and nothing that could be a
/// temporary file's name, which starts with `.`.
///
/// # Errors
///
/// Anything else.
pub fn check_path(path: &str) -> Result<(), BadPath> {
    let mut count = 0usize;
    for name in path.split('/') {
        count = count.checked_add(1).ok_or(BadPath)?;
        let ok = (1..=64).contains(&name.len())
            && !name.starts_with('.')
            && name
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.'));
        if !ok || count > 8 {
            return Err(BadPath);
        }
    }
    Ok(())
}

/// The roles the init reads from `join/role`. `core-dev` (J18) joins this
/// list together with the init's support for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A core machine.
    Core,
    /// A storage machine.
    Storage,
    /// A worker.
    Worker,
}

impl Role {
    /// The role as the init names it.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Role::Core => "core",
            Role::Storage => "storage",
            Role::Worker => "worker",
        }
    }

    /// The role with this name, if the init knows it.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Role> {
        [Role::Core, Role::Storage, Role::Worker]
            .into_iter()
            .find(|r| r.name() == name)
    }
}

/// Why a run fails permanently. Each reason is one fixed line, so nothing
/// from the config, the issuer or the disk reaches `join/failed` (J2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Step 3: credential, trust or env files with no pending state.
    ForeignFiles,
    /// An entry under `$DATA` the join did not make: a name it never
    /// writes, or one of the wrong type.
    UnexpectedEntry,
    /// A filesystem error that retrying will not fix (a link where the join
    /// writes, a missing directory the init should have made, no
    /// permission).
    Filesystem,
    /// The config partition is not the 1 MiB the init checked.
    PartitionSize,
    /// Saved keys that are not a keys file, or cover other kinds than the
    /// issuer asks for (step 7).
    SavedKeys,
    /// The issuer broke the protocol: a message that does not read, or one
    /// out of turn.
    Protocol,
    /// The issuer's time, in Hello or Issued, is more than a minute from
    /// the local clock.
    IssuerClock,
    /// A root in the answer is not the one the config pins, or not a
    /// self-signed CA.
    Roots,
    /// A certificate in the answer failed a check.
    Certificates,
    /// The node id, role or env values in the answer failed a check.
    Values,
    /// The issuer refused the token: unknown, wrong secret, expired, used,
    /// revoked or blocked.
    TokenRefused,
    /// The issuer could not read what the join sent.
    BadRequest,
    /// The issuer's fingerprint of the proven keys is not this machine's.
    Fingerprint,
    /// The saved answer or the saved issuer root does not read (step 9).
    SavedAnswer,
    /// A key installed by an earlier run does not match its certificate, or
    /// is missing, once the saved keys are gone (step 9).
    InstalledKeys,
    /// The init handed over no config partition, or one that is not a block
    /// device open read-write, or reading it failed in a way retrying will
    /// not fix (step 4).
    ConfigUnreadable,
    /// The config partition is all zeros on an image that takes no cloud
    /// metadata: nothing was written to it (step 4).
    ConfigEmpty,
    /// The config partition is not empty and is not a join config (step 4,
    /// J9).
    ConfigInvalid,
    /// The TPM failed an attested join's step in a way retrying will not
    /// fix: an answer that does not read, a key that is not the one asked
    /// for, or a credential it will not open.
    Tpm,
}

impl Reason {
    /// The line `join/failed` holds.
    #[must_use]
    pub fn line(self) -> &'static str {
        match self {
            Reason::ForeignFiles => {
                "credential files exist that the join did not write; wipe the machine"
            }
            Reason::UnexpectedEntry => "an entry under the data partition is not the join's",
            Reason::Filesystem => "the data partition refused a write the join needs",
            Reason::PartitionSize => "the config partition is not 1 MiB",
            Reason::SavedKeys => "the saved keys do not match what the issuer asks for",
            Reason::Protocol => "the issuer's answer broke the protocol",
            Reason::IssuerClock => {
                "the issuer's clock and this machine's differ by more than a minute"
            }
            Reason::Roots => "the issuer's roots are not the ones the config pins",
            Reason::Certificates => "a certificate from the issuer failed the join's checks",
            Reason::Values => {
                "the node id, role or env values from the issuer failed the join's checks"
            }
            Reason::TokenRefused => {
                "the issuer refused the join token; issue a new token and wipe the machine"
            }
            Reason::BadRequest => "the issuer could not read what the join sent",
            Reason::Fingerprint => {
                "the issuer's key fingerprint differs from this machine's; do not approve it"
            }
            Reason::SavedAnswer => {
                "the saved answer from the issuer does not read; wipe the machine"
            }
            Reason::InstalledKeys => {
                "an installed key does not match its certificate; wipe the machine"
            }
            Reason::ConfigUnreadable => "the config partition is missing or cannot be read",
            Reason::ConfigEmpty => "the config partition is empty; write a join config to it",
            Reason::ConfigInvalid => {
                "the config partition does not hold a valid join config; write it again"
            }
            Reason::Tpm => "the TPM failed a step of the attested join",
        }
    }
}

/// Why a run stops short of success.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// Worth retrying: exit 75, write nothing.
    Retry,
    /// Write `join/failed` with the reason, then exit 78.
    Permanent(Reason),
    /// Step 1: `join/failed` is already there. Exit 78, write nothing,
    /// contact nothing (J11).
    Failed,
}

/// The join's exit status (join.md, "Exit status").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// 0: the role is written.
    Done,
    /// 75, `EX_TEMPFAIL`: the init retries with backoff.
    Retry,
    /// 78, `EX_CONFIG`: the init stops the join and does not restart it.
    Permanent,
}

impl Exit {
    /// The status as a number.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Exit::Done => 0,
            Exit::Retry => 75,
            Exit::Permanent => 78,
        }
    }
}

/// Linux's `EIO`, which `std` gives no kind of its own.
const EIO: i32 = 5;

/// Sorts a filesystem error: a full disk, a quota, an interrupted or busy
/// call or an I/O error is retried; anything else (a link where the join
/// writes, a missing directory, no permission, the wrong type) means the
/// disk is not as the init left it, and is permanent.
#[must_use]
pub fn classify(e: &io::Error) -> Stop {
    use io::ErrorKind as K;
    let retry = matches!(
        e.kind(),
        K::StorageFull
            | K::QuotaExceeded
            | K::Interrupted
            | K::WouldBlock
            | K::OutOfMemory
            | K::ResourceBusy
            | K::TimedOut
    ) || e.raw_os_error() == Some(EIO);
    if retry {
        Stop::Retry
    } else {
        Stop::Permanent(Reason::Filesystem)
    }
}

/// Where a run starts, from what is on `$DATA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Start {
    /// Step 2: the issuer's answer is saved. Go straight to step 9; do not
    /// read the config, which may already be zero.
    Resume,
    /// Step 4: read the config and run the exchange. `keys` says whether
    /// `join/pending/keys` is there for step 7 to check and reuse.
    Fresh {
        /// `join/pending/keys` exists.
        keys: bool,
    },
}

/// Steps 1 to 3 of a run.
///
/// # Errors
///
/// - [`Stop::Failed`]: `join/failed` exists (step 1).
/// - [`Stop::Permanent`] with [`Reason::ForeignFiles`]: with no saved
///   answer, a credential directory holds a file, `trust/` holds a file, or
///   `join/env` exists (step 3). The join writes all of those only after
///   saving the answer, and nothing else can write them before the role is
///   there.
/// - [`Stop::Permanent`] with [`Reason::UnexpectedEntry`]: a name in
///   `credentials/` is not one the join could have been given.
/// - Any filesystem error, sorted by [`classify`].
pub fn start(data: &impl Data) -> Result<Start, Stop> {
    if data.exists(FAILED).map_err(|e| classify(&e))? {
        return Err(Stop::Failed);
    }
    if data.exists(ISSUED).map_err(|e| classify(&e))? {
        return Ok(Start::Resume);
    }
    if foreign(data)? {
        return Err(Stop::Permanent(Reason::ForeignFiles));
    }
    let keys = data.exists(KEYS).map_err(|e| classify(&e))?;
    Ok(Start::Fresh { keys })
}

/// Step 3's check: anything the join writes from the answer, present
/// without the answer.
fn foreign(data: &impl Data) -> Result<bool, Stop> {
    if data.exists(ENV).map_err(|e| classify(&e))? {
        return Ok(true);
    }
    if !data.list(TRUST).map_err(|e| classify(&e))?.is_empty() {
        return Ok(true);
    }
    for service in data.list(CREDENTIALS).map_err(|e| classify(&e))? {
        let dir = format!("{CREDENTIALS}/{service}");
        if check_path(&dir).is_err() {
            return Err(Stop::Permanent(Reason::UnexpectedEntry));
        }
        if !data.list(&dir).map_err(|e| classify(&e))?.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ends a run that stopped: writes `join/failed` for a permanent failure,
/// then gives the exit status.
///
/// If `$DATA` refuses the marker (a full disk, say), the status is still
/// 78: the init then stops the join for this boot, and the next boot runs it
/// again from step 1. Nothing is half-installed in that case, since `role`
/// is written last.
#[must_use]
pub fn stop(data: &impl Data, stop: Stop) -> Exit {
    match stop {
        Stop::Retry => Exit::Retry,
        Stop::Failed => Exit::Permanent,
        Stop::Permanent(reason) => {
            let mut line = String::from(reason.line());
            line.push('\n');
            if data.write(FAILED, line.as_bytes(), MODE_SHARED).is_ok() {
                let _ = data.sync();
            }
            Exit::Permanent
        }
    }
}

/// Steps 10 to 12, once every credential file, the roots and `env` are in
/// place (step 9):
///
/// 10. `syncfs`, then remove `join/pending/keys`, so no second copy of a
///     key outlives the join.
/// 11. Zero the config partition and `fdatasync` it; `config` is `None` on
///     a cloud image, which has no partition.
/// 12. `syncfs`, write `role`, remove `join/pending/`.
///
/// Once `role` is written the join has succeeded: removing the pending
/// state is best effort, since what can be left is the saved answer, which
/// holds certificates and no secret, and the init never starts the join
/// again.
///
/// # Errors
///
/// - [`Stop::Permanent`] with [`Reason::PartitionSize`]: the partition is
///   not 1 MiB, or a write to it made no progress, which on a block device is
///   its end (the init checked the size, so it changed under the join).
/// - [`Stop::Retry`]: the zeroing did not stick, or a call failed in a way
///   [`classify`] retries. Every step here is safe to run again.
/// - Any other filesystem error, sorted by [`classify`].
pub fn finish(data: &impl Data, config: Option<&impl Device>, role: Role) -> Result<(), Stop> {
    // The cluster key's file goes to `nl-tpm` before anything else is
    // removed, so a run stopped in between moves it again (attested-join.md,
    // "Who opens the TPM"). The blob is wrapped by the TPM and holds no
    // secret off it.
    if data
        .exists(crate::attest::CLUSTER_KEY)
        .map_err(|e| classify(&e))?
    {
        let blob = data
            .read(crate::attest::CLUSTER_KEY, crate::attest::KEY_FILE_MAX)
            .map_err(|e| classify(&e))?;
        data.write(crate::attest::TPM_KEY, &blob, crate::attest::TPM_KEY_MODE)
            .map_err(|e| classify(&e))?;
        data.sync().map_err(|e| classify(&e))?;
        data.remove(crate::attest::CLUSTER_KEY)
            .map_err(|e| classify(&e))?;
    }
    data.sync().map_err(|e| classify(&e))?;
    data.remove(KEYS).map_err(|e| classify(&e))?;
    // The AK is for the join alone.
    data.remove(crate::attest::AK).map_err(|e| classify(&e))?;
    if let Some(device) = config {
        partition::wipe(device).map_err(|e| match e {
            // A write that makes no progress has reached the device's end.
            PartitionError::TooSmall(_)
            | PartitionError::TooLarge
            | PartitionError::WriteStalled(_) => Stop::Permanent(Reason::PartitionSize),
            PartitionError::NotZeroed(_) => Stop::Retry,
            PartitionError::Io(e) => classify(&e),
        })?;
    }
    data.sync().map_err(|e| classify(&e))?;
    let mut line = String::from(role.name());
    line.push('\n');
    data.write(ROLE, line.as_bytes(), MODE_SHARED)
        .map_err(|e| classify(&e))?;
    // Every file step 8 saved goes before the directory, or the directory
    // stays: `issued` last, since a run resumes from it.
    let _ = data.remove(ISSUERS);
    let _ = data.remove(ISSUER_ROOT);
    if data.remove(ISSUED).is_ok() {
        let _ = data.remove_dir(PENDING);
    }
    // Nothing waits for an operator any more. A crash before this leaves
    // a line that matches the installed keys, which the init no longer
    // reads once the role is there.
    let _ = data.remove(FINGERPRINT);
    Ok(())
}

#[cfg(test)]
mod tests;
