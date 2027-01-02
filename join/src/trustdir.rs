//! `nl-trust`'s side of the trust root updater (trust-updater.md, #107):
//! the installed set's directory under `$DATA/trust/`, installing a checked
//! set beside it and switching `trust/current` to it in one rename, and
//! taking sets from the renewal helpers' inboxes.
//!
//! Layout:
//!
//! ```text
//! trust/g<generation>/issuer.pem, cluster.pem, internal.pem, raft.pem,
//!                  storage.pem, credentials.pem
//! trust/g<generation>/set        the set itself, as installed
//! trust/current -> g<generation>
//! trust-inbox/<service>/<name>   at most one set per renewal helper
//! ```
//!
//! A generation's directory is written whole and synced before `current`
//! points at it, so a power cut leaves the old set current or the new one.
//! The previous generation is kept until the next install, and older ones
//! are removed.
//!
//! This is the library `nl-trust` runs. Its uid, seccomp filter, Landlock
//! rules and start under the init are the init's and the image's part.

use std::fmt;
use std::io;
use std::time::Duration;

use crate::pem;
use crate::state::{Data, MODE_TRUST, TRUST};
use crate::trustset::{self, Ca, Outcome, Refused, TrustSet};

/// `trust/current`: the link to the installed generation's directory.
pub const CURRENT: &str = "trust/current";
/// `trust/<dir>/set`: the set a generation was installed from.
pub const SET_FILE: &str = "set";
/// `trust-inbox/`: one directory per renewal helper, each written only by
/// that helper's uid.
pub const INBOX: &str = "trust-inbox";
/// Mode of a generation's directory: every service reads its CA file.
pub const MODE_GENERATION: u32 = 0o755;

/// A generation's directory name, `g` and the number.
#[must_use]
pub fn generation_dir(generation: u64) -> String {
    format!("g{generation}")
}

/// The generation a directory name holds, if it is one: `g` and a number
/// with no leading zero.
#[must_use]
pub fn parse_generation_dir(name: &str) -> Option<u64> {
    let digits = name.strip_prefix('g')?;
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Why an install did not happen.
#[derive(Debug)]
pub enum Error {
    /// The candidate failed a check; nothing was written.
    Refused(Refused),
    /// The installed set's directory is not what an install leaves: no
    /// `current`, a `current` that is not a generation, or a set whose
    /// generation is not its directory's. Nothing was written.
    Layout(&'static str),
    /// A read or write failed before the set was installed.
    Io(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Refused(r) => write!(f, "refused: {r}"),
            Error::Layout(what) => write!(f, "installed set: {what}"),
            Error::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

/// What an install did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    /// The candidate is the installed set; nothing was written.
    Same(u64),
    /// The candidate is now the installed set, at this generation.
    New(u64),
}

/// The installed generation and its set's bytes.
///
/// # Errors
///
/// [`Error::Layout`] when `current` is missing or names no generation, or
/// the set in it is not that generation; [`Error::Io`] when it cannot be
/// read.
pub fn current(data: &impl Data) -> Result<(u64, Vec<u8>), Error> {
    let target = data.pointed(CURRENT)?.ok_or(Error::Layout(
        "no trust/current; the join writes the first set",
    ))?;
    let generation =
        parse_generation_dir(&target).ok_or(Error::Layout("trust/current names no generation"))?;
    let bytes = data.read(&format!("{TRUST}/{target}/{SET_FILE}"), trustset::MAX_LEN)?;
    let set = trustset::parse(&bytes).map_err(|_| Error::Layout("its set does not read"))?;
    if set.generation != generation {
        return Err(Error::Layout(
            "its set is not the generation its directory names",
        ));
    }
    Ok((generation, bytes.to_vec()))
}

/// Writes `set`'s four root files and the set itself into its generation's
/// directory, and syncs. `current` is not touched.
fn write_generation(data: &impl Data, set: &TrustSet, bytes: &[u8]) -> io::Result<String> {
    let dir = format!("{TRUST}/{}", generation_dir(set.generation));
    data.make_dir(&dir, MODE_GENERATION)?;
    for ca in Ca::ALL {
        let mut text = Vec::new();
        for root in set.roots(ca) {
            pem::push(&mut text, pem::CERTIFICATE, root);
        }
        data.write(&format!("{dir}/{}", ca.file()), &text, MODE_TRUST)?;
    }
    // Last, so a directory with its set file has all four roots.
    data.write(&format!("{dir}/{SET_FILE}"), bytes, MODE_TRUST)?;
    data.sync()?;
    Ok(dir)
}

/// Removes every generation's directory but `keep`. Files other than a
/// generation's are left alone.
fn prune(data: &impl Data, keep: &[u64]) -> io::Result<()> {
    for name in data.list(TRUST)? {
        let Some(generation) = parse_generation_dir(&name) else {
            continue;
        };
        if keep.contains(&generation) {
            continue;
        }
        let dir = format!("{TRUST}/{name}");
        for file in data.list(&dir)? {
            data.remove(&format!("{dir}/{file}"))?;
        }
        data.remove_dir(&dir)?;
    }
    Ok(())
}

/// Summary of the currently installed trust set in `$DATA/trust/current`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    /// The installed generation number.
    pub generation: u64,
    /// The parsed installed trust set.
    pub set: TrustSet,
    /// SHA-256 fingerprint of the installed set's signed bytes.
    pub fingerprint: [u8; 32],
}

/// Inspects the currently installed trust set without modifying `$DATA`.
///
/// # Errors
///
/// Same as [`current`].
pub fn status(data: &impl Data) -> Result<Status, Error> {
    let (generation, bytes) = current(data)?;
    let set = trustset::parse(&bytes).map_err(|_| Error::Layout("its set does not read"))?;
    let fingerprint = trustset::fingerprint(set.signed_bytes(&bytes));
    Ok(Status {
        generation,
        set,
        fingerprint,
    })
}

/// Dry-run verification of `candidate` against the currently installed set
/// without writing anything to `$DATA`.
///
/// # Errors
///
/// [`Error::Refused`] if `candidate` fails any check, or the errors of
/// [`current`].
pub fn verify(
    data: &impl Data,
    candidate: &[u8],
    now: Duration,
) -> Result<(Outcome, TrustSet), Error> {
    let (_installed, installed_bytes) = current(data)?;
    trustset::check(&installed_bytes, candidate, now).map_err(Error::Refused)
}

/// Checks `candidate` against the installed set and, when it is the next
/// generation, installs it: its directory is written and synced, then
/// `current` is switched to it, then generations older than the one it
/// replaced are removed.
///
/// # Errors
///
/// [`Error::Refused`] for a candidate that fails a check, and the errors of
/// [`current`] and of the writes. Nothing is written before every check has
/// passed, and `current` changes only once the new directory is whole.
pub fn install(data: &impl Data, candidate: &[u8], now: Duration) -> Result<Installed, Error> {
    let (installed, installed_bytes) = current(data)?;
    let (outcome, set) =
        trustset::check(&installed_bytes, candidate, now).map_err(Error::Refused)?;
    match outcome {
        Outcome::Same => Ok(Installed::Same(installed)),
        Outcome::Install => {
            write_generation(data, &set, candidate)?;
            data.point(CURRENT, &generation_dir(set.generation))?;
            // The switch is done and the set is installed, whatever becomes
            // of the clean-up: one that fails leaves an extra directory,
            // which the next install removes.
            let _ = prune(data, &[installed, set.generation]);
            Ok(Installed::New(set.generation))
        }
    }
}

/// Writes the first set as the join does, at a machine's first boot: the
/// issuer's current set, signed and at its own generation, or, for a cluster
/// with no signed set, an unsigned generation 1 the join wrote from the roots
/// it was given (trust-updater.md, "The signed set"). It is checked for shape
/// only, since this machine has no set to check it against: the caller has
/// checked that it holds the issuer root its token pinned.
///
/// # Errors
///
/// [`Error::Refused`] for a set that does not parse, for generation 0, and
/// for an unsigned set past generation 1, [`Error::Layout`] when a set is already installed, and write errors.
pub fn install_first(data: &impl Data, bytes: &[u8]) -> Result<(), Error> {
    if data.pointed(CURRENT)?.is_some() {
        return Err(Error::Layout("a set is already installed"));
    }
    let set = trustset::parse(bytes).map_err(Error::Refused)?;
    if set.generation == 0 {
        return Err(Error::Refused(Refused::Generation {
            installed: 0,
            candidate: 0,
        }));
    }
    if set.generation > 1 && !set.is_signed() {
        return Err(Error::Refused(Refused::Signature));
    }
    write_generation(data, &set, bytes)?;
    data.point(CURRENT, &generation_dir(set.generation))?;
    Ok(())
}

/// What became of one inbox file.
#[derive(Debug)]
pub struct Taken {
    /// The renewal helper's directory name under `trust-inbox/`.
    pub service: String,
    /// The install's result.
    pub result: Result<Installed, Error>,
    /// Whether the file was removed afterwards. One left behind is taken
    /// again on the next pass, where it is the same set or refused.
    pub removed: io::Result<()>,
}

/// Takes every set waiting in the renewal helpers' inboxes, installs or
/// refuses each, and removes it. Each file is read without following a
/// link and without blocking, only if it is a regular file of at most
/// [`trustset::MAX_LEN`] bytes. A name a helper is still writing (it
/// starts with `.`) is left for the next pass.
///
/// Every file is read before any is installed, and they are installed in
/// generation order, so a machine that missed steps takes each in turn
/// even when two helpers delivered them in the other order.
///
/// # Errors
///
/// The inbox root cannot be listed. One file's failure is its own
/// [`Taken`], and the pass goes on.
pub fn take_inboxes(data: &impl Data, now: Duration) -> io::Result<Vec<Taken>> {
    let mut services = match data.list(INBOX) {
        Ok(names) => names,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    services.sort();
    let mut taken = Vec::new();
    // (generation, service, path, bytes); a set that does not parse sorts
    // last and is refused by the install.
    let mut waiting: Vec<(u64, String, String, Vec<u8>)> = Vec::new();
    for service in services {
        if service.starts_with('.') {
            continue;
        }
        let dir = format!("{INBOX}/{service}");
        let mut files = match data.list(&dir) {
            Ok(files) => files,
            Err(e) => {
                taken.push(Taken {
                    service,
                    result: Err(Error::Io(e)),
                    removed: Ok(()),
                });
                continue;
            }
        };
        files.sort();
        for file in files {
            if file.starts_with('.') {
                continue;
            }
            let path = format!("{dir}/{file}");
            match data.read(&path, trustset::MAX_LEN) {
                Ok(bytes) => {
                    let generation = trustset::parse(&bytes).map_or(u64::MAX, |s| s.generation);
                    waiting.push((generation, service.clone(), path, bytes.to_vec()));
                }
                Err(e) => {
                    // A link, a device, a file too long: refused and removed.
                    let removed = data.remove(&path);
                    taken.push(Taken {
                        service: service.clone(),
                        result: Err(Error::Io(e)),
                        removed,
                    });
                }
            }
        }
    }
    waiting.sort_by_key(|w| w.0);
    for (_, service, path, bytes) in waiting {
        let result = install(data, &bytes, now);
        // Removed whatever the result: a refused set offered again is
        // refused again, and each renewal fetches the set after the
        // installed one, so one that failed to install comes again.
        let removed = data.remove(&path);
        taken.push(Taken {
            service,
            result,
            removed,
        });
    }
    Ok(taken)
}

#[cfg(test)]
mod tests;
