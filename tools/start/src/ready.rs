//! Whether an entry could be started now, and what is missing. It reads and
//! writes nothing, so a page can ask as often as it likes.
//!
//! Each check is for something that a start would otherwise find out late or
//! not at all: a request nothing decides, an app without its settings, a
//! workload that no machine takes.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use felixd_core::admission::Decision;
use felixd_core::guest_names::GuestNames;
use felixd_core::labels::Labels;
use felixd_core::lease::Lease;
use felixd_core::module::{Head, Manifest};
use felixd_core::node::{Needs, NodeInfo};
use felixd_core::spec::{WorkloadSpec, WorkloadState};
use felixd_core::{DecodeError, module, names, output};
use ninelives_reader::cluster::Caches;
use ninelives_reader::copies::{self, Short};
use ninelives_reader::error::said;
use ninelives_reader::path::{StreamRef, valid_stream};
use ninelives_reader::walk::{self, Log, ReadError};
use nl_library::Entry;
use nl_library::links;
use nl_library::start::{SETTINGS_LEVEL, Stream, level};

use crate::ask::{Module, decisions_stream};
use crate::start::Start;

/// How far back a look goes for admission's latest decision, as felixd's.
/// Admission writes little else, so the first is nearly always enough.
const WINDOWS: [u64; 3] = [16, 128, 1024];

/// The highest record level an admission from before [`SETTINGS_LEVEL`] keeps
/// in a spec that asks for it: that of the owner it writes down. It lowers a
/// higher one, and then a machine too old for the entry would take it.
const KEPT_LEVEL: u32 = 7;

/// Something that keeps an entry from starting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The entry's module is not published: its hash is all zeros.
    NotPublished { program: String },
    /// The entry has this many programs, and one request starts one.
    Programs(usize),
    /// The entry needs a plugin's interface, which nothing here can check.
    Interface(String),
    /// The module given is not the one the entry names.
    OtherModule { given: String, named: String },
    /// Admission does not run, so nothing would decide the request.
    NoAdmission,
    /// Admission's module knows felixd's records up to `reads` only.
    AdmissionReads { reads: u32, needs: u32 },
    /// The machine admission runs on writes down what it accepted, and knows
    /// records up to `reads` only.
    AdmissionNodeReads {
        node: String,
        reads: u32,
        needs: u32,
    },
    /// The person may not read the `modules` cache, which says how long the
    /// module is, and gave no module.
    ModulesUnread,
    /// The cluster does not have the entry's module.
    NoModule { hash: String },
    /// What the cluster has under the module's hash cannot be used.
    BadModule { why: String },
    /// No machine is up.
    NoNode,
    /// No machine that is up knows the entry's records. `reads` is the most
    /// any does.
    NodesRead { reads: u32, needs: u32 },
    /// Those that do are full, being drained, or kept for other work.
    NoNodeTakes { needs: u32 },
    /// The cluster has a workload of this id.
    Taken { id: String },
    /// A workload of this id ran before, and its records are still there.
    Used { id: String },
    /// What `name` is to read is written by a program that reads, itself or
    /// through others, what the new one writes. The programs of the loop,
    /// from the one read to the new one.
    Loop { name: String, through: Vec<String> },
    /// The stream named for `name` is not there.
    NoStream { name: String, stream: String },
    /// Its streams would have more copies than there are machines, and Felix
    /// would keep them closed.
    TooManyCopies(Short),
    /// The workload is there, and its streams were made with `made` copies.
    OtherCopies { made: u32, asked: u32 },
    /// The workload is there and never started, as its streams were made with
    /// more copies than there are machines.
    NeverOpened(Short),
}

impl Reason {
    /// One word for programs, the same in every version.
    pub fn word(&self) -> &'static str {
        match self {
            Reason::NotPublished { .. } => "not_published",
            Reason::Programs(_) => "several_programs",
            Reason::Interface(_) => "needs_interface",
            Reason::OtherModule { .. } => "other_module",
            Reason::NoAdmission => "no_admission",
            Reason::AdmissionReads { .. } => "admission_too_old",
            Reason::AdmissionNodeReads { .. } => "admission_node_too_old",
            Reason::ModulesUnread => "no_grant",
            Reason::NoModule { .. } => "no_module",
            Reason::BadModule { .. } => "bad_module",
            Reason::NoNode => "no_machine",
            Reason::NodesRead { .. } => "machines_too_old",
            Reason::NoNodeTakes { .. } => "no_machine_free",
            Reason::Taken { .. } => "name_taken",
            Reason::Used { .. } => "name_used",
            Reason::Loop { .. } => "loop",
            Reason::NoStream { .. } => "no_stream",
            Reason::TooManyCopies(_) => "too_many_copies",
            Reason::OtherCopies { .. } => "other_copies",
            Reason::NeverOpened(_) => "never_opened",
        }
    }
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reason::NotPublished { program } => write!(
                f,
                "the module of its program {program} is not published yet, so there is nothing to \
                 run"
            ),
            Reason::Programs(n) => write!(
                f,
                "it has {n} programs, and they can't be started together yet: one could be \
                 accepted and the next refused"
            ),
            Reason::Interface(name) => write!(
                f,
                "it needs {name} from a plugin, and there is no check yet that the cluster has it"
            ),
            Reason::OtherModule { given, named } => write!(
                f,
                "the module given has the sha256 {given}, and the entry names {named}"
            ),
            Reason::NoAdmission => f.write_str(
                "admission does not run in this namespace (the workloads cache has no entry for \
                 it, or one that is stopped), so nothing would decide the request",
            ),
            Reason::AdmissionReads { reads, needs } => write!(
                f,
                "admission's module is too old: it reads felixd's records up to level {reads}, \
                 and this start needs level {needs}. An older one drops settings, makes no new \
                 stream and lowers the level an entry asks for"
            ),
            Reason::AdmissionNodeReads { node, reads, needs } => write!(
                f,
                "admission runs on machine {node}, whose felixd is too old: it reads records up \
                 to level {reads}, and this start needs level {needs}"
            ),
            Reason::ModulesUnread => f.write_str(
                "you may not look for its module: that takes the grant cache.read on the modules \
                 cache, which an operator gives",
            ),
            Reason::NoModule { hash } => {
                write!(f, "the cluster does not have its module, sha256 {hash}")
            }
            Reason::BadModule { why } => {
                write!(f, "the cluster's copy of its module can't be used: {why}")
            }
            Reason::NoNode => f.write_str("no machine is up to run it"),
            Reason::NodesRead { reads, needs } => write!(
                f,
                "no machine that is up can run it: it needs felixd's record level {needs}, and the \
                 newest reads up to {reads}"
            ),
            Reason::NoNodeTakes { needs } => write!(
                f,
                "no machine can take it now: each one that reads felixd's record level {needs}, \
                 which it needs, is full, being drained or kept for other workloads"
            ),
            Reason::Taken { id } => write!(
                f,
                "the cluster already has a workload {id}, running or stopped. Changing one is an \
                 update, which can't be done yet, so give another name"
            ),
            Reason::Used { id } => write!(
                f,
                "a workload {id} ran here before and its records are still on the log, so a new one \
                 can't take its place. Give another name"
            ),
            Reason::Loop { name, through } => {
                // In the order the records would take.
                let source = through.first().map_or("", String::as_str);
                write!(f, "reading {source} as {name} would close a loop: ")?;
                for pair in through.windows(2).rev() {
                    if let [reader, writer] = pair {
                        write!(f, "{writer} feeds {reader}, ")?;
                    }
                }
                let new = through.last().map_or("", String::as_str);
                write!(f, "and {source} would feed {new} again")
            }
            Reason::NoStream { name, stream } => {
                write!(f, "there is no stream {stream} to read as {name}")
            }
            Reason::TooManyCopies(short) => {
                let most = short.up;
                write!(
                    f,
                    "{short}, so it would never start. Ask for {most}, or start it once there are \
                     more"
                )
            }
            Reason::OtherCopies { made, asked } => write!(
                f,
                "it is there with {made} of each stream, and asking for it again with {asked} does \
                 not change that. Leave the copies out, or run it under another name"
            ),
            Reason::NeverOpened(short) => write!(
                f,
                "it is there and never started: {short}. Its streams keep the number they were \
                 made with, so run it under another name"
            ),
        }
    }
}

/// What a look at the cluster found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ready {
    /// What is missing. A start is refused while there is anything here.
    pub reasons: Vec<Reason>,
    /// What could not be checked, and why. A start goes ahead: admission and
    /// the machines decide it either way.
    pub unchecked: Vec<String>,
    /// The module's length, when the cluster has it.
    pub module_bytes: Option<u64>,
    /// The cluster keeps the module's chunks under keyed addresses, which a
    /// machine reads from [`module::KEYED_READS`] on, so the start asks for
    /// that level.
    pub keyed: bool,
    /// How many copies of its streams it asks for: what was given, or what the
    /// cluster has machines for.
    pub copies: u32,
}

/// How many copies a start asks for, and whether the cluster has room for
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Copies {
    pub copies: u32,
    pub reason: Option<Reason>,
    /// Why it is not known whether there is room.
    pub unchecked: Option<String>,
}

/// The copies to ask for when `given` were, or none were given: as many as
/// the cluster has storage machines, up to [`copies::USUAL`].
pub async fn copies<L: Caches>(log: &L, given: Option<u32>) -> Copies {
    let (machines, unchecked) = match log.storage_machines().await {
        Ok(Some(machines)) => (Some(machines), None),
        Ok(None) => (
            None,
            Some("the brokers do not say how many there are".to_owned()),
        ),
        Err(why) => (None, Some(format!("{:#}", said(why)))),
    };
    let usual = machines.map_or(copies::USUAL, copies::Machines::usual);
    let copies = given.unwrap_or(usual);
    let short = machines.and_then(|machines| Short::of(copies, machines));
    Copies {
        copies,
        reason: short.map(Reason::TooManyCopies),
        // One copy fits wherever there is a cluster.
        unchecked: unchecked.filter(|_| copies > 1).map(|why| {
            format!("whether the cluster has storage machines for {copies} copies: {why}")
        }),
    }
}

/// Interface provided by compute workers and `vm-placement` for container app VMs.
const VM_DRIVER_INTERFACE: &str = "ninelives:vm/driver@1";

/// What keeps `entry` from starting on any cluster.
pub(crate) fn never(entry: &Entry, module: Option<&Module>) -> Vec<Reason> {
    let mut reasons = Vec::new();
    if entry.programs.len() != 1 {
        reasons.push(Reason::Programs(entry.programs.len()));
    }
    for program in &entry.programs {
        if program.is_container() {
            continue;
        }
        if program.module.bytes().all(|b| b == b'0') {
            reasons.push(Reason::NotPublished {
                program: program.name.clone(),
            });
        } else if let Some(given) = module
            && given.hash != program.module
        {
            reasons.push(Reason::OtherModule {
                given: given.hash.clone(),
                named: program.module.clone(),
            });
        }
    }
    let container_only = entry.is_container_only();
    let interfaces = entry
        .interfaces
        .iter()
        .filter(|name| !(container_only && name.as_str() == VM_DRIVER_INTERFACE))
        .cloned()
        .map(Reason::Interface);
    reasons.extend(interfaces);
    reasons
}

/// Whether `start` could go ahead now. `module` is the entry's module when the
/// caller has it, so the cluster need not. The form's own problems are
/// [`Start::problems`], which needs no cluster.
///
/// An error means a read failed, so nothing is known.
///
/// Of a module in chunks this looks at one, as a page asks often and they may
/// be 64 MiB. [`start()`](crate::start()) looks at all of them.
pub async fn ready<L: Log + Caches>(
    log: &L,
    start: &Start<'_>,
    module: Option<&Module>,
) -> Result<Ready> {
    let (found, _) = look(log, start, module, Chunks::Last).await?;
    Ok(found)
}

/// The chunks of a stored module a look reads.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chunks {
    /// The last, which is the shortest.
    Last,
    /// Every one, against its hash. The machine that runs admission does the
    /// same after the decision, and passes over the request for good when one
    /// is missing or wrong.
    All,
}

/// As [`ready`], reading `chunks` of the module. It gives the cluster's copy
/// too when all of it was read and the caller has none.
pub(crate) async fn look<L: Log + Caches>(
    log: &L,
    start: &Start<'_>,
    module: Option<&Module>,
    chunks: Chunks,
) -> Result<(Ready, Option<Module>)> {
    let mut found = Ready {
        reasons: never(start.entry, module),
        ..Ready::default()
    };
    let [program] = start.entry.programs.as_slice() else {
        return Ok((found, None));
    };
    if !found.reasons.is_empty() {
        return Ok((found, None));
    }
    if program.is_container() {
        // Container apps run inside a dedicated VM via `ninelives:app/start@1`
        // and `vm-placement`; they have no Wasm module in `modules` cache and
        // no `wl.<id>.out` workload stream of their own.
        found.copies = copies::USUAL;
        let needs = level(start.entry, start.given);
        let runs = admission(log, needs, &mut found).await?;
        let holder = if runs {
            holder(log, &mut found).await
        } else {
            None
        };
        nodes(log, needs, holder, &mut found).await;
        return Ok((found, None));
    }
    let room = copies(log, start.copies).await;
    found.copies = room.copies;
    found.reasons.extend(room.reason);
    found.unchecked.extend(room.unchecked);
    let held = held(log, &program.module, module.is_some(), chunks).await?;
    let mut needs = level(start.entry, start.given);
    if held.keyed {
        needs = needs.max(module::KEYED_READS);
    }
    let runs = admission(log, needs, &mut found).await?;
    found.module_bytes = held.bytes;
    found.keyed = held.keyed;
    found.reasons.extend(held.reason);
    found.unchecked.extend(held.unchecked);
    let holder = if runs {
        holder(log, &mut found).await
    } else {
        None
    };
    nodes(log, needs, holder, &mut found).await;
    let id = nl_library::start::id(start.app, &program.name);
    // An id that is not one is the form's problem, and no key to look up.
    let new = names::validate_id(&id).is_ok() && !taken(log, &id, &mut found).await?;
    let named = named(start, &mut found);
    let output = new.then(|| StreamRef::named(&names::output_stream(&id)));
    let inputs = named.iter().map(|(_, stream)| StreamRef::named(stream));
    let streams: Vec<StreamRef> = output.into_iter().chain(inputs).collect();
    let mut tails = walk::known_tails(log, &streams).await.into_iter();
    if new && let Some(tail) = tails.next() {
        free(&id, tail, &mut found);
    }
    for ((name, stream), tail) in named.iter().zip(tails) {
        exists(name, stream, tail, &mut found)?;
    }
    for (name, stream) in &named {
        loops(log, &id, name, stream, &mut found).await;
    }
    Ok((found, held.module))
}

/// Whether admission, the machine that runs it and one more that is up know
/// records of level `needs`. For a request that is no library entry's.
pub async fn reads<L: Log + Caches>(log: &L, needs: u32) -> Result<Ready> {
    let mut found = Ready::default();
    let holder = if admission(log, needs, &mut found).await? {
        holder(log, &mut found).await
    } else {
        None
    };
    nodes(log, needs, holder, &mut found).await;
    Ok(found)
}

/// Whether admission is meant to run, and that it knows records of level
/// `needs`. One that does not would accept the entry without its settings, and
/// it would run so.
async fn admission<L: Log>(log: &L, needs: u32, found: &mut Ready) -> Result<bool> {
    let spec = log
        .cache_get(names::WORKLOADS, names::ADMISSION)
        .await
        .map_err(said)
        .context("read admission's entry in the workloads cache")?;
    let spec = spec.map(|spec| WorkloadSpec::decode(&spec));
    let spec = match spec {
        None => {
            found.reasons.push(Reason::NoAdmission);
            return Ok(false);
        }
        Some(Ok(spec)) if spec.state == WorkloadState::Stopped => {
            found.reasons.push(Reason::NoAdmission);
            return Ok(false);
        }
        Some(Ok(spec)) => spec,
        Some(Err(why)) => {
            let why = format!("whether admission is new enough: its entry does not read: {why}");
            found.unchecked.push(why);
            return Ok(true);
        }
    };
    let needs = if needs > KEPT_LEVEL {
        needs.max(SETTINGS_LEVEL)
    } else {
        needs
    };
    match admission_reads(log, &spec).await? {
        Some(reads) if reads < needs => {
            found.reasons.push(Reason::AdmissionReads { reads, needs });
        }
        Some(_) => {}
        None => found.unchecked.push(
            "whether admission's module is new enough: it has decided nothing since it was last \
             changed"
                .to_owned(),
        ),
    }
    Ok(true)
}

/// The record level admission's module reads, from its latest decision (felixd
/// #65). `None` when it has decided nothing since its latest upgrade.
async fn admission_reads<L: Log>(log: &L, spec: &WorkloadSpec) -> Result<Option<u32>> {
    let decisions = decisions_stream();
    let context = || format!("read admission's latest decision on {}", decisions.name);
    let tail = walk::known_tail(log, &decisions).await;
    let Some(tail) = tail.map_err(said).with_context(context)? else {
        return Ok(None);
    };
    let mut end = tail;
    for window in WINDOWS {
        let from = tail.saturating_sub(window);
        if from >= end {
            return Ok(None);
        }
        let records = match walk::read(log, &decisions, from, end).await {
            Err(ReadError::Trimmed { oldest }) if oldest >= end => return Ok(None),
            Err(ReadError::Trimmed { oldest }) if oldest > from => {
                walk::read(log, &decisions, oldest, end).await
            }
            records => records,
        }
        .map_err(said)
        .with_context(context)?;
        let latest = records.iter().rev().find_map(|r| decision(&r.payload));
        if let Some(latest) = latest {
            return Ok(latest.module_reads(spec));
        }
        end = from;
    }
    Ok(None)
}

fn decision(record: &[u8]) -> Option<Decision> {
    match output::decode(record).ok()? {
        output::Record::Output(_, addressed) => Decision::decode(addressed.payload).ok(),
        _ => None,
    }
}

/// What the cluster has of an entry's module.
#[derive(Debug, Default)]
struct Held {
    /// Its length, when all that was looked at is there.
    bytes: Option<u64>,
    keyed: bool,
    reason: Option<Reason>,
    unchecked: Option<String>,
    /// All of it, when that was read and the caller has none.
    module: Option<Module>,
}

/// Looks for module `hash`. When it was `given` too, what the cluster lacks is
/// uploaded, chunks and all, and is no reason against the start.
async fn held<L: Log>(log: &L, hash: &str, given: bool, chunks: Chunks) -> Result<Held> {
    let missing = |reason: Reason| Held {
        reason: (!given).then_some(reason),
        ..Held::default()
    };
    let value = match log.cache_get(names::MODULES, hash).await {
        // felixd's submitter role may write this cache and not read it.
        Err(ReadError::Refused(why)) if given => return Ok(uploaded(&why)),
        Err(ReadError::Refused(_)) => return Ok(missing(Reason::ModulesUnread)),
        value => value
            .map_err(said)
            .context("read the entry's module in the modules cache")?,
    };
    let Some(value) = value else {
        let hash = hash.to_owned();
        return Ok(missing(Reason::NoModule { hash }));
    };
    let (bytes, manifest) = match head(hash, &value) {
        Ok(head) => head,
        Err(why) => return Ok(missing(Reason::BadModule { why })),
    };
    let mut held = Held {
        bytes: Some(bytes),
        ..Held::default()
    };
    let whole = !given && chunks == Chunks::All;
    let copy = |bytes: Vec<u8>| Module {
        hash: hash.to_owned(),
        bytes,
    };
    let Some(manifest) = manifest else {
        held.module = whole.then(|| copy(value));
        return Ok(held);
    };
    let mut joined = Vec::new();
    held.keyed = manifest.keyed();
    let last = manifest.len().saturating_sub(1);
    let first = match chunks {
        Chunks::Last => last,
        Chunks::All => 0,
    };
    for n in first..=last {
        let (cache, key) = manifest.chunk_at(hash, n);
        let chunk = match log.cache_get(cache, &key).await {
            Ok(Some(chunk)) => chunk,
            Ok(None) => {
                let why = format!("its chunk {n} is not in the {cache} cache");
                return Ok(missing(Reason::BadModule { why }));
            }
            Err(ReadError::Refused(why)) if given => return Ok(uploaded(&why)),
            // The machine reads them with its own grant, so the start goes
            // ahead.
            Err(ReadError::Refused(why)) => {
                held.unchecked = Some(format!(
                    "whether the cluster has all of the module: you may not read the {cache} \
                     cache, where its chunks are, which takes the grant cache.read on it: {why}"
                ));
                return Ok(held);
            }
            Err(why) => {
                let read = || format!("read chunk {n} of the entry's module in the {cache} cache");
                return Err(said(why)).with_context(read);
            }
        };
        if let Err(why) = manifest.check_chunk(hash, n, &chunk) {
            let why = why.to_string();
            return Ok(missing(Reason::BadModule { why }));
        }
        if whole {
            joined.extend_from_slice(&chunk);
        }
    }
    if whole {
        if let Err(why) = module::verify(hash, &joined) {
            let why = why.to_string();
            return Ok(missing(Reason::BadModule { why }));
        }
        held.module = Some(copy(joined));
    }
    Ok(held)
}

/// A module the cluster holds, as a start reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    /// Its length.
    pub bytes: u64,
    /// Its chunks are under keyed addresses, which a machine reads from
    /// [`module::KEYED_READS`] on.
    pub keyed: bool,
    /// What could not be checked of it, and why.
    pub unchecked: Option<String>,
}

/// Module `hash` in the `modules` cache `log` reads, looking at its last
/// chunk as [`ready()`] does, or why it can't be started from: the reason a
/// start of a program of an app ([`crate::typed::decide`]) gives no length
/// for it. An error means a read failed.
pub async fn stored<L: Log>(log: &L, hash: &str) -> Result<std::result::Result<Stored, Reason>> {
    let held = held(log, hash, false, Chunks::Last).await?;
    Ok(match (held.reason, held.bytes) {
        (Some(reason), _) => Err(reason),
        (None, Some(bytes)) => Ok(Stored {
            bytes,
            keyed: held.keyed,
            unchecked: held.unchecked,
        }),
        (None, None) => Err(Reason::NoModule {
            hash: hash.to_owned(),
        }),
    })
}

/// What is found of a module the caller has, and may not look for.
fn uploaded(why: &str) -> Held {
    let why = format!("whether the cluster has the module, so it is uploaded: {why}");
    Held {
        unchecked: Some(why),
        ..Held::default()
    }
}

/// The length of module `hash` whose key in the `modules` cache holds
/// `value`, and the manifest of one kept in chunks.
fn head(hash: &str, value: &[u8]) -> Result<(u64, Option<Manifest>), String> {
    match module::read_head(hash, value) {
        Ok(Head::Whole) => {
            let bytes = u64::try_from(value.len()).map_err(|e| e.to_string())?;
            Ok((bytes, None))
        }
        Ok(Head::Chunked(manifest)) => Ok((manifest.bytes(), Some(manifest))),
        Err(why) => Err(why.to_string()),
    }
}

/// The machine whose lease says it runs admission.
async fn holder<L: Log>(log: &L, found: &mut Ready) -> Option<String> {
    match log.cache_get(names::LEASES, names::ADMISSION).await {
        // A lease that was not renewed is gone from the cache.
        Ok(lease) => {
            let lease = lease.and_then(|lease| Lease::decode(&lease).ok());
            if lease.is_none() {
                found.unchecked.push(NOBODY.to_owned());
            }
            lease.map(|lease| lease.owner)
        }
        // Someone who may start things need not be allowed to read this.
        Err(why) => {
            let why = said(why);
            let why = format!("whether a machine runs admission: {why:#}");
            found.unchecked.push(why);
            None
        }
    }
}

/// What is said when no machine is found to run admission.
const NOBODY: &str = "whether anything decides the request: no machine seems to run admission now, \
                      so the answer may not come";

/// Whether a machine that is up can run records of level `needs`, and
/// `holder`, which runs admission, is up and can record them.
async fn nodes<L: Caches>(log: &L, needs: u32, holder: Option<String>, found: &mut Ready) {
    let nodes = log.entries(names::NODES).await;
    let both = match nodes {
        Ok(nodes) => log.entries(names::DRAINS).await.map(|d| (nodes, d)),
        Err(why) => Err(why),
    };
    let (nodes, drains) = match both {
        Ok(both) => both,
        // As for the lease.
        Err(why) => {
            let why = said(why);
            found
                .unchecked
                .push(format!("whether a machine can run it: {why:#}"));
            return;
        }
    };
    let (none, no_labels) = (BTreeSet::new(), Labels::default());
    let no_names = GuestNames::default();
    let asks = Needs {
        names: &no_names,
        id: "",
        abi: None,
        upgrades: &[],
        bound: &none,
        on: &no_labels,
    };
    // By its id, the level each reads and whether it takes the entry. One in a
    // format this build does not know is of a newer felixd, as felixd's own
    // `node::behind` takes it, so it is no reason to refuse.
    let nodes: BTreeMap<String, (u32, bool)> = nodes
        .into_iter()
        .map(|(id, value)| {
            let (reads, takes) = match NodeInfo::decode(&value) {
                Ok(info) => (info.reads, info.takes(asks)),
                Err(DecodeError::UnknownVersion(_)) => (u32::MAX, true),
                Err(_) => (0, false),
            };
            let takes = takes && !drains.contains_key(&id);
            (id, (reads, takes))
        })
        .collect();
    let newest = nodes.values().map(|(reads, _)| *reads).max();
    match newest {
        None => found.reasons.push(Reason::NoNode),
        Some(reads) if reads < needs => found.reasons.push(Reason::NodesRead { reads, needs }),
        Some(_)
            if !nodes
                .values()
                .any(|(reads, takes)| *takes && *reads >= needs) =>
        {
            found.reasons.push(Reason::NoNodeTakes { needs });
        }
        Some(_) => {}
    }
    let Some(holder) = holder else { return };
    match nodes.get(&holder) {
        None => found.unchecked.push(NOBODY.to_owned()),
        // Said already when it is so of every machine.
        Some((reads, _)) if *reads < needs && newest.is_some_and(|n| n >= needs) => {
            found.reasons.push(Reason::AdmissionNodeReads {
                node: holder,
                reads: *reads,
                needs,
            });
        }
        Some(_) => {}
    }
}

/// Whether the cluster has a workload `id`. One stopped by a request keeps its
/// entry in the `workloads` cache.
async fn taken<L: Log>(log: &L, id: &str, found: &mut Ready) -> Result<bool> {
    let entry = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(said)
        .with_context(|| format!("read workload {id}'s entry in the workloads cache"))?;
    if entry.is_some() {
        found.reasons.push(Reason::Taken { id: id.to_owned() });
    }
    Ok(entry.is_some())
}

/// Whether `id`, which has no entry, never ran here, by where its output
/// stream ends. A workload whose entry an operator deleted, which is how
/// felixd stops one today, keeps its streams, and felixd would hold a new one
/// to the module, inputs and settings its records were written with.
fn free(id: &str, tail: Result<Option<u64>, ReadError>, found: &mut Ready) {
    match tail {
        Ok(None | Some(0)) => {}
        Ok(Some(_)) => found.reasons.push(Reason::Used { id: id.to_owned() }),
        Err(why) => {
            let (why, output) = (said(why), names::output_stream(id));
            let what = format!("whether {id} ran here before: reading {output}: {why:#}");
            found.unchecked.push(what);
        }
    }
}

/// The streams a person named, by the entry's name for each, that can be
/// looked for.
fn named<'a>(start: &Start<'a>, found: &mut Ready) -> Vec<(&'a str, String)> {
    let mut named = Vec::new();
    for (name, stream) in &start.given.streams {
        // The start makes this one.
        if *stream == Stream::New {
            continue;
        }
        let stream = stream.name("");
        // The form refuses these.
        if stream.is_empty() || stream.starts_with("sys.") {
            continue;
        }
        if valid_stream(&stream) {
            named.push((name.as_str(), stream));
        } else {
            let why = format!("whether there is a stream {stream}: its name is not one this reads");
            found.unchecked.push(why);
        }
    }
    named
}

/// The most programs a look for a loop asks about, one read each.
const MOST_SOURCES: usize = 64;

/// Whether program `id` reading `stream` would close a loop. A program reads
/// only what was there before it, so a loop takes one that was removed and is
/// started again under its old name.
async fn loops<L: Log>(log: &L, id: &str, name: &str, stream: &str, found: &mut Ready) {
    // The form refuses a program's own output.
    let Some(from) = links::writer(stream).filter(|from| *from != id) else {
        return;
    };
    let mut reads = links::Reads::new();
    let mut ask = vec![from.to_owned()];
    while let Some(next) = ask.pop() {
        // It reads nothing yet, and what it is asked to read is this stream.
        if next == id || reads.contains_key(&next) {
            continue;
        }
        if reads.len() == MOST_SOURCES {
            let what = format!("whether reading {stream} closes a loop: too many programs feed it");
            return found.unchecked.push(what);
        }
        let inputs = match log.cache_get(names::WORKLOADS, &next).await {
            Ok(None) => Vec::new(),
            Ok(Some(spec)) => match WorkloadSpec::decode(&spec) {
                Ok(spec) => spec.inputs,
                Err(why) => {
                    let what = "whether reading it closes a loop";
                    let why = format!("{what}: the entry of {next} does not read: {why}");
                    return found.unchecked.push(why);
                }
            },
            Err(why) => {
                let why = said(why);
                let what = format!("whether reading {stream} closes a loop: {why:#}");
                return found.unchecked.push(what);
            }
        };
        let sources = inputs.iter().filter_map(|input| links::writer(input));
        ask.extend(sources.map(str::to_owned));
        reads.insert(next, inputs);
    }
    if let Some(through) = links::back(&reads, from, id) {
        found.reasons.push(Reason::Loop {
            name: name.to_owned(),
            through,
        });
    }
}

/// Whether the stream a person named is there, by where it ends.
fn exists(
    name: &str,
    stream: &str,
    tail: Result<Option<u64>, ReadError>,
    found: &mut Ready,
) -> Result<()> {
    match tail {
        // One no broker serves this moment is there.
        Ok(Some(_)) | Err(ReadError::NotReady(_)) => {}
        Ok(None) => found.reasons.push(Reason::NoStream {
            name: name.to_owned(),
            stream: stream.to_owned(),
        }),
        // Admission decides who may have it read, by its own policy.
        Err(ReadError::Refused(why)) => found
            .unchecked
            .push(format!("whether there is a stream {stream}: {why}")),
        Err(why) => return Err(said(why)).with_context(|| format!("look for stream {stream}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests;
