//! Whether an entry could be started now, and what is missing. It reads and
//! writes nothing, so a page can ask as often as it likes.
//!
//! Each check is for something that a start would otherwise find out late or
//! not at all: a request nothing decides, an app without its settings, a
//! workload that no machine takes.

use std::collections::BTreeSet;

use anyhow::{Context, Result};
use felixd_core::admission::Decision;
use felixd_core::labels::Labels;
use felixd_core::lease::Lease;
use felixd_core::node::Needs;
use felixd_core::spec::WorkloadSpec;
use felixd_core::{module, names, output};
use ninelives_reader::cluster::{Caches, Node, machines};
use ninelives_reader::error::said;
use ninelives_reader::path::{StreamRef, valid_stream};
use ninelives_reader::walk::{self, Log, ReadError};
use nl_library::Entry;
use nl_library::start::Stream;

use crate::ask::{Module, decisions_stream};
use crate::start::Start;

/// How far back a look goes for admission's latest decision, as felixd's.
/// Admission writes little else, so the first is nearly always enough.
const WINDOWS: [u64; 3] = [16, 128, 1024];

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
    /// The stream named for `name` is not there.
    NoStream { name: String, stream: String },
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
            Reason::NoModule { .. } => "no_module",
            Reason::BadModule { .. } => "bad_module",
            Reason::NoNode => "no_machine",
            Reason::NodesRead { .. } => "machines_too_old",
            Reason::NoNodeTakes { .. } => "no_machine_free",
            Reason::Taken { .. } => "name_taken",
            Reason::Used { .. } => "name_used",
            Reason::NoStream { .. } => "no_stream",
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
                 it), so nothing would decide the request",
            ),
            Reason::AdmissionReads { reads, needs } => write!(
                f,
                "admission's module is too old: it reads felixd's records up to level {reads}, \
                 and the entry needs level {needs}. It would start the entry without its settings"
            ),
            Reason::AdmissionNodeReads { node, reads, needs } => write!(
                f,
                "admission runs on machine {node}, whose felixd is too old: it reads records up \
                 to level {reads}, and the entry needs level {needs}"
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
                "the cluster already has a workload {id}. Changing one that was started is an \
                 update, which can't be done yet, so give another name"
            ),
            Reason::Used { id } => write!(
                f,
                "a workload {id} ran here before and its records are still on the log, so a new one \
                 can't take its place. Give another name"
            ),
            Reason::NoStream { name, stream } => {
                write!(f, "there is no stream {stream} to read as {name}")
            }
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
}

/// What keeps `entry` from starting on any cluster.
pub(crate) fn never(entry: &Entry, module: Option<&Module>) -> Vec<Reason> {
    let mut reasons = Vec::new();
    if entry.programs.len() != 1 {
        reasons.push(Reason::Programs(entry.programs.len()));
    }
    for program in &entry.programs {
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
    let interfaces = entry.interfaces.iter().cloned().map(Reason::Interface);
    reasons.extend(interfaces);
    reasons
}

/// Whether `start` could go ahead now. `module` is the entry's module when the
/// caller has it, so the cluster need not. The form's own problems are
/// [`Start::problems`], which needs no cluster.
///
/// An error means a read failed, so nothing is known.
pub async fn ready<L: Log + Caches>(
    log: &L,
    start: &Start<'_>,
    module: Option<&Module>,
) -> Result<Ready> {
    let mut found = Ready {
        reasons: never(start.entry, module),
        ..Ready::default()
    };
    let [program] = start.entry.programs.as_slice() else {
        return Ok(found);
    };
    if !found.reasons.is_empty() {
        return Ok(found);
    }
    let needs = start.entry.level;
    admission(log, needs, &mut found).await?;
    let stored = log
        .cache_get(names::MODULES, &program.module)
        .await
        .map_err(said)
        .context("read the entry's module in the modules cache")?;
    match stored.map(|value| length(&program.module, &value)) {
        Some(Ok(bytes)) => found.module_bytes = Some(bytes),
        // The caller has it, and uploads it.
        _ if module.is_some() => {}
        Some(Err(why)) => found.reasons.push(Reason::BadModule { why }),
        None => found.reasons.push(Reason::NoModule {
            hash: program.module.clone(),
        }),
    }
    nodes(log, needs, &mut found).await;
    let id = nl_library::start::id(start.app, &program.name);
    // An id that is not one is the form's problem, and no key to look up.
    if names::validate_id(&id).is_ok() {
        free(log, &id, &mut found).await?;
    }
    for (name, stream) in &start.given.streams {
        if let Stream::Named(stream) = stream {
            named(log, name, stream, &mut found).await?;
        }
    }
    Ok(found)
}

/// Whether admission runs, and knows records of level `needs`. One that does
/// not would accept the entry without its settings, and it would run so.
async fn admission<L: Log>(log: &L, needs: u32, found: &mut Ready) -> Result<()> {
    let spec = log
        .cache_get(names::WORKLOADS, names::ADMISSION)
        .await
        .map_err(said)
        .context("read admission's entry in the workloads cache")?;
    let Some(spec) = spec else {
        found.reasons.push(Reason::NoAdmission);
        return Ok(());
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
    Ok(())
}

/// The record level admission's module reads, from its latest decision (felixd
/// #65). `None` when it has decided nothing since its latest upgrade.
async fn admission_reads<L: Log>(log: &L, spec: &[u8]) -> Result<Option<u32>> {
    let Ok(spec) = WorkloadSpec::decode(spec) else {
        return Ok(None);
    };
    let decisions = decisions_stream();
    let context = || format!("read admission's latest decision on {}", decisions.name);
    let tail = match log.tail(&decisions).await {
        Err(ReadError::NoStream) => return Ok(None),
        tail => tail.map_err(said).with_context(context)?,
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
            return Ok(latest.module_reads(&spec));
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

/// The length of module `hash` whose key in the `modules` cache holds
/// `value`.
fn length(hash: &str, value: &[u8]) -> Result<u64, String> {
    match module::read_head(hash, value) {
        Ok(module::Head::Whole) => u64::try_from(value.len()).map_err(|e| e.to_string()),
        Ok(module::Head::Chunked(manifest)) => Ok(manifest.bytes()),
        Err(why) => Err(why.to_string()),
    }
}

/// Whether a machine that is up can run records of level `needs`, and the one
/// admission runs on can record them.
async fn nodes<L: Log + Caches>(log: &L, needs: u32, found: &mut Ready) {
    let nodes = match machines(log).await {
        Ok(nodes) => nodes,
        // Someone who may start things need not be allowed to read these.
        Err(why) => {
            let why = said(why);
            found
                .unchecked
                .push(format!("whether a machine can run it: {why:#}"));
            return;
        }
    };
    let reads = |node: &Node| node.info.as_ref().map_or(0, |info| info.reads);
    let (none, no_labels) = (BTreeSet::new(), Labels::default());
    let asks = Needs {
        id: "",
        abi: None,
        upgrades: &[],
        bound: &none,
        on: &no_labels,
    };
    let takes =
        |node: &Node| !node.draining && node.info.as_ref().is_ok_and(|info| info.takes(asks));
    let newest = nodes.values().map(reads).max();
    match newest {
        None => found.reasons.push(Reason::NoNode),
        Some(reads) if reads < needs => found.reasons.push(Reason::NodesRead { reads, needs }),
        Some(_) if !nodes.values().any(|n| reads(n) >= needs && takes(n)) => {
            found.reasons.push(Reason::NoNodeTakes { needs });
        }
        Some(_) => {}
    }
    let lease = log.cache_get(names::LEASES, names::ADMISSION).await;
    let Ok(Some(Ok(lease))) = lease.map(|l| l.map(|l| Lease::decode(&l))) else {
        return;
    };
    if let Some(node) = nodes.get(&lease.owner)
        && reads(node) < needs
        // Already said, of every machine.
        && newest.is_some_and(|newest| newest >= needs)
    {
        found.reasons.push(Reason::AdmissionNodeReads {
            node: lease.owner,
            reads: reads(node),
            needs,
        });
    }
}

/// Whether `id` is new here. A workload that was stopped has no entry in the
/// `workloads` cache, and felixd would hold a new one to the module, inputs
/// and settings its records were written with.
async fn free<L: Log>(log: &L, id: &str, found: &mut Ready) -> Result<()> {
    let taken = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(said)
        .with_context(|| format!("read workload {id}'s entry in the workloads cache"))?;
    if taken.is_some() {
        found.reasons.push(Reason::Taken { id: id.to_owned() });
        return Ok(());
    }
    let output = names::output_stream(id);
    match log.tail(&StreamRef::named(&output)).await {
        Ok(0) | Err(ReadError::NoStream) => {}
        Ok(_) => found.reasons.push(Reason::Used { id: id.to_owned() }),
        Err(why) => {
            let why = said(why);
            let what = format!("whether {id} ran here before: reading {output}: {why:#}");
            found.unchecked.push(what);
        }
    }
    Ok(())
}

/// Whether the stream a person named is there.
async fn named<L: Log>(log: &L, name: &str, stream: &str, found: &mut Ready) -> Result<()> {
    let at = StreamRef::named(stream);
    // The form refuses these.
    if stream.is_empty() || stream.starts_with("sys.") {
        return Ok(());
    }
    if !valid_stream(stream) {
        let why = format!("whether there is a stream {stream}: its name is not one this reads");
        found.unchecked.push(why);
        return Ok(());
    }
    match log.tail(&at).await {
        // One no broker serves this moment is there.
        Ok(_) | Err(ReadError::NotReady(_)) => {}
        Err(ReadError::NoStream) => found.reasons.push(Reason::NoStream {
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
