//! Runs a module of one's own, for `fx run` and mission control: it checks
//! what admission would not, and asks once. The caller checks the module
//! first, as [`crate::contract`] or with a Wasm engine.

use std::time::Duration;

pub use anyhow::Error;
use anyhow::{Context, Result, anyhow, bail};
use felixd_core::admission::Request;
use felixd_core::guest_settings;
use felixd_core::labels::Labels;
use felixd_core::spec::{self, WorkloadSpec, WorkloadState};
use felixd_core::{module, names};
use ninelives_reader::cluster::Caches;
use ninelives_reader::copies;
use ninelives_reader::error::said;
use ninelives_reader::expect;
use ninelives_reader::path::{self, Space, StreamRef};
use ninelives_reader::walk::{self, Log, ReadError};
use serde_json::Value;

pub use crate::ask::Upload;
use crate::ask::{Accepted, Module, Settled, ask_noting};
use crate::ready::{Copies, Reason};
use crate::writes::Intake;

pub use felixd_core::guest_settings::GuestSettings;
pub use felixd_core::spec::Limits;

/// The felixd release whose felixd-core is linked here, and whose
/// felixd-runtime fx links, by its tag (Cargo.toml). A test of fx's checks it
/// against Cargo.lock.
pub const LINKED: &str = "0.2.0-preview.8";

/// Replicas of the workload's output and snapshot streams where the cluster
/// has machines for them, as `felixd run` asks by default.
pub const REPLICATION_FACTOR: u32 = copies::USUAL;

/// The largest module felixd runs.
pub const MOST_BYTES: u64 = module::MAX_MODULE_BYTES;

/// The characters shown of a setting's value, which may be 4 KiB.
const SHOWN: usize = 40;

/// Who is asking, for the words of a refusal.
#[derive(Clone, Copy, Debug)]
pub struct Caller {
    /// Such as `fx run`.
    pub name: &'static str,
    /// What it would do to a field of a spec that it does not send as it is.
    pub replaces: &'static str,
    /// How a setting the workload has is given.
    pub give: &'static str,
    /// Makes text that came from the log safe to show.
    pub escape: fn(&[u8]) -> String,
}

/// Why a module of `bytes` bytes is not one felixd takes by its length.
pub fn size_problem(bytes: u64) -> Option<String> {
    module::size_problem(bytes, MOST_BYTES).map(|why| why.to_string())
}

/// The record level a module on `contract` needs: a node below it does not
/// know the contract. No effects are bound here, which 0.4 needs a level for,
/// and no names are given, without which one from 0.6 on does not run.
pub fn contract_reads(contract: &str, caller: &Caller) -> Result<u32> {
    match contract {
        "0.2.0" | "0.3.0" | "0.4.0" => Ok(0),
        "0.5.0" => Ok(spec::SETTINGS_READS),
        _ => bail!(
            "it is on workload contract {contract}, which goes by names, and {} gives none; \
             run it with felixd run",
            caller.name
        ),
    }
}

/// Settings from `name=value` texts, as `fx run --set` reads each.
pub fn settings<'a>(each: impl IntoIterator<Item = &'a str>) -> Result<GuestSettings, String> {
    let mut set = std::collections::BTreeMap::new();
    for text in each {
        let (name, value) = guest_settings::parse(text).map_err(|why| why.to_string())?;
        if set.insert(name.clone(), value).is_some() {
            return Err(format!("{name} is given twice"));
        }
    }
    GuestSettings::try_from(set).map_err(|why| why.to_string())
}

/// The stream an input path names, such as `orders` for `/stream/orders`.
pub fn input_stream(input: &str) -> Result<String, String> {
    match path::parse_path(input) {
        Ok(stream) if stream.space == Space::Workload => Ok(stream.name),
        Ok(_) => Err("a workload reads no system stream".to_owned()),
        Err(error) => Err(error.to_string()),
    }
}

/// What to run, and as what.
#[derive(Clone, Debug)]
pub struct Ask {
    /// The workload's id.
    pub id: String,
    /// The streams it reads, as felixd names them.
    pub inputs: Vec<String>,
    pub settings: GuestSettings,
    /// The record level its module's contract needs.
    pub reads: u32,
    /// The inputs from one snapshot to the next.
    pub snapshot_every: u64,
    pub limits: Limits,
    /// Replicas of its output and snapshot streams. When `None`, those it has,
    /// and for a new one as many as the cluster has room for, up to three.
    pub copies: Option<u32>,
    /// What is expected of its inputs ([`ninelives_reader::expect`]). [`run`]
    /// takes it from the workload that is there, as [`look`] gives it.
    pub expects: Labels,
    /// How long to wait for the decision and the spec record, from the
    /// request.
    pub wait: Duration,
}

impl Ask {
    /// An ask with felixd's defaults for what is not given.
    pub fn new(
        id: String,
        inputs: Vec<String>,
        settings: GuestSettings,
        reads: u32,
        wait: Duration,
    ) -> Ask {
        Ask {
            id,
            inputs,
            settings,
            reads,
            snapshot_every: spec::DEFAULT_SNAPSHOT_EVERY,
            limits: Limits::default(),
            copies: None,
            expects: Labels::new(),
            wait,
        }
    }
}

/// A request that was published and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Submitted {
    pub id: String,
    pub module: String,
    pub bytes: u64,
    /// The request's offset on `sys.intake`.
    pub request: u64,
    pub settled: Settled,
    /// What could not be checked before asking.
    pub unchecked: Vec<String>,
}

/// Why nothing came of it, or it is not known.
#[derive(Debug)]
pub enum Stopped {
    /// Refused before a request was published: the inputs, or a write Felix
    /// refused. Nothing was asked; the module may be in the `modules` cache.
    Unasked(anyhow::Error),
    /// Admission does not run in the namespace, so nothing was written.
    NoAdmission(anyhow::Error),
    /// The answer to the publish at this `sys.intake` offset was lost, so the
    /// request may have been published there. Asking again could ask twice.
    MayHaveAsked { asked_at: u64, why: anyhow::Error },
    /// The request at this `sys.intake` offset was published, and was not
    /// settled as asked.
    Unsettled { request: u64, why: anyhow::Error },
}

impl From<crate::ask::Stopped> for Stopped {
    fn from(stopped: crate::ask::Stopped) -> Self {
        use crate::ask::Stopped as Asked;
        match stopped {
            Asked::Unasked(why) => Stopped::Unasked(why),
            Asked::MayHaveAsked { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
            Asked::Unsettled { request, why } => Stopped::Unsettled { request, why },
        }
    }
}

/// The grant a write takes, when `why`, as [`run`] stopped with it, is Felix
/// refusing that write.
pub fn missing_grant(why: &str) -> Option<&'static str> {
    if !why.contains("forbidden") {
        None
    } else if why.contains("to the modules cache") {
        Some("cache.write on the modules cache")
    } else if why.contains(names::INTAKE) {
        Some("stream.publish on sys.intake")
    } else {
        None
    }
}

/// The spec asked for: workload `ask.id` running `module` over its inputs on
/// its settings, felixd's defaults for the rest.
fn asked_spec(ask: &Ask, module: &str) -> WorkloadSpec {
    let mut spec = spec_of(&ask.id, module, ask.inputs.clone());
    spec.settings = ask.settings.clone();
    spec.snapshot_every = ask.snapshot_every;
    spec.limits = ask.limits;
    spec.labels = ask.expects.clone();
    spec.say_reads();
    spec.reads = spec.reads.max(ask.reads);
    spec
}

/// Workload `id` running `module` over `inputs` with felixd's defaults, as
/// felixd-agent's `admission::running`.
pub fn spec_of(id: &str, module: &str, inputs: Vec<String>) -> WorkloadSpec {
    let mut spec = WorkloadSpec {
        owner: None,
        module: module.to_owned(),
        inputs,
        output: names::output_stream(id),
        snapshot_every: spec::DEFAULT_SNAPSHOT_EVERY,
        snapshot_every_ms: None,
        snapshot_every_fuel: None,
        keep_snapshots: None,
        archive_every: None,
        keep_archive: None,
        restart_intensity: None,
        upgrades: Vec::new(),
        settings: Default::default(),
        names: Default::default(),
        state: WorkloadState::Running,
        group: None,
        limits: spec::Limits::default(),
        failure: None,
        effects: Default::default(),
        skips: Default::default(),
        reads: 0,
        abi: None,
        on: Default::default(),
        labels: Default::default(),
        render: false,
        record: None,
        view: None,
        change: None,
        reads_output: Default::default(),
        answers: None,
        start_from: None,
    };
    spec.say_reads();
    spec
}

fn request(ask: &Ask, module: &Module, copies: u32) -> (WorkloadSpec, Vec<u8>) {
    let spec = asked_spec(ask, &module.hash);
    let request = Request::new(&ask.id, spec.clone(), module.len(), copies).encode();
    (spec, request)
}

/// The request [`run`] would publish, laid out to be read. Its copies are the
/// usual ones where `ask` gives none: [`look`] says what they would be.
pub fn shown(ask: &Ask, module: &Module) -> String {
    let (_, request) = request(ask, module, ask.copies.unwrap_or(REPLICATION_FACTOR));
    serde_json::from_slice::<Value>(&request)
        .and_then(|value| serde_json::to_string_pretty(&value))
        .unwrap_or_else(|_| String::from_utf8_lossy(&request).into_owned())
}

/// What a look at the cluster found. Nothing was written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Look {
    /// Why [`run`] would refuse. All of them, where it stops at the first.
    pub reasons: Vec<String>,
    /// What could not be checked.
    pub unchecked: Vec<String>,
    /// The cluster has a workload of this id already, so this asks for it
    /// again.
    pub there: bool,
    /// The copies of its streams this asks for.
    pub copies: u32,
    /// What is expected of that one's inputs, which the request keeps
    /// ([`Ask::expects`]).
    pub expects: Labels,
}

/// `ask`, with what is expected of the inputs of the workload that is there. A
/// request replaces a spec whole, so without this a workload that was stopped
/// and asked for again would no longer be watched.
async fn as_watched<L: Log>(log: &L, ask: &Ask) -> Result<Ask> {
    let entry = log.cache_get(names::WORKLOADS, &ask.id).await;
    let entry = entry
        .map_err(said)
        .with_context(|| format!("read workload {}'s entry in the workloads cache", ask.id))?;
    // One that does not read is refused below.
    let there = entry.and_then(|value| WorkloadSpec::decode(&value).ok());
    Ok(Ask {
        expects: there.map(|spec| expect::kept(&spec)).unwrap_or_default(),
        ..ask.clone()
    })
}

/// What [`run`] would check on the cluster, without asking. An error means a
/// read failed, so nothing is known.
pub async fn look<L: Log + Caches>(
    log: &L,
    ask: &Ask,
    module: &Module,
    caller: &Caller,
) -> Result<Look> {
    let ask = &as_watched(log, ask).await?;
    let spec = asked_spec(ask, &module.hash);
    let (room, there) = room(log, ask).await?;
    let mut found = Look {
        copies: room.copies,
        there,
        expects: ask.expects.clone(),
        ..Look::default()
    };
    if let Err(invalid) = spec::validate_inputs(&ask.id, &spec.inputs) {
        found.reasons.push(invalid.to_string());
        return Ok(found);
    }
    if !admission_runs(log).await? {
        found.reasons.push(NO_ADMISSION.to_owned());
    }
    found.unchecked.extend(room.unchecked);
    if let Some(why) = room.reason {
        found.reasons.push(why.to_string());
        // Felix may keep the streams that the rest reads closed.
        return Ok(found);
    }
    found
        .reasons
        .extend(unchanged_otherwise(log, &ask.id, &spec, caller).await?);
    found
        .reasons
        .extend(inputs_exist(log, &ask.id, &spec.inputs).await?);
    if spec.reads > 0 {
        let nodes = crate::ready::reads(log, spec.reads).await?;
        found
            .reasons
            .extend(nodes.reasons.iter().map(ToString::to_string));
        found.unchecked.extend(nodes.unchecked);
    }
    Ok(found)
}

/// The copies `ask` gets, whether there is room for them, and whether the
/// workload is there already. One that is keeps the copies its streams were
/// made with, whatever is asked. If Felix serves them, a machine that is down
/// now is no reason against it.
async fn room<L: Log + Caches>(log: &L, ask: &Ask) -> Result<(Copies, bool)> {
    let entry = log
        .cache_get(names::WORKLOADS, &ask.id)
        .await
        .map_err(said)
        .with_context(|| format!("read workload {}'s entry in the workloads cache", ask.id))?;
    let there = entry.is_some();
    let of = |copies, reason| Copies {
        copies,
        reason,
        unchecked: None,
    };
    let made = match entry.and_then(|entry| WorkloadSpec::decode(&entry).ok()) {
        Some(spec) => copies::asked(log, &ask.id, &spec)
            .await
            .map_err(said)
            .with_context(|| format!("read how many copies workload {} was made with", ask.id))?,
        None => None,
    };
    let Some(made) = made else {
        return Ok((crate::ready::copies(log, ask.copies).await, there));
    };
    let output = StreamRef::named(&names::output_stream(&ask.id));
    if matches!(log.tail(&output).await, Err(ReadError::NotReady(_))) {
        let room = crate::ready::copies(log, Some(made)).await;
        let reason = room.reason.map(|reason| match reason {
            Reason::TooManyCopies(short) => Reason::NeverOpened(short),
            reason => reason,
        });
        return Ok((Copies { reason, ..room }, there));
    }
    let reason = ask.copies.filter(|asked| *asked != made);
    let reason = reason.map(|asked| Reason::OtherCopies { made, asked });
    Ok((of(made, reason), there))
}

const NO_ADMISSION: &str = "admission does not run in this namespace (the workloads cache has no \
                            entry for it), so nothing would decide the request; nothing was written";

async fn admission_runs<L: Log>(log: &L) -> Result<bool> {
    let admission = log
        .cache_get(names::WORKLOADS, names::ADMISSION)
        .await
        .map_err(said)
        .context("read admission's entry in the workloads cache")?;
    Ok(admission.is_some())
}

/// Asks admission to run `module` as `ask.id`, and waits for it to settle.
/// `upload` says how far the module's upload got, however this ends.
pub async fn run<L: Log + Caches, I: Intake>(
    log: &L,
    intake: &I,
    ask: &Ask,
    module: &Module,
    caller: &Caller,
    upload: &mut Upload,
) -> Result<Submitted, Stopped> {
    let ask = &as_watched(log, ask).await.map_err(Stopped::Unasked)?;
    let spec = asked_spec(ask, &module.hash);
    if let Err(invalid) = spec::validate_inputs(&ask.id, &spec.inputs) {
        return Err(Stopped::Unasked(anyhow!("{invalid}")));
    }
    if !admission_runs(log).await.map_err(Stopped::Unasked)? {
        return Err(Stopped::NoAdmission(anyhow!(NO_ADMISSION)));
    }
    let refused = |why: Option<String>| match why {
        Some(why) => Err(Stopped::Unasked(anyhow!(why))),
        None => Ok(()),
    };
    // First, as the next reads streams that Felix may keep closed.
    let (room, _) = room(log, ask).await.map_err(Stopped::Unasked)?;
    refused(room.reason.map(|why| format!("{why}; nothing was written")))?;
    refused(
        unchanged_otherwise(log, &ask.id, &spec, caller)
            .await
            .map_err(Stopped::Unasked)?,
    )?;
    refused(
        inputs_exist(log, &ask.id, &spec.inputs)
            .await
            .map_err(Stopped::Unasked)?,
    )?;
    let mut unchecked = nodes_read(log, spec.reads)
        .await
        .map_err(Stopped::Unasked)?;
    unchecked.extend(room.unchecked);
    let (_, request) = request(ask, module, room.copies);
    let (request, settled) = ask_noting(
        log,
        intake,
        Some(module),
        request,
        ask.wait,
        |accepted| as_sent(&spec, accepted),
        upload,
    )
    .await?;
    Ok(Submitted {
        id: ask.id.clone(),
        module: module.hash.clone(),
        bytes: module.len(),
        request,
        settled,
        unchecked,
    })
}

/// Checks that admission and the nodes read record level `needs`, as felixd
/// does before a request (felixd #65). An older one drops the settings and
/// goes on, and the workload would run without them. Gives what could not be
/// checked. A spec that needs no level is read whole by every felixd.
async fn nodes_read<L: Log + Caches>(log: &L, needs: u32) -> Result<Vec<String>> {
    if needs == 0 {
        return Ok(Vec::new());
    }
    let found = crate::ready::reads(log, needs).await?;
    if !found.reasons.is_empty() {
        let reasons: Vec<String> = found.reasons.iter().map(ToString::to_string).collect();
        bail!("{}; nothing was written", reasons.join("; "));
    }
    Ok(found.unchecked)
}

/// Refuses an accepted spec that is not `sent`. Admission records the owner,
/// and the level that needs, in the spec it accepts (felixd #380); the rest
/// must be as asked. An admission module older than felixd 0.2 decodes the
/// request without what it does not know, and accepts what it read.
fn as_sent(sent: &WorkloadSpec, accepted: Accepted<'_>) -> Result<()> {
    if accepted.recorded {
        // felixd writes down the spec the decision names, so that one is
        // checked. A node older than settings writes it without them.
        if accepted.spec.settings != sent.settings {
            bail!(
                "admission accepted the request, and the node it runs on recorded it at {} \
                 without its settings, because its felixd is older than they need",
                accepted.at
            );
        }
        return Ok(());
    }
    let mut asked = accepted.spec.clone();
    let lowered = asked.reads < sent.reads;
    asked.owner = None;
    asked.reads = sent.reads;
    if lowered || asked != *sent {
        bail!(
            "admission accepted the request as a different spec at {}; its module is older than \
             felixd {LINKED}, and the workload runs without the settings it left out",
            accepted.at
        );
    }
    Ok(())
}

/// Why a request would change what the caller cannot see or say, to refuse
/// before anything is written. Admission does not compare a request with the
/// workload's history, so for a workload that has run, another module or
/// inputs would be accepted and then parked by its node as a spec conflict,
/// as `felixd run` refuses up front. And a request sends felixd's defaults for
/// most of the spec, so a workload whose spec sets anything else (limits,
/// upgrades, skips, effects, a group) would lose it without a word. So would one lose a setting the command does not name.
async fn unchanged_otherwise<L: Log>(
    log: &L,
    id: &str,
    sent: &WorkloadSpec,
    caller: &Caller,
) -> Result<Option<String>> {
    let Some(value) = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(said)
        .with_context(|| format!("read workload {id}'s entry in the workloads cache"))?
    else {
        return Ok(None);
    };
    let current = WorkloadSpec::decode(&value).map_err(|e| {
        anyhow::anyhow!("workload {id}'s entry in the workloads cache does not read: {e:?}")
    })?;
    let ran = has_run(log, id).await?;
    // Settings are compared below, by name.
    let mut like = sent.clone();
    like.settings.clone_from(&current.settings);
    if ran && let Some(conflict) = current.conflicts_with_history(&like) {
        return Ok(Some(format!(
            "workload {id} already has output, and {conflict}; run it under a new id. Nothing was \
             written"
        )));
    }
    let set = set_otherwise(&current, sent);
    if !set.is_empty() {
        return Ok(Some(format!(
            "workload {id}'s spec sets {}, {}; change it with felixd run. Nothing was written",
            set.join(", "),
            caller.replaces
        )));
    }
    let differ = settings_differ(&current.settings, &sent.settings, ran, caller.escape);
    if !differ.is_empty() {
        let advice = if ran {
            "It already has output, so give the settings it has, or run it under a new id. felixd \
             run --upgrade-at changes them from an input on"
        } else {
            caller.give
        };
        return Ok(Some(format!(
            "workload {id} has other settings: {}. {advice}. Nothing was written",
            differ.join("; ")
        )));
    }
    Ok(None)
}

/// How the settings asked for differ from the workload's, by name. One that
/// never ran may be given another value, so then only a setting the command
/// leaves out counts.
fn settings_differ(
    current: &GuestSettings,
    sent: &GuestSettings,
    ran: bool,
    escape: fn(&[u8]) -> String,
) -> Vec<String> {
    let shown = |value: &str| {
        let short: String = value.chars().take(SHOWN).collect();
        let more = if short.len() < value.len() { "..." } else { "" };
        format!("\"{}{more}\"", escape(short.as_bytes()))
    };
    let mut differ: Vec<String> = current
        .iter()
        .filter_map(|(name, value)| match sent.get(name) {
            None => Some(format!("{name} is {} and was not given", shown(value))),
            Some(asked) if ran && asked != value => {
                Some(format!("{name} is {}, not {}", shown(value), shown(asked)))
            }
            Some(_) => None,
        })
        .collect();
    if ran {
        let new = sent.iter().filter(|(name, _)| current.get(name).is_none());
        differ.extend(new.map(|(name, _)| format!("{name} is not set")));
    }
    differ
}

/// Whether workload `id` has written output or a snapshot.
async fn has_run<L: Log>(log: &L, id: &str) -> Result<bool> {
    let streams = [names::output_stream(id), names::snapshot_stream(id)];
    let streams = streams.map(|stream| StreamRef::named(&stream));
    let tails = walk::known_tails(log, &streams).await;
    for (stream, tail) in streams.iter().zip(tails) {
        let tail = tail
            .map_err(said)
            .with_context(|| format!("read where {} ends", stream.name))?;
        if tail.is_some_and(|tail| tail > 0) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Why inputs that do not exist are refused. Admission accepts them, and the
/// workload would wait for a mistyped name without a word. One felixd makes with the
/// workload, its own input stream, need not be there.
async fn inputs_exist<L: Log>(log: &L, id: &str, inputs: &[String]) -> Result<Option<String>> {
    let own = names::input_stream(id);
    let streams: Vec<StreamRef> = inputs
        .iter()
        .filter(|input| **input != own)
        .map(|input| StreamRef::named(input))
        .collect();
    let tails = walk::known_tails(log, &streams).await;
    let mut missing = Vec::new();
    for (stream, tail) in streams.iter().zip(tails) {
        match tail {
            // One no broker serves this moment is there, and whether the
            // requester may read it is admission's to say.
            Ok(Some(_)) | Err(ReadError::NotReady(_) | ReadError::Refused(_)) => {}
            Ok(None) => missing.push(stream.name.as_str()),
            Err(why) => {
                return Err(said(why)).with_context(|| format!("look for stream {}", stream.name));
            }
        }
    }
    if !missing.is_empty() {
        return Ok(Some(format!(
            "there is no stream {}, so the workload would have nothing to read. Nothing was written",
            missing.join(" and no stream ")
        )));
    }
    Ok(None)
}

/// The fields of `current`, other than the module, inputs and settings and
/// what admission and the nodes fill in, that differ from `sent`.
fn set_otherwise(current: &WorkloadSpec, sent: &WorkloadSpec) -> Vec<String> {
    let mut current = current.clone();
    current.module.clone_from(&sent.module);
    current.inputs.clone_from(&sent.inputs);
    current.settings.clone_from(&sent.settings);
    current.owner = None;
    current.state = WorkloadState::Running;
    current.failure = None;
    current.record = None;
    // It follows from the other fields and the module.
    current.reads = sent.reads;
    let (Ok(serde_json::Value::Object(a)), Ok(serde_json::Value::Object(b))) =
        (serde_json::to_value(&current), serde_json::to_value(sent))
    else {
        return vec!["fields fx cannot compare".to_owned()];
    };
    let mut keys: Vec<&String> = a.keys().chain(b.keys()).collect();
    keys.sort();
    keys.dedup();
    keys.into_iter()
        .filter(|k| a.get(*k) != b.get(*k))
        .map(|k| k.replace('_', " "))
        .collect()
}

#[cfg(test)]
mod tests;
