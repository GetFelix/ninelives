//! `fx run`: asks the cluster to run a component as a workload, through
//! intake, as felixd-agent's `admission::request` does for `felixd run`.
//!
//! Admission decides the request under the cluster's policy, and the
//! requester it records is the principal the broker authenticated. fx writes
//! the module's hash-named values and one request, through [`Intake`], and
//! reads the rest (I13).

use std::time::Duration;

use anyhow::{Context, Result, bail};
use felixd_core::admission::Request;
use felixd_core::spec::{self, WorkloadSpec, WorkloadState};
use felixd_core::{module, names};
use felixd_runtime::Runtime;
use ninelives_reader::error::said;
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log, ReadError};
use ninelives_start::writes::Intake;
use ninelives_start::{Accepted, Module};

pub(crate) use ninelives_start::Settled;

/// Replicas of the workload's output and snapshot streams, as `felixd run`
/// asks by default.
pub(crate) const REPLICATION_FACTOR: u32 = 3;

/// Reads `path` and compiles it as felixd would, before anything is
/// written: a module felixd would refuse is refused here.
pub(crate) fn read_module(path: &str) -> Result<Module> {
    read(path).map(|(module, _)| module)
}

/// As [`read_module`], for `fx run`, which refuses a module that takes
/// settings: it has none to give, and does not ask for the record level that
/// keeps an older node from taking the workload and failing on its module.
pub(crate) fn read_plain_module(path: &str) -> Result<Module> {
    let (module, contract) = read(path)?;
    if !["0.2.0", "0.3.0", "0.4.0"].contains(&contract) {
        let takes = match contract {
            "0.5.0" => "takes settings",
            _ => "goes by names",
        };
        bail!(
            "{path} is on workload contract {contract}, which {takes}, and fx run gives none; run \
             it with felixd run"
        );
    }
    Ok(module)
}

/// The module at `path` and the workload contract version it implements.
fn read(path: &str) -> Result<(Module, &'static str)> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("read {path}"))?
        .len();
    if let Some(why) = module::size_problem(len, module::MAX_MODULE_BYTES) {
        bail!("{path}: {why}");
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {path}"))?;
    let contract = check(&bytes).with_context(|| format!("{path} is not a module felixd runs"))?;
    Ok((Module::new(bytes), contract))
}

/// Compiles `bytes` as felixd-runtime does before it runs them, and returns
/// the workload contract version they implement.
pub(crate) fn check(bytes: &[u8]) -> Result<&'static str> {
    let runtime = Runtime::new().map_err(|e| anyhow::anyhow!("start the Wasm host: {e}"))?;
    let compiled = runtime.compile(bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(compiled.contract())
}

/// What to run, and as what.
#[derive(Clone, Debug)]
pub(crate) struct Ask {
    /// The workload's id.
    pub(crate) id: String,
    /// The streams it reads, as felixd names them.
    pub(crate) inputs: Vec<String>,
    /// How long to wait for the decision and the spec record, from the
    /// request.
    pub(crate) wait: Duration,
}

/// A request fx published and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Submitted {
    pub(crate) id: String,
    pub(crate) module: String,
    pub(crate) bytes: u64,
    /// The request's offset on `sys.intake`.
    pub(crate) request: u64,
    pub(crate) settled: Settled,
}

/// Why `fx run` stopped.
#[derive(Debug)]
pub(crate) enum Stopped {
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

impl From<ninelives_start::Stopped> for Stopped {
    fn from(stopped: ninelives_start::Stopped) -> Self {
        use ninelives_start::Stopped as Asked;
        match stopped {
            Asked::Unasked(why) => Stopped::Unasked(why),
            Asked::MayHaveAsked { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
            Asked::Unsettled { request, why } => Stopped::Unsettled { request, why },
        }
    }
}

/// The spec `fx run` asks for: workload `id` running `module` over `inputs`,
/// felixd's defaults for the rest, as felixd-agent's `admission::running`.
pub(crate) fn spec_of(id: &str, module: &str, inputs: Vec<String>) -> WorkloadSpec {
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
    };
    spec.say_reads();
    spec
}

/// Asks admission to run `module` as `ask.id`, and waits for it to settle.
pub(crate) async fn run<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    ask: &Ask,
    module: &Module,
) -> Result<Submitted, Stopped> {
    let spec = spec_of(&ask.id, &module.hash, ask.inputs.clone());
    if let Err(invalid) = spec::validate_inputs(&ask.id, &spec.inputs) {
        return Err(Stopped::Unasked(anyhow::anyhow!("{invalid}")));
    }
    let admission = log
        .cache_get(names::WORKLOADS, names::ADMISSION)
        .await
        .map_err(said)
        .context("read admission's entry in the workloads cache")
        .map_err(Stopped::Unasked)?;
    if admission.is_none() {
        return Err(Stopped::NoAdmission(anyhow::anyhow!(
            "admission does not run in this namespace (the workloads cache has no entry for \
             it), so nothing would decide the request; nothing was written"
        )));
    }
    unchanged_otherwise(log, &ask.id, &spec)
        .await
        .map_err(Stopped::Unasked)?;
    inputs_exist(log, &ask.id, &spec.inputs)
        .await
        .map_err(Stopped::Unasked)?;
    // felixd checks that admission's module reads the record level the spec
    // needs (felixd #65). fx run's spec sets nothing that needs a level, so
    // every admission module reads it whole; a test holds that.
    let bytes = module.len();
    let request = Request::new(&ask.id, spec.clone(), bytes, REPLICATION_FACTOR).encode();
    let (request, settled) =
        ninelives_start::ask(log, intake, Some(module), request, ask.wait, |accepted| {
            as_sent(&spec, accepted)
        })
        .await?;
    Ok(Submitted {
        id: ask.id.clone(),
        module: module.hash.clone(),
        bytes,
        request,
        settled,
    })
}

/// Refuses an accepted spec that is not `sent`. Admission records the owner,
/// and the level that needs, in the spec it accepts (felixd #380); the rest
/// must be as asked. An admission module older than felixd 0.2 decodes the
/// request without what it does not know, and accepts what it read.
fn as_sent(sent: &WorkloadSpec, accepted: Accepted<'_>) -> Result<()> {
    // felixd writes down the spec the decision names, so that one is checked.
    if accepted.recorded {
        return Ok(());
    }
    let mut asked = accepted.spec.clone();
    asked.owner = None;
    asked.say_reads();
    if asked != *sent {
        bail!(
            "admission accepted the request as a different spec at {}; its module is older than \
             felixd {}, and the workload runs without the settings it left out",
            accepted.at,
            crate::at::LINKED
        );
    }
    Ok(())
}

/// Refuses, before anything is written, a request that would change what
/// `fx run` cannot see or say. Admission does not compare a request with the
/// workload's history, so for a workload that has run, another module or
/// inputs would be accepted and then parked by its node as a spec conflict,
/// as `felixd run` refuses up front. And `fx run` sends felixd's defaults for
/// everything but the module and inputs, so a workload whose spec sets
/// anything else (limits, upgrades, skips, effects, a group) would lose it
/// without a word.
async fn unchanged_otherwise<L: Log>(log: &L, id: &str, sent: &WorkloadSpec) -> Result<()> {
    let Some(value) = log
        .cache_get(names::WORKLOADS, id)
        .await
        .map_err(said)
        .with_context(|| format!("read workload {id}'s entry in the workloads cache"))?
    else {
        return Ok(());
    };
    let current = WorkloadSpec::decode(&value).map_err(|e| {
        anyhow::anyhow!("workload {id}'s entry in the workloads cache does not read: {e:?}")
    })?;
    if has_run(log, id).await?
        && let Some(conflict) = current.conflicts_with_history(sent)
    {
        bail!(
            "workload {id} already has output, and {conflict}; run it under a new id. Nothing was \
             written"
        );
    }
    let set = set_otherwise(&current, sent);
    if !set.is_empty() {
        bail!(
            "workload {id}'s spec sets {}, which fx run would send as felixd's defaults; change it \
             with felixd run. Nothing was written",
            set.join(", ")
        );
    }
    Ok(())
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

/// Refuses inputs that do not exist. Admission accepts them, and the workload
/// would wait for a mistyped name without a word. One felixd makes with the
/// workload, its own input stream, need not be there.
async fn inputs_exist<L: Log>(log: &L, id: &str, inputs: &[String]) -> Result<()> {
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
        bail!(
            "there is no stream {}, so the workload would have nothing to read. Nothing was written",
            missing.join(" and no stream ")
        );
    }
    Ok(())
}

/// The fields of `current`, other than the module and inputs and what
/// admission and the nodes fill in, that differ from `sent`.
fn set_otherwise(current: &WorkloadSpec, sent: &WorkloadSpec) -> Vec<String> {
    let mut current = current.clone();
    current.module.clone_from(&sent.module);
    current.inputs.clone_from(&sent.inputs);
    current.owner = None;
    current.state = WorkloadState::Running;
    current.failure = None;
    current.record = None;
    current.say_reads();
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
