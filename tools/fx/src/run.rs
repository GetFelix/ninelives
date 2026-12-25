//! `fx run`: asks the cluster to run a component as a workload, through
//! intake, as felixd-agent's `admission::request` does for `felixd run`.
//!
//! Admission decides the request under the cluster's policy, and the
//! requester it records is the principal the broker authenticated. fx writes
//! the module's hash-named values and one request, through [`Intake`], and
//! reads the rest (I13).

use std::time::Duration;

use anyhow::{Context, Result, bail};
use felixd_core::admission::{Decision, Outcome, Request};
use felixd_core::spec::{self, SpecRecord, WorkloadSpec, WorkloadState};
use felixd_core::{module, names, output};
use felixd_runtime::Runtime;
use tokio::time::Instant;

use crate::intake::{Intake, Published, WriteError};
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log, ReadError};

/// Replicas of the workload's output and snapshot streams, as `felixd run`
/// asks by default.
pub(crate) const REPLICATION_FACTOR: u32 = 3;

/// The pause between reads of a program's output while waiting. As felixd's.
const POLL: Duration = Duration::from_millis(50);

/// A component file, read and compiled.
#[derive(Debug)]
pub(crate) struct Module {
    pub(crate) hash: String,
    pub(crate) bytes: Vec<u8>,
}

/// Reads `path` and compiles it as felixd would, before anything is
/// written: a module felixd would refuse is refused here.
pub(crate) fn read_module(path: &str) -> Result<Module> {
    let len = std::fs::metadata(path)
        .with_context(|| format!("read {path}"))?
        .len();
    if let Some(why) = module::size_problem(len, module::MAX_MODULE_BYTES) {
        bail!("{path}: {why}");
    }
    let bytes = std::fs::read(path).with_context(|| format!("read {path}"))?;
    check(&bytes).with_context(|| format!("{path} is not a module felixd runs"))?;
    Ok(Module {
        hash: module::hash(&bytes),
        bytes,
    })
}

/// Compiles `bytes` as felixd-runtime does before it runs them.
pub(crate) fn check(bytes: &[u8]) -> Result<()> {
    let runtime = Runtime::new().map_err(|e| anyhow::anyhow!("start the Wasm host: {e}"))?;
    runtime.compile(bytes).map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(())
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

/// How admission settled the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// Accepted by the decision at `decision` on `wl.admission.out`, and
    /// recorded at `record` on `sys.specs`.
    Accepted { decision: u64, record: u64 },
    /// Rejected by the decision at `decision`.
    Rejected {
        decision: u64,
        reason: String,
        detail: String,
    },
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
        restart_intensity: None,
        upgrades: Vec::new(),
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
    let (request, decisions, specs_from) = ask_for(log, intake, ask, module, spec.clone()).await?;
    let unsettled = |why: anyhow::Error| Stopped::Unsettled { request, why };
    let settled = settle(log, ask, &spec, request, decisions, specs_from)
        .await
        .map_err(unsettled)?;
    Ok(Submitted {
        id: ask.id.clone(),
        module: module.hash.clone(),
        bytes: u64::try_from(module.bytes.len()).unwrap_or(u64::MAX),
        request,
        settled,
    })
}

/// Where admission's decisions start, past what was there before.
struct From {
    decisions: u64,
}

/// Steps 2 to 6: checks admission runs and reads its level, uploads the
/// module, and publishes the request. Returns its offset, and where to look
/// for the decision and the record.
async fn ask_for<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    ask: &Ask,
    module: &Module,
    spec: WorkloadSpec,
) -> Result<(u64, From, u64), Stopped> {
    let decisions = decisions_stream();
    let admission = log
        .cache_get(names::WORKLOADS, names::ADMISSION)
        .await
        .map_err(read)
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
    // Read before the request is published, so its decision and record are
    // after both.
    let decisions_from = log
        .tail(&decisions)
        .await
        .map_err(read)
        .with_context(|| format!("read where {} ends", decisions.name))
        .map_err(Stopped::Unasked)?;
    let specs = StreamRef::named(names::SPECS);
    let specs_from = log
        .tail(&specs)
        .await
        .map_err(read)
        .with_context(|| format!("read where {} ends", names::SPECS))
        .map_err(Stopped::Unasked)?;
    // felixd checks that admission's module reads the record level the spec
    // needs (felixd #65). fx run's spec sets nothing that needs a level, so
    // every admission module reads it whole; a test holds that.
    let bytes = u64::try_from(module.bytes.len()).unwrap_or(u64::MAX);
    let request = Request::new(&ask.id, spec, bytes, REPLICATION_FACTOR);
    put_module(intake, module).await.map_err(Stopped::Unasked)?;
    let offset = publish(intake, request.encode()).await?;
    Ok((
        offset,
        From {
            decisions: decisions_from,
        },
        specs_from,
    ))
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
        .map_err(read)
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
    for stream in [names::output_stream(id), names::snapshot_stream(id)] {
        let stream = StreamRef::named(&stream);
        match log.tail(&stream).await {
            Ok(tail) if tail > 0 => return Ok(true),
            Ok(_) | Err(ReadError::NoStream) => {}
            Err(e) => {
                return Err(read(e)).with_context(|| format!("read where {} ends", stream.name));
            }
        }
    }
    Ok(false)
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

fn decisions_stream() -> StreamRef {
    StreamRef::named(&names::output_stream(names::ADMISSION))
}

/// Step 5: the module under its hash, chunks first and the head last, so a
/// key never names a chunk that was not written.
async fn put_module<I: Intake>(intake: &I, module: &Module) -> Result<()> {
    let parts = module::split(&module.bytes);
    // A small value that is not WebAssembly would be stored but never read.
    module::read_head(&module.hash, &parts.head)
        .map_err(|e| anyhow::anyhow!("{e:?}"))
        .context("the module's head does not read back")?;
    for (key, chunk) in &parts.chunks {
        intake
            .put_module(key, chunk.to_vec())
            .await
            .map_err(written)
            .with_context(|| {
                format!("upload {key} to the modules cache; no request was published")
            })?;
    }
    intake
        .put_module(&module.hash, parts.head.into_owned())
        .await
        .map_err(written)
        .with_context(|| {
            format!(
                "upload module {} to the modules cache; no request was published",
                module.hash
            )
        })
}

/// Step 6: one request on `sys.intake`, at its tail.
async fn publish<I: Intake>(intake: &I, payload: Vec<u8>) -> Result<u64, Stopped> {
    let decisions = decisions_stream();
    publish_at_tail(
        names::INTAKE,
        &decisions.name,
        payload,
        async |payload, expected| intake.publish_request(payload, expected).await,
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })
}

/// Why a request was not published at a stream's tail.
#[derive(Debug)]
pub(crate) enum Unpublished {
    /// Felix answered that nothing was written.
    Not(anyhow::Error),
    /// The answer to the publish at this offset was lost, so the request
    /// may have been published there. Asking again could ask twice.
    Maybe { asked_at: u64, why: anyhow::Error },
}

/// One request on `stream`, which `write` publishes conditionally, at its
/// tail, for a program whose decisions are on `decisions`. A requester may
/// publish there but not read it, so the tail comes from a refused write at
/// an offset no stream reaches. A refused write is tried again at the tail
/// it carries; one whose answer is lost is not, as it may have landed.
pub(crate) async fn publish_at_tail(
    stream: &str,
    decisions: &str,
    payload: Vec<u8>,
    mut write: impl AsyncFnMut(Vec<u8>, u64) -> Result<Published, WriteError>,
) -> Result<u64, Unpublished> {
    let mut tail = match write(payload.clone(), u64::MAX)
        .await
        .map_err(written)
        .with_context(|| format!("find where {stream} ends; no request was published"))
        .map_err(Unpublished::Not)?
    {
        Published::Refused(tail) => tail,
        Published::Written(offset) => {
            return Err(Unpublished::Maybe {
                asked_at: offset,
                why: anyhow::anyhow!(
                    "a write to {stream} meant to be refused landed at offset {offset}"
                ),
            });
        }
    };
    loop {
        match write(payload.clone(), tail).await {
            Ok(Published::Written(offset)) => return Ok(offset),
            Ok(Published::Refused(now)) => tail = now,
            Err(WriteError::Unknown(why)) => {
                return Err(Unpublished::Maybe {
                    asked_at: tail,
                    why: anyhow::anyhow!(
                        "{why}; the request may have been published at {stream}:{tail}, so look \
                         for a decision on {decisions} naming that offset before asking again"
                    ),
                });
            }
            Err(WriteError::NotWritten(e)) => {
                return Err(Unpublished::Not(read(e).context(format!(
                    "publish the request on {stream}; no request was published"
                ))));
            }
        }
    }
}

/// Step 7: the decision naming the request, then the spec record for it.
async fn settle<L: Log>(
    log: &L,
    ask: &Ask,
    sent: &WorkloadSpec,
    request: u64,
    from: From,
    specs_from: u64,
) -> Result<Settled> {
    let deadline = Instant::now()
        .checked_add(ask.wait)
        .context("the clock is at its end")?;
    let decisions = decisions_stream();
    let (decision, decision_at) = wait_for(log, &decisions, from.decisions, deadline, |payload| {
        let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
            return None;
        };
        Decision::decode(addressed.payload)
            .ok()
            .filter(|d| d.request == request)
    })
    .await?
    .with_context(|| {
        format!(
            "admission has not decided the request at sys.intake:{request} within {} seconds; \
             is it running?",
            ask.wait.as_secs()
        )
    })?;
    let accepted = match decision.outcome {
        Outcome::Rejected { reason, detail } => {
            return Ok(Settled::Rejected {
                decision: decision_at,
                reason: reason.to_string(),
                detail,
            });
        }
        Outcome::Accepted { spec, .. } => spec,
    };
    // Admission records the owner, and the level that needs, in the spec it
    // accepts (felixd #380); the rest must be as asked. An admission module
    // older than felixd 0.2 decodes the request without what it does not
    // know, and accepts what it read.
    let mut asked = accepted;
    asked.owner = None;
    asked.say_reads();
    if asked != *sent {
        bail!(
            "admission accepted the request as a different spec at {}:{decision_at}; its module \
             is older than felixd {}, and the workload runs without the settings it left out",
            decisions.name,
            crate::at::LINKED
        );
    }
    let specs = StreamRef::named(names::SPECS);
    let (record, record_at) = wait_for(log, &specs, specs_from, deadline, |payload| {
        SpecRecord::decode(payload)
            .ok()
            .filter(|r| r.admitted == Some(decision_at))
    })
    .await?
    .with_context(|| {
        format!(
            "admission accepted the request at {}:{decision_at}, and no spec record names it \
             within {} seconds",
            decisions.name,
            ask.wait.as_secs()
        )
    })?;
    if record.skipped {
        bail!(
            "admission accepted the request at {}:{decision_at}, and its projector passed over it \
             for good at {}:{record_at}: the module in the cache did not match the request, or \
             an operator wrote the workload's spec, so only an operator may change it",
            decisions.name,
            names::SPECS
        );
    }
    Ok(Settled::Accepted {
        decision: decision_at,
        record: record_at,
    })
}

/// The first record on `stream` from `from` that `find` takes, waiting until
/// `deadline`. `None` when there was none by then.
pub(crate) async fn wait_for<L: Log, T>(
    log: &L,
    stream: &StreamRef,
    mut from: u64,
    deadline: Instant,
    mut find: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<(T, u64)>> {
    loop {
        // A leader move during the wait is waited out, as fx at does.
        let tail = crate::at::tail(log, stream).await?;
        if from < tail {
            for record in crate::at::served(stream, || walk::read(log, stream, from, tail)).await? {
                if let Some(found) = find(&record.payload) {
                    return Ok(Some((found, record.offset)));
                }
            }
            from = tail;
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        tokio::time::sleep(POLL).await;
    }
}

pub(crate) fn read(error: ReadError) -> anyhow::Error {
    match error {
        ReadError::Trimmed { oldest } => {
            anyhow::anyhow!("Felix holds the stream only from offset {oldest}")
        }
        ReadError::NotWritten => anyhow::anyhow!("past the stream's end"),
        ReadError::NoStream => anyhow::anyhow!("Felix knows no such stream"),
        ReadError::NotReady(why) => anyhow::anyhow!("no broker serves it right now: {why}"),
        ReadError::Refused(why) | ReadError::Failed(why) => anyhow::anyhow!("{why}"),
    }
}

fn written(error: WriteError) -> anyhow::Error {
    match error {
        WriteError::NotWritten(e) => read(e),
        WriteError::Unknown(why) => anyhow::anyhow!("{why}"),
    }
}

#[cfg(test)]
mod tests;
