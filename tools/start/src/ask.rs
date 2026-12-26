//! One request on `sys.intake`, and what admission answered: the submitter
//! half of `felixd run`, for `fx run` and for a library entry's start.

use std::time::Duration;

use anyhow::{Context, Error, Result, anyhow, bail};
use felixd_core::admission::{Decision, Outcome};
use felixd_core::spec::{SpecRecord, WorkloadSpec};
use felixd_core::{module, names, output};
use ninelives_reader::error::{failed, said};
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log};
use serde_json::{Map, Value};
use tokio::time::Instant;

use crate::place::Place;
use crate::writes::{Intake, Published, WriteError};

/// The pause between reads of a program's output while waiting. As felixd's.
const POLL: Duration = Duration::from_millis(50);

/// A module's bytes, and the sha256 that names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module {
    pub hash: String,
    pub bytes: Vec<u8>,
}

impl Module {
    pub fn new(bytes: Vec<u8>) -> Module {
        Module {
            hash: module::hash(&bytes),
            bytes,
        }
    }

    pub fn len(&self) -> u64 {
        u64::try_from(self.bytes.len()).unwrap_or(u64::MAX)
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

/// How admission settled a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Settled {
    /// Accepted by the decision at `decision` on `wl.admission.out`, and
    /// recorded at `record` on `sys.specs` where the workload runs.
    Accepted {
        decision: u64,
        /// The namespace the decision is in, when it isn't the workload's.
        decided_in: Option<&'static str>,
        record: u64,
    },
    /// Rejected by the decision at `decision`.
    Rejected {
        decision: u64,
        decided_in: Option<&'static str>,
        reason: String,
        detail: String,
    },
}

/// Why asking ended with no answer.
#[derive(Debug)]
pub enum Stopped {
    /// Nothing was asked. The module may be in the `modules` cache.
    Unasked(Error),
    /// The answer to the publish at this `sys.intake` offset was lost, so the
    /// request may have been published there. Asking again could ask twice.
    MayHaveAsked { asked_at: u64, why: Error },
    /// The request at this `sys.intake` offset was published, and was not
    /// settled as asked.
    Unsettled { request: u64, why: Error },
}

/// A spec admission accepted, or its projector recorded.
#[derive(Clone, Copy, Debug)]
pub struct Accepted<'a> {
    /// Where it is, such as `wl.admission.out:7`.
    pub at: &'a str,
    pub spec: &'a WorkloadSpec,
    /// The same spec with every field it was written with. felixd-core reads
    /// past the fields of a newer felixd, so `spec` alone cannot show that
    /// one is missing.
    pub json: &'a Value,
    /// It is the record on `sys.specs`, not the decision.
    pub recorded: bool,
}

/// Uploads `module` when one is given, publishes `request` on the `sys.intake`
/// of whichever admission decides in `place`, saying there where the workload
/// runs, and waits up to `wait` for the decision and, once accepted, for the spec
/// record. `as_asked` refuses an accepted spec that is not what was asked
/// for: an admission module older than the request drops what it does not
/// know, and accepts the rest.
///
/// Returns the request's offset and how it was settled.
pub async fn ask<L: Log, I: Intake>(
    place: Place<'_, L>,
    intake: &I,
    module: Option<&Module>,
    request: Map<String, Value>,
    wait: Duration,
    as_asked: impl Fn(Accepted<'_>) -> Result<()>,
) -> Result<(u64, Settled), Stopped> {
    let decisions = decisions_stream();
    let specs = StreamRef::named(names::SPECS);
    // Read before the request is published, so its decision and record are
    // after both.
    let from = Tails {
        decisions: tail(place.decides, &decisions)
            .await
            .map_err(Stopped::Unasked)?,
        specs: tail(place.runs, &specs).await.map_err(Stopped::Unasked)?,
    };
    if let Some(module) = module {
        put_module(intake, module).await.map_err(Stopped::Unasked)?;
    }
    let request = Value::Object(place.asked(request)).to_string();
    let offset = publish_at_tail(
        names::INTAKE,
        &place.decisions(),
        request.into_bytes(),
        async |payload, expected| {
            let to = place.intake();
            intake.publish_request(to, payload, expected).await
        },
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;
    let settled = settle(place, offset, from, wait, as_asked)
        .await
        .map_err(|why| Stopped::Unsettled {
            request: offset,
            why,
        })?;
    Ok((offset, settled))
}

/// Where the two streams ended before the request was published.
struct Tails {
    decisions: u64,
    specs: u64,
}

async fn tail<L: Log>(log: &L, stream: &StreamRef) -> Result<u64> {
    log.tail(stream)
        .await
        .map_err(said)
        .with_context(|| format!("read where {} ends", stream.name))
}

/// The stream admission's decisions are on.
pub fn decisions_stream() -> StreamRef {
    StreamRef::named(&names::output_stream(names::ADMISSION))
}

/// The module under its hash, chunks first and the head last, so a key never
/// names a chunk that was not written.
pub async fn put_module<I: Intake>(intake: &I, module: &Module) -> Result<()> {
    let parts = module::split(&module.bytes);
    // A small value that is not WebAssembly would be stored but never read.
    module::read_head(&module.hash, &parts.head)
        .map_err(|e| anyhow!("{e:?}"))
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

/// Why a request was not published at a stream's tail.
#[derive(Debug)]
pub enum Unpublished {
    /// Felix answered that nothing was written.
    Not(Error),
    /// The answer to the publish at this offset was lost, so the request
    /// may have been published there. Asking again could ask twice.
    Maybe { asked_at: u64, why: Error },
}

/// One request on `stream`, which `write` publishes conditionally, at its
/// tail, for a program whose decisions are on `decisions`. A requester may
/// publish there but not read it, so the tail comes from a refused write at
/// an offset no stream reaches. A refused write is tried again at the tail
/// it carries; one whose answer is lost is not, as it may have landed.
pub async fn publish_at_tail(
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
                why: anyhow!("a write to {stream} meant to be refused landed at offset {offset}"),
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
                    why: anyhow!(
                        "{why}; the request may have been published at {stream}:{tail}, so look \
                         for a decision on {decisions} naming that offset before asking again"
                    ),
                });
            }
            Err(WriteError::NotWritten(e)) => {
                return Err(Unpublished::Not(said(e).context(format!(
                    "publish the request on {stream}; no request was published"
                ))));
            }
        }
    }
}

/// The decision naming the request, then the spec record for it.
async fn settle<L: Log>(
    place: Place<'_, L>,
    request: u64,
    from: Tails,
    wait: Duration,
    as_asked: impl Fn(Accepted<'_>) -> Result<()>,
) -> Result<Settled> {
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")?;
    let decisions = decisions_stream();
    let ((decision, mut decided), decision_at) = wait_for(
        place.decides,
        &decisions,
        from.decisions,
        deadline,
        |payload| {
            let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
                return None;
            };
            Decision::decode(addressed.payload)
                .ok()
                .filter(|d| d.request == request)
                .map(|d| (d, json(addressed.payload)))
        },
    )
    .await?
    .with_context(|| {
        format!(
            "admission has not decided the request at sys.intake:{request} within {} seconds; \
                 is it running?",
            wait.as_secs()
        )
    })?;
    let at = format!("{}:{decision_at}", place.decisions());
    let decided_in = place.elsewhere();
    match decision.outcome {
        // A request for a workload is refused by felixd's own reasons, which
        // give no word of a type's rule.
        Outcome::Rejected { reason, detail, .. } => {
            return Ok(Settled::Rejected {
                decision: decision_at,
                decided_in,
                reason: reason.to_string(),
                detail,
            });
        }
        Outcome::Accepted { spec, .. } => {
            let runs = decided.get("namespace").and_then(Value::as_str);
            if !place.is(runs) {
                bail!(
                    "admission accepted the request at {at} for {}, and not for the namespace it \
                     names, because its module is older than this. Have an operator stop it there, \
                     and update admission's module",
                    runs.unwrap_or("the namespace admission runs in")
                );
            }
            as_asked(Accepted {
                at: &at,
                spec: &spec,
                json: &spec_of(&mut decided),
                recorded: false,
            })?;
        }
        Outcome::Granted { .. } | Outcome::Stopped { .. } => bail!(
            "admission's answer at {at} is not one to a request for a workload; is admission's \
             module one of this felixd?"
        ),
    }
    let specs = StreamRef::named(names::SPECS);
    let find = |payload: &[u8]| {
        let record = SpecRecord::decode(payload).ok()?;
        let whole = json(payload);
        // Two namespaces' decisions can have the same offset.
        let named = whole.get("admitted_in").and_then(Value::as_str);
        let this = record.admitted == Some(decision_at) && named == decided_in;
        this.then_some((record, whole))
    };
    let ((record, mut whole), record_at) =
        wait_for(place.runs, &specs, from.specs, deadline, find)
    .await?
    .with_context(|| {
        format!(
            "admission accepted the request at {at}, and no spec record names it within {} seconds",
            wait.as_secs()
        )
    })?;
    if record.skipped {
        bail!(
            "admission accepted the request at {at}, and its projector passed over it for good at \
             {}:{record_at}: the module in the cache did not match the request, or an operator \
             wrote the workload's spec, so only an operator may change it",
            names::SPECS
        );
    }
    as_asked(Accepted {
        at: &format!("{}:{record_at}", names::SPECS),
        spec: &record.spec,
        json: &spec_of(&mut whole),
        recorded: true,
    })?;
    Ok(Settled::Accepted {
        decision: decision_at,
        decided_in,
        record: record_at,
    })
}

/// A decision or a spec record with every field it holds.
fn json(record: &[u8]) -> Value {
    serde_json::from_slice(record).unwrap_or_default()
}

/// The `spec` of one, taken out of it.
fn spec_of(record: &mut Value) -> Value {
    record.get_mut("spec").map(Value::take).unwrap_or_default()
}

/// The first record on `stream` from `from` that `find` takes, waiting until
/// `deadline`. `None` when there was none by then.
pub async fn wait_for<L: Log, T>(
    log: &L,
    stream: &StreamRef,
    mut from: u64,
    deadline: Instant,
    mut find: impl FnMut(&[u8]) -> Option<T>,
) -> Result<Option<(T, u64)>> {
    loop {
        // A leader move during the wait is waited out, as fx at does.
        let tail = walk::served(|| log.tail(stream))
            .await
            .map_err(|e| failed(stream, e))?;
        if from < tail {
            let records = walk::served(|| walk::read(log, stream, from, tail))
                .await
                .map_err(|e| failed(stream, e))?;
            for record in records {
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

fn written(error: WriteError) -> Error {
    match error {
        WriteError::NotWritten(e) => said(e),
        WriteError::Unknown(why) => anyhow!("{why}"),
    }
}

#[cfg(test)]
mod tests;
