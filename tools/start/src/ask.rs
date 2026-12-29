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
use serde_json::Value;
use tokio::time::Instant;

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
    /// recorded at `record` on `sys.specs`.
    Accepted { decision: u64, record: u64 },
    /// Rejected by the decision at `decision`.
    Rejected {
        decision: u64,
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

/// How far a module's upload got, for a caller that says what was left behind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Upload {
    #[default]
    NotTried,
    /// Some of it may be in the `modules` cache.
    Tried,
    Stored,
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

/// Uploads `module` when one is given, publishes `request` on `sys.intake`,
/// and waits up to `wait` for the decision and, once accepted, for the spec
/// record. `as_asked` refuses an accepted spec that is not what was asked
/// for: an admission module older than the request drops what it does not
/// know, and accepts the rest.
///
/// Returns the request's offset and how it was settled.
pub async fn ask<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    module: Option<&Module>,
    request: Vec<u8>,
    wait: Duration,
    as_asked: impl Fn(Accepted<'_>) -> Result<()>,
) -> Result<(u64, Settled), Stopped> {
    let mut upload = Upload::default();
    ask_noting(log, intake, module, request, wait, as_asked, &mut upload).await
}

/// As [`ask`], saying in `upload` how far the module got.
pub(crate) async fn ask_noting<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    module: Option<&Module>,
    request: Vec<u8>,
    wait: Duration,
    as_asked: impl Fn(Accepted<'_>) -> Result<()>,
    upload: &mut Upload,
) -> Result<(u64, Settled), Stopped> {
    let decisions = decisions_stream();
    let specs = StreamRef::named(names::SPECS);
    // Read before the request is published, so its decision and record are
    // after both.
    let from = Tails {
        decisions: tail(log, &decisions).await.map_err(Stopped::Unasked)?,
        specs: tail(log, &specs).await.map_err(Stopped::Unasked)?,
    };
    if let Some(module) = module {
        *upload = Upload::Tried;
        put_module(intake, module).await.map_err(Stopped::Unasked)?;
        *upload = Upload::Stored;
    }
    let offset = publish_at_tail(
        names::INTAKE,
        &decisions.name,
        request,
        async |payload, expected| intake.publish_request(payload, expected).await,
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;
    let settled = settle(log, offset, from, wait, as_asked)
        .await
        .map_err(|why| Stopped::Unsettled {
            request: offset,
            why,
        })?;
    Ok((offset, settled))
}

/// As [`ask`], without decoding the decision or spec record through
/// `felixd-core`'s typed [`WorkloadSpec`] (used for states newer than the
/// linked `felixd-core`, such as `removed`).
pub(crate) async fn ask_json<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    request: Vec<u8>,
    wait: Duration,
    as_asked: impl Fn(&str, &Value, bool) -> Result<()>,
) -> Result<(u64, Settled), Stopped> {
    let decisions = decisions_stream();
    let specs = StreamRef::named(names::SPECS);
    let from = Tails {
        decisions: tail(log, &decisions).await.map_err(Stopped::Unasked)?,
        specs: tail(log, &specs).await.map_err(Stopped::Unasked)?,
    };
    let offset = publish_at_tail(
        names::INTAKE,
        &decisions.name,
        request,
        async |payload, expected| intake.publish_request(payload, expected).await,
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;
    let settled = settle_json(log, offset, from, wait, as_asked)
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
    log: &L,
    request: u64,
    from: Tails,
    wait: Duration,
    as_asked: impl Fn(Accepted<'_>) -> Result<()>,
) -> Result<Settled> {
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")?;
    let decisions = decisions_stream();
    let ((decision, json), decision_at) =
        wait_for(log, &decisions, from.decisions, deadline, |payload| {
            let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
                return None;
            };
            Decision::decode(addressed.payload)
                .ok()
                .filter(|d| d.request == request)
                .map(|d| (d, spec_json(addressed.payload)))
        })
        .await?
        .with_context(|| {
            format!(
                "admission has not decided the request at sys.intake:{request} within {} seconds; \
                 is it running?",
                wait.as_secs()
            )
        })?;
    let at = format!("{}:{decision_at}", decisions.name);
    match decision.outcome {
        // A request for a workload is refused by felixd's own reasons, which
        // give no word of a type's rule.
        Outcome::Rejected { reason, detail, .. } => {
            return Ok(Settled::Rejected {
                decision: decision_at,
                reason: reason.to_string(),
                detail,
            });
        }
        Outcome::Accepted { spec, .. } => as_asked(Accepted {
            at: &at,
            spec: &spec,
            json: &json,
            recorded: false,
        })?,
        Outcome::Granted { .. } | Outcome::Stopped { .. } => bail!(
            "admission's answer at {at} is not one to a request for a workload; is admission's \
             module one of this felixd?"
        ),
    }
    let specs = StreamRef::named(names::SPECS);
    let ((record, json), record_at) = wait_for(log, &specs, from.specs, deadline, |payload| {
        SpecRecord::decode(payload)
            .ok()
            .filter(|r| r.admitted == Some(decision_at))
            .map(|r| (r, spec_json(payload)))
    })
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
        json: &json,
        recorded: true,
    })?;
    Ok(Settled::Accepted {
        decision: decision_at,
        record: record_at,
    })
}

/// JSON counterpart of [`settle`] for decisions whose spec state is newer than
/// the linked `felixd-core` (such as `removed`).
async fn settle_json<L: Log>(
    log: &L,
    request: u64,
    from: Tails,
    wait: Duration,
    as_asked: impl Fn(&str, &Value, bool) -> Result<()>,
) -> Result<Settled> {
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")?;
    let decisions = decisions_stream();
    let (decision, decision_at) = wait_for(log, &decisions, from.decisions, deadline, |payload| {
        let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
            return None;
        };
        let value: Value = serde_json::from_slice(addressed.payload).ok()?;
        (value.get("request").and_then(Value::as_u64) == Some(request)).then_some(value)
    })
    .await?
    .with_context(|| {
        format!(
            "admission has not decided the request at sys.intake:{request} within {} seconds; \
             is it running?",
            wait.as_secs()
        )
    })?;
    let at = format!("{}:{decision_at}", decisions.name);
    match decision.get("outcome").and_then(Value::as_str) {
        Some("rejected") => {
            let reason = decision
                .get("reason")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned();
            let detail = decision
                .get("detail")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            return Ok(Settled::Rejected {
                decision: decision_at,
                reason,
                detail,
            });
        }
        Some("accepted") => {
            let spec = decision.get("spec").unwrap_or(&Value::Null);
            as_asked(&at, spec, false)?;
        }
        _ => bail!(
            "admission's answer at {at} is not one to a request for a workload; is admission's \
             module one of this felixd?"
        ),
    }
    let specs = StreamRef::named(names::SPECS);
    let (record, record_at) = wait_for(log, &specs, from.specs, deadline, |payload| {
        let value: Value = serde_json::from_slice(payload).ok()?;
        (value.get("admitted").and_then(Value::as_u64) == Some(decision_at)).then_some(value)
    })
    .await?
    .with_context(|| {
        format!(
            "admission accepted the request at {at}, and no spec record names it within {} seconds",
            wait.as_secs()
        )
    })?;
    if record.get("skipped").and_then(Value::as_bool) == Some(true) {
        bail!(
            "admission accepted the request at {at}, and its projector passed over it for good at \
             {}:{record_at}: the module in the cache did not match the request, or an operator \
             wrote the workload's spec, so only an operator may change it",
            names::SPECS
        );
    }
    let spec = record.get("spec").unwrap_or(&Value::Null);
    as_asked(&format!("{}:{record_at}", names::SPECS), spec, true)?;
    Ok(Settled::Accepted {
        decision: decision_at,
        record: record_at,
    })
}

/// The `spec` of a decision or a spec record, with every field it holds.
fn spec_json(record: &[u8]) -> Value {
    serde_json::from_slice::<Value>(record)
        .ok()
        .and_then(|mut record| record.get_mut("spec").map(Value::take))
        .unwrap_or_default()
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
