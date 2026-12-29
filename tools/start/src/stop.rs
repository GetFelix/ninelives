//! Stops a workload: the request admission last accepted for it, asked for
//! again with the state `stopped`.
//!
//! The workload's spec record names the decision that accepted it, and the
//! decision holds the whole request. So a stop needs no more than reading
//! `workloads`, `sys.specs` and admission's output, which whoever may ask for
//! a workload reads anyway. It is sent as JSON, since felixd-core reads past
//! the fields of a newer felixd than the one linked here.

use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use felixd_core::spec::{SpecRecord, WorkloadSpec, WorkloadState};
use felixd_core::{names, output};
use ninelives_reader::error::{failed, said};
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::{self, Log};
use serde_json::{Value, json};

use crate::ask::{Accepted, Settled, Stopped, ask, ask_json, decisions_stream};
use crate::start::differs;
use crate::writes::Intake;

/// What became of a stop or remove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Its spec is already in that state (or already absent for a remove). Nothing was asked.
    Already,
    /// Admission answered the request at this `sys.intake` offset.
    Asked { request: u64, settled: Settled },
}

/// Asks admission to stop workload `id`, and waits up to `wait` for its
/// decision and the spec record. The machine that has the workload lets go of
/// it when it reads that record. Its streams stay, and asking for the same
/// workload again goes on from where it stopped.
///
/// A change that admission accepts between the read here and the request is
/// undone by it: the workload stops as it was before the change.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wanted {
    Stopped,
    Running,
}

impl Wanted {
    fn state(self) -> WorkloadState {
        match self {
            Wanted::Stopped => WorkloadState::Stopped,
            Wanted::Running => WorkloadState::Running,
        }
    }

    fn json(self) -> &'static str {
        match self {
            Wanted::Stopped => "stopped",
            Wanted::Running => "running",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Wanted::Stopped => "stop",
            Wanted::Running => "start",
        }
    }

    fn verb(self) -> &'static str {
        match self {
            Wanted::Stopped => "stops",
            Wanted::Running => "starts",
        }
    }
}

pub async fn stop<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    id: &str,
    wait: Duration,
) -> Result<Answer, Stopped> {
    set_state(log, intake, id, Wanted::Stopped, wait).await
}

/// Asks admission to start a stopped workload `id` again, and waits up to
/// `wait` for its decision and the spec record. The workload's own spec goes
/// back unchanged except for its state (`running`), so labels, inputs,
/// settings and expectations stay as they were, and it goes on from where it
/// stopped (#683).
pub async fn start<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    id: &str,
    wait: Duration,
) -> Result<Answer, Stopped> {
    set_state(log, intake, id, Wanted::Running, wait).await
}

async fn set_state<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    id: &str,
    wanted: Wanted,
    wait: Duration,
) -> Result<Answer, Stopped> {
    let Some(request) = state_request(log, id, wanted)
        .await
        .map_err(Stopped::Unasked)?
    else {
        return Ok(Answer::Already);
    };
    let sent = request.get("spec").cloned().unwrap_or_default();
    let payload = serde_json::to_vec(&request).map_err(|e| Stopped::Unasked(e.into()))?;
    let (request, settled) = ask(log, intake, None, payload, wait, |accepted| {
        as_sent(id, wanted, &sent, accepted)
    })
    .await?;
    Ok(Answer::Asked { request, settled })
}

/// Asks admission to remove stopped workload `id`, and waits up to `wait` for
/// its decision and the spec record. The projector removes the workload from
/// the `workloads` cache while leaving its past streams and spec history on
/// the log. Refuses running or system workloads before writing anything.
pub async fn remove<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    id: &str,
    wait: Duration,
) -> Result<Answer, Stopped> {
    let Some(request) = remove_request(log, id).await.map_err(Stopped::Unasked)? else {
        return Ok(Answer::Already);
    };
    let sent = request.get("spec").cloned().unwrap_or_default();
    let payload = serde_json::to_vec(&request).map_err(|e| Stopped::Unasked(e.into()))?;
    let (request, settled) = ask_json(log, intake, payload, wait, |at, json, _recorded| {
        let differs = differs(&sent, json);
        if differs.is_empty() {
            return Ok(());
        }
        bail!(
            "admission accepted the remove at {at} with another {}, because the felixd that took \
             it is older than the workload needs",
            differs.join(", ")
        )
    })
    .await?;
    Ok(Answer::Asked { request, settled })
}

/// The request [`stop`] sends for workload `id`, or `None` when it is stopped
/// already. It writes nothing.
pub async fn request<L: Log>(log: &L, id: &str) -> Result<Option<Value>> {
    state_request(log, id, Wanted::Stopped).await
}

/// The request [`start`] sends for workload `id`, or `None` when it is running
/// already. It writes nothing.
pub async fn start_request<L: Log>(log: &L, id: &str) -> Result<Option<Value>> {
    state_request(log, id, Wanted::Running).await
}

async fn state_request<L: Log>(log: &L, id: &str, wanted: Wanted) -> Result<Option<Value>> {
    if names::is_system(id) {
        bail!(
            "{id} is one of the cluster's own programs, which only an operator {}",
            wanted.verb()
        );
    }
    let change = |now: &WorkloadSpec| {
        let already = now.state == wanted.state();
        Ok((!already).then(|| ("state", json!(wanted.json()))))
    };
    again(log, id, change).await
}

/// The request [`remove`] sends for stopped workload `id`, or `None` when no
/// such workload is in the `workloads` cache. Refuses running and system
/// workloads. It writes nothing.
pub async fn remove_request<L: Log>(log: &L, id: &str) -> Result<Option<Value>> {
    if names::is_system(id) {
        bail!("{id} is one of the cluster's own programs, which cannot be removed");
    }
    if entry(log, id).await?.is_none() {
        return Ok(None);
    }
    again(log, id, |now: &WorkloadSpec| {
        if now.state == WorkloadState::Running {
            bail!("workload {id} is still running; stop it first before removing it");
        }
        Ok(Some(("state", json!("removed"))))
    })
    .await
}

/// The request admission last accepted for workload `id`, with one field of
/// its spec as `change` says, or `None` when that says there is nothing to
/// change. `change` is given the spec as the `workloads` cache holds it.
pub(crate) async fn again<L: Log>(
    log: &L,
    id: &str,
    change: impl FnOnce(&WorkloadSpec) -> Result<Option<(&'static str, Value)>>,
) -> Result<Option<Value>> {
    let Some(found) = entry(log, id).await? else {
        bail!("there is no workload {id}");
    };
    let now = WorkloadSpec::decode(&found).map_err(|e| {
        anyhow!("workload {id}'s entry in the workloads cache does not read: {e:?}")
    })?;
    let Some(change) = change(&now)? else {
        return Ok(None);
    };
    if entry(log, names::ADMISSION).await?.is_none() {
        bail!(
            "admission does not run in this namespace, so nothing would decide the request; \
             nothing was written"
        );
    }
    let specs = StreamRef::named(names::SPECS);
    // Admission refuses a request that says what only an operator may, such as
    // a module upgrade, also for a stop. So without a decision to repeat there
    // is nothing to ask for.
    let by_operator = || {
        anyhow!(
            "an operator wrote what workload {id} runs, past admission, so only an operator stops \
             or changes it; nothing was written"
        )
    };
    let at = now.record.ok_or_else(by_operator)?;
    let record = SpecRecord::decode(&one(log, &specs, at).await?).map_err(|e| {
        anyhow!(
            "the spec record at {}:{at} does not read: {e:?}",
            specs.name
        )
    })?;
    if record.id != id {
        bail!(
            "the spec record at {}:{at} is not workload {id}'s",
            specs.name
        );
    }
    let at = record.admitted.ok_or_else(by_operator)?;
    let decisions = decisions_stream();
    let decided = one(log, &decisions, at).await?;
    let unread = || format!("the decision at {}:{at} does not read", decisions.name);
    let Ok(output::Record::Output(_, addressed)) = output::decode(&decided) else {
        bail!(unread());
    };
    let mut decided: Value = serde_json::from_slice(addressed.payload).with_context(unread)?;
    let mut take = |field: &str| decided.get_mut(field).map(Value::take);
    let (Some(Value::Object(mut spec)), Some(bytes), Some(copies)) = (
        take("spec"),
        take("module_bytes"),
        take("replication_factor"),
    ) else {
        bail!(unread());
    };
    // Admission records these, and refuses a request that has them.
    for field in ["owner", "record", "failure"] {
        spec.remove(field);
    }
    let (field, value) = change;
    spec.insert(field.to_owned(), value);
    Ok(Some(json!({
        "format": 1,
        "id": id,
        "spec": spec,
        "module_bytes": bytes,
        "replication_factor": copies,
    })))
}

/// Workload `id`'s entry in the `workloads` cache.
async fn entry<L: Log>(log: &L, id: &str) -> Result<Option<Vec<u8>>> {
    let entry = log.cache_get(names::WORKLOADS, id).await;
    entry.map_err(said).context("read the workloads cache")
}

/// The record at `offset` of `stream`.
async fn one<L: Log>(log: &L, stream: &StreamRef, offset: u64) -> Result<Vec<u8>> {
    let records = walk::read(log, stream, offset, offset.saturating_add(1))
        .await
        .map_err(|e| failed(stream, e))?;
    let found = records.into_iter().find(|r| r.offset == offset);
    found
        .map(|r| r.payload)
        .with_context(|| format!("there is no record at {}:{offset}", stream.name))
}

/// Refuses an accepted spec that leaves out or changes anything in `sent`. The
/// workload changes state all the same, and would run without it.
fn as_sent(id: &str, wanted: Wanted, sent: &Value, accepted: Accepted<'_>) -> Result<()> {
    let differs = differs(sent, accepted.json);
    if differs.is_empty() {
        return Ok(());
    }
    bail!(
        "admission accepted the {} at {} with another {}, because the felixd that took it \
         is older than the workload needs. {id} {}, and what it runs is recorded without \
         that, so start it again with all it had",
        wanted.noun(),
        accepted.at,
        differs.join(", "),
        wanted.verb()
    )
}

#[cfg(test)]
pub(crate) mod tests;
