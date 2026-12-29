//! Says how often data should reach a workload's inputs, or that nothing is
//! expected any more: the request admission last accepted for the workload,
//! asked for again with other labels ([`ninelives_reader::expect`]), as
//! [`crate::stop`] does with the state.

use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use felixd_core::names;
use ninelives_reader::expect::{self, Pace};
use ninelives_reader::walk::Log;
use serde_json::{Value, json};

use crate::ask::{Accepted, Stopped, ask};
use crate::start::differs;
use crate::stop::{Answer, again};
use crate::writes::Intake;

/// Asks admission to have data expected on input `input` of workload `id`, the
/// first being 1, at `pace` or not at all, and waits up to `wait` for its
/// decision and the spec record. The machine that has the workload starts it
/// again from its last snapshot when it reads that record.
///
/// A change that admission accepts between the read here and the request is
/// undone by it, as for a stop.
pub async fn expect<L: Log, I: Intake>(
    log: &L,
    intake: &I,
    id: &str,
    input: usize,
    pace: Option<Pace>,
    wait: Duration,
) -> Result<Answer, Stopped> {
    let request = request(log, id, input, pace).await;
    let Some(request) = request.map_err(Stopped::Unasked)? else {
        return Ok(Answer::Already);
    };
    let sent = request.get("spec").cloned().unwrap_or_default();
    let payload = serde_json::to_vec(&request).map_err(|e| Stopped::Unasked(e.into()))?;
    let (request, settled) = ask(log, intake, None, payload, wait, |accepted| {
        as_sent(id, &sent, accepted)
    })
    .await?;
    Ok(Answer::Asked { request, settled })
}

/// The request [`expect()`] sends, or `None` when it is as asked already. It
/// writes nothing.
pub async fn request<L: Log>(
    log: &L,
    id: &str,
    input: usize,
    pace: Option<Pace>,
) -> Result<Option<Value>> {
    if names::is_system(id) {
        bail!("{id} is one of the cluster's own programs, which only an operator changes");
    }
    again(log, id, |now| {
        let labels = expect::with(now, input, pace).map_err(|why| anyhow!("{id}: {why}"))?;
        Ok((labels != now.labels).then(|| ("labels", json!(labels))))
    })
    .await
}

/// Refuses an accepted spec that leaves out or changes anything in `sent`.
fn as_sent(id: &str, sent: &Value, accepted: Accepted<'_>) -> Result<()> {
    let differs = differs(sent, accepted.json);
    if differs.is_empty() {
        return Ok(());
    }
    bail!(
        "admission accepted the change at {} with another {}, because the felixd that took it is \
         older than the workload needs. {id} runs on without what was left out",
        accepted.at,
        differs.join(", ")
    )
}

#[cfg(test)]
mod tests;
