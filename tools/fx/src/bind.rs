//! `fx bind` and `fx unbind`: asks the name service to bind or unbind a
//! name, and waits for its decision (names.md, "Requests" and "Decisions").
//!
//! The request goes on `sys.names.in` as names.md's JSON, written by the
//! program's own crate, and the `names` program decides it under its policy,
//! with the requester the broker recorded as the record's publisher. fx
//! publishes that one request, through [`NameRequests`], and reads the rest (I13).
//! What the program rejects whoever asks (a path that is no name's path, a
//! built-in path, `/u/` in the root view, a target of the wrong form) is
//! refused before anything is written, by the program's own checks.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result};
use felixd_core::names;
use felixd_core::output;
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::intake::NameRequests;
use crate::render::{escape, escaped};
use ninelives_reader::error::said;
use ninelives_reader::names::WORKLOAD;
use ninelives_reader::path::StreamRef;
use ninelives_reader::walk::Log;
use ninelives_start::{Unpublished, publish_at_tail, wait_for};
use nl_names::{DECISION, Decision, Op, Outcome, REQUESTS, Target, View};

/// What to ask the name service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ask {
    pub(crate) request: nl_names::Ask,
    /// How long to wait for the decision, from the request.
    pub(crate) wait: Duration,
}

/// Reads a target as fx takes it on the command line: `stream:<name>`,
/// `workload:<id>` or `cache:<cache>/<key>`. The kind ends at the first `:`
/// and a cache's name at the first `/`, which neither a kind nor a cache
/// name holds, so the key is everything after it, `/` and `:` included. The
/// form of each part is the program's to check ([`nl_names::Ask::check`]).
pub(crate) fn parse_target(text: &str) -> Result<Target, String> {
    let wanted = "a target is stream:<name>, workload:<id> or cache:<cache>/<key>, such as \
                  stream:orders, workload:stats or cache:prices/eur";
    let Some((kind, rest)) = text.split_once(':') else {
        return Err(wanted.to_owned());
    };
    match kind {
        "stream" => Ok(Target::Stream {
            stream: rest.to_owned(),
        }),
        "workload" => Ok(Target::Workload {
            workload: rest.to_owned(),
        }),
        "cache" => match rest.split_once('/') {
            Some((cache, key)) => Ok(Target::Cache {
                cache: cache.to_owned(),
                key: key.to_owned(),
            }),
            None => Err(format!(
                "a cache target is cache:<cache>/<key>, such as cache:prices/eur; {} has no /",
                escape(text.as_bytes())
            )),
        },
        _ => Err(wanted.to_owned()),
    }
}

/// A target as fx writes it on the command line, the inverse of
/// [`parse_target`].
pub(crate) fn target_text(target: &Target) -> String {
    match target {
        Target::Stream { stream } => format!("stream:{stream}"),
        Target::Workload { workload } => format!("workload:{workload}"),
        Target::Cache { cache, key } => format!("cache:{cache}/{key}"),
    }
}

/// The request `fx bind <path> <target>` or, with no target, `fx unbind
/// <path>` publishes, in the root view or the requester's own. Refused, with
/// the program's reason and words, when the program would reject it whoever
/// published it.
pub(crate) fn request(
    path: &str,
    target: Option<&str>,
    root: bool,
) -> Result<nl_names::Ask, String> {
    let view = if root { View::Root } else { View::Own };
    let ask = match target {
        Some(text) => nl_names::Ask::bind(view, path, parse_target(text)?),
        None => nl_names::Ask::unbind(view, path),
    };
    ask.check()
        .map_err(|(reason, detail)| refused(reason, &detail))?;
    Ok(ask)
}

fn refused(reason: nl_names::Reason, detail: &str) -> String {
    format!(
        "{}: {detail}; the name service rejects this from anyone, so nothing was published",
        reason.word()
    )
}

/// How the name service decided the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    Accepted,
    /// Rejected with the program's reason, such as `not_operator`, and its
    /// words for people.
    Rejected {
        reason: String,
        detail: String,
    },
}

/// A request fx published and its decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Sent {
    pub(crate) ask: nl_names::Ask,
    /// The request's offset on `sys.names.in`.
    pub(crate) request: u64,
    /// The decision's offset on `wl.names.out`.
    pub(crate) decision: u64,
    /// Who the broker recorded as the request's publisher.
    pub(crate) requester: Option<String>,
    pub(crate) settled: Settled,
}

/// Why `fx bind` or `fx unbind` stopped with no decision.
#[derive(Debug)]
pub(crate) enum Stopped {
    /// Refused before anything was written: the request, a read, or a write
    /// Felix refused.
    Unasked(anyhow::Error),
    /// The name service does not run in the namespace, so nothing was
    /// written.
    NotRunning(anyhow::Error),
    /// The answer to the publish at this `sys.names.in` offset was lost, so
    /// the request may have been published there.
    MayHaveAsked { asked_at: u64, why: anyhow::Error },
    /// The request at this offset was published and not decided in time.
    Unsettled { request: u64, why: anyhow::Error },
}

fn decisions_stream() -> StreamRef {
    StreamRef::named(&names::output_stream(WORKLOAD))
}

/// Publishes `ask`'s request and waits for the name service's decision.
pub(crate) async fn send<L: Log, I: NameRequests>(
    log: &L,
    intake: &I,
    ask: &Ask,
) -> Result<Sent, Stopped> {
    ask.request
        .check()
        .map_err(|(reason, detail)| Stopped::Unasked(anyhow::anyhow!(refused(reason, &detail))))?;
    let payload = ask
        .request
        .encode()
        .map_err(|e| Stopped::Unasked(anyhow::anyhow!(e)))?;
    let running = log
        .cache_get(names::WORKLOADS, WORKLOAD)
        .await
        .map_err(said)
        .with_context(|| format!("read {WORKLOAD}'s entry in the workloads cache"))
        .map_err(Stopped::Unasked)?;
    if running.is_none() {
        return Err(Stopped::NotRunning(anyhow::anyhow!(
            "the name service isn't running in this namespace (no workload {WORKLOAD} in the \
             workloads cache), so nothing would decide the request; nothing was published"
        )));
    }
    // Read before the request is published, so its decision is after it.
    let decisions = decisions_stream();
    let from = log
        .tail(&decisions)
        .await
        .map_err(said)
        .with_context(|| format!("read where {} ends", decisions.name))
        .map_err(Stopped::Unasked)?;
    let request = publish_at_tail(
        REQUESTS,
        &decisions.name,
        payload,
        async |payload, expected| intake.publish_name_request(payload, expected).await,
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;
    let (decision, at) = decided(log, ask.wait, request, from)
        .await
        .map_err(|why| Stopped::Unsettled { request, why })?;
    let settled = match decision.outcome {
        Outcome::Accepted => Settled::Accepted,
        Outcome::Rejected { reason, detail } => Settled::Rejected {
            reason: reason.word().to_owned(),
            detail,
        },
    };
    Ok(Sent {
        ask: ask.request.clone(),
        request,
        decision: at,
        requester: decision.requester,
        settled,
    })
}

/// The `decision` output keyed by `request`, on `wl.names.out` from offset
/// `from`, within `wait`.
async fn decided<L: Log>(
    log: &L,
    wait: Duration,
    request: u64,
    from: u64,
) -> Result<(Decision, u64)> {
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")?;
    let decisions = decisions_stream();
    let key = request.to_string();
    wait_for(log, &decisions, from, deadline, |payload| {
        let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
            return None;
        };
        if addressed.name != DECISION || addressed.key != Some(key.as_bytes()) {
            return None;
        }
        serde_json::from_slice::<Decision>(addressed.payload)
            .ok()
            .filter(|d| d.request == request)
    })
    .await?
    .with_context(|| {
        format!(
            "the name service has not decided the request at {REQUESTS}:{request} within {} \
             seconds; is it running? It may still decide it",
            wait.as_secs()
        )
    })
}

fn op_word(op: Op) -> &'static str {
    match op {
        Op::Bind => "bind",
        Op::Unbind => "unbind",
    }
}

fn view_word(view: View) -> &'static str {
    match view {
        View::Own => "own",
        View::Root => "root",
    }
}

/// What was asked and decided, for people. Everything the program wrote is
/// escaped (I2).
pub(crate) fn text(sent: &Sent) -> String {
    let ask = &sent.ask;
    let mut out = String::new();
    let what = match &ask.target {
        Some(target) => format!(
            "{} to {}",
            escape(ask.path.as_bytes()),
            escape(target_text(target).as_bytes())
        ),
        None => escape(ask.path.as_bytes()),
    };
    let _ = writeln!(
        out,
        "{} {what} in the {} view",
        op_word(ask.op),
        view_word(ask.view)
    );
    let requester = sent
        .requester
        .as_deref()
        .map_or_else(|| "no requester".to_owned(), |r| escape(r.as_bytes()));
    let _ = writeln!(out, "request {REQUESTS}:{}, as {requester}", sent.request);
    let decided = format!("{}:{}", decisions_stream().name, sent.decision);
    let _ = match &sent.settled {
        Settled::Accepted => writeln!(out, "accepted by {decided}"),
        Settled::Rejected { reason, detail } => writeln!(
            out,
            "rejected by {decided}: {}: {}",
            escape(reason.as_bytes()),
            escape(detail.as_bytes())
        ),
    };
    out
}

/// [`text`] as one JSON object, every string escaped (I2).
pub(crate) fn json(sent: &Sent) -> String {
    let ask = &sent.ask;
    let mut value = json!({
        "op": op_word(ask.op),
        "view": view_word(ask.view),
        "path": ask.path,
        "target": ask.target.as_ref().map(|t| serde_json::to_value(t).unwrap_or(Value::Null)),
        "request": sent.request,
        "decision": sent.decision,
        "requester": sent.requester,
        "complete": true,
    });
    let settled = match &sent.settled {
        Settled::Accepted => json!({ "outcome": "accepted" }),
        Settled::Rejected { reason, detail } => json!({
            "outcome": "rejected",
            "reason": reason,
            "detail": detail,
        }),
    };
    if let (Value::Object(map), Value::Object(more)) = (&mut value, settled) {
        map.extend(more);
    }
    escaped(value).to_string()
}

#[cfg(test)]
mod tests;
