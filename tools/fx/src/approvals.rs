//! `fx waiting` and `fx say` (docs/components/models-and-people.md, #552 Piece 1).
//!
//! - `fx waiting [--app <app>] [--json]`: reads pending approval questions from
//!   felixd's `views` cache across all apps (read-only).
//! - `fx say <target> <choice> [--text <reason>] [--seen <sha256:...>] [--wait-secs <n>] [--json]`:
//!   reads the question from `views`, checks the choice and canonical SHA-256
//!   digest against what the person saw (P3), publishes one `getfelix:approvals/say@1`
//!   call record to the approvals workload's input stream, and waits for the
//!   answer on its output stream.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use felixd_core::names;
use felixd_core::output;
use nl_approvals::{SAY_WHAT, SayRequest, encode_call_record};
use serde_json::{Value, json};
use tokio::time::Instant;

use crate::config::{Command, WAIT_SECS, conn};
use crate::intake::ApprovalAnswers;
use crate::render::{escape, escaped, time};
use ninelives_reader::approvals::{self, WaitingItem, WaitingList};
use ninelives_reader::cluster::Caches;
use ninelives_reader::conn::Conn;
use ninelives_reader::error::said;
use ninelives_reader::path::StreamRef;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;
use ninelives_start::{Unpublished, publish_at_tail, wait_for};

/// Arguments for `fx waiting`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Waiting {
    pub(crate) app: Option<String>,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// Arguments for `fx say`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Say {
    /// Target path (`/app/<app>/approvals/<n>`, `<app>/<n>`, or `/proc/<workload>/<n>`).
    pub(crate) target: String,
    pub(crate) workload: String,
    pub(crate) n: u64,
    pub(crate) choice: String,
    pub(crate) text: String,
    /// Optional explicit digest (`--seen sha256:...`) to assert against what
    /// the person saw before publishing (P3).
    pub(crate) seen: Option<String>,
    pub(crate) wait: Duration,
    pub(crate) json: bool,
    pub(crate) conn: Box<Conn>,
}

/// Result of a published `fx say` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Answered {
    pub(crate) path: String,
    pub(crate) workload: String,
    pub(crate) n: u64,
    pub(crate) choice: String,
    pub(crate) text: String,
    pub(crate) digest: String,
    pub(crate) input_stream: String,
    pub(crate) request_offset: u64,
    pub(crate) answer_offset: u64,
    pub(crate) outcome: SayOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SayOutcome {
    Accepted { by: Option<String> },
    Refused { reason: String, detail: String },
}

/// Why `fx say` stopped before receiving a decision.
#[derive(Debug)]
pub(crate) enum Stopped {
    /// Refused locally (bad choice, missing text, digest mismatch, question not
    /// open) before publishing anything.
    Unasked(anyhow::Error),
    /// Publish outcome was lost after sending.
    MayHaveAsked { asked_at: u64, why: anyhow::Error },
    /// Published at `request`, but no answer appeared before the deadline.
    Unsettled { request: u64, why: anyhow::Error },
}

/// Parses `fx waiting [--app <app>] [--json] [settings]`.
pub(crate) fn parse_waiting(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut iter = args.iter();
    let mut app: Option<String> = None;
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = iter.next() {
        let mut value = |what: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--app" => {
                if app.is_some() {
                    return Err("--app given twice".to_owned());
                }
                app = Some(value("<app>")?);
            }
            flag if flag.starts_with('-') => {
                let Some(flag) = Connection::ALL
                    .iter()
                    .map(|s| s.flag())
                    .find(|f| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for fx waiting",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            other => {
                return Err(format!(
                    "unexpected argument {:?} for fx waiting",
                    escape(other.as_bytes())
                ));
            }
        }
    }
    let conn = conn(&given, env)?;
    Ok(Command::Waiting(Box::new(Waiting { app, json, conn })))
}

/// Parses `fx say <target> <choice> [--text <reason>] [--seen <sha256:...>] [--wait-secs <n>] [--json] [settings]`.
pub(crate) fn parse_say(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut iter = args.iter();
    let mut words: Vec<&str> = Vec::new();
    let mut text = String::new();
    let mut text_given = false;
    let mut seen: Option<String> = None;
    let mut once: BTreeMap<&str, String> = BTreeMap::new();
    let mut json = false;
    let mut given: Vec<(&str, String)> = Vec::new();
    while let Some(arg) = iter.next() {
        let mut value = |what: &str| {
            iter.next()
                .cloned()
                .ok_or_else(|| format!("{arg} needs {what}"))
        };
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--json" => json = true,
            "--text" => {
                if text_given {
                    return Err("--text given twice".to_owned());
                }
                text_given = true;
                text = value("<reason>")?;
            }
            "--seen" => {
                if seen.is_some() {
                    return Err("--seen given twice".to_owned());
                }
                let digest = value("<sha256:...>")?;
                if !digest.starts_with("sha256:") || digest.len() != 7 + 64 {
                    return Err(format!(
                        "--seen expects a canonical sha256:<64-hex> digest, got {:?}",
                        escape(digest.as_bytes())
                    ));
                }
                seen = Some(digest);
            }
            "--wait-secs" => {
                let v = value("a value")?;
                if once.insert("--wait-secs", v).is_some() {
                    return Err("--wait-secs given twice".to_owned());
                }
            }
            flag if flag.starts_with('-') => {
                let Some(flag) = Connection::ALL
                    .iter()
                    .map(|s| s.flag())
                    .find(|f| *f == flag)
                else {
                    return Err(format!(
                        "unknown flag {:?} for fx say",
                        escape(arg.as_bytes())
                    ));
                };
                if given.iter().any(|(f, _)| *f == flag) {
                    return Err(format!("{flag} given twice"));
                }
                given.push((flag, value("a value")?));
            }
            word => words.push(word),
        }
    }
    let [target, choice] = words.as_slice() else {
        return Err(
            "usage: fx say /app/<app>/approvals/<n> <choice> [--text <reason>] [--seen <sha256:...>]".to_owned(),
        );
    };
    let (workload, n) = approvals::parse_target(target)?;
    let wait_secs = match once.get("--wait-secs") {
        None => WAIT_SECS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (1..=3600).contains(n))
            .ok_or_else(|| "--wait-secs is 1 to 3600".to_owned())?,
    };
    let conn = conn(&given, env)?;
    Ok(Command::Say(Box::new(Say {
        target: (*target).to_owned(),
        workload,
        n,
        choice: (*choice).to_owned(),
        text,
        seen,
        wait: Duration::from_secs(wait_secs),
        json,
        conn,
    })))
}

/// Validates and publishes a signed `getfelix:approvals/say@1` answer,
/// checking the seen question digest (P3) before writing anything.
pub(crate) async fn send_say<L: Log + Caches, A: ApprovalAnswers>(
    log: &L,
    answers: &A,
    ask: &Say,
) -> Result<Answered, Stopped> {
    let item = approvals::read_one(log, &ask.workload, ask.n)
        .await
        .map_err(said)
        .with_context(|| format!("read waiting question {}", ask.target))
        .map_err(Stopped::Unasked)?;
    let Some(item) = item else {
        return Err(Stopped::Unasked(anyhow!(
            "no open approval question at {} (already answered, expired, or does not exist)",
            ask.target
        )));
    };
    let question = &item.question;

    // P3: if the person passed `--seen`, ensure the current question hash matches.
    if let Some(seen) = &ask.seen
        && seen != &question.digest
    {
        return Err(Stopped::Unasked(anyhow!(
            "question digest mismatch (P3): you saw {seen}, current question is {}; nothing was published",
            question.digest
        )));
    }

    // Validate option and required text locally before publishing.
    if !question.options.iter().any(|o| o.id == ask.choice) {
        let valid: Vec<&str> = question.options.iter().map(|o| o.id.as_str()).collect();
        return Err(Stopped::Unasked(anyhow!(
            "{:?} is not an option on {}; choose one of: {}",
            ask.choice,
            item.path,
            valid.join(", ")
        )));
    }
    if question.ask_for_text.as_deref() == Some(ask.choice.as_str()) && ask.text.trim().is_empty() {
        return Err(Stopped::Unasked(anyhow!(
            "choosing {:?} on {} requires an explanation: pass --text <reason>",
            ask.choice,
            item.path
        )));
    }

    // Determine the approvals workload's input stream from its spec (or default).
    let input_stream = approvals_input_stream(log, &ask.workload).await;
    let out_stream = StreamRef::named(&names::output_stream(&ask.workload));
    let from = log
        .tail(&out_stream)
        .await
        .map_err(said)
        .with_context(|| format!("read where {} ends", out_stream.name))
        .map_err(Stopped::Unasked)?;

    let say_body = SayRequest {
        n: ask.n,
        said: ask.choice.clone(),
        text: ask.text.clone(),
        question: question.digest.clone(),
    };
    let call_id = format!("say-{}-{}", ask.n, from);
    let key = format!("{}/{}", ask.workload, ask.n);
    let payload = encode_call_record(&call_id, SAY_WHAT, Some(&key), u64::MAX, &say_body.encode());

    let request_offset = publish_at_tail(
        &input_stream,
        &out_stream.name,
        payload,
        async |payload, expected| {
            answers
                .publish_approval_say(&input_stream, payload, expected)
                .await
        },
    )
    .await
    .map_err(|unpublished| match unpublished {
        Unpublished::Not(why) => Stopped::Unasked(why),
        Unpublished::Maybe { asked_at, why } => Stopped::MayHaveAsked { asked_at, why },
    })?;

    let (answer_offset, outcome) = wait_answer(log, &out_stream, ask.wait, ask.n, &call_id, from)
        .await
        .map_err(|why| Stopped::Unsettled {
            request: request_offset,
            why,
        })?;

    Ok(Answered {
        path: item.path,
        workload: ask.workload.clone(),
        n: ask.n,
        choice: ask.choice.clone(),
        text: ask.text.clone(),
        digest: question.digest.clone(),
        input_stream,
        request_offset,
        answer_offset,
        outcome,
    })
}

async fn approvals_input_stream<L: Log>(log: &L, workload: &str) -> String {
    if let Ok(Some(bytes)) = log.cache_get(names::WORKLOADS, workload).await
        && let Ok(spec) = serde_json::from_slice::<Value>(&bytes)
    {
        if let Some(s) = spec.get("input").and_then(Value::as_str) {
            return s.to_owned();
        }
        if let Some(s) = spec
            .get("inputs")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
        {
            return s.to_owned();
        }
    }
    format!("wl.{workload}.in")
}

async fn wait_answer<L: Log>(
    log: &L,
    stream: &StreamRef,
    wait: Duration,
    n: u64,
    call_id: &str,
    from: u64,
) -> Result<(u64, SayOutcome)> {
    let deadline = Instant::now()
        .checked_add(wait)
        .context("the clock is at its end")?;
    let (outcome, offset) = wait_for(log, stream, from, deadline, |payload| {
        let Ok(output::Record::Output(_, addressed)) = output::decode(payload) else {
            return None;
        };
        if addressed.name != "answer" && addressed.name != "said" {
            return None;
        }
        let val: Value = serde_json::from_slice(addressed.payload).ok()?;
        let matches_n = val.get("n").and_then(Value::as_u64) == Some(n);
        let matches_call = addressed
            .key
            .and_then(|k| std::str::from_utf8(k).ok())
            .is_some_and(|k| k.ends_with(call_id));
        if !matches_n && !matches_call {
            return None;
        }
        let outcome = if val.get("outcome").and_then(Value::as_str) == Some("refused") {
            SayOutcome::Refused {
                reason: val
                    .get("reason")
                    .and_then(Value::as_str)
                    .unwrap_or("refused")
                    .to_owned(),
                detail: val
                    .get("detail")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned(),
            }
        } else {
            SayOutcome::Accepted {
                by: val.get("by").and_then(Value::as_str).map(str::to_owned),
            }
        };
        Some(outcome)
    })
    .await?
    .with_context(|| {
        format!(
            "approvals has not answered question #{n} on {} within {} seconds",
            stream.name,
            wait.as_secs()
        )
    })?;
    Ok((offset, outcome))
}

/// Renders `fx waiting` as escaped human-readable text (I2).
pub(crate) fn waiting_text(list: &WaitingList) -> String {
    let mut out = String::new();
    if list.items.is_empty() {
        let _ = writeln!(out, "nothing is waiting for an answer");
    } else {
        let _ = writeln!(out, "{} waiting for an answer:", list.items.len());
        for item in &list.items {
            render_item(&mut out, item);
        }
    }
    if list.unreadable > 0 {
        let _ = writeln!(
            out,
            "({} view entries could not be decoded or failed digest verification)",
            list.unreadable
        );
    }
    out
}

fn render_item(out: &mut String, item: &WaitingItem) {
    let q = &item.question;
    let _ = writeln!(
        out,
        "\n{}  {}",
        escape(item.path.as_bytes()),
        escape(q.title.as_bytes())
    );
    let _ = writeln!(
        out,
        "  asked at {}  digest {}",
        time(q.asked_at),
        escape(q.digest.as_bytes())
    );
    if let Some(for_person) = &q.for_person {
        let _ = writeln!(out, "  for: {}", escape(for_person.as_bytes()));
    }
    if let (Some(until), Some(then)) = (q.until, &q.then) {
        let _ = writeln!(
            out,
            "  expires at {} (then: {})",
            time(until),
            escape(then.as_bytes())
        );
    }
    if !q.facts.is_empty() {
        let _ = writeln!(out, "  what the program says:");
        for (k, v) in &q.facts {
            let _ = writeln!(
                out,
                "    {}: {}",
                escape(k.as_bytes()),
                escape(v.as_bytes())
            );
        }
    }
    let opts: Vec<String> = q
        .options
        .iter()
        .map(|o| {
            let text_mark = if q.ask_for_text.as_deref() == Some(o.id.as_str()) {
                " (asks for --text)"
            } else {
                ""
            };
            format!(
                "{} ({}){text_mark}",
                escape(o.id.as_bytes()),
                escape(o.label.as_bytes())
            )
        })
        .collect();
    let _ = writeln!(out, "  options: {}", opts.join(", "));
    let _ = writeln!(
        out,
        "  answer:  fx say {} <choice> --seen {}",
        escape(item.path.as_bytes()),
        escape(q.digest.as_bytes())
    );
}

/// Renders `fx waiting --json`.
pub(crate) fn waiting_json(list: &WaitingList) -> String {
    let items: Vec<Value> = list
        .items
        .iter()
        .map(|item| {
            let q = &item.question;
            json!({
                "path": item.path,
                "app": item.app,
                "workload": item.workload,
                "at": item.at,
                "n": q.n,
                "title": q.title,
                "facts": q.facts.iter().map(|(k, v)| json!([k, v])).collect::<Vec<_>>(),
                "options": q.options.iter().map(|o| json!({"id": o.id, "label": o.label})).collect::<Vec<_>>(),
                "ask_for_text": q.ask_for_text,
                "for": q.for_person,
                "until": q.until,
                "then": q.then,
                "asked_at": q.asked_at,
                "digest": q.digest,
            })
        })
        .collect();
    escaped(json!({
        "count": list.items.len(),
        "unreadable": list.unreadable,
        "waiting": items,
    }))
    .to_string()
}

/// Renders `fx say` as escaped text.
pub(crate) fn say_text(ans: &Answered) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "question {} ({})",
        escape(ans.path.as_bytes()),
        escape(ans.digest.as_bytes())
    );
    let _ = writeln!(
        out,
        "sent on {}:{} (answer at offset {})",
        escape(ans.input_stream.as_bytes()),
        ans.request_offset,
        ans.answer_offset
    );
    match &ans.outcome {
        SayOutcome::Accepted { by } => {
            let _ = write!(out, "answered: {}", escape(ans.choice.as_bytes()));
            if let Some(who) = by {
                let _ = write!(out, " by {}", escape(who.as_bytes()));
            }
            let _ = writeln!(out);
        }
        SayOutcome::Refused { reason, detail } => {
            let _ = writeln!(
                out,
                "refused ({}): {}",
                escape(reason.as_bytes()),
                escape(detail.as_bytes())
            );
        }
    }
    out
}

/// Renders `fx say --json`.
pub(crate) fn say_json(ans: &Answered) -> String {
    let value = match &ans.outcome {
        SayOutcome::Accepted { by } => json!({
            "path": ans.path,
            "workload": ans.workload,
            "n": ans.n,
            "said": ans.choice,
            "text": ans.text,
            "question": ans.digest,
            "input_stream": ans.input_stream,
            "request": ans.request_offset,
            "answer": ans.answer_offset,
            "outcome": "accepted",
            "by": by,
        }),
        SayOutcome::Refused { reason, detail } => json!({
            "path": ans.path,
            "workload": ans.workload,
            "n": ans.n,
            "said": ans.choice,
            "text": ans.text,
            "question": ans.digest,
            "input_stream": ans.input_stream,
            "request": ans.request_offset,
            "answer": ans.answer_offset,
            "outcome": "refused",
            "reason": reason,
            "detail": detail,
        }),
    };
    escaped(value).to_string()
}

#[cfg(test)]
mod tests;
