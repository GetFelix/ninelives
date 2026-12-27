//! Printing a walk or a rebuilt state, as text for people or JSON for
//! programs.
//!
//! Every byte that came from the log is escaped (I2): records are written by
//! workloads that may be hostile, and a record must not drive the reader's
//! terminal. Text output is printable ASCII and line feeds only.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::at::Replayed;
use crate::run::{Settled, Submitted};
use crate::whatif::Compared;
use felixd_core::check::Produced;
use felixd_core::guest_names::{Bound, Given, GuestNames};
use felixd_core::guest_settings::GuestSettings;
use felixd_core::whatif::{Change, ChangeKind, Tally, decision_json, show};
use ninelives_reader::by_call::{self, ByCall, Verdict};
use ninelives_reader::walk::{
    Bytes, Claim, End, Hop, Meta, Said, SpecFrom, Step, StepResult, Via, Walk, What,
};

/// Payload bytes shown in text. JSON shows all the walk kept.
pub(crate) const TEXT_BYTES: usize = 64;

/// `bytes` as printable ASCII: itself for 0x20 to 0x7e except `\`, `\xNN`
/// for anything else.
pub(crate) fn escape(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) && b != b'\\' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\x{b:02x}");
        }
    }
    out
}

/// A name from the log, such as a stream's, escaped. Names are checked where
/// most are read, but `fx at` takes some from felixd's own decoders.
fn name(text: &str) -> String {
    escape(text.as_bytes())
}

/// At most `max` bytes of `b`, escaped, and how many more there were.
pub(crate) fn preview(b: &Bytes, max: usize) -> String {
    let shown = b.kept.get(..max.min(b.kept.len())).unwrap_or_default();
    let more = b.len.saturating_sub(shown.len());
    if more == 0 {
        format!("\"{}\"", escape(shown))
    } else {
        format!("\"{}\" and {more} bytes more", escape(shown))
    }
}

/// An append time in microseconds since 1970, as RFC 3339 in UTC.
pub(crate) fn time(micros: u64) -> String {
    let secs = micros / 1_000_000;
    let frac = micros % 1_000_000;
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{frac:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Days since 1970-01-01 to a date, by Howard Hinnant's algorithm. Every
/// value here is bounded by `u64::MAX` microseconds, about 584,000 years.
#[allow(clippy::arithmetic_side_effects)]
fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    (y, m, d)
}

pub(crate) fn appended(meta: &Meta) -> String {
    let by = meta.publisher.as_ref().map_or_else(
        || "no publisher recorded".to_owned(),
        |p| format!("published by {}", preview(p, TEXT_BYTES)),
    );
    format!("appended {}, {by}", time(meta.timestamp_micros))
}

/// The walk as text.
pub(crate) fn text(walk: &Walk) -> String {
    let mut out = String::new();
    for hop in &walk.hops {
        hop_text(&mut out, hop);
    }
    let _ = match &walk.end {
        End::Source => writeln!(out, "reached a record no workload wrote"),
        End::Marker => writeln!(out, "reached a record felixd wrote itself"),
        End::Response => writeln!(
            out,
            "reached an effect's answer, which felixd's executor brought in from outside the log"
        ),
        // A reason can quote the record it is about, line feeds included.
        End::Stopped { at: Some(at), why } => {
            writeln!(out, "stopped at {at}: {}", name(&why.to_string()))
        }
        End::Stopped { at: None, why } => writeln!(out, "stopped: {}", name(&why.to_string())),
    };
    // Everything from the log is escaped above; this keeps the promise
    // whatever reached here.
    out.chars()
        .map(|c| {
            if c == '\n' || (' '..='~').contains(&c) {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// A field's value. The record's own bytes are cut and quoted, with quotes in
/// them escaped, so a value cannot pass for the next field.
fn said(value: &Said) -> String {
    match value {
        Said::Word(word) => name(word),
        Said::Text(text) => {
            let shown = text
                .kept
                .get(..TEXT_BYTES.min(text.kept.len()))
                .unwrap_or_default();
            let cut = if text.len > shown.len() { "..." } else { "" };
            format!("\"{}\"{cut}", escape(shown).replace('"', "\\x22"))
        }
    }
}

fn hop_text(out: &mut String, hop: &Hop) {
    match &hop.what {
        What::Source { payload } => {
            let _ = writeln!(
                out,
                "{}  source record, {} bytes: {}",
                hop.at,
                payload.len,
                preview(payload, TEXT_BYTES)
            );
            let _ = writeln!(out, "  {}", appended(&hop.meta));
        }
        What::Marker {
            workload,
            epoch,
            kind,
            says,
            body,
        } => {
            let mut line = format!(
                "{}  {} by felixd for workload {workload}, epoch {epoch}",
                hop.at,
                name(kind)
            );
            for (field, value) in says {
                let _ = write!(line, ", {field} {}", said(value));
            }
            if body.len > 0 {
                let _ = write!(line, ": {}", preview(body, TEXT_BYTES));
            }
            let _ = writeln!(out, "{line}");
            let _ = writeln!(out, "  {}", appended(&hop.meta));
        }
        What::Response {
            workload,
            epoch,
            request,
            outcome,
            code,
            body,
        } => {
            let (step, index, request_epoch) = request;
            let detail = match (outcome.as_str(), code) {
                ("ok", _) => format!(", {} bytes: {}", body.len, preview(body, TEXT_BYTES)),
                (_, Some(code)) => format!(" {code}: {}", preview(body, TEXT_BYTES)),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "{}  response {outcome}{detail} by felixd's executor for workload {workload}, epoch {epoch}",
                hop.at
            );
            let _ = writeln!(
                out,
                "  it answers the effect request of step {step}, output {index}, epoch {request_epoch}, on {}",
                ninelives_reader::path::output_stream(workload)
            );
            let _ = writeln!(out, "  {}", appended(&hop.meta));
        }
        What::Step(step) => step_text(out, &hop.at.to_string(), &hop.meta, step),
    }
}

fn step_text(out: &mut String, at: &str, meta: &Meta, step: &Step) {
    let what = match &step.result {
        StepResult::Output {
            index,
            name,
            key,
            payload,
        } => {
            let key = key
                .as_ref()
                .map(|k| format!(" key {}", preview(k, TEXT_BYTES)))
                .unwrap_or_default();
            format!(
                "output {index} \"{name}\"{key} of step {} by workload {}, {} bytes: {}",
                step.step,
                step.workload,
                payload.len,
                preview(payload, TEXT_BYTES)
            )
        }
        StepResult::Rejection { code, detail } => format!(
            "rejection of step {} by workload {}, code {code}: {}",
            step.step,
            step.workload,
            preview(detail, TEXT_BYTES)
        ),
        StepResult::Request {
            index,
            kind,
            credential,
            target,
            key,
            held,
            body,
        } => {
            let credential = credential
                .as_ref()
                .map(|c| format!(" with credential {c}"))
                .unwrap_or_default();
            let target = target
                .as_ref()
                .map(|t| format!(" on {}", name(t)))
                .unwrap_or_default();
            let key = key
                .as_ref()
                .map(|k| format!(" under key {}", name(k)))
                .unwrap_or_default();
            let held = if *held {
                ", held at the bound on outstanding requests"
            } else {
                ""
            };
            format!(
                "effect request {index} {kind}{target}{key}{credential}{held} of step {} by workload {}, {} bytes: {}",
                step.step,
                step.workload,
                body.len,
                preview(body, TEXT_BYTES)
            )
        }
    };
    let _ = writeln!(out, "{at}  {what}");
    let _ = writeln!(out, "  {}, epoch {}", appended(meta), step.epoch);
    match &step.claim {
        Some(claim) => {
            let _ = writeln!(out, "  {}", claim_text(at, claim));
        }
        None => {
            let _ = writeln!(out, "  the claim of epoch {} was not found", step.epoch);
        }
    }
    if let Some(spec) = &step.spec {
        let from = match spec.from {
            SpecFrom::Record(offset) => format!("spec sys.specs@{offset}"),
            SpecFrom::Cache => {
                "spec from the workloads cache (the current spec, which may not be the one that ran)"
                    .to_owned()
            }
        };
        let admitted = spec
            .admitted
            .map(|a| format!(", admitted at wl.admission.out@{a}"))
            .unwrap_or_default();
        let _ = writeln!(
            out,
            "  {from}: module {}, inputs {}{admitted}",
            spec.module,
            spec.inputs.join(", ")
        );
    }
    match &step.via {
        Some(Via::Single { input }) => {
            let _ = writeln!(out, "  step {} read {input}", step.step);
        }
        Some(Via::Merge {
            entry,
            index,
            input,
            ..
        }) => {
            let _ = writeln!(
                out,
                "  step {} is merge entry {entry}: input {index}, {input}",
                step.step
            );
        }
        None => {}
    }
}

fn claim_text(at: &str, claim: &Claim) -> String {
    let stream = at.split_once('@').map_or(at, |(s, _)| s);
    let spec = claim
        .spec
        .map(|s| format!(", running sys.specs@{s}"))
        .unwrap_or_default();
    let by = claim.meta.publisher.as_ref().map_or_else(
        || "no publisher recorded".to_owned(),
        |p| format!("published by {}", preview(p, TEXT_BYTES)),
    );
    format!(
        "claimed at {stream}@{} by node {} ({by}){spec}",
        claim.offset,
        preview(&claim.node, TEXT_BYTES)
    )
}

/// Bytes in JSON: escaped text, hex, and the full length.
pub(crate) fn bytes_json(b: &Bytes) -> Value {
    let hex: String = b.kept.iter().map(|x| format!("{x:02x}")).collect();
    json!({ "text": escape(&b.kept), "hex": hex, "len": b.len })
}

fn meta_json(meta: &Meta) -> Value {
    json!({
        "appended": time(meta.timestamp_micros),
        "timestamp_micros": meta.timestamp_micros,
        "publisher": meta.publisher.as_ref().map(|p| escape(&p.kept)),
    })
}

/// The walk as one JSON object.
pub(crate) fn json(walk: &Walk) -> String {
    let hops: Vec<Value> = walk.hops.iter().map(hop_json).collect();
    let end = match &walk.end {
        End::Source => json!({ "reached": "source" }),
        End::Marker => json!({ "reached": "felixd-record" }),
        End::Response => json!({ "reached": "effect-response" }),
        End::Stopped { at, why } => json!({
            "stopped": escape(why.to_string().as_bytes()),
            "at": at.as_ref().map(ToString::to_string),
        }),
    };
    let value = json!({
        "start": walk.start.to_string(),
        "hops": hops,
        "end": end,
        "complete": walk.end.complete(),
    });
    value.to_string()
}

fn hop_json(hop: &Hop) -> Value {
    let what = match &hop.what {
        What::Source { payload } => json!({ "source": { "payload": bytes_json(payload) } }),
        What::Marker {
            workload,
            epoch,
            kind,
            says,
            body,
        } => {
            let says: serde_json::Map<String, Value> = says
                .iter()
                .map(|(field, value)| {
                    let value = match value {
                        Said::Word(word) => name(word).into(),
                        Said::Text(text) => bytes_json(text),
                    };
                    ((*field).to_owned(), value)
                })
                .collect();
            json!({ "felixd": { "workload": workload, "epoch": epoch, "kind": name(kind), "says": says, "body": bytes_json(body) } })
        }
        What::Response {
            workload,
            epoch,
            request,
            outcome,
            code,
            body,
        } => json!({ "response": {
            "workload": workload, "epoch": epoch,
            "request": { "step": request.0, "index": request.1, "epoch": request.2 },
            "outcome": outcome, "code": code, "body": bytes_json(body),
        }}),
        What::Step(step) => json!({ "step": step_json(step) }),
    };
    json!({ "at": hop.at.to_string(), "record": meta_json(&hop.meta), "is": what })
}

fn step_json(step: &Step) -> Value {
    let result = match &step.result {
        StepResult::Output {
            index,
            name,
            key,
            payload,
        } => json!({ "output": {
            "index": index, "name": name,
            "key": key.as_ref().map(bytes_json),
            "payload": bytes_json(payload),
        }}),
        StepResult::Rejection { code, detail } => {
            json!({ "rejection": { "code": code, "detail": bytes_json(detail) } })
        }
        StepResult::Request {
            index,
            kind,
            credential,
            target,
            key,
            held,
            body,
        } => json!({ "request": {
            "index": index, "kind": kind, "credential": credential,
            "target": target, "key": key, "held": held, "body": bytes_json(body),
        }}),
    };
    let claim = step.claim.as_ref().map(|c| {
        json!({
            "offset": c.offset, "node": bytes_json(&c.node),
            "spec": c.spec, "record": meta_json(&c.meta),
        })
    });
    let spec = step.spec.as_ref().map(|s| {
        let from = match s.from {
            SpecFrom::Record(offset) => json!({ "record": format!("sys.specs@{offset}") }),
            SpecFrom::Cache => json!("workloads-cache"),
        };
        json!({ "from": from, "module": s.module, "inputs": s.inputs, "admitted": s.admitted })
    });
    let via = step.via.as_ref().map(|v| match v {
        Via::Single { input } => json!({ "input": input.to_string() }),
        Via::Merge {
            entry,
            index,
            input,
            meta,
        } => json!({
            "merge_entry": entry.to_string(), "input_index": index,
            "input": input.to_string(), "entry_record": meta_json(meta),
        }),
    });
    json!({
        "workload": step.workload, "epoch": step.epoch, "step": step.step,
        "result": result, "claim": claim, "spec": spec, "via": via,
    })
}

/// State bytes shown, in text and JSON.
pub(crate) const STATE_BYTES: usize = 1 << 20;

/// The state, escaped and cut to [`STATE_BYTES`], and how many bytes more.
fn state_shown(state: &str) -> (String, usize) {
    let bytes = state.as_bytes();
    let shown = bytes
        .get(..STATE_BYTES.min(bytes.len()))
        .unwrap_or_default();
    (escape(shown), bytes.len().saturating_sub(shown.len()))
}

/// What a reader must know before taking the state for one the workload held.
fn notes(r: &Replayed) -> Vec<String> {
    let mut notes = Vec::new();
    if let Some(at) = r.provisional {
        notes.push(format!(
            "the upgrade at input {at} is provisional: no node runs that input until the \
             upgrade is confirmed or dropped, so no node has held this state"
        ));
    }
    for (range, abi) in &r.other_abis {
        notes.push(format!(
            "inputs {} below {} ran under determinism ABI {}; replayed under this build's {}, \
             not as they ran",
            range.start,
            range.end,
            name(abi),
            felixd_runtime::abi()
        ));
    }
    notes
}

/// A rebuilt state as text.
pub(crate) fn at_text(r: &Replayed) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "workload {}", name(&r.id));
    let last = r.end.checked_sub(1).map_or_else(
        || "before any input".to_owned(),
        |o| format!("after input {o}"),
    );
    let when = r
        .last_time
        .map_or_else(String::new, |t| format!(", appended {}", time(t)));
    let _ = writeln!(out, "state {last} of {}{when}", name(&r.feed));
    let _ = writeln!(out, "from {}, {} inputs run", r.start, r.steps);
    for (from, module) in &r.modules {
        let _ = writeln!(out, "module {} from input {from}", name(module));
    }
    let settings = stretches(&r.given, |g| &g.settings);
    if settings.iter().any(|(_, settings)| !settings.is_empty()) {
        for (from, settings) in settings {
            let _ = writeln!(out, "{} from input {from}", settings_line(settings));
        }
    }
    let names = stretches(&r.given, |g| &g.names);
    if names.iter().any(|(_, names)| !names.is_empty()) {
        for (from, names) in names {
            let _ = writeln!(out, "{} from input {from}", names_line(names));
        }
    }
    for note in notes(r) {
        let _ = writeln!(out, "note: {note}");
    }
    let (state, more) = state_shown(&r.state);
    if more == 0 {
        let _ = writeln!(out, "state:\n{state}");
    } else {
        let _ = writeln!(
            out,
            "state, first {STATE_BYTES} bytes of {}:\n{state}",
            r.state.len()
        );
    }
    out
}

/// One part of what a workload was given, from each input that changed it.
fn stretches<T: PartialEq>(given: &[(u64, Given)], part: impl Fn(&Given) -> &T) -> Vec<(u64, &T)> {
    let mut found: Vec<(u64, &T)> = Vec::new();
    for (from, given) in given {
        let part = part(given);
        if found.last().is_none_or(|(_, last)| *last != part) {
            found.push((*from, part));
        }
    }
    found
}

/// Names on one line, each with what it is bound to.
fn names_line(names: &GuestNames) -> String {
    if names.is_empty() {
        return "no names".to_owned();
    }
    let each: Vec<String> = names
        .iter()
        .map(|(name, binding)| format!("{name} {}", escape(binding.to.to_string().as_bytes())))
        .collect();
    format!("names {}", each.join(", "))
}

/// What a name is bound to, as a spec writes it.
fn bound_json(to: &Bound) -> Value {
    let text = |text: &String| escape(text.as_bytes());
    match to {
        Bound::Read(stream) => json!({ "read": text(stream) }),
        Bound::Ask(ask) => json!({ "ask": {
            "kind": text(&ask.kind),
            "target": ask.target.as_ref().map(text),
            "credential": ask.credential.as_ref().map(text),
        }}),
    }
}

/// Settings on one line. A spec holds no secret, so the values are shown.
fn settings_line(settings: &GuestSettings) -> String {
    if settings.is_empty() {
        return "no settings".to_owned();
    }
    let each: Vec<String> = settings
        .iter()
        .map(|(name, value)| format!("{name}=\"{}\"", escape(value.as_bytes())))
        .collect();
    format!("settings {}", each.join(", "))
}

/// A rebuilt state as one JSON object.
pub(crate) fn at_json(r: &Replayed) -> String {
    let (state, more) = state_shown(&r.state);
    let modules: Vec<Value> = r
        .modules
        .iter()
        .map(|(from, module)| json!({ "from": from, "module": name(module) }))
        .collect();
    let names: Vec<Value> = stretches(&r.given, |g| &g.names)
        .into_iter()
        .map(|(from, names)| {
            let each = names.iter();
            let each: serde_json::Map<String, Value> = each
                .map(|(name, binding)| (name.to_owned(), bound_json(&binding.to)))
                .collect();
            json!({ "from": from, "names": each })
        })
        .collect();
    let settings: Vec<Value> = stretches(&r.given, |g| &g.settings)
        .into_iter()
        .map(|(from, settings)| {
            let each = settings.iter();
            let each: serde_json::Map<String, Value> = each
                .map(|(name, value)| (name.to_owned(), json!(escape(value.as_bytes()))))
                .collect();
            json!({ "from": from, "settings": each })
        })
        .collect();
    let other_abis: Vec<Value> = r
        .other_abis
        .iter()
        .map(|(range, abi)| json!({ "from": range.start, "below": range.end, "abi": name(abi) }))
        .collect();
    json!({
        "workload": name(&r.id),
        "feed": name(&r.feed),
        "end": r.end,
        "last_appended": r.last_time.map(time),
        "start": r.start.to_string(),
        "snapshot_of": r.start.snapshot().map(|h| h.input_offset),
        "inputs_run": r.steps,
        "modules": modules,
        "settings": settings,
        "names": names,
        "provisional_upgrade": r.provisional,
        "abi": felixd_runtime::abi(),
        "other_abis": other_abis,
        "notes": notes(r),
        "state": { "shown": state, "len": r.state.len(), "cut": more > 0 },
        "complete": true,
    })
    .to_string()
}

/// Changed inputs a what-if lists, at most; the rest are counted. The
/// summary and the counts by output name cover every input.
pub(crate) const LISTED: usize = 1000;

fn counts(tally: &Tally) -> String {
    [
        (tally.changed, ChangeKind::Changed),
        (tally.added, ChangeKind::Added),
        (tally.removed, ChangeKind::Removed),
    ]
    .iter()
    .filter(|(n, _)| *n > 0)
    .map(|(n, kind)| format!("{n} {}", kind.as_str()))
    .collect::<Vec<_>>()
    .join(", ")
}

/// A what-if as text, as `felixd replay --what-if` prints it: a summary, a
/// line for each output name, then each changed input with its decisions
/// both ways, and the unanswered requests and withheld responses. Every
/// byte from the log or the module is escaped (I2).
pub(crate) fn whatif_text(c: &Compared, given: &str) -> String {
    let report = &c.report;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "workload {}, module {} ({})",
        name(&c.id),
        name(&c.module),
        escape(given.as_bytes())
    );
    if !c.set.is_empty() {
        let set = c
            .set
            .iter()
            .map(|(id, value)| format!("{id}={}", escape(value.as_bytes())));
        let _ = writeln!(out, "with {}", set.collect::<Vec<_>>().join(", "));
    }
    let _ = writeln!(
        out,
        "from {}, {} inputs run; feed {}",
        name(&c.start.to_string()),
        c.steps,
        name(&c.feed)
    );
    if let Some(asked) = c.asked_end {
        let _ = writeln!(
            out,
            "stopped at input {}, the last with a recorded decision; --to asked for input {}",
            report.end.saturating_sub(1),
            asked.saturating_sub(1)
        );
    }
    let span = format!("inputs {} below {}", report.from, report.end);
    if report.changed.is_empty() {
        let what = match &c.output {
            Some(output) => format!("every {} as recorded", name(output)),
            None => "every decision as recorded".to_owned(),
        };
        let _ = writeln!(out, "{span}: {} inputs, {what}", report.inputs);
    } else {
        let _ = writeln!(
            out,
            "{span}: {} inputs, {} with a changed decision; {}",
            report.inputs,
            report.changed.len(),
            counts(&report.total())
        );
        for (label, tally) in &report.tally {
            let _ = writeln!(out, "  {}: {}", name(label), counts(tally));
        }
    }
    if !report.unanswered.is_empty() || !report.withheld.is_empty() {
        let _ = writeln!(
            out,
            "{} requests unanswered, {} recorded responses withheld; changed decisions after the \
             first are marked",
            report.unanswered.len(),
            report.withheld.len()
        );
    }
    if let Some(calls) = &c.calls {
        by_call_text(&mut out, calls);
        return out;
    }
    for input in report.changed.iter().take(LISTED) {
        for change in &input.changes {
            let mut notes = vec![change.kind().as_str()];
            if change.unanswered {
                notes.push("unanswered");
            }
            if input.after_unanswered {
                notes.push("after an unanswered request");
            }
            let _ = writeln!(
                out,
                "input {} output {}{}: {}",
                input.input_offset,
                change.index,
                keyed(change),
                notes.join(", ")
            );
            if let Some(fields) = fields_changed(change) {
                for (field, before, after) in fields {
                    let _ = writeln!(out, "  {}: {before} -> {after}", name(&field));
                }
                continue;
            }
            if let Some(recorded) = &change.recorded {
                let _ = writeln!(out, "  recorded:  {}", name(&show(recorded)));
            }
            if let Some(candidate) = &change.candidate {
                let _ = writeln!(out, "  candidate: {}", name(&show(candidate)));
            }
        }
    }
    if let Some(more) = report.changed.len().checked_sub(LISTED).filter(|n| *n > 0) {
        let _ = writeln!(out, "and {more} more changed inputs, not listed");
    }
    for withheld in report.withheld.iter().take(LISTED) {
        let _ = writeln!(
            out,
            "withheld the response at {} to the request of input {} output {}",
            withheld.merge_offset, withheld.request.input_offset, withheld.request.index
        );
    }
    if let Some(more) = report.withheld.len().checked_sub(LISTED).filter(|n| *n > 0) {
        let _ = writeln!(out, "and {more} more withheld responses, not listed");
    }
    out
}

/// Which thing an output is about, by its name and key, when it has a key and
/// both sides are about the same one.
fn keyed(change: &Change) -> String {
    let of = |decision: &Option<Produced>| match decision {
        Some(Produced::Output { name, key, .. }) => Some((name.clone(), key.clone()?)),
        _ => None,
    };
    let (recorded, candidate) = (of(&change.recorded), of(&change.candidate));
    let same = recorded == candidate || recorded.is_none() || candidate.is_none();
    match recorded.or(candidate).filter(|_| same) {
        Some((output, key)) => format!(", {} {}", name(&output), escape(&key)),
        None => String::new(),
    }
}

/// The fields that differ between two records of one output under one key,
/// when both are JSON objects: each field with its value both ways, escaped.
/// `None` when they are something else, which is shown whole.
fn fields_changed(change: &Change) -> Option<Vec<(String, String, String)>> {
    let object = |decision: &Option<Produced>| match decision {
        Some(Produced::Output { name, key, payload }) => {
            let fields: serde_json::Map<String, Value> = serde_json::from_slice(payload).ok()?;
            Some(((name.clone(), key.clone()), fields))
        }
        _ => None,
    };
    let (of, before) = object(&change.recorded)?;
    let (as_well, after) = object(&change.candidate)?;
    if of != as_well {
        return None;
    }
    let said = |fields: &serde_json::Map<String, Value>, field: &String| match fields.get(field) {
        None => "nothing".to_owned(),
        Some(Value::String(text)) => escape(text.as_bytes()),
        Some(other) => escape(other.to_string().as_bytes()),
    };
    let mut names: Vec<&String> = before.keys().collect();
    names.extend(after.keys().filter(|name| !before.contains_key(*name)));
    let differ = names
        .into_iter()
        .filter(|n| before.get(*n) != after.get(*n));
    let fields: Vec<_> = differ
        .map(|field| (field.clone(), said(&before, field), said(&after, field)))
        .collect();
    // The same fields written another way: only the bytes differ.
    (!fields.is_empty()).then_some(fields)
}

/// The same call by call, in place of the changed inputs: the counts, then
/// each call that wasn't decided the same, with its answer both ways.
fn by_call_text(out: &mut String, calls: &ByCall) {
    let count = |verdict| calls.count(verdict);
    let another_way = count(Verdict::SameAnotherWay);
    let _ = write!(
        out,
        "{} calls: {} decided the same",
        calls.calls.len(),
        count(Verdict::Same).saturating_add(another_way)
    );
    if another_way > 0 {
        let _ = write!(out, " ({another_way} in another order)");
    }
    let _ = writeln!(
        out,
        ", {} decided differently, {} can't be told, {} failed",
        count(Verdict::Different),
        count(Verdict::CantTell),
        count(Verdict::Failed)
    );
    let _ = writeln!(
        out,
        "{} inputs belong to no call, {} of them with a changed decision",
        calls.between, calls.between_changed
    );
    if calls.earlier > 0 {
        let _ = writeln!(
            out,
            "{} calls came before it and are left out",
            calls.earlier
        );
    }
    let mut others = calls
        .calls
        .iter()
        .filter(|call| !matches!(call.verdict, Verdict::Same | Verdict::SameAnotherWay));
    for call in others.by_ref().take(LISTED) {
        let verdict = match call.verdict {
            Verdict::CantTell => "can't be told",
            Verdict::Failed => "failed",
            _ => "decided differently",
        };
        let key = match &call.key {
            Some(key) => format!(", key {}", name(key)),
            None => String::new(),
        };
        let inputs: Vec<String> = call.inputs.iter().take(16).map(u64::to_string).collect();
        let more = if call.inputs.len() > inputs.len() {
            ", ..."
        } else {
            ""
        };
        let _ = writeln!(
            out,
            "call {} from {}, {}{key}: {verdict} (inputs {}{more})",
            name(&call.id),
            name(&call.caller),
            name(&call.what),
            inputs.join(", ")
        );
        for (side, decisions) in [
            ("recorded: ", &call.recorded),
            ("candidate:", &call.candidate),
        ] {
            let answer = decisions.iter().find(|d| by_call::is_answer(d));
            let answer = answer.map_or_else(|| "no answer".to_owned(), show);
            let _ = writeln!(out, "  {side} {}", name(&answer));
        }
    }
    let more = others.count();
    if more > 0 {
        let _ = writeln!(out, "and {more} more calls, not listed");
    }
}

/// Every string in `value` escaped as [`escape`] does, so JSON output holds
/// only printable ASCII however a decoder shows a decision (I2).
pub(crate) fn escaped(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(escape(s.as_bytes())),
        Value::Array(items) => Value::Array(items.into_iter().map(escaped).collect()),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (escape(k.as_bytes()), escaped(v)))
                .collect(),
        ),
        other => other,
    }
}

/// A what-if as one JSON object: felixd-core's report, with the workload,
/// the module, where it started and how many inputs ran. Changed inputs and
/// withheld responses past [`LISTED`] are left out and counted.
pub(crate) fn whatif_json(c: &Compared, given: &str) -> String {
    let mut map = match c.report.to_json() {
        Value::Object(map) => map,
        other => serde_json::Map::from_iter([("report".to_owned(), other)]),
    };
    let mut cut = serde_json::Map::new();
    for key in ["changes", "withheld", "unanswered"] {
        if let Some(items) = map.get_mut(key).and_then(Value::as_array_mut)
            && let Some(more) = items.len().checked_sub(LISTED).filter(|n| *n > 0)
        {
            cut.insert(key.to_owned(), json!(more));
            items.truncate(LISTED);
        }
    }
    for (key, value) in [
        ("workload", json!(c.id)),
        ("module", json!(c.module)),
        ("module_given", json!(given)),
        ("set", json!(c.set.iter().collect::<BTreeMap<&str, &str>>())),
        ("only_output", json!(c.output)),
        ("started_from", json!(c.start.to_string())),
        (
            "snapshot_of",
            json!(c.start.snapshot().map(|h| h.input_offset)),
        ),
        ("feed", json!(c.feed)),
        ("inputs_run", json!(c.steps)),
        (
            "to_asked",
            json!(c.asked_end.map(|end| end.saturating_sub(1))),
        ),
        ("not_listed", Value::Object(cut)),
        ("complete", json!(true)),
    ] {
        map.insert(key.to_owned(), value);
    }
    if let Some(calls) = &c.calls {
        map.insert("calls".to_owned(), by_call_json(calls));
    }
    escaped(Value::Object(map)).to_string()
}

fn by_call_json(calls: &ByCall) -> Value {
    let others = calls.calls.iter().filter(|c| c.verdict != Verdict::Same);
    let not_listed = others.clone().count().saturating_sub(LISTED);
    let decisions = |all: &[Produced]| all.iter().map(decision_json).collect::<Vec<_>>();
    let listed: Vec<Value> = others
        .take(LISTED)
        .map(|call| {
            json!({
                "id": call.id,
                "caller": call.caller,
                "what": call.what,
                "key": call.key,
                "verdict": call.verdict.as_str(),
                "inputs": call.inputs,
                "sent_again": call.again,
                "recorded": decisions(&call.recorded),
                "candidate": decisions(&call.candidate),
            })
        })
        .collect();
    json!({
        "count": calls.calls.len(),
        "same": calls.count(Verdict::Same),
        "same_another_way": calls.count(Verdict::SameAnotherWay),
        "different": calls.count(Verdict::Different),
        "cant_tell": calls.count(Verdict::CantTell),
        "failed": calls.count(Verdict::Failed),
        "earlier": calls.earlier,
        "between": calls.between,
        "between_changed": calls.between_changed,
        "listed": listed,
        "not_listed": not_listed,
    })
}

/// What `fx run` asked and how admission settled it, for people. The reason
/// and detail are admission's, and escaped (I2).
pub(crate) fn run_text(s: &Submitted) -> String {
    let mut out = String::new();
    let id = escape(s.id.as_bytes());
    let _ = writeln!(out, "workload {id}");
    let _ = writeln!(out, "module {} ({} bytes)", s.module, s.bytes);
    let _ = writeln!(out, "request sys.intake:{}", s.request);
    settled_text(&mut out, &s.settled);
    for unchecked in &s.unchecked {
        let _ = writeln!(out, "not checked: {}", escape(unchecked.as_bytes()));
    }
    out
}

/// What admission answered, as the line that says so.
pub(crate) fn settled_text(out: &mut String, settled: &Settled) {
    match settled {
        Settled::Accepted { decision, record } => {
            let _ = writeln!(
                out,
                "accepted by wl.admission.out:{decision}, recorded at sys.specs:{record}"
            );
        }
        Settled::Rejected {
            decision,
            reason,
            detail,
        } => {
            let _ = writeln!(
                out,
                "rejected by wl.admission.out:{decision}: {}: {}",
                escape(reason.as_bytes()),
                escape(detail.as_bytes())
            );
        }
    }
}

/// [`settled_text`] as the fields of a JSON object.
pub(crate) fn settled_json(settled: &Settled) -> Value {
    match settled {
        Settled::Accepted { decision, record } => json!({
            "outcome": "accepted",
            "decision": decision,
            "record": record,
        }),
        Settled::Rejected {
            decision,
            reason,
            detail,
        } => json!({
            "outcome": "rejected",
            "decision": decision,
            "reason": reason,
            "detail": detail,
        }),
    }
}

/// [`run_text`] as one JSON object.
pub(crate) fn run_json(s: &Submitted) -> String {
    let settled = settled_json(&s.settled);
    let mut value = json!({
        "workload": s.id,
        "module": s.module,
        "bytes": s.bytes,
        "request": s.request,
        "unchecked": s.unchecked,
        "complete": true,
    });
    if let (Value::Object(map), Value::Object(more)) = (&mut value, settled) {
        map.extend(more);
    }
    escaped(value).to_string()
}

/// Why `fx run` stopped, as one JSON object, with the `sys.intake` offset it
/// asked at when it got that far.
pub(crate) fn run_stopped_json(why: &str, request: Option<u64>) -> String {
    json!({ "stopped": escape(why.as_bytes()), "request": request, "complete": false }).to_string()
}

/// Why a command stopped, as one JSON object.
pub(crate) fn stopped_json(why: &str) -> String {
    json!({ "stopped": escape(why.as_bytes()), "complete": false }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ninelives_reader::path::parse_at;
    use ninelives_reader::testing::{effects_pipeline, entry, fixture, pipeline, run};
    use ninelives_reader::walk::{Limits, why};

    #[test]
    fn fx_run_prints_admissions_words_escaped() {
        let mut submitted = Submitted {
            id: "stats".to_owned(),
            module: "a".repeat(64),
            bytes: 9,
            request: 4,
            settled: Settled::Accepted {
                decision: 7,
                record: 12,
            },
            unchecked: vec![],
        };
        assert_eq!(
            run_text(&submitted),
            format!(
                "workload stats\nmodule {} (9 bytes)\nrequest sys.intake:4\n\
                 accepted by wl.admission.out:7, recorded at sys.specs:12\n",
                "a".repeat(64)
            )
        );
        let j: Value = serde_json::from_str(&run_json(&submitted)).unwrap();
        assert_eq!(j["outcome"], "accepted");
        assert_eq!(
            (j["request"].as_u64(), j["record"].as_u64()),
            (Some(4), Some(12))
        );
        submitted.unchecked = vec!["whether a machine\x1b can run it".to_owned()];
        assert!(run_text(&submitted).ends_with("not checked: whether a machine\\x1b can run it\n"));
        let j: Value = serde_json::from_str(&run_json(&submitted)).unwrap();
        assert_eq!(j["unchecked"][0], "whether a machine\\x1b can run it");
        submitted.unchecked.clear();
        submitted.settled = Settled::Rejected {
            decision: 7,
            reason: "not_owner".to_owned(),
            detail: "owned by bob\x1b[2J".to_owned(),
        };
        let text = run_text(&submitted);
        assert!(
            text.ends_with("rejected by wl.admission.out:7: not_owner: owned by bob\\x1b[2J\n")
        );
        assert!(!text.contains('\x1b'));
        let j: Value = serde_json::from_str(&run_json(&submitted)).unwrap();
        assert_eq!(j["detail"], "owned by bob\\x1b[2J");
        let j: Value = serde_json::from_str(&run_stopped_json("no answer\x1b", Some(2))).unwrap();
        assert_eq!(
            (j["request"].as_u64(), j["complete"].as_bool()),
            (Some(2), Some(false))
        );
        assert_eq!(j["stopped"], "no answer\\x1b");
        let j: Value = serde_json::from_str(&run_stopped_json("no admission", None)).unwrap();
        assert!(j["request"].is_null());
    }

    #[test]
    fn i2_every_byte_value_escapes_to_printable_ascii() {
        let all: Vec<u8> = (0..=255).collect();
        let escaped = escape(&all);
        assert!(escaped.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        assert!(escaped.contains("\\x1b"));
        assert!(escaped.contains("\\x5c"));
        assert!(escaped.contains("\\x7f"));
        assert!(escaped.contains("\\x0a"));
        assert_eq!(escape(b"21.5 ok"), "21.5 ok");
    }

    #[test]
    fn i2_text_output_is_printable_ascii_and_line_feeds() {
        let log = pipeline();
        let walk = run(why(
            &log,
            parse_at("/proc/alerts@1").unwrap(),
            Limits::default(),
        ));
        let out = text(&walk);
        assert!(
            out.bytes()
                .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "{out}"
        );
        // The payload's escape sequence is shown, not sent.
        assert!(out.contains("\\x1b[31mhot\\x07"), "{out}");
        assert!(out.contains("reached a record no workload wrote"));
        let json = json(&walk);
        assert!(json.is_ascii());
        assert!(!json.contains('\u{1b}'));
        let parsed: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["complete"], true);
        assert_eq!(parsed["hops"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn effects_are_shown_with_what_they_asked_and_what_came_back() {
        let log = effects_pipeline();
        let walked = |at: &str| run(why(&log, parse_at(at).unwrap(), Limits::default()));
        let answer = walked("/proc/weather@2");
        let out = text(&answer);
        assert!(out.contains("response ok"), "{out}");
        assert!(
            out.contains("effect request of step 30, output 1, epoch 6, on wl.weather.out"),
            "{out}"
        );
        let parsed: Value = serde_json::from_str(&json(&answer)).unwrap();
        assert_eq!(parsed["end"]["reached"], "effect-response");
        assert_eq!(parsed["hops"][1]["is"]["response"]["request"]["step"], 30);
        let out = text(&walked("/proc/weather@1"));
        assert!(
            out.contains("effect request 1 felixd:http/fetch@0.1.0 with credential weather-api"),
            "{out}"
        );
    }

    #[test]
    fn a_request_is_shown_with_its_target_and_key() {
        let mut log = effects_pipeline();
        log.put("wl.weather.merge", 32, entry(6, 0, 7));
        log.put("wl.weather.out", 3, fixture("effect-request-addressed"));
        let w = run(why(
            &log,
            parse_at("/proc/weather@3").unwrap(),
            Limits::default(),
        ));
        let out = text(&w);
        assert!(
            out.contains(
                "effect request 0 acme:vm/start@0.1.0 on vm/7f3c under key vm/7f3c/start/4"
            ),
            "{out}"
        );
        let parsed: Value = serde_json::from_str(&json(&w)).unwrap();
        assert!(json(&w).contains(r#""target":"vm/7f3c""#), "{parsed}");
    }

    #[test]
    fn i2_a_spec_cannot_add_lines_to_the_answer() {
        // Refused by felixd's decoder, whose error quotes the input's name.
        let forged = "x\\nreached a record no workload wrote";
        let spec = format!(
            r#"{{"format":1,"id":"stats","spec":{{"module":"{}","inputs":["{forged}","{forged}"],"output":"wl.stats.out","state":"running"}}}}"#,
            "a".repeat(64)
        );
        let mut log = pipeline();
        for records in log.streams.get_mut("sys.specs").into_iter() {
            for record in records {
                record.payload = spec.clone().into_bytes();
            }
        }
        for value in log.caches.values_mut() {
            *value = spec.clone().into_bytes();
        }
        let walked = run(why(
            &log,
            parse_at("/proc/stats@1").unwrap(),
            Limits::default(),
        ));
        let out = text(&walked);
        assert!(out.contains("stopped at"), "{out}");
        assert!(
            !out.lines()
                .any(|l| l.starts_with("reached a record no workload wrote")),
            "{out}"
        );
        assert!(!json(&walked).contains("\\nreached"), "{}", json(&walked));
    }

    #[test]
    fn what_felixd_wrote_is_shown_with_its_fields() {
        let mut log = pipeline();
        log.put("wl.stats.out", 2, fixture("needs-operator"));
        let w = run(why(
            &log,
            parse_at("/proc/stats@2").unwrap(),
            Limits::default(),
        ));
        let out = text(&w);
        assert!(
            out.contains("a needs-operator record by felixd for workload stats, epoch 3, reason module missing, spec 17"),
            "{out}"
        );
        let parsed: Value = serde_json::from_str(&json(&w)).unwrap();
        assert_eq!(
            parsed["hops"][0]["is"]["felixd"]["says"]["reason"],
            "module missing"
        );
    }

    #[test]
    fn i2_a_nodes_name_is_cut_and_cannot_pass_for_a_field() {
        assert_eq!(said(&Said::Word("17".into())), "17");
        let text = |b: &[u8]| said(&Said::Text(Bytes::of(b)));
        assert_eq!(text(b"node-a"), "\"node-a\"");
        assert_eq!(text(b"a\", spec 99\n"), "\"a\\x22, spec 99\\x0a\"");
        assert_eq!(text(&[b'n'; 9000]), format!("\"{}\"...", "n".repeat(64)));
    }

    #[test]
    fn i2_payloads_are_cut() {
        let big = Bytes {
            kept: vec![b'a'; 4096],
            len: 1_000_000,
        };
        let shown = preview(&big, TEXT_BYTES);
        assert_eq!(
            shown,
            format!("\"{}\" and 999936 bytes more", "a".repeat(64))
        );
        let j = bytes_json(&big);
        assert_eq!(j["len"], 1_000_000);
        assert_eq!(j["hex"].as_str().unwrap().len(), 8192);
    }

    #[test]
    fn times_are_rfc3339_utc() {
        assert_eq!(time(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(time(1_700_000_000_000_000), "2023-11-14T22:13:20.000000Z");
        assert_eq!(time(951_782_400_000_001), "2000-02-29T00:00:00.000001Z");
        assert!(time(u64::MAX).starts_with("586524-"));
    }

    #[test]
    fn i2_a_workloads_state_is_escaped_and_cut() {
        use felixd_core::replay::{Initial, Start};
        let replayed = |state: String| Replayed {
            id: "stats".into(),
            feed: "in".into(),
            end: 42,
            last_time: Some(1_792_850_520_000_000),
            start: Start::Initial(Initial::NoSnapshot),
            steps: 42,
            modules: vec![(0, "ab".repeat(32))],
            given: vec![(0, Given::default())],
            provisional: None,
            other_abis: Vec::new(),
            state,
        };
        let hostile = replayed("\u{1b}]52;c;x\u{7}\u{1b}[2Jok\u{202e}".into());
        let text = at_text(&hostile);
        assert!(
            text.bytes()
                .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "{text}"
        );
        assert!(text.contains("state after input 41 of in, appended 2026-10-24T14:02:00.000000Z"));
        assert!(text.contains("from the initial state, 42 inputs run"));
        let json: Value = serde_json::from_str(&at_json(&hostile)).unwrap();
        assert!(json["state"]["shown"].as_str().unwrap().is_ascii());
        assert_eq!(json["complete"], true);
        assert_eq!(json["snapshot_of"], Value::Null);

        // Names from the log, with a C0, a C1 and a bidi control, and DEL.
        let bad = "x\u{1b}[31m\u{9b}2J\u{202e}\u{7f}\\";
        let shown = "x\\x1b[31m\\xc2\\x9b2J\\xe2\\x80\\xae\\x7f\\x5c";
        let mut named = replayed("{}".into());
        named.id = bad.into();
        named.feed = bad.into();
        named.modules = vec![(0, bad.into())];
        named.other_abis = vec![(0..4, bad.into())];
        let text = at_text(&named);
        assert!(
            text.bytes()
                .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b)),
            "{text}"
        );
        assert_eq!(text.matches(shown).count(), 4, "{text}");
        let json: Value = serde_json::from_str(&at_json(&named)).unwrap();
        for value in [
            &json["workload"],
            &json["feed"],
            &json["modules"][0]["module"],
            &json["other_abis"][0]["abi"],
        ] {
            assert_eq!(value, shown);
        }
        assert!(json["notes"][0].as_str().unwrap().contains(shown));

        let large = replayed("x".repeat(STATE_BYTES + 10));
        assert!(at_text(&large).contains(&format!("first {STATE_BYTES} bytes of")));
        let json: Value = serde_json::from_str(&at_json(&large)).unwrap();
        assert_eq!(json["state"]["cut"], true);
        assert_eq!(json["state"]["shown"].as_str().unwrap().len(), STATE_BYTES);

        let stopped: Value = serde_json::from_str(&stopped_json("no \u{1b}[31m")).unwrap();
        assert_eq!(stopped["complete"], false);
        assert!(stopped["stopped"].as_str().unwrap().is_ascii());
    }
}
