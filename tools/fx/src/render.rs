//! Printing a walk, as text for people or JSON for programs.
//!
//! Every byte that came from the log is escaped (I2): records are written by
//! workloads that may be hostile, and a record must not drive the reader's
//! terminal. Text output is printable ASCII and line feeds only.

use std::fmt::Write as _;

use serde_json::{Value, json};

use crate::walk::{Bytes, Claim, End, Hop, Meta, SpecFrom, Step, StepResult, Via, Walk, What};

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

/// At most `max` bytes of `b`, escaped, and how many more there were.
fn preview(b: &Bytes, max: usize) -> String {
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

fn appended(meta: &Meta) -> String {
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
        End::Stopped { at: Some(at), why } => writeln!(out, "stopped at {at}: {why}"),
        End::Stopped { at: None, why } => writeln!(out, "stopped: {why}"),
    };
    // Names and errors are checked or escaped where they are made; this
    // keeps the promise whatever reached here.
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
            body,
        } => {
            let _ = writeln!(
                out,
                "{}  {kind} by felixd for workload {workload}, epoch {epoch}: {}",
                hop.at,
                preview(body, TEXT_BYTES)
            );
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
                crate::path::output_stream(workload)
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
            held,
            body,
        } => {
            let credential = credential
                .as_ref()
                .map(|c| format!(" with credential {c}"))
                .unwrap_or_default();
            let held = if *held {
                ", held at the bound on outstanding requests"
            } else {
                ""
            };
            format!(
                "effect request {index} {kind}{credential}{held} of step {} by workload {}, {} bytes: {}",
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
fn bytes_json(b: &Bytes) -> Value {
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
            body,
        } => {
            json!({ "felixd": { "workload": workload, "epoch": epoch, "kind": kind, "body": bytes_json(body) } })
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
            held,
            body,
        } => json!({ "request": {
            "index": index, "kind": kind, "credential": credential,
            "held": held, "body": bytes_json(body),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::parse_at;
    use crate::walk::tests::{pipeline, run};
    use crate::walk::{Limits, why};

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
}
