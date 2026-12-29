//! `fx cat <path>`: what a path names, shown. A stream's latest records, a
//! workload's latest outputs, or a cache entry's value (fx.md, `fx cat`).
//!
//! The path resolves as `fx ls` resolves it: fx's own paths with no read,
//! any other in the principal's view and then the root view. It reads only
//! (I1), through the same interface as `fx ls` and `fx why`.

use std::fmt::Write as _;

use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use serde_json::{Value, json};

use crate::ls::{self, Viewer};
use crate::render::{TEXT_BYTES, appended, bytes_json, escape, escaped, preview, time};
use ninelives_reader::cluster::Caches;
use ninelives_reader::error::said;
use ninelives_reader::names::{self as tree, Bound, Names};
use ninelives_reader::path::{Space, StreamRef};
use ninelives_reader::records::unserved;
use ninelives_reader::walk::{self, Bytes, Log, Meta, ReadError};
use nl_names::Target;

/// Records shown unless `--last` says otherwise.
pub(crate) const LAST: u64 = 10;
/// The most records `--last` takes.
pub(crate) const MAX_LAST: u64 = 1_000;

/// How a path was resolved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Through {
    /// One of fx's own paths, mapped with no read.
    BuiltIn,
    /// A name in the tree, and where the tree came from.
    Name { bound: Bound, names: Names },
    /// One of #505's computed paths, and what it points at in words.
    Computed { points: String },
}

/// What `fx cat` shows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Catted {
    /// The path as asked.
    pub(crate) path: String,
    pub(crate) through: Through,
    pub(crate) shown: Shown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Shown {
    /// The latest records of a stream: offsets `from..tail`, those Felix
    /// still holds. `workload` names the workload whose output stream it
    /// is, whose records are decoded as felixd writes them.
    Records {
        stream: StreamRef,
        workload: Option<String>,
        from: u64,
        tail: u64,
        records: Vec<Line>,
    },
    /// A cache entry's value.
    Value {
        cache: String,
        key: String,
        value: Bytes,
    },
}

/// One record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Line {
    pub(crate) offset: u64,
    pub(crate) meta: Meta,
    pub(crate) what: What,
}

/// A record, as far as fx reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum What {
    /// A record of a stream no workload writes: its bytes.
    Payload(Bytes),
    /// A workload's output.
    Output {
        step: u64,
        index: u32,
        epoch: u64,
        name: String,
        key: Option<Bytes>,
        payload: Bytes,
    },
    /// A workload's rejection of an input.
    Rejection {
        step: u64,
        epoch: u64,
        code: u32,
        detail: Bytes,
    },
    /// A workload's effect request.
    Request {
        step: u64,
        index: u32,
        epoch: u64,
        kind: String,
        body: Bytes,
    },
    /// A record felixd wrote itself, such as a claim; `fx why` on it says
    /// more.
    Felixd { epoch: u64, kind: &'static str },
    /// A record on an output stream that does not decode.
    Undecoded(String),
}

/// What `fx cat` can show for `path` before reading anything: one name, or
/// one of fx's own paths and its stream. A directory, or a computed path, is
/// refused.
pub(crate) fn check(path: &str) -> Result<Option<StreamRef>, String> {
    match ls::parse(path)? {
        ls::Ask::Stream(_, stream) => Ok(Some(stream)),
        ls::Ask::Path(_) => Ok(None),
        ls::Ask::Dir(_) | ls::Ask::BuiltInDir(_) => Err(format!(
            "{} is a directory; fx ls lists it, and fx cat shows one name",
            escape(path.as_bytes())
        )),
        ls::Ask::Computed(top) => Err(format!(
            "/{top}/ is computed, not bound, and its paths (#505) are not built yet"
        )),
    }
}

/// The stream or cache entry a path names, and how it was resolved.
async fn resolve<L: Log>(log: &L, viewer: Viewer, path: &str) -> Result<(Through, Target), String> {
    if let Some(stream) = check(path)? {
        return Ok((Through::BuiltIn, stream_target(&stream)));
    }
    let text = path;
    let names = tree::read(log).await.map_err(|e| e.to_string())?;
    let Names::Read(read) = &names else {
        return Err(format!(
            "the name service isn't running in this namespace (no workload {} in the \
             workloads cache), so only fx's own paths resolve: /proc/<id>, /stream/<name> and \
             /sys/<name>",
            tree::WORKLOAD
        ));
    };
    let own = viewer.view.as_deref();
    let Some(bound) = tree::resolve(&read.tree, own, text) else {
        let views = if own.is_some() {
            "in your view or the root view"
        } else {
            "in the root view"
        };
        return Err(format!("{text} is not bound {views}"));
    };
    let target = bound.entry.target.clone();
    Ok((Through::Name { bound, names }, target))
}

/// The target fx's own path names: a stream, or a workload for an output
/// stream. A system stream is a stream too, in the system namespace.
fn stream_target(stream: &StreamRef) -> Target {
    match stream.output_of() {
        Some(id) => Target::Workload {
            workload: id.to_owned(),
        },
        None => Target::Stream {
            stream: stream.name.clone(),
        },
    }
}

/// Resolves `path` as `viewer` and shows what it names: the last `last`
/// records of a stream or a workload's output stream, or a cache entry's
/// value.
pub(crate) async fn cat<L: Log + Caches>(
    log: &L,
    viewer: Viewer,
    path: &str,
    last: u64,
) -> Result<Catted, String> {
    let (through, target) = resolve(log, viewer, path).await?;
    let shown = match &target {
        Target::Stream { stream } => records(log, StreamRef::named(stream), None, last).await?,
        Target::Workload { workload } => {
            let stream = StreamRef::named(&names::output_stream(workload));
            records(log, stream, Some(workload.clone()), last).await?
        }
        Target::Cache { cache, key } => match log.cache_get(cache, key).await {
            Ok(Some(value)) => Shown::Value {
                cache: cache.clone(),
                key: key.clone(),
                value: Bytes::of(&value),
            },
            Ok(None) => {
                return Err(format!(
                    "cache {} holds no key {}: the name points at an entry that is not there",
                    escape(cache.as_bytes()),
                    escape(key.as_bytes())
                ));
            }
            Err(error) => {
                return Err(format!(
                    "read key {} of cache {}: {:#}",
                    escape(key.as_bytes()),
                    escape(cache.as_bytes()),
                    said(error)
                ));
            }
        },
    };
    Ok(Catted {
        path: path.to_owned(),
        through,
        shown,
    })
}

/// The last `last` records of `stream`, or those Felix still holds of them.
async fn records<L: Log + Caches>(
    log: &L,
    stream: StreamRef,
    workload: Option<String>,
    last: u64,
) -> Result<Shown, String> {
    let tail = match log.tail(&stream).await {
        Ok(tail) => tail,
        Err(ReadError::NoStream | ReadError::Unassigned) => {
            return Err(format!(
                "Felix knows no stream {}: the name points at a stream that does not exist, or no \
                 broker serves it yet",
                escape(stream.name.as_bytes())
            ));
        }
        Err(ReadError::NotReady(why)) => {
            let why = match &workload {
                // One that never started has no records to serve.
                Some(workload) => unserved(log, workload, why).await,
                None => format!("no storage machine serves it right now: {why}"),
            };
            return Err(format!(
                "read {}: {}",
                escape(stream.name.as_bytes()),
                escape(why.as_bytes())
            ));
        }
        Err(error) => {
            return Err(format!(
                "read where {} ends: {:#}",
                escape(stream.name.as_bytes()),
                said(error)
            ));
        }
    };
    let mut from = tail.saturating_sub(last);
    let got = match walk::read(log, &stream, from, tail).await {
        Err(ReadError::Trimmed { oldest }) if oldest > from => {
            from = oldest.min(tail);
            walk::read(log, &stream, from, tail).await
        }
        got => got,
    };
    let got = got.map_err(|error| {
        format!(
            "read {} from offset {from}: {:#}",
            escape(stream.name.as_bytes()),
            said(error)
        )
    })?;
    let records = got
        .into_iter()
        .map(|rec| Line {
            offset: rec.offset,
            meta: Meta {
                timestamp_micros: rec.timestamp_micros,
                publisher: rec.publisher.as_deref().map(|p| Bytes::of(p.as_bytes())),
            },
            what: match workload {
                Some(_) => decoded(&rec.payload),
                None => What::Payload(Bytes::of(&rec.payload)),
            },
        })
        .collect();
    Ok(Shown::Records {
        stream,
        workload,
        from,
        tail,
        records,
    })
}

/// An output stream's record, decoded with felixd-core's decoder.
pub(crate) fn decoded(payload: &[u8]) -> What {
    let record = match output::decode(payload) {
        Ok(record) => record,
        Err(error) => return What::Undecoded(format!("{error:?}")),
    };
    let epoch = record.epoch();
    match record {
        OutRecord::Output(written, addressed) => What::Output {
            step: written.header.input_offset,
            index: written.header.index,
            epoch,
            name: addressed.name.to_owned(),
            key: addressed.key.map(Bytes::of),
            payload: Bytes::of(addressed.payload),
        },
        OutRecord::Rejection(written, rejected) => What::Rejection {
            step: written.header.input_offset,
            epoch,
            code: rejected.code,
            detail: Bytes::of(rejected.detail),
        },
        OutRecord::Request(written, requested) => What::Request {
            step: written.header.input_offset,
            index: written.header.index,
            epoch,
            kind: requested.kind.to_owned(),
            body: Bytes::of(requested.body),
        },
        OutRecord::Claim { .. } => What::Felixd {
            epoch,
            kind: "claim",
        },
        OutRecord::Failure { .. } => What::Felixd {
            epoch,
            kind: "failure",
        },
        OutRecord::NeedsOperator { .. } => What::Felixd {
            epoch,
            kind: "needs-operator",
        },
        OutRecord::Trim { .. } => What::Felixd {
            epoch,
            kind: "trim",
        },
        OutRecord::Degraded { .. } => What::Felixd {
            epoch,
            kind: "degraded",
        },
        OutRecord::Divergence { .. } => What::Felixd {
            epoch,
            kind: "divergence",
        },
        OutRecord::HostTrap { .. } => What::Felixd {
            epoch,
            kind: "host trap",
        },
    }
}

fn target_words(target: &Target) -> String {
    match target {
        Target::Stream { stream } => format!("stream {}", escape(stream.as_bytes())),
        Target::Workload { workload } => format!("workload {}", escape(workload.as_bytes())),
        Target::Cache { cache, key } => format!(
            "cache {} key {}",
            escape(cache.as_bytes()),
            escape(key.as_bytes())
        ),
    }
}

/// The first line: the path, what it names and how it was resolved.
fn heading(c: &Catted) -> String {
    let what = match &c.shown {
        Shown::Records {
            stream, workload, ..
        } => match (workload, stream.space) {
            (Some(id), _) => format!(
                "workload {}, its outputs on stream {}",
                escape(id.as_bytes()),
                escape(stream.name.as_bytes())
            ),
            (None, Space::System) => format!("system stream {}", escape(stream.name.as_bytes())),
            (None, Space::Workload) => format!("stream {}", escape(stream.name.as_bytes())),
        },
        Shown::Value { cache, key, .. } => format!(
            "cache {} key {}",
            escape(cache.as_bytes()),
            escape(key.as_bytes())
        ),
    };
    let how = match &c.through {
        Through::BuiltIn => "fx's own path".to_owned(),
        Through::Computed { points } => format!("computed: {points}"),
        Through::Name { bound, .. } => format!(
            "{} view, bound to {} by {} at sys.names.in@{}{}",
            bound.seen.word(),
            target_words(&bound.entry.target),
            escape(bound.entry.bound_by.as_bytes()),
            bound.entry.request,
            if bound.shadows_root {
                ", over the root view's"
            } else {
                ""
            }
        ),
    };
    format!("{}  {what}  ({how})", escape(c.path.as_bytes()))
}

fn line_text(out: &mut String, line: &Line) {
    let what = match &line.what {
        What::Payload(payload) => {
            format!("{} bytes: {}", payload.len, preview(payload, TEXT_BYTES))
        }
        What::Output {
            step,
            index,
            epoch,
            name,
            key,
            payload,
        } => {
            let key = key
                .as_ref()
                .map(|k| format!(" key {}", preview(k, TEXT_BYTES)))
                .unwrap_or_default();
            format!(
                "output {index} \"{}\"{key} of step {step}, epoch {epoch}, {} bytes: {}",
                escape(name.as_bytes()),
                payload.len,
                preview(payload, TEXT_BYTES)
            )
        }
        What::Rejection {
            step,
            epoch,
            code,
            detail,
        } => format!(
            "rejection of step {step}, epoch {epoch}, code {code}: {}",
            preview(detail, TEXT_BYTES)
        ),
        What::Request {
            step,
            index,
            epoch,
            kind,
            body,
        } => format!(
            "effect request {index} {} of step {step}, epoch {epoch}, {} bytes: {}",
            escape(kind.as_bytes()),
            body.len,
            preview(body, TEXT_BYTES)
        ),
        What::Felixd { epoch, kind } => format!("{kind} by felixd, epoch {epoch}"),
        What::Undecoded(why) => format!("does not decode: {}", escape(why.as_bytes())),
    };
    let _ = writeln!(out, "@{}  {what}", line.offset);
    let _ = writeln!(out, "  {}", appended(&line.meta));
}

/// What `fx cat` found, as text for people. Every byte from the log is
/// escaped and cut as I2 says.
pub(crate) fn text(c: &Catted) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", heading(c));
    match &c.shown {
        Shown::Records {
            stream,
            workload,
            tail,
            records,
            ..
        } => {
            let name = escape(stream.name.as_bytes());
            if records.is_empty() {
                let _ = writeln!(out, "no records: {name} ends at offset {tail}");
            }
            for line in records {
                line_text(&mut out, line);
            }
            if let (Some(first), Some(last)) = (records.first(), records.last()) {
                let count = records.len();
                let plural = if count == 1 { "" } else { "s" };
                let path = match (workload, stream.space) {
                    (Some(id), _) => format!("/proc/{}", escape(id.as_bytes())),
                    (None, Space::Workload) => format!("/stream/{name}"),
                    (None, Space::System) => format!(
                        "/sys/{}",
                        escape(stream.name.trim_start_matches("sys.").as_bytes())
                    ),
                };
                let _ = writeln!(
                    out,
                    "{count} record{plural} of {name}, offsets {} to {}, which ends at {tail}; \
                     fx why {path}@<offset> says where one came from",
                    first.offset, last.offset
                );
            }
        }
        Shown::Value { value, .. } => {
            let _ = writeln!(out, "{} bytes: {}", value.len, preview(value, TEXT_BYTES));
        }
    }
    out
}

fn line_json(line: &Line) -> Value {
    let what = match &line.what {
        What::Payload(payload) => json!({ "kind": "record", "payload": bytes_json(payload) }),
        What::Output {
            step,
            index,
            epoch,
            name,
            key,
            payload,
        } => json!({
            "kind": "output",
            "step": step,
            "index": index,
            "epoch": epoch,
            "name": escape(name.as_bytes()),
            "key": key.as_ref().map(bytes_json),
            "payload": bytes_json(payload),
        }),
        What::Rejection {
            step,
            epoch,
            code,
            detail,
        } => json!({
            "kind": "rejection",
            "step": step,
            "epoch": epoch,
            "code": code,
            "detail": bytes_json(detail),
        }),
        What::Request {
            step,
            index,
            epoch,
            kind,
            body,
        } => json!({
            "kind": "request",
            "step": step,
            "index": index,
            "epoch": epoch,
            "effect": escape(kind.as_bytes()),
            "body": bytes_json(body),
        }),
        What::Felixd { epoch, kind } => json!({ "kind": kind, "epoch": epoch }),
        What::Undecoded(why) => json!({ "kind": "undecoded", "why": escape(why.as_bytes()) }),
    };
    let mut value = json!({
        "offset": line.offset,
        "appended": time(line.meta.timestamp_micros),
        "timestamp_micros": line.meta.timestamp_micros,
        "publisher": line.meta.publisher.as_ref().map(|p| escape(&p.kept)),
    });
    if let (Value::Object(map), Value::Object(more)) = (&mut value, what) {
        map.extend(more);
    }
    value
}

/// What `fx cat` found, as one JSON object, every string escaped (I2):
/// names and the tree's strings as [`escape`] does, and bytes from records
/// and values as `fx why` shows them, escaped text, hex and full length.
pub(crate) fn json(c: &Catted) -> String {
    let through = escaped(match &c.through {
        Through::BuiltIn => json!({ "kind": "built-in" }),
        Through::Computed { points } => json!({ "kind": "computed", "points": points }),
        Through::Name { bound, .. } => json!({
            "kind": "name",
            "view": bound.seen.word(),
            "target": serde_json::to_value(&bound.entry.target).unwrap_or(Value::Null),
            "bound_by": bound.entry.bound_by,
            "request": bound.entry.request,
            "shadows_root": bound.shadows_root,
        }),
    });
    let shown = match &c.shown {
        Shown::Records {
            stream,
            workload,
            from,
            tail,
            records,
        } => json!({
            "stream": escape(stream.name.as_bytes()),
            "space": match stream.space {
                Space::Workload => "workload",
                Space::System => "system",
            },
            "workload": workload.as_deref().map(|w| escape(w.as_bytes())),
            "from": from,
            "tail": tail,
            "records": records.iter().map(line_json).collect::<Vec<_>>(),
        }),
        Shown::Value { cache, key, value } => json!({
            "cache": escape(cache.as_bytes()),
            "key": escape(key.as_bytes()),
            "value": bytes_json(value),
        }),
    };
    let mut value = json!({
        "path": escape(c.path.as_bytes()),
        "through": through,
        "complete": true,
    });
    if let (Value::Object(map), Value::Object(more)) = (&mut value, shown) {
        map.extend(more);
    }
    value.to_string()
}

#[cfg(test)]
mod tests;
