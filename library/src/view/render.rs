//! Pure JSON serialization of a library [`Entry`] into a view record.
//! Shared between the runtime crate (`view::json`) and `library/build.rs`
//! (which pre-serializes static shipped entries so `system/library` does not
//! spend per-step Wasm fuel building and escaping 24+ JSON trees on step 0).

use serde_json::{Map, Value, json};

use crate::entry::{Entry, Example, Kind, Program, Setting, Source, Watch};
use crate::rule::{Healthy, Op};

/// Whether an entry can be started, and why not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Offered,
    /// No new starts; what runs keeps running.
    Withdrawn {
        why: String,
        instead: Option<String>,
    },
    /// As withdrawn, and what runs from it needs a person.
    Blocked {
        why: String,
        instead: Option<String>,
    },
}

/// `entry` in `state`, accepted here at `since` (RFC 3339, UTC). The fields
/// up to `needs-client` are the envelope, which every client can show.
pub fn json(entry: &Entry, state: &State, since: &str) -> Value {
    let (word, why, instead) = match state {
        State::Offered => ("offered", None, None),
        State::Withdrawn { why, instead } => ("withdrawn", Some(why), instead.as_ref()),
        State::Blocked { why, instead } => ("blocked", Some(why), instead.as_ref()),
    };
    let audience: Vec<&str> = entry.audience.iter().map(|a| a.as_str()).collect();
    let programs: Vec<Value> = entry.programs.iter().map(program).collect();
    let kind = if entry.is_container_only() {
        "container"
    } else if entry.has_containers() {
        "mixed"
    } else {
        "stream"
    };
    json!({
        "format": crate::entry::FORMAT,
        "id": entry.id.to_string(),
        "version": entry.version.to_string(),
        "name": entry.name,
        "summary": entry.summary,
        "licence": entry.licence,
        "category": entry.category,
        "for": audience,
        "kind": kind,
        "state": word,
        "why": why,
        "replaced-by": instead,
        "since": since,
        "needs-client": entry.needs_client,
        "needs": {"level": entry.level, "interfaces": entry.interfaces},
        "programs": programs,
        "example": entry.example.as_ref().map(example),
        "watch": watch(&entry.watch),
    })
}

fn example(example: &Example) -> Value {
    let set: Map<String, Value> = example
        .set
        .iter()
        .map(|(id, value)| (id.clone(), json!(value)))
        .collect();
    let steps: Vec<Value> = example
        .steps
        .iter()
        .map(|s| json!({"to": s.to, "in": s.record, "out": s.out, "rejected": s.rejected}))
        .collect();
    json!({"say": example.say, "set": set, "steps": steps})
}

fn program(program: &Program) -> Value {
    let settings: Vec<Value> = program.settings.iter().map(setting).collect();
    if let Some(c) = &program.container {
        let containers: Vec<Value> = c
            .containers
            .iter()
            .map(|spec| {
                json!({
                    "name": spec.name,
                    "image": spec.image,
                    "disk": {
                        "x86_64": spec.disk_x86_64.as_ref().map(|h| format!("sha256:{h}")),
                        "aarch64": spec.disk_aarch64.as_ref().map(|h| format!("sha256:{h}")),
                    },
                    "args": spec.args,
                    "user": spec.user,
                    "dir": spec.dir,
                    "env": spec.env,
                    "volumes": spec.volumes,
                    "check": spec.check.as_ref().map(|chk| json!({
                        "http": chk.http,
                        "path": chk.path,
                        "every_s": chk.every_s,
                    })),
                })
            })
            .collect();
        let volumes: Vec<Value> = c
            .volumes
            .iter()
            .map(|v| json!({"name": v.name, "size_gib": v.size_gib}))
            .collect();
        let generate: Vec<Value> = c
            .generate
            .iter()
            .map(|g| {
                json!({
                    "name": g.name,
                    "bytes": g.bytes,
                    "file": g.file,
                    "for": g.for_containers,
                })
            })
            .collect();
        return json!({
            "name": program.name,
            "kind": "container",
            "vcpus": c.vcpus,
            "memory_mib": c.memory_mib,
            "network": c.network,
            "containers": containers,
            "volumes": volumes,
            "generate": generate,
            "settings": settings,
            "one-of": program.one_of,
            "ordered": program.ordered,
            "then-needs": program.then_needs,
        });
    }
    let names: Vec<Value> = program
        .names
        .iter()
        .map(|name| {
            let read = match &name.read {
                Source::Asked => "?".to_owned(),
                Source::Program(from) => format!("./{from}"),
            };
            json!({"name": name.name, "read": read, "label": name.label})
        })
        .collect();
    json!({
        "name": program.name,
        "kind": "stream",
        "module": format!("sha256:{}", program.module),
        "contract": if program.by_name { "0.6" } else { "0.5" },
        "view": program.view,
        "names": names,
        "settings": settings,
        "one-of": program.one_of,
        "ordered": program.ordered,
        "then-needs": program.then_needs,
    })
}

/// Only what is said: a bound or a default that is not there is left out.
fn setting(setting: &Setting) -> Value {
    let mut fields = Map::new();
    let mut put = |key: &str, value: Value| fields.insert(key.to_owned(), value);
    put("id", json!(setting.id));
    put("type", json!(setting.kind.as_str()));
    put("label", json!(setting.label));
    if let Some(help) = &setting.help {
        put("help", json!(help));
    }
    if setting.required {
        put("required", json!(true));
    }
    if let Some(default) = &setting.default {
        put("default", json!(default));
    }
    if let Some(least) = setting.least {
        put("min", json!(least));
    }
    if !setting.choices.is_empty() {
        put("choices", json!(setting.choices));
    }
    match &setting.kind {
        Kind::Number { min, max, whole } => {
            if let Some(min) = min {
                put("min", json!(min));
            }
            if let Some(max) = max {
                put("max", json!(max));
            }
            if *whole {
                put("whole", json!(true));
            }
        }
        Kind::Duration { min: Some(min) } => {
            put("min", json!(min));
        }
        _ => {}
    }
    Value::Object(fields)
}

fn watch(watch: &Watch) -> Value {
    let figures: Vec<Value> = watch
        .figures
        .iter()
        .map(|f| {
            json!({
                "id": f.id,
                "label": f.label,
                "program": f.program,
                "show": f.show.as_str(),
                "of": f.of,
                "is": f.is,
                "before": f.before,
                "bad": f.bad.map(compared),
            })
        })
        .collect();
    let table = watch.table.as_ref().map(|t| {
        let columns: Vec<Value> = t
            .columns
            .iter()
            .map(|c| json!({"field": c.field, "label": c.label, "type": c.show.as_str(), "before": c.before}))
            .collect();
        let first = t
            .first
            .as_ref()
            .map(|(field, is)| json!({"field": field, "is": is}));
        json!({"program": t.program, "columns": columns, "first": first})
    });
    let charts: Vec<Value> = watch
        .charts
        .iter()
        .map(|c| {
            let lines: Vec<Value> = c
                .lines
                .iter()
                .map(|l| json!({"field": l.field, "label": l.label}))
                .collect();
            json!({"label": c.label, "program": c.program, "by": c.by, "lines": lines})
        })
        .collect();
    let alerts: Vec<Value> = watch
        .alerts
        .iter()
        .map(|a| {
            json!({
                "figure": a.when.figure,
                "when": compared((a.when.op, a.when.limit)),
                "for": a.lasts,
                "say": a.say,
            })
        })
        .collect();
    json!({
        "healthy": healthy(&watch.healthy),
        "figures": figures,
        "charts": charts,
        "table": table,
        "alerts": alerts,
    })
}

/// A comparison in parts, so a client parses no rule: `{"op": ">", "limit": 0}`.
fn compared((op, limit): (Op, f64)) -> Value {
    json!({"op": op.as_str(), "limit": limit})
}

fn healthy(healthy: &Healthy) -> Value {
    json!({
        "behind": healthy.behind.map(compared),
        "last-input-seconds": healthy.last_input.map(compared),
    })
}
