//! Apps: directories of programs (decision 0025), as admission's decisions
//! say they are (#505).
//!
//! An app is what admission accepted for it: a `ninelives:app/start@1`
//! decision makes it, an `app/update@1` replaces what it holds, and an
//! `app/stop@1` marks it stopped, which deletes nothing it started. Nothing
//! below admission knows that apps exist, so nothing else is read: an item
//! of an app is the workload under `/proc` or the VM under `/vm` that the
//! same decision started.
//!
//! The bodies are those `nl-library` checks before admission accepts them
//! (library/src/request.rs). Admission writes no typed decisions yet
//! ([#504](https://github.com/GetFelix/ninelives/issues/504)): [`decided`]
//! reads the fields #504 gives a decision, spelled as felixd's own
//! `Decision` spells them (`request`, `outcome`), with the request's `type`,
//! `key` and `body` quoted beside them. It is the one function to change
//! when admission's typed decision lands.
//!
//! fx's `/app` reads through here, and mission control can read the same.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use serde_json::Value;

use crate::path::{StreamRef, valid_id};
use crate::walk::{self, Log, ReadError, Rec};

/// The request types that make, change and stop an app.
pub const START: &str = "ninelives:app/start@1";
pub const UPDATE: &str = "ninelives:app/update@1";
pub const STOP: &str = "ninelives:app/stop@1";

/// The resource type of an app's VM, whose path is `/vm/<key>`.
pub const VM_CREATE: &str = "ninelives:vm/create@1";

/// How many of admission's latest records a read folds. Admission answers
/// every request on the cluster, so an app started further back than this is
/// not found; the read says so.
pub const SCAN: u64 = 65_536;

/// Records read at a time.
const PAGE: u64 = 256;

/// One granted decision about an app, from admission's output stream.
#[derive(Clone, Debug, PartialEq)]
pub struct Decided {
    /// The decision's offset on admission's output stream.
    pub offset: u64,
    /// The request's type, one of [`START`], [`UPDATE`] and [`STOP`].
    pub kind: String,
    /// The app's name.
    pub key: String,
    pub body: Value,
}

/// The granted app decision a record of admission's output holds, if it
/// holds one. A refused request, or a decision about anything but an app,
/// is passed over.
pub fn decided(record: &Rec) -> Option<Decided> {
    let output::Record::Output(_, addressed) = output::decode(&record.payload).ok()? else {
        return None;
    };
    let value: Value = serde_json::from_slice(addressed.payload).ok()?;
    // felixd writes a typed request it let through as `granted`
    // (felixd's records.md); `accepted` is its word for a workload spec.
    if value.get("outcome")?.as_str()? != "granted" {
        return None;
    }
    let kind = value.get("type")?.as_str()?;
    if ![START, UPDATE, STOP].contains(&kind) {
        return None;
    }
    Some(Decided {
        offset: record.offset,
        kind: kind.to_owned(),
        key: value.get("key")?.as_str()?.to_owned(),
        body: value.get("body").cloned().unwrap_or(Value::Null),
    })
}

/// What one of an app's names points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// A felixd workload, `/proc/<id>`.
    Workload(String),
    /// A VM, `/vm/<name>`.
    Vm(String),
}

impl Target {
    /// The path it has outside the app.
    pub fn path(&self) -> String {
        match self {
            Target::Workload(id) => format!("/proc/{id}"),
            Target::Vm(name) => format!("/vm/{name}"),
        }
    }
}

/// An app, as its latest accepted decisions say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct App {
    /// The library entry it runs, `publisher/name`.
    pub entry: String,
    pub version: String,
    /// The start or update decision that set what it holds.
    pub set_at: u64,
    /// The stop decision after it, if one was accepted.
    pub stopped_at: Option<u64>,
    /// Its names: each item's name with the app's name and `-` taken off,
    /// as `/app/receipts/reader` is the item `receipts-reader`.
    pub items: BTreeMap<String, Target>,
}

/// The items of an accepted body, by their names in the app.
fn items(app: &str, body: &Value) -> BTreeMap<String, Target> {
    let list = body.get("items").and_then(Value::as_array);
    let mut items = BTreeMap::new();
    for item in list.into_iter().flatten() {
        let target = if let Some(workload) = item.get("workload") {
            workload
                .get("id")
                .and_then(Value::as_str)
                .map(|id| Target::Workload(id.to_owned()))
        } else if item.get("type").and_then(Value::as_str) == Some(VM_CREATE) {
            item.get("key")
                .and_then(Value::as_str)
                .map(|key| Target::Vm(key.to_owned()))
        } else {
            None
        };
        let Some(target) = target else { continue };
        let full = match &target {
            Target::Workload(id) => id,
            Target::Vm(name) => name,
        };
        // Admission accepts only names of the app's own; one that isn't is
        // not shown as the app's.
        let own = full
            .strip_prefix(app)
            .and_then(|rest| rest.strip_prefix('-'))
            .filter(|rest| valid_id(rest) && valid_id(full));
        if let Some(name) = own {
            items.insert(name.to_owned(), target);
        }
    }
    items
}

fn text(body: &Value, key: &str) -> String {
    body.get(key)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned()
}

/// Apps by name, from accepted decisions in the order admission wrote them.
pub fn fold(decisions: impl IntoIterator<Item = Decided>) -> BTreeMap<String, App> {
    let mut apps: BTreeMap<String, App> = BTreeMap::new();
    for decision in decisions {
        if !valid_id(&decision.key) {
            continue;
        }
        match decision.kind.as_str() {
            START | UPDATE => {
                // An update of an app that is not there changes nothing:
                // admission refuses one, and so must a reader of a part.
                if decision.kind == UPDATE && !apps.contains_key(&decision.key) {
                    continue;
                }
                let app = App {
                    entry: text(&decision.body, "entry"),
                    version: text(&decision.body, "version"),
                    set_at: decision.offset,
                    stopped_at: None,
                    items: items(&decision.key, &decision.body),
                };
                apps.insert(decision.key, app);
            }
            STOP => {
                if let Some(app) = apps.get_mut(&decision.key) {
                    app.stopped_at = Some(decision.offset);
                }
            }
            _ => {}
        }
    }
    apps
}

/// The apps a read found, and how much of admission's stream it read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Apps {
    pub apps: BTreeMap<String, App>,
    /// The offsets folded, `from..tail`.
    pub from: u64,
    pub tail: u64,
    /// Whether the read began at the stream's first record, so no app is
    /// missing. False when it began [`SCAN`] records back, or Felix had
    /// trimmed what was before.
    pub whole: bool,
}

/// The namespace of the one admission that decides about apps (decisions 0031
/// and 0036). Their programs run in the namespaces their requests name.
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The stream admission answers on, in [`NAMESPACE`].
pub fn stream() -> String {
    names::output_stream(names::ADMISSION)
}

/// Every app, folded from admission's last [`SCAN`] records.
pub async fn read<L: Log>(log: &L) -> Result<Apps, ReadError> {
    let stream = StreamRef::named(&stream());
    let Some(tail) = walk::known_tail(log, &stream).await? else {
        // Admission has answered nothing yet.
        return Ok(Apps {
            whole: true,
            ..Apps::default()
        });
    };
    let mut from = tail.saturating_sub(SCAN);
    let mut whole = from == 0;
    let mut decisions = Vec::new();
    let mut next = from;
    while next < tail {
        let end = next.saturating_add(PAGE).min(tail);
        match walk::read(log, &stream, next, end).await {
            Ok(records) => decisions.extend(records.iter().filter_map(decided)),
            Err(ReadError::Trimmed { oldest }) if oldest > next => {
                // What was before is gone, and an app started there with it.
                whole = false;
                from = oldest;
                next = oldest;
                continue;
            }
            Err(e) => return Err(e),
        }
        next = end;
    }
    Ok(Apps {
        apps: fold(decisions),
        from,
        tail,
        whole,
    })
}

#[cfg(test)]
mod tests;
