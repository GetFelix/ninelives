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
//! How far an update is comes from the program `apps`, which carries it out:
//! it keeps a view `update` with a key for each app it ever updated
//! (apps.md, "How far an update is"), in the namespace it runs in, `system`.
//! [`progress`] reads it. Nothing is decided by it.
//!
//! fx's `/app` and `fx app` read through here, and mission control can read
//! the same.

use std::collections::BTreeMap;

use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use felixd_core::{names, output};
use serde_json::Value;

use crate::path::{StreamRef, valid_id};
use crate::walk::{self, Log, ReadError, Rec};

/// The namespace NineLives' admission decides apps in, and `apps` runs in
/// (0019; admission.md, "Requests").
pub const NAMESPACE: &str = crate::resources::SYSTEM;

/// The request types that make, change, stop and copy an app.
pub const START: &str = "ninelives:app/start@1";
pub const UPDATE: &str = "ninelives:app/update@1";
pub const STOP: &str = "ninelives:app/stop@1";
pub const COPY: &str = "ninelives:app/copy@1";
pub const KEEP: &str = "ninelives:app/keep@1";
pub const END: &str = "ninelives:app/end@1";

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
fn fold_into(apps: &mut BTreeMap<String, App>, decisions: impl IntoIterator<Item = Decided>) {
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
}

pub fn fold(decisions: impl IntoIterator<Item = Decided>) -> BTreeMap<String, App> {
    let mut apps: BTreeMap<String, App> = BTreeMap::new();
    fold_into(&mut apps, decisions);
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

impl Apps {
    /// Folds the records written since the last read, as
    /// [`crate::volumes::Volumes::more`] and [`crate::networks::Networks::more`]
    /// do: a stream shorter than what was folded was made again and is folded
    /// anew, and one that Felix does not serve yet is asked for once without
    /// waiting.
    pub async fn more<L: Log>(&mut self, log: &L) -> Result<(), ReadError> {
        let stream = StreamRef::named(&stream());
        let tail = match log.tail(&stream).await {
            Ok(tail) => Some(tail),
            Err(ReadError::NoStream | ReadError::Unassigned) => None,
            Err(e) => return Err(e),
        };
        self.fold_to(log, &stream, tail).await
    }

    async fn fold_to<L: Log>(
        &mut self,
        log: &L,
        stream: &StreamRef,
        tail: Option<u64>,
    ) -> Result<(), ReadError> {
        let Some(tail) = tail else {
            if self.tail == 0 {
                self.whole = true;
            }
            return Ok(());
        };
        if tail < self.tail {
            // Stream was recreated; fold anew.
            self.apps.clear();
            self.from = 0;
            self.tail = 0;
            self.whole = false;
        }
        let mut next = if self.tail == 0 {
            self.from = tail.saturating_sub(SCAN);
            self.whole = self.from == 0;
            self.from
        } else {
            self.tail
        };
        let mut decisions = Vec::new();
        while next < tail {
            let end = next.saturating_add(PAGE).min(tail);
            match walk::read(log, stream, next, end).await {
                Ok(records) => decisions.extend(records.iter().filter_map(decided)),
                Err(ReadError::Trimmed { oldest }) if oldest > next => {
                    self.whole = false;
                    if self.tail == 0 {
                        self.from = oldest;
                    }
                    next = oldest;
                    continue;
                }
                Err(e) => return Err(e),
            }
            next = end;
        }
        fold_into(&mut self.apps, decisions);
        self.tail = tail;
        Ok(())
    }
}

/// The stream admission answers on, in the namespace connected to.
pub fn stream() -> String {
    names::output_stream(names::ADMISSION)
}

/// Every app, folded from admission's last [`SCAN`] records.
pub async fn read<L: Log>(log: &L) -> Result<Apps, ReadError> {
    let stream = StreamRef::named(&stream());
    let tail = walk::known_tail(log, &stream).await?;
    let mut apps = Apps::default();
    apps.fold_to(log, &stream, tail).await?;
    Ok(apps)
}

/// The workload id of the program that carries out updates, and the output
/// it says how far each is under, which felixd keeps as a view.
pub const PROGRAM: &str = "apps";
pub const UPDATE_VIEW: &str = "update";

/// The states an update ends in: all its steps taken, all undone again, some
/// on each version, or the app stopped meanwhile.
pub const ENDED: [&str; 4] = ["done", "went-back", "halfway", "stopped"];

/// The `views` key that says how far app `app`'s latest update is.
pub fn progress_key(app: &str) -> String {
    views::entry_key(PROGRAM, UPDATE_VIEW, app)
}

/// The stream `apps` writes, where a value too large for the cache is read.
pub fn program_stream() -> String {
    names::output_stream(PROGRAM)
}

/// How far an app's latest update is, as `apps` told it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Progress {
    /// The offset of the output on [`program_stream`] it is from.
    pub at: u64,
    /// The request on `sys.intake` of the update it is about: an `update@1`
    /// decision's `request`.
    pub update: u64,
    /// `changing`, `waiting`, `ending` or `going-back` while it goes on; one
    /// of [`ENDED`] at its end. A state a newer `apps` writes is kept as it
    /// is.
    pub state: String,
    /// Programs that are not healthy yet, and why, while nothing failed.
    pub ill: BTreeMap<String, String>,
    /// What made it go back.
    pub why: Option<String>,
}

impl Progress {
    /// Reads a value of the view. `None` for one that isn't of format 1 or
    /// lacks `update` or `state`.
    pub fn read(at: u64, value: &Value) -> Option<Progress> {
        if value.get("format")?.as_u64()? != 1 {
            return None;
        }
        let text = |v: &Value| v.as_str().map(str::to_owned);
        let ill = value.get("ill").and_then(Value::as_object);
        let ill = ill.into_iter().flatten();
        Some(Progress {
            at,
            update: value.get("update")?.as_u64()?,
            state: text(value.get("state")?)?,
            ill: ill
                .filter_map(|(program, why)| Some((program.clone(), text(why)?)))
                .collect(),
            why: value.get("why").and_then(text),
        })
    }

    /// Whether the update is over.
    pub fn ended(&self) -> bool {
        ENDED.contains(&self.state.as_str())
    }
}

/// How far app `app`'s latest update is, read in `control`, the namespace
/// `apps` runs in. `None` when it never updated the app. `Err` of a text
/// when the view holds something this build can't read.
pub async fn progress<L: Log>(
    control: &L,
    app: &str,
) -> Result<Option<Result<Progress, String>>, ReadError> {
    let Some(value) = control.cache_get(names::VIEWS, &progress_key(app)).await? else {
        return Ok(None);
    };
    let Ok(entry) = ViewEntry::decode(&value) else {
        return Ok(Some(Err(format!(
            "the views key {} is not one of felixd's view entries",
            progress_key(app)
        ))));
    };
    let payload = match entry.value {
        ViewValue::Payload(bytes) => bytes,
        ViewValue::Deleted => return Ok(None),
        ViewValue::Elsewhere => {
            let stream = StreamRef::named(&program_stream());
            let end = entry.at.saturating_add(1);
            let records = walk::read(control, &stream, entry.at, end).await?;
            let found =
                records
                    .first()
                    .and_then(|record| match output::decode(&record.payload).ok()? {
                        output::Record::Output(_, addressed)
                            if addressed.name == UPDATE_VIEW
                                && addressed.key == Some(app.as_bytes()) =>
                        {
                            Some(addressed.payload.to_vec())
                        }
                        _ => None,
                    });
            let Some(payload) = found else {
                return Ok(Some(Err(format!(
                    "{}@{} is not the output the view names",
                    stream.name, entry.at
                ))));
            };
            payload
        }
    };
    let read = serde_json::from_slice::<Value>(&payload)
        .ok()
        .and_then(|value| Progress::read(entry.at, &value));
    Ok(Some(read.ok_or_else(|| {
        format!(
            "{}@{} is not an update's progress as this build reads it",
            program_stream(),
            entry.at
        )
    })))
}

#[cfg(test)]
mod tests;
