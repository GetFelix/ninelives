//! Resources of plugins' kinds: what a controller wants of each, from its
//! view in felixd's `views` cache, and what its driver saw, from the
//! `observed` cache (docs/components/names.md, "Computed paths"; #505).
//!
//! A controller writes what it wants of each resource as a `desired` output
//! keyed by the resource's claim key `<plugin>.<noun>.<name>`, and felixd
//! folds those outputs into its view `desired`, under
//! `<controller>/desired/<key>` in `views` (felixd's `views::entry_key`).
//! That is where the drivers read it (felixd-driver's `Place::View`). The
//! driver that holds the resource writes what it found to `observed` under
//! the claim key, and an event for each change to `obs.<plugin>`, the
//! plugin's one stream for every machine, keyed by the resource and naming it
//! in its `resource` field (felixd's docs/driver-workloads.md). A resource
//! exists while its view entry has a value: a deleted one has an entry with
//! none, so it is not listed, whatever its driver still reports while it
//! tears it down.
//!
//! The records are read in two namespaces, each where its writers run
//! (names.md, "Where a kind's records are"): the view, the controller's
//! output stream and the drivers' event stream in the kind's control
//! namespace ([`Kind::control`], `system` for vm-placement's, 0019);
//! `observed` in the namespace the reader is connected to, where machines'
//! felixd agents and their drivers hold claims. Callers pass a reader of
//! each: [`crate::felix::Felix::beside`] makes the first.
//!
//! fx's computed paths read through here, and so can mission control's
//! resource tree, so both list the same resources from the same records.

use std::collections::BTreeMap;

use felixd_core::names;
use felixd_core::output::{self, Record as OutRecord};
use felixd_core::views::{self, Entry as ViewEntry, Value as ViewValue};
use serde_json::Value;

use crate::cluster::Caches;
use crate::path::{StreamRef, valid_id};
use crate::vms;
use crate::walk::{self, Log, ReadError};

/// One resource kind as a plugin declares it (docs/plugins.md, "What a
/// declaration says"): its noun and the directory its resources appear in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// The top-level directory of its paths: `vm` for `/vm/<name>`. The
    /// declaration's `path`, which may differ from its noun (`net` for
    /// `network`).
    pub dir: &'static str,
    /// The plugin's stream name, the first part of every key it claims.
    pub plugin: &'static str,
    /// The declaration's `noun`, the second part of the key.
    pub noun: &'static str,
    /// The control workload whose `desired` outputs felixd keeps as its view
    /// `desired`, so a resource's spec is on its output stream.
    pub desired_by: &'static str,
    /// The namespace `desired_by` runs in, which holds its view, its output
    /// stream and the drivers' event stream: `system` for NineLives' own
    /// programs (0019), a plugin's `plugin.<id>` for its own controllers
    /// (0015).
    pub control: &'static str,
}

/// The output a controller writes desired entries under, and so the name
/// of the view the drivers read (docs/components/vm-placement.md,
/// "Outputs").
pub const DESIRED_OUTPUT: &str = "desired";

/// The namespace NineLives' system programs run in (0019).
pub const SYSTEM: &str = "system";

/// The kinds that have computed paths. The `plugins` cache, which will
/// carry every enabled plugin's declarations, is not built yet, so these are
/// the first-party declarations, held as values as mission control holds
/// its sample's. A directory holds one kind.
///
/// Volumes are not one: `/vol` lists what `vm-placement` keeps of each
/// volume, by its name ([`crate::volumes`]), since a volume made by itself
/// has no `desired` entry until a VM uses it, and a VM's firmware variable
/// store, which has one, is no volume anyone names
/// (docs/components/vm-placement.md, "Outputs").
pub const KINDS: [Kind; 1] = [Kind {
    dir: "vm",
    plugin: "vm-qemu",
    noun: "vm",
    desired_by: "vm-placement",
    control: SYSTEM,
}];

/// The kind whose resources appear under `/<dir>/`, if one does.
pub fn kind_in(dir: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.dir == dir)
}

impl Kind {
    /// The claim key of resource `name`: its key in `observed`, on the
    /// drivers' event stream and among its controller's `desired` outputs.
    pub fn key(&self, name: &str) -> String {
        format!("{}.{}.{name}", self.plugin, self.noun)
    }

    /// The resource a claim key names, if it is one of this kind's keys and
    /// its name is felixd's id rule, which every path segment also allows.
    pub fn name_of<'a>(&self, key: &'a str) -> Option<&'a str> {
        let name = key
            .strip_prefix(self.plugin)?
            .strip_prefix('.')?
            .strip_prefix(self.noun)?
            .strip_prefix('.')?;
        valid_id(name).then_some(name)
    }

    /// The `views` key of resource `name`'s entry in its controller's view.
    pub fn view_key(&self, name: &str) -> String {
        view_key(self.desired_by, &self.key(name))
    }

    /// The stream the plugin's drivers on every machine write their events
    /// to, in [`Kind::control`].
    pub fn events(&self) -> String {
        events(self.plugin)
    }

    /// The controller's output stream, in [`Kind::control`].
    pub fn outputs(&self) -> String {
        names::output_stream(self.desired_by)
    }
}

/// The `views` key of claim key `key` in controller `by`'s view `desired`
/// (felixd's `views::entry_key`).
pub fn view_key(by: &str, key: &str) -> String {
    views::entry_key(by, DESIRED_OUTPUT, key)
}

/// The stream `plugin`'s drivers write their events to, one for every
/// machine (felixd-driver's `observed::events`).
pub fn events(plugin: &str) -> String {
    format!("obs.{plugin}")
}

/// Whether a record on a driver event stream is about claim key `key`:
/// felixd-driver's event envelope, format 1, `{resource, observed}`. The
/// record's own Felix key is the same resource key; this reader takes the
/// field, which every event carries.
pub fn event_about(payload: &[u8], key: &str) -> bool {
    serde_json::from_slice::<Value>(payload).is_ok_and(|v| {
        v.get("format").and_then(Value::as_u64) == Some(1)
            && v.pointer("/value/resource").and_then(Value::as_str) == Some(key)
    })
}

/// One resource: what its controller wants and what its driver last saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// The `desired` output its view entry holds. Empty only when the output
    /// was too large for the cache and Felix no longer holds its record.
    pub desired: Vec<u8>,
    /// The offset of that output on the controller's output stream: the
    /// desired version a driver acts on.
    pub at: u64,
    /// Its `observed` entry, if its driver has written one.
    pub observed: Option<Vec<u8>>,
    /// The machine that wrote `observed` isn't in felixd's `nodes` cache, so
    /// it is lost or off, and `observed` is only what it said last.
    pub silent: bool,
}

/// A kind's resources, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub resources: BTreeMap<String, Resource>,
    /// Of VMs, each one's firewall rules by its name, from the same view
    /// ([`crate::vms::rules`]).
    pub rules: BTreeMap<String, Vec<u8>>,
    /// Keys of the kind whose name is no path segment, or whose view entry
    /// does not decode, left out.
    pub unnamed: usize,
}

/// What a controller wants of one key, from its view.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wanted {
    /// The offset of the output on the controller's output stream.
    pub at: u64,
    /// The output's payload. Empty only when it was too large for the cache
    /// and Felix no longer holds its record.
    pub value: Vec<u8>,
}

/// What a view entry holds: an output's payload, a payload kept only on the
/// output stream, or a deleted key.
enum Held {
    Value(Wanted),
    Elsewhere(u64),
    Deleted,
}

fn held(bytes: &[u8]) -> Option<Held> {
    let entry = ViewEntry::decode(bytes).ok()?;
    Some(match entry.value {
        ViewValue::Payload(value) if !value.is_empty() => Held::Value(Wanted {
            at: entry.at,
            value,
        }),
        ViewValue::Payload(_) | ViewValue::Deleted => Held::Deleted,
        ViewValue::Elsewhere => Held::Elsewhere(entry.at),
    })
}

/// The `desired` output keyed `key` at offset `at` of controller `by`'s
/// output stream, for a view entry too large for the cache. Empty when Felix
/// no longer holds the record, or it is not that output.
async fn elsewhere<C: Log>(
    control: &C,
    by: &str,
    key: &str,
    at: u64,
) -> Result<Vec<u8>, ReadError> {
    let stream = StreamRef::named(&names::output_stream(by));
    let records = match walk::read(control, &stream, at, at.saturating_add(1)).await {
        Ok(records) => records,
        Err(ReadError::Trimmed { .. } | ReadError::NotWritten) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let payload = records.iter().find_map(|rec| {
        let OutRecord::Output(_, addressed) = output::decode(&rec.payload).ok()? else {
            return None;
        };
        (addressed.name == DESIRED_OUTPUT && addressed.key == Some(key.as_bytes()))
            .then(|| addressed.payload.to_vec())
    });
    Ok(payload.unwrap_or_default())
}

/// What a view entry wants, with a payload too large for the cache read
/// from its output record. `None` for a deleted key and one that does not
/// decode.
async fn resolve<C: Log>(
    control: &C,
    by: &str,
    key: &str,
    bytes: &[u8],
) -> Result<Option<Wanted>, ReadError> {
    Ok(match held(bytes) {
        Some(Held::Value(wanted)) => Some(wanted),
        Some(Held::Elsewhere(at)) => Some(Wanted {
            at,
            value: elsewhere(control, by, key, at).await?,
        }),
        Some(Held::Deleted) | None => None,
    })
}

/// What controller `by` wants of claim key `key`, from its view `desired`
/// in `control`, its namespace. `None` when the view has no value for it:
/// never written, or deleted.
pub async fn wanted<C: Log>(control: &C, by: &str, key: &str) -> Result<Option<Wanted>, ReadError> {
    match control.cache_get(names::VIEWS, &view_key(by, key)).await? {
        Some(bytes) => resolve(control, by, key, &bytes).await,
        None => Ok(None),
    }
}

/// The power a desired entry asks for: `on` or `off`. `None` for an entry of
/// a shape this crate does not read.
pub fn power(desired: &[u8]) -> Option<String> {
    let value: Value = serde_json::from_slice(desired).ok()?;
    value.get("power")?.as_str().map(str::to_owned)
}

/// What a resource's observed entry says: the envelope felixd-driver writes,
/// format 1, `{status, acted_on, epoch, host}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observed {
    pub status: Value,
    /// The version of the desired entry its driver last acted on.
    pub acted_on: u64,
    pub host: String,
}

impl Observed {
    /// The state its status names, such as `running`.
    pub fn state(&self) -> Option<&str> {
        self.status.get("state")?.as_str()
    }
}

/// Decodes an observed entry, as felixd-driver's `observed::Observed`.
pub fn observed(bytes: &[u8]) -> Result<Observed, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return Err("not format 1, the observed entries this build reads".to_owned());
    }
    let inner = value.get("value").ok_or("no value")?;
    let host = inner.get("host").and_then(Value::as_str).ok_or("no host")?;
    let acted_on = inner
        .get("acted_on")
        .and_then(Value::as_u64)
        .ok_or("no acted_on")?;
    Ok(Observed {
        status: inner.get("status").cloned().unwrap_or(Value::Null),
        acted_on,
        host: host.to_owned(),
    })
}

/// Every resource of `kind`: each of the kind's keys in its controller's
/// view, read in `control`, the kind's control namespace, with its entry in
/// `observed`, read in `drivers`, the namespace connected to.
pub async fn list<C: Log + Caches, D: Caches>(
    control: &C,
    drivers: &D,
    kind: &Kind,
) -> Result<Listed, ReadError> {
    let all = control.entries(names::VIEWS).await?;
    let mut listed = Listed::default();
    let prefix = views::prefix(kind.desired_by, DESIRED_OUTPUT);
    let mine = kind.key("");
    for (view_key, value) in all.range(prefix.clone()..) {
        let Some(key) = view_key.strip_prefix(&prefix) else {
            break;
        };
        let of = key.strip_prefix(vms::RULES);
        if let Some(name) = of.filter(|n| kind.dir == "vm" && valid_id(n)) {
            if let Some(rules) = resolve(control, kind.desired_by, key, value).await? {
                listed.rules.insert(name.to_owned(), rules.value);
            }
            continue;
        }
        if !key.starts_with(&mine) {
            continue;
        }
        let name = kind.name_of(key);
        let wanted = match held(value) {
            Some(Held::Deleted) => continue,
            Some(_) if name.is_none() => None,
            Some(_) => resolve(control, kind.desired_by, key, value).await?,
            None => None,
        };
        match (name, wanted) {
            (Some(name), Some(wanted)) => {
                let resource = Resource {
                    desired: wanted.value,
                    at: wanted.at,
                    observed: None,
                    silent: false,
                };
                listed.resources.insert(name.to_owned(), resource);
            }
            _ => listed.unnamed = listed.unnamed.saturating_add(1),
        }
    }
    if listed.resources.is_empty() {
        return Ok(listed);
    }
    let entries = drivers.entries(names::OBSERVED).await?;
    let nodes = drivers.entries(names::NODES).await?;
    for (name, resource) in &mut listed.resources {
        let entry = entries.get(&kind.key(name)).filter(|v| !v.is_empty());
        resource.observed = entry.cloned();
        resource.silent = entry
            .and_then(|e| observed(e).ok())
            .is_some_and(|o| !nodes.contains_key(&o.host));
    }
    Ok(listed)
}

/// Resource `name` of `kind`, with three key reads and no listing, each in
/// the namespace [`list`] reads it in. `None` when its controller's view
/// holds no value for it: never made, or deleted.
pub async fn one<C: Log, D: Log>(
    control: &C,
    drivers: &D,
    kind: &Kind,
    name: &str,
) -> Result<Option<Resource>, ReadError> {
    let key = kind.key(name);
    let Some(wanted) = wanted(control, kind.desired_by, &key).await? else {
        return Ok(None);
    };
    let entry = drivers.cache_get(names::OBSERVED, &key).await?;
    let entry = entry.filter(|v| !v.is_empty());
    let host = entry.as_deref().and_then(|e| observed(e).ok());
    let silent = match host {
        Some(o) => drivers.cache_get(names::NODES, &o.host).await?.is_none(),
        None => false,
    };
    Ok(Some(Resource {
        desired: wanted.value,
        at: wanted.at,
        observed: entry,
        silent,
    }))
}

#[cfg(test)]
mod tests;
