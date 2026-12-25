//! Resources of plugins' kinds, read from felixd's `desired` and `observed`
//! caches (docs/components/names.md, "Computed paths"; #505).
//!
//! A controller writes what it wants of each resource to `desired`, under
//! the resource's claim key `<plugin>.<noun>.<name>`, and the driver that
//! holds the resource writes what it found to `observed` under the same key
//! (felixd's docs/driver-workloads.md). A resource exists while its desired
//! entry does: a deleted one has no entry, so it is not listed, whatever its
//! driver still reports while it tears it down.
//!
//! fx's computed paths read through here, and so can mission control's
//! resource tree, so both list the same resources from the same records.

use std::collections::BTreeMap;

use felixd_core::names;
use serde_json::Value;

use crate::cluster::Caches;
use crate::path::valid_id;
use crate::walk::{Log, ReadError};

/// One resource kind as a plugin declares it (docs/plugins.md, "What a
/// declaration says"): its noun and the directory its resources appear in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kind {
    /// The top-level directory of its paths: `vm` for `/vm/<name>`. The
    /// declaration's `path`, which may differ from its noun (`vol` for
    /// `volume`).
    pub dir: &'static str,
    /// The plugin's stream name, the first part of every key it claims.
    pub plugin: &'static str,
    /// The declaration's `noun`, the second part of the key.
    pub noun: &'static str,
    /// The control workload whose `desired` outputs felixd puts in the
    /// `desired` cache, so a resource's spec is on its output stream.
    pub desired_by: &'static str,
}

/// The output name a controller writes desired entries under
/// (docs/components/vm-placement.md, "Outputs").
pub const DESIRED_OUTPUT: &str = "desired";

/// The kinds that have computed paths. The `plugins` cache, which will
/// carry every enabled plugin's declarations, is not built yet, so these are
/// the first-party declarations, held as values as mission control holds
/// its sample's.
pub const KINDS: [Kind; 1] = [Kind {
    dir: "vm",
    plugin: "vm-qemu",
    noun: "vm",
    desired_by: "vm-placement",
}];

/// The kind whose resources appear under `/<dir>/`, if one does.
pub fn kind_in(dir: &str) -> Option<&'static Kind> {
    KINDS.iter().find(|k| k.dir == dir)
}

impl Kind {
    /// The key of resource `name` in `desired` and `observed`.
    pub fn key(&self, name: &str) -> String {
        format!("{}.{}.{name}", self.plugin, self.noun)
    }

    /// The resource a key names, if it is one of this kind's keys and its
    /// name is felixd's id rule, which every path segment also allows.
    pub fn name_of<'a>(&self, key: &'a str) -> Option<&'a str> {
        let name = key
            .strip_prefix(self.plugin)?
            .strip_prefix('.')?
            .strip_prefix(self.noun)?
            .strip_prefix('.')?;
        valid_id(name).then_some(name)
    }

    /// The stream the plugin's driver on `host` writes its events to.
    pub fn events(&self, host: &str) -> String {
        format!("obs.{host}.{}", self.plugin)
    }
}

/// One resource: what the controllers want and what its driver last saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    /// Its `desired` entry, never empty.
    pub desired: Vec<u8>,
    /// Its `observed` entry, if its driver has written one.
    pub observed: Option<Vec<u8>>,
}

/// A kind's resources, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listed {
    pub resources: BTreeMap<String, Resource>,
    /// Keys of the kind whose name is no path segment, left out.
    pub unnamed: usize,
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

/// Every resource of `kind`: each key of the kind in `desired`, with its
/// entry in `observed`. An empty desired value is taken as deleted, as
/// felixd's views mark a deleted key, though a cache delete leaves no key.
pub async fn list<L: Caches>(log: &L, kind: &Kind) -> Result<Listed, ReadError> {
    let desired = log.entries(names::DESIRED).await?;
    let mut listed = Listed::default();
    let prefix = kind.key("");
    let mine = desired
        .iter()
        .filter(|(key, value)| key.starts_with(&prefix) && !value.is_empty());
    for (key, value) in mine {
        match kind.name_of(key) {
            Some(name) => {
                let resource = Resource {
                    desired: value.clone(),
                    observed: None,
                };
                listed.resources.insert(name.to_owned(), resource);
            }
            None => listed.unnamed = listed.unnamed.saturating_add(1),
        }
    }
    if listed.resources.is_empty() {
        return Ok(listed);
    }
    let observed = log.entries(names::OBSERVED).await?;
    for (name, resource) in &mut listed.resources {
        let entry = observed.get(&kind.key(name)).filter(|v| !v.is_empty());
        resource.observed = entry.cloned();
    }
    Ok(listed)
}

/// Resource `name` of `kind`, with two key reads and no listing. `None`
/// when it has no desired entry: never made, or deleted.
pub async fn one<L: Log>(log: &L, kind: &Kind, name: &str) -> Result<Option<Resource>, ReadError> {
    let key = kind.key(name);
    let desired = match log.cache_get(names::DESIRED, &key).await? {
        Some(value) if !value.is_empty() => value,
        _ => return Ok(None),
    };
    let observed = log.cache_get(names::OBSERVED, &key).await?;
    let observed = observed.filter(|v| !v.is_empty());
    Ok(Some(Resource { desired, observed }))
}

#[cfg(test)]
mod tests;
