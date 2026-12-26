//! What the service reads and writes: volume-copies' `desired` entries, and
//! the requests it publishes for the record (storage-replicated.md, "As
//! built: the workload's records").

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context as _, Result, bail};
use nl_volume_copies::{Ask, Record};

use crate::book::Read;
use serde::Deserialize;
use serde_json::json;

/// The plugin, whose claims, list and resources this service holds.
pub const PLUGIN: &str = "storage-replicated";
/// The key of a volume's entry: `storage-replicated.volume.<volume>`. A
/// machine's copy of it is a resource of its own ([`copy_key`]).
pub const VOLUME: &str = "storage-replicated.volume.";
/// The resource of a request about a volume.
pub const ASK: &str = "storage-replicated.ask.";
/// The longest entry read.
pub const MAX_ENTRY: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    format: u32,
    volumes: BTreeSet<String>,
}

#[derive(Deserialize)]
struct Entry {
    format: u32,
    record: Record,
    #[serde(default)]
    peers: BTreeMap<String, String>,
}

/// The volumes a machine's list names.
pub fn host_volumes(value: &[u8]) -> Result<BTreeSet<String>> {
    if value.len() > MAX_ENTRY {
        bail!("a machine's list of {} bytes", value.len());
    }
    let list: List = serde_json::from_slice(value).context("a machine's list")?;
    if list.format != 1 {
        bail!("a machine's list in format {}", list.format);
    }
    Ok(list.volumes)
}

/// A volume's record, from its entry.
pub fn record(value: &[u8]) -> Result<Record> {
    Ok(entry(value)?.record)
}

/// A volume's entry: its record, and where the keepers of its copies take
/// sessions.
pub fn entry(value: &[u8]) -> Result<Read> {
    if value.len() > MAX_ENTRY {
        bail!("a volume's entry of {} bytes", value.len());
    }
    let entry: Entry = serde_json::from_slice(value).context("a volume's entry")?;
    if entry.format != 1 {
        bail!("a volume's entry in format {}", entry.format);
    }
    Ok(Read {
        record: entry.record,
        peers: entry.peers,
    })
}

/// The resource that is `host`'s copy of `volume`:
/// `storage-replicated.volume.<volume>.<host>`. The key names the machine
/// because its claim does: two machines keep a volume at once, and a claim on
/// the volume alone would let only one of them follow it. A volume's id has
/// no dot, and a machine's name may.
pub fn copy_key(volume: &str, host: &str) -> String {
    format!("{VOLUME}{volume}.{host}")
}

fn split(resource: &str) -> Option<(&str, &str)> {
    let (volume, host) = resource.strip_prefix(VOLUME)?.split_once('.')?;
    (!volume.is_empty() && !host.is_empty()).then_some((volume, host))
}

/// The volume whose copy a resource key is of.
pub fn volume(resource: &str) -> Result<&str> {
    split(resource)
        .map(|(volume, _)| volume)
        .with_context(|| format!("{resource} is not a volume's copy"))
}

/// The key of the entry a copy follows, volume-copies' for the volume.
pub fn entry_key(resource: &str) -> &str {
    split(resource)
        .and_then(|(_, host)| resource.strip_suffix(host)?.strip_suffix('.'))
        .unwrap_or(resource)
}

/// A request about `volume`, as an event on the plugin's stream from this
/// machine, under the claim `epoch`: the form volume-copies reads.
pub fn ask_event(host: &str, volume: &str, ask: &Ask, epoch: u64) -> Result<Vec<u8>> {
    let status = serde_json::to_value(ask).context("a request")?;
    let event = json!({"format": 1, "value": {"resource": format!("{ASK}{volume}"),
        "observed": {"status": status, "acted_on": 0, "epoch": epoch, "host": host}}});
    Ok(event.to_string().into_bytes())
}

#[cfg(test)]
mod tests;
