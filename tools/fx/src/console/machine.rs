//! Which machine runs a VM, as `vm-placement` has it (vm-console.md, "The
//! session streams"). A VM's console streams have its machine in their names,
//! and only that machine's proxy may write them.

use felixd_core::names;
use felixd_core::views::{self, Entry, Value};
use ninelives_reader::walk::{Log, ReadError};
use serde_json::Value as Json;

use super::Stopped;

/// Where the controller runs (0019).
pub(crate) const CONTROL: &str = "system";
/// Whose view it is, and the output that anyone may be let read.
const PLACEMENT: &str = "vm-placement";
const OUT: &str = "out";

/// The machine that `vm` is on, by the controller's record in `control`, a
/// reader of [`CONTROL`].
pub(crate) async fn of<L: Log>(control: &L, vm: &str) -> Result<String, Stopped> {
    let at = viewed(control, &format!("vm/{vm}")).await?;
    let host = at.and_then(|at| at.get("host")?.as_str().map(str::to_owned));
    // It is a part of a stream's name.
    match host {
        Some(host) if !host.is_empty() && !host.contains('.') => Ok(host),
        _ => Err(Stopped::Refused(format!(
            "no VM {vm} is on a machine: vm-placement has none of that name"
        ))),
    }
}

/// The record at `key` of the output, if there is one.
async fn viewed<L: Log>(control: &L, key: &str) -> Result<Option<Json>, Stopped> {
    let at = views::entry_key(PLACEMENT, OUT, key);
    let raw = control.cache_get(names::VIEWS, &at).await;
    let raw = raw.map_err(|e| {
        Stopped::Refused(match e {
            ReadError::Refused(why) => format!(
                "Felix refused {at} in {}: {why}. A VM's console is on its machine, which \
                     fx reads there, so it takes cache.read on that key in {CONTROL}",
                names::VIEWS
            ),
            other => format!("reading {at} in {}: {other:?}", names::VIEWS),
        })
    })?;
    let Some(raw) = raw else { return Ok(None) };
    let read = |why: String| Stopped::Refused(format!("{at} in {}: {why}", names::VIEWS));
    match Entry::decode(&raw)
        .map_err(|e| read(format!("{e:?}")))?
        .value
    {
        Value::Deleted => Ok(None),
        Value::Payload(value) => serde_json::from_slice(&value)
            .map(Some)
            .map_err(|e| read(e.to_string())),
        Value::Elsewhere => Err(read("it is too large to be one".to_owned())),
    }
}

#[cfg(test)]
mod tests;
