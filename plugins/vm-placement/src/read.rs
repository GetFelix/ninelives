//! The drivers' observed events, as vm-placement reads them from
//! `obs.<host>.<plugin>`: felixd-driver's `observed::Event`, format 1. Read
//! with serde_json alone, so the controller links nothing of felixd's host
//! side and builds for a Wasm workload.
//!
//! A driver that has just lost a resource can still publish one, so per
//! resource only the event with the highest claim epoch counts, and the
//! latest of those (driver-workloads.md, "Reporting observed state").
//! [`Placement`] keeps that epoch per machine, and takes an event only from
//! the stream of the machine it speaks for.
//!
//! [`Placement`]: crate::Placement

use serde::Deserialize;

use crate::placement::Input;

/// The format of the records this build reads.
pub const FORMAT: u32 = 1;
/// Longest event read: a status is a few hundred bytes.
pub const MAX_EVENT: usize = 64 * 1024;

#[derive(Deserialize)]
struct Envelope {
    format: u32,
    value: EventWire,
}

#[derive(Deserialize)]
struct EventWire {
    resource: String,
    observed: ObservedWire,
}

#[derive(Deserialize)]
struct ObservedWire {
    status: serde_json::Value,
    epoch: u64,
    host: String,
}

/// One observed event.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// The resource's claim key.
    pub resource: String,
    /// The epoch of the claim it was written under.
    pub epoch: u64,
    pub host: String,
    pub status: serde_json::Value,
}

/// An event's bytes, read.
pub fn event(bytes: &[u8]) -> Result<Event, String> {
    if bytes.len() > MAX_EVENT {
        return Err(format!("event is {} bytes, over {MAX_EVENT}", bytes.len()));
    }
    let e: Envelope = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    if e.format != FORMAT {
        return Err(format!(
            "event format {}, this build reads {FORMAT}",
            e.format
        ));
    }
    Ok(Event {
        resource: e.value.resource,
        epoch: e.value.observed.epoch,
        host: e.value.observed.host,
        status: e.value.observed.status,
    })
}

/// What the controller takes from an event: a VM here or not, a volume's
/// length and owner or its being gone. `None` for anything else, and for a VM status
/// that does not say whether anything of it is here.
pub fn input(e: &Event) -> Option<Input> {
    if let Some(name) = e.resource.strip_prefix("vm-qemu.vm.") {
        let here = e.status.get("here")?.as_bool()?;
        return Some(Input::Vm {
            host: e.host.clone(),
            name: name.to_owned(),
            here,
        });
    }
    if let Some(id) = e.resource.strip_prefix("storage-local.volume.") {
        let length = match e.status.get("state")?.as_str()? {
            "present" => Some(e.status.get("length")?.as_u64()?),
            "absent" | "deleted" => None,
            _ => return None,
        };
        let owner = e
            .status
            .get("owner")
            .and_then(|o| o.as_str())
            .map(str::to_owned);
        return Some(Input::Volume {
            host: e.host.clone(),
            id: id.to_owned(),
            length,
            owner,
        });
    }
    None
}

#[cfg(test)]
mod tests;
