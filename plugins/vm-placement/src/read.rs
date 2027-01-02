//! The drivers' observed events, as vm-placement reads them from
//! `obs.<plugin>`, one stream for that plugin's drivers on every machine:
//! felixd-driver's `observed::Event`, format 1. Read with serde_json alone, so
//! the controller links nothing of felixd's host side and builds for a Wasm
//! workload.
//!
//! A driver that has just lost a resource can still publish one, so per
//! resource only the event with the highest claim epoch counts, and the
//! latest of those (driver-workloads.md, "Reporting observed state").
//! [`Placement`] keeps that epoch per machine. That an event is from the
//! machine it speaks for is [`controller`]'s to check.
//!
//! [`Placement`]: crate::Placement
//! [`controller`]: crate::controller

use std::collections::BTreeSet;
use std::net::SocketAddr;

use nl_vm_qemu::Board;
use serde::{Deserialize, Serialize};

use crate::body::vm_name_ok;
use crate::placement::{
    BOXED, BoxSaid, COPY, Has, Input, MIGRATE_PART, MigrationSaid, Said, VM, VOLUME, id_of,
};

/// The format of the records this build reads.
pub const FORMAT: u32 = 1;
/// Longest event read: a status is a few hundred bytes.
pub const MAX_EVENT: usize = 64 * 1024;
/// The longest reason taken from a driver, in characters.
const MAX_WHY: usize = 200;

/// Why a machine doesn't do something, in its driver's words.
fn why(status: &serde_json::Value) -> Option<String> {
    let line = |c: char| if c.is_control() { ' ' } else { c };
    let why = status.get("why")?.as_str()?;
    Some(why.chars().map(line).take(MAX_WHY).collect())
}

/// What a volume on a storage box waits for, while the box doesn't answer.
fn waits(status: &serde_json::Value) -> Option<String> {
    let mut of = serde_json::Map::new();
    of.insert("why".to_owned(), status.get("waits")?.clone());
    why(&of.into())
}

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

/// Why a volume that was made on a machine and isn't there now stays so.
const LOST: &str = "it was made on this machine and isn't there now; delete it, or make another";

/// The same of a volume on a storage box.
const GONE: &str =
    "it was made on its storage box and isn't there now; delete it, or bring it back";

/// The most labels a machine has.
const MAX_LABELS: usize = 64;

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
/// length and owner or its being gone, how far a machine is with a copy. `None` for anything else, and for a VM status
/// that does not say whether anything of it is here.
pub fn input(e: &Event) -> Option<Input> {
    if let Some(name) = e.resource.strip_prefix(VM) {
        let here = e.status.get("here")?.as_bool()?;
        return Some(Input::Vm {
            host: e.host.clone(),
            name: name.to_owned(),
            here,
            why: why(&e.status),
            guest_off: e.status.get("by").and_then(|b| b.as_str()) == Some("guest"),
        });
    }
    if let Some(part) = e.resource.strip_prefix(MIGRATE_PART) {
        let state = e.status.get("state").and_then(|v| v.as_str())?;
        let start = e.status.get("start").and_then(|v| v.as_u64())?;
        let said = match state {
            "ready" => MigrationSaid::Ready,
            "completed" => MigrationSaid::Completed,
            "failed" => MigrationSaid::Failed(why(&e.status).unwrap_or_default()),
            _ => return None,
        };
        return Some(Input::Migrated {
            host: e.host.clone(),
            vm: id_of(&e.host, part)?.to_owned(),
            start,
            said,
        });
    }
    if let Some(part) = e.resource.strip_prefix(COPY) {
        let text = |name: &str| e.status.get(name).and_then(|v| v.as_str());
        let said = match text("state")? {
            "new" => Said::New,
            "ready" => Said::Ready,
            "cloned" => Said::Cloned,
            "done" => Said::Done(e.status.get("still_ms")?.as_u64()?),
            "gave-up" => Said::GaveUp(why(&e.status)?),
            _ => return None,
        };
        return Some(Input::Copied {
            host: e.host.clone(),
            id: id_of(&e.host, part)?.to_owned(),
            said,
        });
    }
    if let Some(id) = e.resource.strip_prefix(BOXED) {
        let state = e.status.get("state")?.as_str()?;
        return Some(Input::Boxed {
            host: e.host.clone(),
            id: id.to_owned(),
            said: BoxSaid {
                length: match state {
                    "present" => Some(e.status.get("length")?.as_u64()?),
                    "absent" | "lost" => Some(0),
                    "deleted" => None,
                    _ => return None,
                },
                // Before it has read the entry there is none, and what it says
                // is of no entry.
                start: e.status.get("start").and_then(|s| s.as_u64()).unwrap_or(0),
                open: e.status.get("open")?.as_bool()?,
                why: match state {
                    "lost" => Some(GONE.to_owned()),
                    _ => why(&e.status).or_else(|| waits(&e.status)),
                },
            },
        });
    }
    if let Some(id) = e.resource.strip_prefix(VOLUME) {
        let state = e.status.get("state")?.as_str()?;
        let length = match state {
            "ended" | "unmade" => {
                return Some(Input::Ended {
                    host: e.host.clone(),
                    id: id.to_owned(),
                });
            }
            "present" => Some(e.status.get("length")?.as_u64()?),
            // Nothing that a VM can use. Not gone either: a driver that begins
            // says so before it knows of the delete, and a volume that is off the
            // list is let go of with whatever is left of it.
            "absent" | "lost" => Some(0),
            "deleted" => None,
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
            has: Has {
                open: e.status.get("attached").is_some_and(|a| !a.is_null()),
                snapshots: (e.status.get("snapshots").and_then(|s| s.as_array()))
                    .into_iter()
                    .flatten()
                    .filter_map(|name| name.as_str().map(str::to_owned))
                    .collect(),
                rolled: (e.status.get("rolled").and_then(|r| r.as_u64())).unwrap_or(0),
            },
            why: match state {
                "lost" => Some(LOST.to_owned()),
                _ => why(&e.status),
            },
        });
    }
    None
}

/// What a driver says of the machine it runs on, as the status of its claim on
/// the machine, `<plugin>.host.<host>`: before anything else, and whenever it
/// changes. vm-qemu's driver gives what VMs may have and the machine's labels,
/// storage-local's the size of its pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// Which of the machines that had this name: 32 hex digits, from its node
    /// certificate (0009).
    pub incarnation: String,
    pub facts: Facts,
}

/// The facts of a [`Host`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Facts {
    /// vCPUs VMs may be given, one each.
    #[serde(default)]
    pub vcpus: u32,
    /// MiB VMs may be given, the host's own share already taken out.
    #[serde(default)]
    pub memory_mib: u64,
    #[serde(default)]
    pub labels: BTreeSet<String>,
    #[serde(default)]
    pub pool_bytes: u64,
    /// `x86-64` or `aarch64`. A driver from before Arm machines says none, and
    /// is on the first.
    #[serde(default)]
    pub processor: Option<String>,
    /// Cluster-reachable `IP:PORT` of this machine's mTLS live migration
    /// listener (`#337`), if advertised by `nl-vm-driver`.
    #[serde(default)]
    pub migrate_addr: Option<String>,
}

impl Facts {
    /// What VMs there run on. None for a processor that this build doesn't
    /// know.
    pub fn board(&self) -> Option<Board> {
        self.processor
            .as_deref()
            .map_or(Some(Board::Q35), Board::of)
    }
}

/// What `plugin`'s driver says of its machine, if the event is that.
pub fn host(plugin: &str, e: &Event) -> Option<Result<Host, &'static str>> {
    let of = e.resource.strip_prefix(plugin)?.strip_prefix(".host.")?;
    if of != e.host {
        return Some(Err("it is about another machine's claim"));
    }
    let incarnation = e.status.get("incarnation").and_then(|i| i.as_str());
    let facts = Facts::deserialize(&e.status)
        .ok()
        .filter(|f| f.board().is_some())
        .filter(|f| f.labels.len() <= MAX_LABELS && f.labels.iter().all(|l| vm_name_ok(l)))
        .filter(|f| {
            f.migrate_addr
                .as_deref()
                .is_none_or(|a| a.parse::<SocketAddr>().is_ok())
        });
    let said = incarnation.zip(facts).map(|(incarnation, facts)| Host {
        incarnation: incarnation.to_owned(),
        facts,
    });
    Some(said.ok_or("it doesn't say what the machine has"))
}

#[cfg(test)]
mod tests;
