//! This machine's part of copying an app's VMs (copies-and-undo.md, "One
//! moment"): a resource of the host loop beside the VMs, claimed and reported
//! as they are. The placement controller writes what to do, a phase at a time,
//! so that no machine pauses a VM before every machine is ready, and none lets
//! one go on before all have cloned.
//!
//! | `do` | The machine | Then says |
//! |---|---|---|
//! | `ready` | checks and prepares every volume, while the VMs run | `ready` |
//! | `clone` | pauses its VMs and has their volumes cloned | `cloned` |
//! | `go-on` | lets them go on | `done`, if every VM stood still from before the first clone until now |
//! | `whole` | all of it: the app is on this machine alone | `done` |
//! | `snapshot` | pauses its VMs, has a snapshot of each volume taken, lets them go on (0033): each part's `as` is its own VM, and each volume's name is its snapshot's | `done` |
//!
//! Anything else ends in `gave-up`, with the reason, and stays there: what was
//! cloned is of no use then, and the controller has it deleted. Nothing of it
//! is kept on the machine. A driver that starts again in the middle knows of
//! no pause, and gives up.

use anyhow::{Context as _, Result, bail};
use felixd_driver::claim;
use felixd_driver::desired::Desired;
use felixd_driver::reconcile::Next;
use nl_storage_local::{MAX_CLONES, VolumeId};
use nl_vm_qemu::VmId;
use serde::Deserialize;

use crate::wire::{FORMAT, MAX_ENTRY, PLUGIN};

/// The most VMs of one copy: an app has no more programs.
pub const MAX_VMS: usize = 32;
/// The longest reason told.
const MAX_WHY: usize = 200;

/// What the controller asks of this machine for one copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub copy: VolumeId,
    /// When the copy ends, in seconds since 1970.
    pub ends: u64,
    pub phase: Phase,
    pub vms: Vec<Part>,
}

/// One VM on this machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub vm: VmId,
    /// The copy's VM, whose the clones are.
    pub of_copy: VmId,
    /// Each volume, and what its clone is called.
    pub volumes: Vec<(VolumeId, VolumeId)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Phase {
    Ready,
    Clone,
    GoOn,
    Whole,
    /// Snapshots of the VMs' volumes at one moment, not clones: a VM's own,
    /// while it runs (0033).
    Snapshot,
}

/// How far this machine is.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum State {
    #[default]
    New,
    Ready,
    Cloned,
    /// The longest that a VM stood still, in milliseconds.
    Done(u64),
    GaveUp(String),
}

impl State {
    pub(crate) fn gave_up(why: impl ToString) -> Self {
        Self::GaveUp(why.to_string().chars().take(MAX_WHY).collect())
    }
}

/// What the driver sees of a copy here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    pub state: State,
    /// A VM stands still for it.
    pub holds: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: u32,
    copy: String,
    ends: u64,
    #[serde(rename = "do")]
    phase: Phase,
    vms: Vec<PartWire>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartWire {
    vm: String,
    #[serde(rename = "as")]
    of_copy: String,
    volumes: Vec<(String, String)>,
}

/// The claim and desired key of `copy`, `<copy>.<host>` as the host's list has
/// it.
pub fn key(copy: &str) -> String {
    format!("{PLUGIN}.copy.{copy}")
}

/// Whether `key` is a copy's.
pub fn is(key: &str) -> bool {
    key.strip_prefix(PLUGIN)
        .is_some_and(|rest| rest.starts_with(".copy."))
}

/// Whether the host's list may name a copy so.
pub(crate) fn listed(copy: &str) -> bool {
    let ok = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    copy.len() <= 256 && copy.contains('.') && copy.bytes().all(ok)
}

fn volume(id: &str) -> Result<VolumeId> {
    VolumeId::new(id).map_err(|e| anyhow::anyhow!("{id:?}: {e:?}"))
}

fn vm(id: &str) -> Result<VmId> {
    VmId::new(id).map_err(|e| anyhow::anyhow!("{id:?}: {e}"))
}

/// Reads a copy's desired entry, strictly.
pub fn read(bytes: &[u8]) -> Result<Ask> {
    if bytes.len() > MAX_ENTRY {
        bail!("a copy's entry is {} bytes, over {MAX_ENTRY}", bytes.len());
    }
    let e: Wire = serde_json::from_slice(bytes).context("a copy's entry")?;
    if e.format != FORMAT {
        bail!(
            "a copy's entry format {}, this build reads {FORMAT}",
            e.format
        );
    }
    if e.vms.is_empty() || e.vms.len() > MAX_VMS {
        bail!("a copy of {} VMs, not 1 to {MAX_VMS}", e.vms.len());
    }
    let mut vms = Vec::with_capacity(e.vms.len());
    for part in e.vms {
        if part.volumes.is_empty() || part.volumes.len() > MAX_CLONES {
            bail!("{}: {} volumes", part.vm, part.volumes.len());
        }
        if e.phase == Phase::Snapshot && part.of_copy != part.vm {
            bail!(
                "{}: a snapshot is the VM's own, not {}'s",
                part.vm,
                part.of_copy
            );
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut volumes = Vec::with_capacity(part.volumes.len());
        for (from, to) in &part.volumes {
            let from = volume(from)?;
            if !seen.insert(from.clone()) {
                bail!("{}: volume {from} listed twice", part.vm);
            }
            volumes.push((from, volume(to)?));
        }
        vms.push(Part {
            vm: vm(&part.vm)?,
            of_copy: vm(&part.of_copy)?,
            volumes,
        });
    }
    Ok(Ask {
        copy: volume(&e.copy)?,
        ends: e.ends,
        phase: e.phase,
        vms,
    })
}

/// A copy's status for its observed entry.
pub fn status(seen: &Seen) -> serde_json::Value {
    use serde_json::json;
    let here = seen.holds;
    match &seen.state {
        State::New => json!({"state": "new", "here": here}),
        State::Ready => json!({"state": "ready", "here": here}),
        State::Cloned => json!({"state": "cloned", "here": here}),
        State::Done(still) => json!({"state": "done", "still_ms": still, "here": here}),
        State::GaveUp(why) => json!({"state": "gave-up", "why": why, "here": here}),
    }
}

/// The next step for a copy. Pure, as a VM's is.
pub fn decide(desired: Option<&Desired>, seen: &Seen, claim: &claim::State, placed: bool) -> Next {
    let value = match (placed, desired) {
        // Off the list. What it holds goes on first, and it is forgotten, so
        // that a later copy of the same name begins anew.
        (false, _) | (true, Some(Desired::Deleted { .. })) => {
            return match (*seen == Seen::default(), placed) {
                (false, _) => Next::Step("let-go".to_owned()),
                (true, false) => Next::Release,
                (true, true) => Next::Wait,
            };
        }
        (true, None) => return Next::Wait,
        (true, Some(Desired::Set { value, .. })) => value,
    };
    let Ok(ask) = read(value) else {
        // One this build can't read: it does nothing, and the controller's
        // time for the phase runs out.
        return Next::Wait;
    };
    if *claim != claim::State::Held {
        return Next::Wait;
    }
    let step = match (ask.phase, &seen.state) {
        (_, State::GaveUp(_) | State::Done(_)) => return Next::Settled,
        (Phase::Ready, State::New) => "ready",
        (Phase::Clone, State::New | State::Ready) => "clone",
        (Phase::Whole | Phase::Snapshot, State::New | State::Ready | State::Cloned) => "clone",
        // Not cloned, it gives up in that step.
        (Phase::GoOn, _) => "go-on",
        (Phase::Ready, _) | (Phase::Clone, State::Cloned) => return Next::Settled,
    };
    Next::Step(step.to_owned())
}

#[cfg(test)]
mod tests;
