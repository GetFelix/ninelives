//! Requests to reboot or power off a machine, which `nl-ops` on that machine
//! acts on (0014, 0031), and the labels an operator sets on one, which
//! `vm-placement` places by.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_ops::check::MAX_AHEAD_S;
use nl_ops::request::{BootId, valid_node_id};
use nl_vm_placement::body;
use serde_json::json;

use crate::{invalid, known};

/// The type of the labels an operator sets on a machine.
pub(crate) const LABELS: &str = nl_vm_placement::placement::LABELS;

/// How long after a request's deadline its machine may take to be back.
const BACK_S: u64 = 600;

/// `{"boot": "<the boot it is for>", "deadline": <Unix seconds>}`.
///
/// One machine at a time: a second one is refused until the first one's
/// deadline and [`BACK_S`] more have passed. Admission reads no facts about
/// machines, so it can't see one come back, and doesn't know which of them the
/// control plane needs. With one away, a cluster of three keeps its majority.
/// A second request to the same machine doesn't end the wait for the first,
/// which the machine may still act on.
pub(crate) fn stop(asked: &Asked) -> Result<Allowed, Refusal> {
    let key = &asked.request.key;
    if !valid_node_id(key) {
        return Err(Refusal::new("invalid_key", "that isn't a machine's id"));
    }
    let body = asked.request.body.as_object();
    let body = body.filter(|body| body.len() == 2);
    let field = |name: &str| body.and_then(|body| body.get(name));
    let boot = field("boot").and_then(|boot| boot.as_str());
    if boot.and_then(BootId::parse).is_none() {
        return Err(invalid("boot is not a boot id"));
    }
    let Some(deadline) = field("deadline").and_then(|deadline| deadline.as_u64()) else {
        return Err(invalid("deadline is not a time in Unix seconds"));
    };
    let now = asked.timestamp_micros / 1_000_000;
    if deadline < now {
        return Err(Refusal::new("past", "its deadline has passed"));
    }
    // `nl-ops` would pass over it, and its machine would hold up the others'.
    if deadline.saturating_sub(now) > MAX_AHEAD_S {
        return Err(invalid(format!(
            "deadline is more than {MAX_AHEAD_S} seconds ahead"
        )));
    }
    let machines = asked.resources.get("node").into_iter().flatten();
    for (other, held) in machines.filter(|(other, _)| *other != key) {
        let until = held.body.get("deadline").and_then(|d| d.as_u64());
        let until = until.unwrap_or(u64::MAX).saturating_add(BACK_S);
        if now < until {
            return Err(Refusal::new(
                "one_at_a_time",
                format!(
                    "{other} may still be away, and another machine can go {} seconds from now",
                    until.saturating_sub(now)
                ),
            ));
        }
    }
    let before = asked.held().and_then(|held| held.body.get("deadline"));
    let before = before.and_then(|d| d.as_u64()).unwrap_or(0);
    let last = deadline.max(before);
    Ok(Change::Hold(json!({"deadline": last})).into())
}

/// `{"labels": {"<label>": true | false | null, ...}}` on the machine named by
/// the key: labels set over its image's, which `vm-placement` places VMs and
/// volumes by (vm-placement.md, "Labels an operator sets"). `true` gives the
/// machine a label, `false` takes one of its image's away, and `null` takes
/// back what was set. Whether the machine is there is `vm-placement`'s to say,
/// which has heard from it.
///
/// The grant is the guard: a label can be what keeps one tenant's VMs on
/// machines of their own, so whoever may set one decides where others' VMs may
/// go.
pub(crate) fn labels(asked: &Asked) -> Result<Allowed, Refusal> {
    if !body::vm_name_ok(&asked.request.key) {
        return Err(Refusal::new(
            "invalid_key",
            "a machine's name is 1 to 64 of a-z, 0-9 and -",
        ));
    }
    body::labels(&asked.request.body).map_err(invalid)?;
    known()
}
