//! Requests about alert rules (docs/components/figures.md), which the `alerts`
//! workload acts on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_figures::is_name;
use nl_figures::rules::{Kind, Rule};
use serde_json::Value;

use crate::networks::nothing;
use crate::{invalid, known};

/// A grant to see a machine. A rule about VMs needs none beside its own: it is
/// held against the VMs of whoever set it, and nobody else's.
const NODE_VIEW: &str = "node.view";

pub(crate) const ALSO: &[&str] = &[NODE_VIEW];

/// The key that stands for every machine. No machine is called that, so only a
/// grant on all of them reaches it.
const EVERY: &str = "_every";

pub(crate) fn set(asked: &Asked) -> Result<Allowed, Refusal> {
    if !is_name(&asked.request.key) {
        return Err(Refusal::new(
            "invalid_key",
            "that can't be an alert rule's name",
        ));
    }
    let rule = Rule::read(&asked.request.body).map_err(|no| invalid(no.word()))?;
    if rule.kind == Kind::Node {
        asked.holds(NODE_VIEW, rule.name.as_deref().unwrap_or(EVERY))?;
    }
    known()
}

/// The rules are admission's decisions and nothing else, so it can say that
/// there is none of the name.
pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    nothing(asked)?;
    match asked.held().map(|held| &held.body) {
        Some(Value::Null) => Ok(Change::Delete.into()),
        _ => Err(Refusal::new("no_such", "there is no such alert rule")),
    }
}
