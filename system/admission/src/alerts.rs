//! Requests about alert rules and notification targets
//! (docs/components/figures.md, #339), which the `alerts` workload and
//! dispatcher act on.

use felixd_core::admission::{Allowed, Asked, Change, Refusal};
use nl_figures::is_name;
use nl_figures::notify::{AlertRule, NotificationTarget, TargetPolicy};
use nl_figures::rules::{Kind, Rule};
use serde_json::{Map, Value};

use crate::invalid;
use crate::networks::nothing;

/// A grant to see a machine. A rule about VMs needs none beside its own: it is
/// held against the VMs of whoever set it, and nobody else's.
const NODE_VIEW: &str = "node.view";

pub(crate) const ALSO: &[&str] = &[NODE_VIEW];

/// The key that stands for every machine. No machine is called that, so only a
/// grant on all of them reaches it.
const EVERY: &str = "_every";

/// Both rules and notification targets live under the `ninelives:alert/*`
/// resource prefix, so the held marker tracks them independently when a rule
/// and a target share the same key.
fn held_flags(asked: &Asked) -> (bool, bool) {
    match asked.held().map(|held| &held.body) {
        None => (false, false),
        Some(Value::Null) => (true, false),
        Some(Value::Object(map)) => (
            map.get("rule").and_then(Value::as_bool).unwrap_or(false),
            map.get("target").and_then(Value::as_bool).unwrap_or(false),
        ),
        Some(_) => (false, false),
    }
}

fn hold_flags(has_rule: bool, has_target: bool) -> Allowed {
    match (has_rule, has_target) {
        (false, false) => Change::Delete.into(),
        (true, false) => Change::Hold(Value::Null).into(),
        _ => {
            let mut map = Map::new();
            if has_rule {
                map.insert("rule".to_owned(), Value::Bool(true));
            }
            if has_target {
                map.insert("target".to_owned(), Value::Bool(true));
            }
            Change::Hold(Value::Object(map)).into()
        }
    }
}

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
    let (_, has_target) = held_flags(asked);
    Ok(hold_flags(true, has_target))
}

/// Validates `ninelives:alert/rule-set@1` (typed [`AlertRule`]).
pub(crate) fn rule_set(asked: &Asked) -> Result<Allowed, Refusal> {
    if !is_name(&asked.request.key) {
        return Err(Refusal::new(
            "invalid_key",
            "that can't be an alert rule's name",
        ));
    }
    let rule = AlertRule::read(&asked.request.body).map_err(|no| invalid(no.word()))?;
    if rule.scope.kind() == Kind::Node {
        asked.holds(NODE_VIEW, rule.scope.name().unwrap_or(EVERY))?;
    }
    let (_, has_target) = held_flags(asked);
    Ok(hold_flags(true, has_target))
}

/// The rules are admission's decisions and nothing else, so it can say that
/// there is none of the name.
pub(crate) fn delete(asked: &Asked) -> Result<Allowed, Refusal> {
    nothing(asked)?;
    let (has_rule, has_target) = held_flags(asked);
    if !has_rule {
        return Err(Refusal::new("no_such", "there is no such alert rule"));
    }
    Ok(hold_flags(false, has_target))
}

/// Validates `ninelives:alert/target-set@1` (webhook or mail target), enforcing
/// strict SSRF, URL, header, and email validation.
pub(crate) fn target_set(asked: &Asked) -> Result<Allowed, Refusal> {
    if !is_name(&asked.request.key) {
        return Err(Refusal::new(
            "invalid_key",
            "that can't be a notification target's name",
        ));
    }
    NotificationTarget::read(&asked.request.body, TargetPolicy::strict())
        .map_err(|no| invalid(no.word()))?;
    let (has_rule, _) = held_flags(asked);
    Ok(hold_flags(has_rule, true))
}

/// Validates `ninelives:alert/target-delete@1`.
pub(crate) fn target_delete(asked: &Asked) -> Result<Allowed, Refusal> {
    nothing(asked)?;
    let (has_rule, has_target) = held_flags(asked);
    if !has_target {
        return Err(Refusal::new(
            "no_such",
            "there is no such notification target",
        ));
    }
    Ok(hold_flags(has_rule, false))
}
