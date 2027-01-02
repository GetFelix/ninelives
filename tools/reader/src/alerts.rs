//! Alert rules and notification targets folded from admission's decisions
//! (`wl.admission.out` in namespace `system`, #339).
//!
//! Reads both legacy `ninelives:alert/set@1` / `delete@1` records and structured
//! `ninelives:alert/rule-set@1` / `rule-delete@1` / `target-set@1` /
//! `target-delete@1` records so `fx alert` and Mission Control see a unified
//! configuration view.

use std::collections::BTreeMap;

use felixd_core::{names, output};
use nl_figures::notify::{
    AlertRule, AlertScope, Comparison, NotificationTarget, RULE_DELETE, RULE_SET, TARGET_DELETE,
    TARGET_SET, TargetPolicy,
};
use nl_figures::rules::{Kind, Rule, Watch};
use serde_json::Value;

use crate::path::StreamRef;
use crate::walk::{self, Log, ReadError};

/// How many of `wl.admission.out`'s latest records are scanned.
const SCAN: u64 = 1 << 20;
/// Records read per page.
const PAGE: u64 = 256;

/// One active alert rule read from admission's granted decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredRule {
    pub name: String,
    pub owner: String,
    pub rule: AlertRule,
    pub offset: u64,
}

/// One active notification target read from admission's granted decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredTarget {
    pub name: String,
    pub owner: String,
    pub target: NotificationTarget,
    pub offset: u64,
}

/// Configured alert rules and notification targets folded from the log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AlertConfig {
    pub rules: BTreeMap<String, StoredRule>,
    pub targets: BTreeMap<String, StoredTarget>,
    /// Whether `wl.admission.out` was scanned from offset 0.
    pub whole: bool,
}

/// Reads configured alert rules and notification targets from `wl.admission.out`
/// in `control` (`system`).
pub async fn read_config<C: Log>(control: &C) -> Result<AlertConfig, ReadError> {
    read_config_with_policy(control, TargetPolicy::strict()).await
}

/// As [`read_config`], with an explicit [`TargetPolicy`].
pub async fn read_config_with_policy<C: Log>(
    control: &C,
    policy: TargetPolicy,
) -> Result<AlertConfig, ReadError> {
    let stream = StreamRef::named(&names::output_stream("admission"));
    let mut cfg = AlertConfig {
        rules: BTreeMap::new(),
        targets: BTreeMap::new(),
        whole: true,
    };
    let Some(tail) = walk::known_tail(control, &stream).await? else {
        return Ok(cfg);
    };
    let mut next = tail.saturating_sub(SCAN);
    cfg.whole = next == 0;
    while next < tail {
        let end = next.saturating_add(PAGE).min(tail);
        let records = match walk::read(control, &stream, next, end).await {
            Ok(records) => records,
            Err(ReadError::Trimmed { oldest }) if oldest > next => {
                cfg.whole = false;
                next = oldest;
                continue;
            }
            Err(e) => return Err(e),
        };
        for record in &records {
            let Ok(output::Record::Output(_, said)) = output::decode(&record.payload) else {
                continue;
            };
            if said.name != "out" {
                continue;
            }
            apply_decision(&mut cfg, record.offset, said.payload, policy);
        }
        next = end;
    }
    Ok(cfg)
}

fn apply_decision(cfg: &mut AlertConfig, offset: u64, payload: &[u8], policy: TargetPolicy) {
    let Ok(value) = serde_json::from_slice::<Value>(payload) else {
        return;
    };
    if value.get("format").and_then(Value::as_u64) != Some(1) {
        return;
    }
    let text = |k: &str| value.get(k).and_then(Value::as_str);
    if text("outcome") != Some("granted") {
        return;
    }
    let Some(kind) = text("type") else {
        return;
    };
    let Some(key) = text("key") else {
        return;
    };
    let owner = text("requester").unwrap_or_default().to_owned();
    let body = value.get("body").unwrap_or(&Value::Null);
    match kind {
        "ninelives:alert/set@1" => {
            if let Ok(legacy) = Rule::read(body) {
                let rule = from_legacy(&legacy);
                cfg.rules.insert(
                    key.to_owned(),
                    StoredRule {
                        name: key.to_owned(),
                        owner,
                        rule,
                        offset,
                    },
                );
            }
        }
        RULE_SET => {
            if let Ok(rule) = AlertRule::read(body) {
                cfg.rules.insert(
                    key.to_owned(),
                    StoredRule {
                        name: key.to_owned(),
                        owner,
                        rule,
                        offset,
                    },
                );
            }
        }
        "ninelives:alert/delete@1" | RULE_DELETE => {
            cfg.rules.remove(key);
        }
        TARGET_SET => {
            if let Ok(target) = NotificationTarget::read(body, policy) {
                cfg.targets.insert(
                    key.to_owned(),
                    StoredTarget {
                        name: key.to_owned(),
                        owner,
                        target,
                        offset,
                    },
                );
            }
        }
        TARGET_DELETE => {
            cfg.targets.remove(key);
        }
        _ => {}
    }
}

fn from_legacy(rule: &Rule) -> AlertRule {
    let metric = match rule.watch {
        Watch::Figure(f) => f.name().to_owned(),
        Watch::Quiet => "quiet".to_owned(),
        Watch::Service(sf) => sf.name().to_owned(),
    };
    let scope = match rule.kind {
        Kind::Node => AlertScope::Machine(rule.name.clone()),
        Kind::Vm => AlertScope::Vm(rule.name.clone()),
    };
    let comparison = match (rule.below, rule.inclusive) {
        (false, false) => Comparison::Above,
        (false, true) => Comparison::AtLeast,
        (true, false) => Comparison::Below,
        (true, true) => Comparison::AtMost,
    };
    AlertRule {
        metric,
        threshold: rule.above,
        comparison,
        duration_s: rule.for_ms / 1000,
        scope,
        target_id: rule.tell.clone(),
        again_s: rule.again_ms.map(|ms| ms / 1000),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use felixd_core::output::{self, Addressed, OutputHeader};
    use serde_json::json;

    use super::*;
    use crate::testing::{MemLog, run};

    fn decision_record(step: u64, kind: &str, key: &str, owner: &str, body: Value) -> Vec<u8> {
        let payload = json!({
            "format": 1,
            "outcome": "granted",
            "type": kind,
            "key": key,
            "requester": owner,
            "body": body,
        })
        .to_string()
        .into_bytes();
        output::encode_addressed(
            OutputHeader {
                input_offset: step,
                index: 0,
            },
            1,
            Addressed {
                name: "out",
                key: None,
                payload: &payload,
            },
        )
        .unwrap()
    }

    #[test]
    fn folds_rules_and_targets_across_set_and_delete() {
        let mut log = MemLog::default();
        let stream = names::output_stream("admission");

        log.put(
            &stream,
            0,
            decision_record(
                0,
                TARGET_SET,
                "ops-hook",
                "p:ana",
                json!({
                    "kind": "webhook",
                    "url": "https://hooks.pager.example/alerts",
                    "secret_ref": "pager-key",
                }),
            ),
        );
        log.put(
            &stream,
            1,
            decision_record(
                1,
                RULE_SET,
                "vm-hot",
                "p:ana",
                json!({
                    "metric": "cpu",
                    "threshold": 850,
                    "comparison": "above",
                    "duration_s": 60,
                    "scope": "vm/shop",
                    "target_id": "ops-hook",
                }),
            ),
        );
        log.put(
            &stream,
            2,
            decision_record(
                2,
                "ninelives:alert/set@1",
                "legacy-quiet",
                "p:op",
                json!({
                    "of": "node/*",
                    "figure": "quiet",
                    "above": 120,
                    "tell": "ops-hook",
                }),
            ),
        );
        log.put(
            &stream,
            3,
            decision_record(3, RULE_DELETE, "legacy-quiet", "p:op", json!({})),
        );

        let cfg = run(read_config(&log)).expect("read alert config");
        assert!(cfg.whole);
        assert_eq!(cfg.rules.len(), 1);
        assert!(cfg.rules.contains_key("vm-hot"));
        assert_eq!(cfg.rules["vm-hot"].rule.threshold, 850);
        assert_eq!(cfg.targets.len(), 1);
        assert!(cfg.targets.contains_key("ops-hook"));
    }
}
