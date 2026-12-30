//! Speculative Replay & Diff Inspector (`fx what-if`) for Mission Control.
//!
//! Lets operators fork any recorded workload or hybrid `nl-door` execution
//! trail, modify rules/settings (such as fraud thresholds or door retry/timeout
//! settings), and replay deterministically against the recorded input & effect
//! log with zero external side effects and zero VM execution.
//!
//! Platform-agnostic pure Rust (works identically in desktop and web builds).

/// One recorded step in a workload or hybrid `nl-door` execution trail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordedStep {
    pub(crate) offset: u64,
    pub(crate) timestamp: String,
    pub(crate) input_summary: String,
    /// Numeric metric carried in the input (e.g. order amount or latency ms).
    pub(crate) metric_value: u64,
    /// Recorded external/guest effect outcome from the log (replayed verbatim, never re-executed).
    pub(crate) recorded_effect: Option<String>,
    /// Actual output recorded on the cluster log under baseline rules.
    pub(crate) baseline_output: String,
    /// Whether the baseline rule flagged/refused/retried this record.
    pub(crate) baseline_flagged: bool,
}

/// Editable rule parameters for speculative replay ("Fork & Replay under New Rules").
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SpeculativeRules {
    /// Numeric decision threshold (e.g. fraud hold threshold or timeout ms).
    pub(crate) threshold: u64,
    /// Whether lost/unknown guest effects are retried (`nl-door` `repeat` policy).
    pub(crate) repeat_on_unknown: bool,
    /// Optional custom rule note / version label shown in the `fx what-if` command.
    pub(crate) candidate_label: String,
}

/// Side-by-side comparison of one replayed record against the recorded log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DiffKind {
    Unchanged,
    Changed,
}

/// One row of a speculative replay diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiffRow {
    pub(crate) offset: u64,
    pub(crate) timestamp: String,
    pub(crate) input_summary: String,
    pub(crate) recorded_effect: Option<String>,
    pub(crate) baseline_output: String,
    pub(crate) speculative_output: String,
    pub(crate) kind: DiffKind,
}

/// Complete replay diff summary for a workload or hybrid VM door.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayComparison {
    pub(crate) workload: String,
    pub(crate) provenance_digest: String,
    pub(crate) baseline_label: String,
    pub(crate) rows: Vec<DiffRow>,
    pub(crate) changed_count: usize,
    pub(crate) unchanged_count: usize,
    pub(crate) replayed_effects: usize,
}

/// One inspectable replay scenario (either Wasm fraud check or hybrid `nl-door` + VM).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplayScenario {
    pub(crate) id: String,
    pub(crate) title: String,
    pub(crate) workload: String,
    pub(crate) provenance_digest: String,
    pub(crate) threshold_label: String,
    pub(crate) threshold_unit: String,
    pub(crate) baseline_rules: SpeculativeRules,
    pub(crate) steps: Vec<RecordedStep>,
    pub(crate) is_door: bool,
}

impl ReplayScenario {
    /// Evaluates one step deterministically under `rules` using only recorded
    /// inputs and recorded effect responses (zero side effects, zero VM needed).
    pub(crate) fn compare(&self, rules: &SpeculativeRules) -> ReplayComparison {
        let mut rows = Vec::with_capacity(self.steps.len());
        let mut changed_count = 0usize;
        let mut unchanged_count = 0usize;
        let mut replayed_effects = 0usize;

        for step in &self.steps {
            if step.recorded_effect.is_some() {
                replayed_effects = replayed_effects.saturating_add(1);
            }
            let speculative_output = if self.is_door {
                eval_door_step(step, rules)
            } else {
                eval_threshold_step(step, rules)
            };
            let kind = if speculative_output == step.baseline_output {
                unchanged_count = unchanged_count.saturating_add(1);
                DiffKind::Unchanged
            } else {
                changed_count = changed_count.saturating_add(1);
                DiffKind::Changed
            };
            rows.push(DiffRow {
                offset: step.offset,
                timestamp: step.timestamp.clone(),
                input_summary: step.input_summary.clone(),
                recorded_effect: step.recorded_effect.clone(),
                baseline_output: step.baseline_output.clone(),
                speculative_output,
                kind,
            });
        }

        ReplayComparison {
            workload: self.workload.clone(),
            provenance_digest: self.provenance_digest.clone(),
            baseline_label: self.baseline_rules.candidate_label.clone(),
            rows,
            changed_count,
            unchanged_count,
            replayed_effects,
        }
    }

    /// Generates the equivalent `fx what-if` CLI command for running this exact
    /// speculative replay against a live cluster's Felix log.
    pub(crate) fn cli_command(&self, rules: &SpeculativeRules) -> String {
        if self.is_door {
            format!(
                "fx what-if {} --set within_ms={} --set repeat={} --by-call",
                self.workload, rules.threshold, rules.repeat_on_unknown
            )
        } else {
            format!(
                "fx what-if {} --set above={} --from 0",
                self.workload, rules.threshold
            )
        }
    }
}

fn eval_threshold_step(step: &RecordedStep, rules: &SpeculativeRules) -> String {
    if step.metric_value >= rules.threshold {
        format!("hold (order ${})", step.metric_value)
    } else {
        format!("approve (order ${})", step.metric_value)
    }
}

fn eval_door_step(step: &RecordedStep, rules: &SpeculativeRules) -> String {
    match step.recorded_effect.as_deref() {
        Some("guest:http_200") if step.metric_value <= rules.threshold => {
            format!("answered 200 ({}ms)", step.metric_value)
        }
        Some("guest:http_200") => {
            format!("refused expired ({}ms)", step.metric_value)
        }
        Some("guest:http_503") => "refused http_503 (guest sealed)".to_string(),
        Some("guest:unknown_vm_crash") => {
            if rules.repeat_on_unknown && step.metric_value < rules.threshold {
                "retried attempt #2 -> answered 200 (R5 repeat)".to_string()
            } else {
                "unknown (R5 repeat=false or past deadline)".to_string()
            }
        }
        _ => step.baseline_output.clone(),
    }
}

/// Built-in deterministic replay scenarios demonstrating both Wasm rule forks
/// and hybrid `nl-door` + container VM offline replay with zero VM running.
pub(crate) fn scenarios() -> Vec<ReplayScenario> {
    vec![
        ReplayScenario {
            id: "order-check".to_string(),
            title: "Order Fraud Check (Wasm)".to_string(),
            workload: "shop-check".to_string(),
            provenance_digest:
                "sha256:9f4c82e1a6b7d034e812c4b9f7a2d1e5c8b3a4f6d9e2c1b0a7f8e5d4c3b2a190"
                    .to_string(),
            threshold_label: "Hold threshold (above)".to_string(),
            threshold_unit: "USD".to_string(),
            baseline_rules: SpeculativeRules {
                threshold: 1000,
                repeat_on_unknown: false,
                candidate_label: "baseline (above=1000)".to_string(),
            },
            is_door: false,
            steps: vec![
                RecordedStep {
                    offset: 101,
                    timestamp: "14:01:02 UTC".to_string(),
                    input_summary: "order #4801 · $420 · card ****4242".to_string(),
                    metric_value: 420,
                    recorded_effect: None,
                    baseline_output: "approve (order $420)".to_string(),
                    baseline_flagged: false,
                },
                RecordedStep {
                    offset: 102,
                    timestamp: "14:01:09 UTC".to_string(),
                    input_summary: "order #4802 · $850 · card ****1881".to_string(),
                    metric_value: 850,
                    recorded_effect: None,
                    baseline_output: "approve (order $850)".to_string(),
                    baseline_flagged: false,
                },
                RecordedStep {
                    offset: 103,
                    timestamp: "14:01:17 UTC".to_string(),
                    input_summary: "order #4803 · $1450 · card ****9901".to_string(),
                    metric_value: 1450,
                    recorded_effect: None,
                    baseline_output: "hold (order $1450)".to_string(),
                    baseline_flagged: true,
                },
                RecordedStep {
                    offset: 104,
                    timestamp: "14:01:24 UTC".to_string(),
                    input_summary: "order #4804 · $640 · card ****3312".to_string(),
                    metric_value: 640,
                    recorded_effect: None,
                    baseline_output: "approve (order $640)".to_string(),
                    baseline_flagged: false,
                },
                RecordedStep {
                    offset: 105,
                    timestamp: "14:01:31 UTC".to_string(),
                    input_summary: "order #4805 · $2100 · card ****7720".to_string(),
                    metric_value: 2100,
                    recorded_effect: None,
                    baseline_output: "hold (order $2100)".to_string(),
                    baseline_flagged: true,
                },
            ],
        },
        ReplayScenario {
            id: "openbao-door".to_string(),
            title: "OpenBao Hybrid Door (Wasm + nl-runner VM)".to_string(),
            workload: "vault-openbao-door".to_string(),
            provenance_digest: "wasm:sha256:41b8e7.. · erofs:sha256:3d6e7f.. · vm:openbao-vault"
                .to_string(),
            threshold_label: "Call deadline budget (within_ms)".to_string(),
            threshold_unit: "ms".to_string(),
            baseline_rules: SpeculativeRules {
                threshold: 2000,
                repeat_on_unknown: false,
                candidate_label: "baseline (within_ms=2000, repeat=false)".to_string(),
            },
            is_door: true,
            steps: vec![
                RecordedStep {
                    offset: 12,
                    timestamp: "14:04:01 UTC".to_string(),
                    input_summary: "call c-901 · what=health · 45ms".to_string(),
                    metric_value: 45,
                    recorded_effect: Some("guest:http_200".to_string()),
                    baseline_output: "answered 200 (45ms)".to_string(),
                    baseline_flagged: false,
                },
                RecordedStep {
                    offset: 13,
                    timestamp: "14:04:05 UTC".to_string(),
                    input_summary: "call c-902 · what=sign-ssh · 1420ms".to_string(),
                    metric_value: 1420,
                    recorded_effect: Some("guest:http_200".to_string()),
                    baseline_output: "answered 200 (1420ms)".to_string(),
                    baseline_flagged: false,
                },
                RecordedStep {
                    offset: 14,
                    timestamp: "14:04:12 UTC".to_string(),
                    input_summary: "call c-903 · what=health · compute-1 killed mid-call (800ms)"
                        .to_string(),
                    metric_value: 800,
                    recorded_effect: Some("guest:unknown_vm_crash".to_string()),
                    baseline_output: "unknown (R5 repeat=false or past deadline)".to_string(),
                    baseline_flagged: true,
                },
                RecordedStep {
                    offset: 15,
                    timestamp: "14:04:19 UTC".to_string(),
                    input_summary: "call c-904 · what=sign-ssh · vault sealed".to_string(),
                    metric_value: 120,
                    recorded_effect: Some("guest:http_503".to_string()),
                    baseline_output: "refused http_503 (guest sealed)".to_string(),
                    baseline_flagged: true,
                },
            ],
        },
    ]
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn baseline_rules_produce_zero_divergences() {
        for sc in scenarios() {
            let cmp = sc.compare(&sc.baseline_rules);
            assert_eq!(cmp.changed_count, 0, "scenario {}", sc.id);
            assert_eq!(cmp.unchanged_count, sc.steps.len());
        }
    }

    #[test]
    fn lowering_threshold_or_enabling_door_repeat_shows_exact_diff() {
        let all = scenarios();
        let order = all.first().unwrap();
        let stricter = SpeculativeRules {
            threshold: 700,
            repeat_on_unknown: false,
            candidate_label: "stricter".to_string(),
        };
        let cmp = order.compare(&stricter);
        assert_eq!(cmp.changed_count, 1); // order #4802 ($850) flips from approve -> hold

        let door = all.get(1).unwrap();
        let retry_rules = SpeculativeRules {
            threshold: 2000,
            repeat_on_unknown: true,
            candidate_label: "repeat-on".to_string(),
        };
        let door_cmp = door.compare(&retry_rules);
        assert_eq!(door_cmp.changed_count, 1); // call c-903 flips from unknown -> retried attempt #2
        assert_eq!(door_cmp.replayed_effects, 4);

        let tighter_budget = SpeculativeRules {
            threshold: 1000,
            repeat_on_unknown: false,
            candidate_label: "tight-budget".to_string(),
        };
        let tight_cmp = door.compare(&tighter_budget);
        assert_eq!(tight_cmp.changed_count, 1); // call c-902 (1420ms) flips from answered 200 -> refused expired
        assert!(
            door.cli_command(&retry_rules)
                .contains("fx what-if vault-openbao-door")
        );
    }
}
