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

// ---------------------------------------------------------------------------
// Call-level update comparison (`fx try <app>@<version>`, #553 Piece 3)
// ---------------------------------------------------------------------------

/// Call-level verdict matching `ninelives_reader::by_call::Verdict`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TryCallVerdict {
    Same,
    SameAnotherWay,
    Different,
    /// Asked a question nobody answered in the recorded log, or follows a call
    /// for the same key that did (U2). Never merged into Same or Different.
    CantTell,
    Failed,
}

impl TryCallVerdict {
    pub(crate) fn label(self) -> &'static str {
        match self {
            TryCallVerdict::Same => "same",
            TryCallVerdict::SameAnotherWay => "same (order)",
            TryCallVerdict::Different => "different",
            TryCallVerdict::CantTell => "can't tell",
            TryCallVerdict::Failed => "failed",
        }
    }

    pub(crate) fn chip_class(self) -> &'static str {
        match self {
            TryCallVerdict::Same | TryCallVerdict::SameAnotherWay => "chip",
            TryCallVerdict::Different => "chip ok",
            TryCallVerdict::CantTell => "chip warn",
            TryCallVerdict::Failed => "chip danger",
        }
    }
}

/// One side (recorded or candidate) of a call's complete execution trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CallSide {
    pub(crate) answer: String,
    pub(crate) records: Vec<String>,
    /// Questions asked of models/people/services and the recorded answer (or None if unanswered).
    pub(crate) questions: Vec<(String, Option<String>)>,
}

/// One call grouped across all its inputs, effect answers, and records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TryCall {
    pub(crate) id: String,
    pub(crate) caller: String,
    pub(crate) what: String,
    pub(crate) key: String,
    pub(crate) summary: String,
    pub(crate) inputs: Vec<u64>,
    pub(crate) verdict: TryCallVerdict,
    pub(crate) recorded: CallSide,
    pub(crate) candidate: CallSide,
}

/// Calls that differ in the exact same way on one answer field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TryFieldGroup {
    pub(crate) field: String,
    pub(crate) before: String,
    pub(crate) after: String,
    pub(crate) call_ids: Vec<String>,
}

/// Explicit point where call comparison stops being exact (U2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TryDivergence {
    pub(crate) first_unanswered_input: u64,
    pub(crate) call_id: String,
    pub(crate) key: String,
    pub(crate) keys_apart: bool,
    pub(crate) affected_calls: usize,
}

/// Four-way call counts (trying-updates.md). `cant_tell` is never merged into
/// any other count.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TryCounts {
    pub(crate) total: usize,
    pub(crate) same: usize,
    pub(crate) same_another_way: usize,
    pub(crate) changed: usize,
    pub(crate) cant_tell: usize,
    pub(crate) failed: usize,
}

/// Complete call-level update report for Mission Control's Try Update inspector.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TryUpdateReport {
    pub(crate) app: String,
    pub(crate) program: String,
    pub(crate) from_version: String,
    pub(crate) to_version: String,
    pub(crate) counts: TryCounts,
    pub(crate) divergence: Option<TryDivergence>,
    pub(crate) grouped_diffs: Vec<TryFieldGroup>,
    pub(crate) calls: Vec<TryCall>,
    pub(crate) cli: String,
}

/// Deterministic call-level comparison of `receipts@1.5.0` (`desk` program)
/// under a candidate approval ceiling (`above_usd`, baseline `$1000`) and
/// optional prompt wording change (which demonstrates where comparison stops
/// being exact and marks affected calls `CantTell`).
pub(crate) fn try_receipts_update(
    above_usd: u64,
    prompt_changed: bool,
    keys_apart: bool,
) -> TryUpdateReport {
    struct RawCall {
        id: &'static str,
        caller: &'static str,
        key: &'static str,
        amount: u64,
        item: &'static str,
        inputs: &'static [u64],
        uses_model: bool,
        reordered_in_v15: bool,
    }

    let raw = [
        RawCall {
            id: "r-401",
            caller: "p/p:okta|ana",
            key: "ana",
            amount: 120,
            item: "USB-C dock",
            inputs: &[100, 101],
            uses_model: false,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-402",
            caller: "p/p:okta|bo",
            key: "bo",
            amount: 640,
            item: "Standing desk converter",
            inputs: &[102, 103],
            uses_model: false,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-403",
            caller: "p/p:okta|ana",
            key: "ana",
            amount: 820,
            item: "27-inch display",
            inputs: &[104, 105],
            uses_model: false,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-404",
            caller: "p/p:okta|cy",
            key: "cy",
            amount: 310,
            item: "Mechanical keyboard + mouse",
            inputs: &[106, 107],
            uses_model: false,
            reordered_in_v15: true,
        },
        RawCall {
            id: "r-405",
            caller: "p/p:okta|dan",
            key: "dan",
            amount: 950,
            item: "Conference pass",
            inputs: &[108, 109, 110],
            uses_model: true,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-406",
            caller: "p/p:okta|dan",
            key: "dan",
            amount: 45,
            item: "Train ticket",
            inputs: &[111, 112],
            uses_model: false,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-407",
            caller: "p/p:okta|eve",
            key: "eve",
            amount: 1_240,
            item: "Two monitors",
            inputs: &[113, 114, 115],
            uses_model: false,
            reordered_in_v15: false,
        },
        RawCall {
            id: "r-408",
            caller: "p/p:okta|eve",
            key: "eve",
            amount: 710,
            item: "Noise-cancelling headset",
            inputs: &[116, 117],
            uses_model: false,
            reordered_in_v15: false,
        },
    ];

    let baseline_above = 1000u64;
    let mut calls = Vec::with_capacity(raw.len());
    let mut first_gap: Option<(u64, String, String)> = None;
    let mut spoiled_keys: Vec<String> = Vec::new();
    let mut groups: std::collections::BTreeMap<(String, String, String), Vec<String>> =
        std::collections::BTreeMap::new();

    for c in raw {
        let rec_decision = if c.amount > baseline_above {
            "ask_person"
        } else {
            "file"
        };
        let rec_answer = format!(
            "{{\"decision\":\"{rec_decision}\",\"amount\":{},\"item\":\"{}\"}}",
            c.amount, c.item
        );
        let mut rec_questions = Vec::new();
        if c.uses_model {
            rec_questions.push((
                "models/ask@1: classify(v1) \"Conference pass $950\"".to_owned(),
                Some("answered 200: {\"category\":\"travel\",\"confidence\":0.94}".to_owned()),
            ));
        }
        if rec_decision == "ask_person" {
            rec_questions.push((
                format!(
                    "approvals/ask@1: File a receipt over ${baseline_above}? (${} {})",
                    c.amount, c.item
                ),
                Some("said: file by p:okta|lena".to_owned()),
            ));
        }
        let rec_records = if c.reordered_in_v15 {
            vec![
                format!("ledger/{}: +${}", c.key, c.amount),
                format!("audit/{}: filed", c.id),
            ]
        } else {
            vec![format!("ledger/{}: +${}", c.key, c.amount)]
        };

        let is_invalid = above_usd == 0;
        let asks_new_question = prompt_changed && c.uses_model;
        let after_gap = if keys_apart {
            spoiled_keys.iter().any(|k| k == c.key)
        } else {
            first_gap.is_some()
        };

        let (verdict, cand_side) = if asks_new_question {
            let input_off = c.inputs.first().copied().unwrap_or(0);
            if first_gap.is_none() {
                first_gap = Some((input_off, c.id.to_owned(), c.key.to_owned()));
            }
            if !spoiled_keys.iter().any(|k| k == c.key) {
                spoiled_keys.push(c.key.to_owned());
            }
            (
                TryCallVerdict::CantTell,
                CallSide {
                    answer: "(unreplayed — waiting on new model prompt)".to_owned(),
                    records: Vec::new(),
                    questions: vec![(
                        "models/ask@1: classify(v2-strict) \"Conference pass $950\"".to_owned(),
                        None,
                    )],
                },
            )
        } else if after_gap {
            (
                TryCallVerdict::CantTell,
                CallSide {
                    answer: "(can't tell — follows unanswered question)".to_owned(),
                    records: Vec::new(),
                    questions: rec_questions.clone(),
                },
            )
        } else if is_invalid {
            (
                TryCallVerdict::Failed,
                CallSide {
                    answer: "rejected(code=7): setting desk.above must be > 0".to_owned(),
                    records: Vec::new(),
                    questions: Vec::new(),
                },
            )
        } else {
            let cand_decision = if c.amount > above_usd {
                "ask_person"
            } else {
                "file"
            };
            let cand_answer = format!(
                "{{\"decision\":\"{cand_decision}\",\"amount\":{},\"item\":\"{}\"}}",
                c.amount, c.item
            );
            let mut cand_questions = Vec::new();
            if c.uses_model {
                cand_questions.push((
                    "models/ask@1: classify(v1) \"Conference pass $950\"".to_owned(),
                    Some("answered 200: {\"category\":\"travel\",\"confidence\":0.94}".to_owned()),
                ));
            }
            if cand_decision == "ask_person" {
                let recorded_reply = if rec_decision == "ask_person" {
                    Some("said: file by p:okta|lena".to_owned())
                } else {
                    Some("would ask person via /app/receipts/approvals".to_owned())
                };
                cand_questions.push((
                    format!(
                        "approvals/ask@1: File a receipt over ${above_usd}? (${} {})",
                        c.amount, c.item
                    ),
                    recorded_reply,
                ));
            }
            let cand_records = if c.reordered_in_v15 {
                vec![
                    format!("audit/{}: filed", c.id),
                    format!("ledger/{}: +${}", c.key, c.amount),
                ]
            } else {
                vec![format!("ledger/{}: +${}", c.key, c.amount)]
            };

            let v = if cand_decision != rec_decision {
                groups
                    .entry((
                        "decision".to_owned(),
                        rec_decision.to_owned(),
                        cand_decision.to_owned(),
                    ))
                    .or_default()
                    .push(c.id.to_owned());
                TryCallVerdict::Different
            } else if c.reordered_in_v15 {
                TryCallVerdict::SameAnotherWay
            } else {
                TryCallVerdict::Same
            };
            (
                v,
                CallSide {
                    answer: cand_answer,
                    records: cand_records,
                    questions: cand_questions,
                },
            )
        };

        calls.push(TryCall {
            id: c.id.to_owned(),
            caller: c.caller.to_owned(),
            what: "d:desk/file@1".to_owned(),
            key: c.key.to_owned(),
            summary: format!("${} · {}", c.amount, c.item),
            inputs: c.inputs.to_vec(),
            verdict,
            recorded: CallSide {
                answer: rec_answer,
                records: rec_records,
                questions: rec_questions,
            },
            candidate: cand_side,
        });
    }

    let mut counts = TryCounts {
        total: calls.len(),
        ..Default::default()
    };
    for call in &calls {
        match call.verdict {
            TryCallVerdict::Same => counts.same = counts.same.saturating_add(1),
            TryCallVerdict::SameAnotherWay => {
                counts.same = counts.same.saturating_add(1);
                counts.same_another_way = counts.same_another_way.saturating_add(1);
            }
            TryCallVerdict::Different => counts.changed = counts.changed.saturating_add(1),
            TryCallVerdict::CantTell => counts.cant_tell = counts.cant_tell.saturating_add(1),
            TryCallVerdict::Failed => counts.failed = counts.failed.saturating_add(1),
        }
    }

    let divergence = first_gap.map(|(first_unanswered_input, call_id, key)| TryDivergence {
        first_unanswered_input,
        call_id,
        key,
        keys_apart,
        affected_calls: counts.cant_tell,
    });

    let mut grouped_diffs: Vec<TryFieldGroup> = groups
        .into_iter()
        .map(|((field, before, after), call_ids)| TryFieldGroup {
            field,
            before,
            after,
            call_ids,
        })
        .collect();
    grouped_diffs.sort_by_key(|a| std::cmp::Reverse(a.call_ids.len()));

    let cli = format!("fx try receipts@1.5.0 --program desk --set desk.above={above_usd} --json");

    TryUpdateReport {
        app: "receipts".to_owned(),
        program: "desk".to_owned(),
        from_version: "1.4.0".to_owned(),
        to_version: "1.5.0".to_owned(),
        counts,
        divergence,
        grouped_diffs,
        calls,
        cli,
    }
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

    #[test]
    fn try_receipts_update_computes_four_counts_groups_and_divergence() {
        // Lowering limit from $1000 to $500 flips 4 calls (640, 820, 950, 710) from file -> ask_person.
        let report = try_receipts_update(500, false, true);
        assert_eq!(report.counts.total, 8);
        assert_eq!(report.counts.same, 4);
        assert_eq!(report.counts.same_another_way, 1);
        assert_eq!(report.counts.changed, 4);
        assert_eq!(report.counts.cant_tell, 0);
        assert_eq!(report.counts.failed, 0);
        assert!(report.divergence.is_none());
        assert_eq!(report.grouped_diffs.len(), 1);
        assert_eq!(report.grouped_diffs[0].call_ids.len(), 4);

        // Changing prompt triggers CantTell on r-405 and r-406 (same key "dan") when keys_apart=true.
        let div_apart = try_receipts_update(500, true, true);
        assert_eq!(div_apart.counts.cant_tell, 2);
        assert_eq!(div_apart.divergence.as_ref().unwrap().call_id, "r-405");
        // When keys_apart=false, every call from r-405 onward (r-405..r-408) is CantTell!
        let div_together = try_receipts_update(500, true, false);
        assert_eq!(div_together.counts.cant_tell, 4);
    }
}
