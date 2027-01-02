//! Pending human-in-the-loop approval questions across all apps
//! (`docs/components/models-and-people.md`, #552 Piece 2).
//!
//! Backed directly by `nl_approvals::Approvals`, enforcing P1 (closed once),
//! P2 (person-only authorization & self-approval guard), and P3 (canonical
//! SHA-256 digest match against what the person saw). Platform-agnostic pure
//! Rust so web and desktop builds share identical behavior.

use std::collections::BTreeMap;

use nl_approvals::{
    Approvals, AskRequest, ClosedQuestion, OptionChoice, Policy, Question, Said, SayError,
    SayRequest, Sender,
};

const SAMPLE_NOW: u64 = 1_798_190_400_000_000;
const HOUR: u64 = 3_600_000_000;
const DAY: u64 = 24 * HOUR;

/// One pending approval item annotated with its app name and canonical path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingApproval {
    pub(crate) app: String,
    pub(crate) path: String,
    pub(crate) question: Question,
}

/// Interactive approvals desk combining the deterministic `nl-approvals`
/// state machine with app-level routing metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApprovalDesk {
    pub(crate) engine: Approvals,
    pub(crate) policy: Policy,
    /// Question number -> app name (e.g. `1 -> "receipts"`).
    pub(crate) apps: BTreeMap<u64, String>,
    /// Monotonic simulated clock for sample mode answers.
    pub(crate) clock_micros: u64,
}

impl ApprovalDesk {
    /// Sample pending questions across apps for immediate preview & web mode.
    pub(crate) fn sample() -> ApprovalDesk {
        let mut engine = Approvals::new();
        let mut apps = BTreeMap::new();
        let policy = Policy::parse(
            "p:okta|lena; p:okta|marco; p:okta|operator; group:ops-approvers; group:finance",
        )
        .unwrap_or_default();

        let items = [
            (
                "receipts",
                "w/receipts-desk",
                "c-41",
                AskRequest {
                    title: "File a receipt over $500?".to_owned(),
                    facts: vec![
                        ("From".to_owned(), "Ana".to_owned()),
                        ("Amount".to_owned(), "$1,240.00".to_owned()),
                        ("What".to_owned(), "Two monitors".to_owned()),
                        ("Category".to_owned(), "Hardware · desk".to_owned()),
                    ],
                    options: vec![
                        OptionChoice {
                            id: "file".to_owned(),
                            label: "File it".to_owned(),
                        },
                        OptionChoice {
                            id: "refuse".to_owned(),
                            label: "Refuse".to_owned(),
                        },
                    ],
                    ask_for_text: Some("refuse".to_owned()),
                    for_person: Some("p:okta|ana".to_owned()),
                    until: Some(SAMPLE_NOW.saturating_add(7 * DAY)),
                    then: Some("refuse".to_owned()),
                },
                SAMPLE_NOW.saturating_sub(2 * HOUR),
            ),
            (
                "deploy",
                "w/deploy-gate",
                "c-108",
                AskRequest {
                    title: "Roll out receipts@1.5.0 to production?".to_owned(),
                    facts: vec![
                        ("App".to_owned(), "receipts (1.4.0 -> 1.5.0)".to_owned()),
                        (
                            "fx try summary".to_owned(),
                            "5 same, 3 different (decision: file -> ask_person), 0 can't tell"
                                .to_owned(),
                        ),
                        ("Requested by".to_owned(), "p:okta|marco".to_owned()),
                    ],
                    options: vec![
                        OptionChoice {
                            id: "approve".to_owned(),
                            label: "Roll out".to_owned(),
                        },
                        OptionChoice {
                            id: "hold".to_owned(),
                            label: "Hold update".to_owned(),
                        },
                    ],
                    ask_for_text: Some("hold".to_owned()),
                    for_person: Some("p:okta|marco".to_owned()),
                    until: Some(SAMPLE_NOW.saturating_add(12 * HOUR)),
                    then: Some("hold".to_owned()),
                },
                SAMPLE_NOW.saturating_sub(35 * 60_000_000),
            ),
            (
                "vault",
                "w/vault-rotator",
                "c-19",
                AskRequest {
                    title: "Rotate SSH signing intermediate CA?".to_owned(),
                    facts: vec![
                        ("Target".to_owned(), "/vm/vault-openbao".to_owned()),
                        ("Current CA expires".to_owned(), "in 14 days".to_owned()),
                        (
                            "Impact".to_owned(),
                            "New certs issued immediately; existing valid 24h".to_owned(),
                        ),
                    ],
                    options: vec![
                        OptionChoice {
                            id: "rotate".to_owned(),
                            label: "Rotate now".to_owned(),
                        },
                        OptionChoice {
                            id: "defer".to_owned(),
                            label: "Defer 7 days".to_owned(),
                        },
                    ],
                    ask_for_text: None,
                    for_person: None,
                    until: None,
                    then: None,
                },
                SAMPLE_NOW.saturating_sub(5 * HOUR),
            ),
        ];

        for (app, caller, call_id, req, asked_at) in items {
            if let Ok(q) = engine.ask(caller, call_id, req, asked_at) {
                apps.insert(q.n, app.to_owned());
            }
        }

        ApprovalDesk {
            engine,
            policy,
            apps,
            clock_micros: SAMPLE_NOW,
        }
    }

    pub(crate) fn pending(&self) -> Vec<PendingApproval> {
        self.engine
            .waiting()
            .into_iter()
            .map(|q| {
                let app = self
                    .apps
                    .get(&q.n)
                    .cloned()
                    .unwrap_or_else(|| "app".to_owned());
                let path = format!("/app/{app}/approvals/{}", q.n);
                PendingApproval {
                    app,
                    path,
                    question: q.clone(),
                }
            })
            .collect()
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.engine.waiting().len()
    }

    pub(crate) fn closed(&self) -> Vec<(String, ClosedQuestion)> {
        self.engine
            .closed_list()
            .into_iter()
            .map(|c| {
                let app = self
                    .apps
                    .get(&c.n)
                    .cloned()
                    .unwrap_or_else(|| "app".to_owned());
                (app, c.clone())
            })
            .collect()
    }

    /// Submits a person's answer through `nl_approvals::Approvals::say` (P1–P3).
    pub(crate) fn answer(
        &mut self,
        n: u64,
        choice: &str,
        text: &str,
        seen_digest: &str,
        principal: &str,
    ) -> Result<Said, SayError> {
        self.clock_micros = self.clock_micros.saturating_add(1_000_000);
        let sender = Sender::GatewayPerson {
            principal: principal.to_owned(),
            groups: vec!["ops-approvers".to_owned()],
        };
        self.engine.say(
            &self.policy,
            &sender,
            SayRequest {
                n,
                said: choice.to_owned(),
                text: text.to_owned(),
                question: seen_digest.to_owned(),
            },
            self.clock_micros,
        )
    }

    /// Equivalent `fx say` CLI command for a question and choice.
    pub(crate) fn cli_command(&self, item: &PendingApproval, choice: &str, text: &str) -> String {
        if text.trim().is_empty() {
            format!(
                "fx say {} {} --seen {}",
                item.path, choice, item.question.digest
            )
        } else {
            let escaped = text.replace('"', "\\\"");
            format!(
                "fx say {} {} --text \"{escaped}\" --seen {}",
                item.path, choice, item.question.digest
            )
        }
    }
}

/// Formats remaining time until `until` relative to `now` for display.
pub(crate) fn deadline_label(until: Option<u64>, now: u64) -> String {
    let Some(until) = until else {
        return "No expiry (waits)".to_owned();
    };
    if until <= now {
        return "Expired".to_owned();
    }
    let rem_secs = until.saturating_sub(now) / 1_000_000;
    let days = rem_secs / 86_400;
    let hours = (rem_secs % 86_400) / 3_600;
    if days > 0 {
        format!("Expires in {days}d {hours}h")
    } else if hours > 0 {
        format!("Expires in {hours}h")
    } else {
        let mins = (rem_secs / 60).max(1);
        format!("Expires in {mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_desk_enforces_digest_text_and_single_close() {
        let mut desk = ApprovalDesk::sample();
        assert_eq!(desk.pending_count(), 3);
        let first = desk.pending().remove(0);
        assert_eq!(first.path, "/app/receipts/approvals/1");

        // Refuse without explanation text fails (ask_for_text).
        assert_eq!(
            desk.answer(1, "refuse", "", &first.question.digest, "p:okta|lena"),
            Err(SayError::TextRequired("refuse".to_owned()))
        );

        // Wrong digest fails (P3).
        assert!(matches!(
            desk.answer(1, "file", "", "sha256:wrong", "p:okta|lena"),
            Err(SayError::DigestMismatch { .. })
        ));

        // Valid answer succeeds and decrements pending count.
        let said = desk
            .answer(1, "file", "", &first.question.digest, "p:okta|lena")
            .unwrap();
        assert_eq!(said.said, "file");
        assert_eq!(desk.pending_count(), 2);
        assert_eq!(desk.closed().len(), 1);

        // Second answer is refused (P1).
        assert!(matches!(
            desk.answer(1, "file", "", &first.question.digest, "p:okta|marco"),
            Err(SayError::AlreadyClosed { .. })
        ));
    }
}
