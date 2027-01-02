//! Waiting for you: pending human-in-the-loop approval questions across all
//! apps (`docs/components/models-and-people.md`, #552 Piece 2).

use std::collections::BTreeMap;

use dioxus::prelude::*;
use nl_approvals::CloseReason;

use super::PageHead;
use crate::approvals::{ApprovalDesk, deadline_label};
use crate::ui::{Kpi, Panel, Scroll};

fn short_digest(digest: &str) -> String {
    if digest.len() > 20 {
        format!("{}…", &digest[..19])
    } else {
        digest.to_string()
    }
}

#[component]
pub(crate) fn Waiting() -> Element {
    let mut desk = use_context::<Signal<ApprovalDesk>>();
    let mut reasons = use_signal(BTreeMap::<u64, String>::new);
    let mut banner = use_signal(|| Option::<(bool, String)>::None);

    let snapshot = desk.read().clone();
    let pending = snapshot.pending();
    let closed = snapshot.closed();
    let with_deadline = pending
        .iter()
        .filter(|item| item.question.until.is_some())
        .count();
    let audit_count = snapshot.engine.audit_trail().len();

    rsx! {
        PageHead {
            title: "Waiting for you",
            lede: "Questions from apps waiting for a person's answer. Facts from outside are shown apart from the title, and every answer is checked against the canonical SHA-256 digest of what you saw (P1–P3).",
            actions: rsx! {
                if pending.len() < 3 {
                    button {
                        r#type: "button",
                        class: "btn",
                        onclick: move |_| {
                            desk.set(ApprovalDesk::sample());
                            reasons.write().clear();
                            banner.set(None);
                        },
                        "Reset sample queue"
                    }
                }
            },
        }

        if let Some((ok, msg)) = banner() {
            div {
                class: if ok { "callout calm" } else { "callout" },
                role: if ok { "status" } else { "alert" },
                style: "margin-bottom:var(--space-3)",
                span { class: "strong", if ok { "Recorded: " } else { "Refused: " } }
                "{msg}"
            }
        }

        div { class: "kpis", style: "margin-bottom:var(--space-3)",
            Kpi {
                label: "Waiting for you",
                value: pending.len().to_string(),
                if pending.is_empty() { "all caught up" } else { "pending across apps" }
            }
            Kpi {
                label: "With deadline",
                value: with_deadline.to_string(),
                "auto-settle to fallback on expiry"
            }
            Kpi {
                label: "Answered / closed",
                value: closed.len().to_string(),
                "closed once (P1)"
            }
            Kpi {
                label: "Audit trail",
                value: audit_count.to_string(),
                "SHA-256 digest checked (P3)"
            }
        }

        if pending.is_empty() {
            Panel {
                title: "Nothing waiting".to_string(),
                p { class: "muted", style: "margin:0",
                    "Every pending approval question has been answered. Run "
                    code { "fx waiting" }
                    " from the CLI to check again at any time."
                }
            }
        } else {
            for item in pending.iter() {
                {
                    let q = item.question.clone();
                    let n = q.n;
                    let digest = q.digest.clone();
                    let digest_short = short_digest(&digest);
                    let note_id = format!("approval-note-{n}");
                    let app_name = item.app.clone();
                    let path = item.path.clone();
                    let current_text = reasons.read().get(&n).cloned().unwrap_or_default();
                    let first_opt = q
                        .options
                        .first()
                        .map(|o| o.id.as_str())
                        .unwrap_or("approve");
                    let cli = snapshot.cli_command(item, first_opt, &current_text);
                    let dl = deadline_label(q.until, snapshot.clock_micros);

                    rsx! {
                        Panel {
                            key: "{path}",
                            title: format!("{} · {}", q.title, path),
                            meta: dl,
                            div { style: "display:flex;flex-wrap:wrap;gap:var(--space-2);margin-bottom:var(--space-3);align-items:center",
                                span { class: "chip", "app: {app_name}" }
                                if let Some(for_p) = &q.for_person {
                                    span { class: "chip", "for: {for_p}" }
                                }
                                if let Some(then_opt) = &q.then {
                                    span { class: "chip warn", "if expired -> {then_opt}" }
                                }
                                span { class: "chip mono", title: "{digest}", "{digest_short}" }
                            }
                            if !q.facts.is_empty() {
                                div {
                                    style: "padding:var(--space-3);border-radius:var(--radius-md);background:var(--inset);border:1px solid var(--card-line);margin-bottom:var(--space-3)",
                                    div { class: "xs muted", style: "margin-bottom:var(--space-2);text-transform:uppercase;letter-spacing:0.04em",
                                        "What the program says (untrusted input)"
                                    }
                                    dl { class: "kv xs",
                                        for (k, v) in q.facts.iter() {
                                            dt { key: "k-{k}", class: "strong", "{k}" }
                                            dd { class: "mono", "{v}" }
                                        }
                                    }
                                }
                            }
                            div { style: "display:flex;flex-direction:column;gap:var(--space-2);margin-bottom:var(--space-3)",
                                if let Some(req_opt) = &q.ask_for_text {
                                    label { class: "xs muted", r#for: "{note_id}",
                                        "Note (required when choosing \""
                                        span { class: "mono", "{req_opt}" }
                                        "\"):"
                                    }
                                } else {
                                    label { class: "xs muted", r#for: "{note_id}", "Optional note:" }
                                }
                                input {
                                    id: "{note_id}",
                                    class: "input",
                                    placeholder: "Add a short reason for the audit log...",
                                    value: "{current_text}",
                                    oninput: move |e| {
                                        reasons.write().insert(n, e.value());
                                    },
                                }
                                div { class: "actions", style: "flex-wrap:wrap",
                                    for (idx, opt) in q.options.iter().enumerate() {
                                        {
                                            let opt_id = opt.id.clone();
                                            let opt_label = opt.label.clone();
                                            let digest_for_click = digest.clone();
                                            let path_for_click = path.clone();
                                            let btn_class = if idx == 0 { "btn primary" } else { "btn" };
                                            rsx! {
                                                button {
                                                    r#type: "button",
                                                    key: "{opt_id}",
                                                    class: "{btn_class}",
                                                    onclick: move |_| {
                                                        let text = reasons
                                                            .read()
                                                            .get(&n)
                                                            .cloned()
                                                            .unwrap_or_default();
                                                        let res = desk.write().answer(
                                                            n,
                                                            &opt_id,
                                                            &text,
                                                            &digest_for_click,
                                                            "p:okta|lena",
                                                        );
                                                        match res {
                                                            Ok(said) => {
                                                                banner.set(Some((
                                                                    true,
                                                                    format!(
                                                                        "{path_for_click} answered {:?} by {} (digest {})",
                                                                        said.said,
                                                                        said.by.as_deref().unwrap_or("alarm"),
                                                                        said.question
                                                                    ),
                                                                )));
                                                            }
                                                            Err(err) => {
                                                                banner.set(Some((false, err.to_string())));
                                                            }
                                                        }
                                                    },
                                                    "{opt_label}"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            pre { class: "code xs", style: "margin:0", "{cli}" }
                        }
                    }
                }
            }
        }

        if !closed.is_empty() {
            Panel {
                title: "Recently closed".to_string(),
                meta: format!("{} decisions recorded", closed.len()),
                Scroll {
                    label: "Recently closed decisions".to_string(),
                    table { class: "table dense", style: "width:100%",
                        thead {
                            tr {
                                th { "Question" }
                                th { "App" }
                                th { "Decision" }
                                th { "By" }
                                th { "Digest (P3)" }
                            }
                        }
                        tbody {
                            for (app_name, c) in closed.iter() {
                                tr { key: "{c.n}",
                                    td { class: "xs strong", "{c.title}" }
                                    td { class: "mono xs", "{app_name}" }
                                    td {
                                        match &c.reason {
                                            CloseReason::Answered { said, text, .. } => rsx! {
                                                span { class: "chip ok", "{said}" }
                                                if !text.is_empty() {
                                                    span { class: "xs muted", style: "margin-left:6px", "{text}" }
                                                }
                                            },
                                            CloseReason::Expired { then } => rsx! {
                                                span { class: "chip warn", "expired -> {then}" }
                                            },
                                            CloseReason::Withdrawn { .. } => rsx! {
                                                span { class: "chip", "withdrawn" }
                                            },
                                        }
                                    }
                                    td { class: "mono xs",
                                        match &c.reason {
                                            CloseReason::Answered { by, .. } => rsx! { "{by}" },
                                            CloseReason::Expired { .. } => rsx! { "alarm" },
                                            CloseReason::Withdrawn { by_caller } => rsx! { "{by_caller}" },
                                        }
                                    }
                                    td { class: "mono xs muted", title: "{c.digest}", "{short_digest(&c.digest)}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
