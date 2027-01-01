//! Audit: one timeline of who asked for what, filtered, and exported for an
//! auditor with a manifest of what was read and what is missing (decision
//! 0016, item 5). The sample has every source. A cluster has the requests on
//! `sys.intake`, read when the page opens, on a connection of its own.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::audit::{self, Filter, Format, LAST, Outcome, Source, Taken, Timeline};
use crate::connect::{First, Form};
use crate::data::thousands;
use crate::feed::{Place, short_principal, stamp};
use crate::teams::{self, Session};
use crate::ui::{Panel, Scroll};

#[component]
pub(crate) fn Audit() -> Element {
    let on = use_context::<First>().cluster;
    let cluster = on.peek().is_some();
    let lede = if cluster {
        format!(
            "What was asked of this cluster (last {} requests) alongside the verified security.registry, security.head, and security.boots streams.",
            thousands(LAST)
        )
    } else {
        "Who did what, from the control plane's audit log, NineLives' own records, and the signed hash-chained security streams, in one timeline. An export holds what you can read and says what is missing.".to_string()
    };
    rsx! {
        PageHead { title: "Audit".to_string(), lede }
        if cluster {
            OnCluster {}
        } else {
            OnSample {}
        }
    }
}

#[component]
fn OnSample() -> Element {
    let session = use_context::<Signal<Session>>();
    let s = session.read().clone();
    let cp = s.may(&Act::ControlPlaneAudit);
    let watch = s.may(&Act::Watch);
    let (mut reads, mut entries) = teams::audit();

    // Only what the person may read: the control plane's records need
    // cluster scope, the rest the tenant's own streams.
    let readable = |src: Source| match src {
        Source::ControlPlane => cp.is_ok(),
        _ => watch.is_ok(),
    };
    reads.retain(|r| readable(r.source));
    entries.retain(|e| readable(e.source));
    let mut integrity = teams::audit_integrity();
    integrity.retain(|i| readable(i.source));
    let timeline = Timeline {
        reads,
        entries,
        integrity,
        by: s.who.to_string(),
        at_ms: teams::NOW_MS,
        tenant: s.tenant.clone(),
    };
    rsx! {
        match (cp.clone(), watch.clone()) {
            (Ok(()), Ok(())) => rsx! {},
            (Err(why), Ok(())) => rsx! {
                p { class: "callout calm",
                    "The control plane's records are hidden: {why}, which only the operator tenant grants. You see {s.tenant}'s own requests."
                }
            },
            (Ok(()), Err(why)) => rsx! {
                p { class: "callout calm",
                    "{s.tenant}'s own requests are hidden: {why}. You see the control plane's records."
                }
            },
            (Err(_), Err(why)) => rsx! {
                p { class: "callout calm",
                    "The role you preview may read none of these records. For {s.tenant}'s own requests: {why}. Pick the role Viewer to see them."
                }
            },
        }
        Records { timeline }
    }
}

#[component]
fn OnCluster() -> Element {
    let on = use_context::<First>().cluster;
    let session = use_context::<Signal<Session>>();
    let place = use_context::<Place>();
    let tenant = place.tenant(&session.peek()).to_string();
    // The resource does not say when it starts again.
    let mut reading = use_signal(|| true);
    let mut found = use_resource(move || {
        let (on, tenant) = (on(), tenant.clone());
        async move {
            let timeline = read(on, tenant).await;
            reading.set(false);
            timeline
        }
    });
    let known = found.read();
    rsx! {
        p { class: "callout calm",
            "Reads sys.intake requests and admission answers plus the signed, hash-chained security.registry, security.head, and security.boots streams (when granted). Not read yet: the control plane's audit log, node ops, and plugins."
        }
        div { class: "actions", style: "margin:var(--space-4) 0;align-items:center",
            button {
                class: "btn",
                disabled: reading(),
                onclick: move |_| {
                    reading.set(true);
                    found.restart();
                },
                "Read again"
            }
            span { class: "muted xs", role: "status",
                if reading() {
                    "Reading and verifying streams…"
                }
            }
        }
        match &*known {
            None => rsx! {},
            Some(Err(why)) => rsx! {
                p { class: "callout", role: "status", "{why}" }
            },
            Some(Ok(timeline)) => rsx! {
                Records { timeline: timeline.clone() }
            },
        }
    }
}

/// The requests and security streams of the cluster `on` names.
async fn read(on: Option<Form>, tenant: String) -> Result<Timeline, String> {
    match on {
        #[cfg(all(feature = "desktop", unix))]
        Some(form) => crate::auditing::timeline(&form, tenant).await,
        _ => {
            let _ = tenant;
            Err("Only the desktop app reads a cluster.".to_string())
        }
    }
}

/// The filter, the exports, the records, verification badges and what was read of each source.
#[component]
fn Records(timeline: Timeline) -> Element {
    let mut text = use_signal(String::new);
    let mut sources = use_signal(Vec::<Source>::new);
    let mut refused = use_signal(|| false);
    let mut export = use_signal(|| None::<Format>);
    // What became of the last save of the export that is open.
    let mut saved = use_signal(|| None::<Result<Option<String>, String>>);
    let mut open = move |format| {
        saved.set(None);
        export.set(format);
    };

    let Timeline {
        reads,
        entries: all_entries,
        integrity,
        by,
        at_ms,
        tenant,
    } = timeline;
    let readable = |src: Source| reads.iter().any(|r| r.source == src);
    let filter = Filter {
        text: text(),
        sources: sources(),
        refused_only: refused(),
    };
    let none = all_entries.is_empty();
    let entries: Vec<_> = all_entries
        .into_iter()
        .filter(|e| filter.keeps(e))
        .collect();

    let taken = Taken {
        by,
        at_ms,
        tenant,
        filter: {
            let mut parts = Vec::new();
            if !filter.text.is_empty() {
                parts.push(format!("text \"{}\"", filter.text));
            }
            if !filter.sources.is_empty() {
                let names: Vec<&str> = filter.sources.iter().map(|x| x.name()).collect();
                parts.push(format!("sources {}", names.join(", ")));
            }
            if filter.refused_only {
                parts.push("refused only".to_string());
            }
            parts.join("; ")
        },
    };
    let body = export().map(|f| (f, audit::export(f, &taken, &reads, &entries)));
    let gaps: Vec<_> = reads
        .iter()
        .filter_map(|r| r.gap().map(|g| (r.source, g)))
        .collect();
    let older: Vec<_> = reads
        .iter()
        .filter_map(|r| r.unread().map(|g| (r.source, g)))
        .collect();
    let chain_alerts: Vec<_> = integrity
        .iter()
        .filter(|i| i.badge.is_alert() || !i.alerts.is_empty())
        .collect();

    rsx! {
        for (src , (from , to)) in gaps.iter() {
            p { key: "{src.name()}", class: "callout", role: "status",
                span { class: "strong", "{src.name()}: records {from} to {to} were trimmed before this read. " }
                "The source keeps only its newest records; every export names the gap."
            }
        }
        for (src , (from , to)) in older.iter() {
            p { key: "older-{src.name()}", class: "callout calm", role: "status",
                span { class: "strong", "{src.name()}: older requests exist and were not read. " }
                "This read stops at the last {thousands(LAST)}, so records {from} to {to} are not here. Every export says so."
            }
        }
        div { class: "toolbar",
            input {
                class: "input filter",
                r#type: "search",
                placeholder: "Filter: a person, an object, refused…",
                "aria-label": "Filter the audit",
                initial_value: "{text}",
                oninput: move |e| text.set(e.value()),
            }
            div { class: "seg", role: "group", "aria-label": "Sources",
                for src in Source::ALL {
                    button {
                        key: "{src.name()}",
                        class: if sources().contains(&src) { "btn on" } else if readable(src) { "btn" } else { "btn off" },
                        disabled: !readable(src),
                        "aria-pressed": sources().contains(&src),
                        onclick: move |_| {
                            let mut v = sources.write();
                            if let Some(at) = v.iter().position(|x| *x == src) {
                                v.remove(at);
                            } else {
                                v.push(src);
                            }
                        },
                        {src.name()}
                    }
                }
            }
            label { class: "menu-item",
                input {
                    r#type: "checkbox",
                    checked: refused(),
                    onchange: move |_| refused.toggle(),
                }
                "Refused only"
            }
            div { class: "actions", style: "margin-left:auto",
                button { class: "btn", onclick: move |_| open(Some(Format::Csv)), "Export CSV" }
                button { class: "btn", onclick: move |_| open(Some(Format::JsonLines)), "Export JSON Lines" }
            }
        }
        for item in chain_alerts.iter() {
            div { key: "alert-{item.stream}", class: "callout", role: "alert",
                p { style: "margin:0",
                    span { class: "{item.badge.chip_class()}", style: "margin-right:var(--space-2)", "{item.badge.label()}" }
                    span { class: "strong", "{item.stream}: {item.summary}" }
                }
                for detail in item.alerts.iter() {
                    p { key: "{detail}", class: "xs", style: "margin:var(--space-1) 0 0", "{detail}" }
                }
            }
        }
        if !integrity.is_empty() {
            div { class: "actions", style: "margin:var(--space-3) 0;flex-wrap:wrap;gap:var(--space-2)",
                for item in integrity.iter() {
                    span { key: "badge-{item.stream}", class: "{item.badge.chip_class()}", title: "{item.summary}",
                        "{item.stream}: {item.badge.label()} · {item.summary}"
                    }
                }
            }
        }
        if let Some((f, body)) = body {
            Panel {
                title: format!("Export: {}", f.file_name(at_ms)),
                meta: format!("{} records · sha256 {}", entries.len(), audit::digest(&entries).get(..12).unwrap_or_default()),
                p { class: "note", style: "margin-top:0",
                    "Built here from what you read; nothing is sent anywhere. The manifest at the top lists each source's range, any gap and the sources not read, and the digest lets an auditor check the records against the cluster later."
                }
                div { class: "actions", style: "margin:var(--space-3) 0",
                    button {
                        class: "btn primary",
                        onclick: {
                            let name = f.file_name(at_ms);
                            let body = body.clone();
                            let mime = match f {
                                Format::Csv => "text/csv",
                                Format::JsonLines => "application/x-ndjson",
                            };
                            move |_| saved.set(Some(crate::page::save(&name, mime, &body)))
                        },
                        "Download"
                    }
                    button { class: "btn", onclick: move |_| open(None), "Close" }
                }
                p { class: "note", style: "margin:0", role: "status",
                    match saved() {
                        Some(Ok(Some(path))) => rsx! { "Saved to {path}" },
                        Some(Err(why)) => rsx! { "Not saved: {why}." },
                        Some(Ok(None)) | None => rsx! {},
                    }
                }
                pre { class: "code export", style: "margin-top:var(--space-3)", {body.lines().take(14).collect::<Vec<_>>().join("\n")} }
            }
        }
        section { class: "panel flush",
            Scroll { label: "Records",
                table { class: "table dense sticky",
                    thead {
                        tr {
                            th { "Time" }
                            th { "Source" }
                            th { class: "num opt", "Seq" }
                            th { "Who" }
                            th { "What" }
                            th { class: "opt", "Object" }
                            th { "Outcome" }
                            th { class: "opt", "Chain" }
                            th { class: "opt", "Detail" }
                            th { "Record" }
                        }
                    }
                    tbody {
                        for e in entries.iter().rev() {
                            tr { key: "{e.source.name()}{e.seq}",
                                td { class: "mono xs", {stamp(e.at_ms)} }
                                td { span { class: "chip", "{e.source.name()}" } }
                                td { class: "num xs opt", "{e.seq}" }
                                td { class: "mono xs", title: "{e.who}", {short_principal(&e.who)} }
                                td { class: "xs strong ell", "{e.what}" }
                                td { class: "mono xs opt", "{e.object}" }
                                td {
                                    span {
                                        class: match e.outcome {
                                            Outcome::Refused => "chip danger",
                                            Outcome::Done => "chip ok",
                                            Outcome::Waiting | Outcome::Unknown => "chip",
                                        },
                                        "{e.outcome.name()}"
                                    }
                                }
                                td { class: "opt",
                                    if let Some(v) = e.verification {
                                        span { class: "{v.chip_class()}", "{v.label()}" }
                                    }
                                }
                                td { class: "xs muted opt ell", "{e.detail}" }
                                td { class: "mono xs",
                                    if let Some(from) = &e.why {
                                        Link { to: Route::Why { from: from.clone() }, title: "Why", "{from}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if entries.is_empty() {
                p { class: "note", style: "padding:var(--space-3)",
                    if none {
                        "No records were read."
                    } else {
                        "Nothing matches this filter."
                    }
                }
            }
        }
        Panel { title: "What was read".to_string(), meta: "one range per source".to_string(),
            Scroll { label: "What was read",
                table { class: "table dense",
                    thead {
                        tr {
                            th { "Source" }
                            th { "Read" }
                            th { "Kept by the source from" }
                            th { "Missing" }
                            th { "Older, not read" }
                            th { "Verification" }
                        }
                    }
                    tbody {
                        for r in reads.iter() {
                            tr { key: "{r.source.name()}",
                                td { "{r.source.name()}" }
                                td { class: "mono xs",
                                    match r.last {
                                        Some(last) => rsx! { "{r.first} to {last}" },
                                        None => rsx! { "no records" },
                                    }
                                }
                                td { class: "mono xs", "{r.oldest}" }
                                td {
                                    match r.gap() {
                                        Some((from, to)) => rsx! {
                                            span { class: "chip danger", "{from} to {to}" }
                                        },
                                        None => rsx! {
                                            span { class: "chip ok", "none" }
                                        },
                                    }
                                }
                                td {
                                    match r.unread() {
                                        Some((from, to)) => rsx! {
                                            span { class: "chip", "{from} to {to}" }
                                        },
                                        None => rsx! {
                                            span { class: "chip ok", "none" }
                                        },
                                    }
                                }
                                td {
                                    if let Some(item) = integrity.iter().find(|i| i.source == r.source) {
                                        span { class: "{item.badge.chip_class()}", title: "{item.summary}", "{item.badge.label()}" }
                                    } else {
                                        span { class: "muted xs", "–" }
                                    }
                                }
                            }
                        }
                        for src in audit::not_read(&reads) {
                            tr { key: "{src.name()}",
                                td { "{src.name()}" }
                                td { class: "muted xs", colspan: "5", "not read" }
                            }
                        }
                    }
                }
            }
        }
    }
}
