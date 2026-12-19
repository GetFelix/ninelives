//! Audit: one timeline from the control plane's audit log and NineLives'
//! own records, filtered, and exported for an auditor with a manifest of
//! what was read and what is missing (decision 0016, item 5).

use dioxus::prelude::*;

use super::PageHead;
use crate::access::Act;
use crate::audit::{self, Filter, Format, Outcome, Source, Taken};
use crate::teams::{self, Session};
use crate::ui::Panel;

#[component]
pub(crate) fn Audit() -> Element {
    let session = use_context::<Signal<Session>>();
    let mut text = use_signal(String::new);
    let mut sources = use_signal(Vec::<Source>::new);
    let mut refused = use_signal(|| false);
    let mut export = use_signal(|| None::<Format>);

    let s = session.read().clone();
    let cp = s.may(&Act::ControlPlaneAudit);
    let watch = s.may(&Act::Watch);
    let (all_reads, all_entries) = teams::audit();

    // Only what the person may read: the control plane's records need
    // cluster scope, the rest the tenant's own streams.
    let readable = |src: Source| match src {
        Source::ControlPlane => cp.is_ok(),
        _ => watch.is_ok(),
    };
    let reads: Vec<_> = all_reads
        .into_iter()
        .filter(|r| readable(r.source))
        .collect();
    let filter = Filter {
        text: text(),
        sources: sources(),
        refused_only: refused(),
    };
    let entries: Vec<_> = all_entries
        .into_iter()
        .filter(|e| readable(e.source) && filter.keeps(e))
        .collect();

    let taken = Taken {
        by: s.who.to_string(),
        at_ms: teams::NOW_MS,
        tenant: s.tenant.clone(),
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

    rsx! {
        PageHead {
            title: "Audit".to_string(),
            lede: "Who did what, from the control plane's audit log and NineLives' own records, in one timeline. An export holds what you can read and says what is missing.".to_string(),
        }
        if let Err(why) = cp.clone() {
            p { class: "callout calm",
                "The control plane's records are hidden: {why}, which only the operator tenant grants. You see {s.tenant}'s own requests."
            }
        }
        for (src , (from , to)) in gaps.iter() {
            p { key: "{src.name()}", class: "callout", role: "status",
                span { class: "strong", "{src.name()}: records {from} to {to} were trimmed before this read. " }
                "The source keeps only its newest records; every export names the gap."
            }
        }
        div { class: "toolbar",
            input {
                class: "input filter",
                r#type: "search",
                placeholder: "Filter: a person, an object, refused…",
                "aria-label": "Filter the audit",
                value: "{text}",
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
                button { class: "btn", onclick: move |_| export.set(Some(Format::Csv)), "Export CSV" }
                button { class: "btn", onclick: move |_| export.set(Some(Format::JsonLines)), "Export JSON Lines" }
            }
        }
        if let Some((f, body)) = body {
            Panel {
                title: format!("Export: {}", f.file_name(teams::NOW_MS)),
                meta: format!("{} records · sha256 {}", entries.len(), audit::digest(&entries).get(..12).unwrap_or_default()),
                p { class: "note", style: "margin-top:0",
                    "Built here from what you read; nothing is sent anywhere. The manifest at the top lists each source's range and any gap, and the digest lets an auditor check the records against the cluster later."
                }
                pre { class: "code export", {body.lines().take(14).collect::<Vec<_>>().join("\n")} }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: "btn primary",
                        onclick: {
                            let name = f.file_name(teams::NOW_MS);
                            let body = body.clone();
                            let mime = match f {
                                Format::Csv => "text/csv",
                                Format::JsonLines => "application/x-ndjson",
                            };
                            move |_| {
                                // The file's text goes to the page as a message, never
                                // spliced into the script, so a record cannot run as code.
                                let e = document::eval(
                                    r#"const [name, mime, text] = await dioxus.recv();
                                    const url = URL.createObjectURL(new Blob([text], { type: mime }));
                                    const a = document.createElement('a');
                                    a.href = url; a.download = name; a.click();
                                    setTimeout(() => URL.revokeObjectURL(url), 1000);"#,
                                );
                                let _ = e.send((name.clone(), mime, body.clone()));
                            }
                        },
                        "Download"
                    }
                    button { class: "btn", onclick: move |_| export.set(None), "Close" }
                }
            }
        }
        section { class: "panel flush",
            div { class: "scroll",
                table { class: "table dense sticky",
                    thead {
                        tr {
                            th { "Time (UTC)" }
                            th { "Source" }
                            th { class: "num opt", "Seq" }
                            th { "Who" }
                            th { "What" }
                            th { class: "opt", "Object" }
                            th { "Outcome" }
                            th { class: "opt", "Detail" }
                        }
                    }
                    tbody {
                        for e in entries.iter().rev() {
                            tr { key: "{e.source.name()}{e.seq}",
                                td { class: "mono xs", "{teams::hms(e.at_ms)}" }
                                td { span { class: "chip", "{e.source.name()}" } }
                                td { class: "num xs opt", "{e.seq}" }
                                td { class: "xs", "{e.who}" }
                                td { class: "xs strong ell", "{e.what}" }
                                td { class: "mono xs opt", "{e.object}" }
                                td {
                                    span {
                                        class: match e.outcome {
                                            Outcome::Refused => "chip danger",
                                            Outcome::Done => "chip ok",
                                            Outcome::Waiting => "chip",
                                        },
                                        "{e.outcome.name()}"
                                    }
                                }
                                td { class: "xs muted opt ell", "{e.detail}" }
                            }
                        }
                    }
                }
            }
            if entries.is_empty() {
                p { class: "note", style: "padding:var(--space-3)", "Nothing matches this filter." }
            }
        }
        Panel { title: "What was read".to_string(), meta: "one range per source".to_string(),
            table { class: "table dense",
                thead {
                    tr {
                        th { "Source" }
                        th { "Read" }
                        th { "Kept by the source from" }
                        th { "Missing" }
                    }
                }
                tbody {
                    for r in reads.iter() {
                        tr { key: "{r.source.name()}",
                            td { "{r.source.name()}" }
                            td { class: "mono xs", "{r.after.saturating_add(1)} to {r.last}" }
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
                        }
                    }
                }
            }
        }
    }
}
