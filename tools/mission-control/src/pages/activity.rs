//! Activity: what the cluster was asked for, and admission's answers. Why and
//! Audit are the other two tabs of the same entry.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::audit::Outcome;
use crate::feed::{Feed, stamp};
use crate::ui::{Panel, ReadNotice, Scroll};

#[component]
pub(crate) fn Activity() -> Element {
    let feed = use_context::<Feed>();
    let read = feed.requests.read();
    let notice = read.notice("requests");
    let known = read.value().is_some();
    let all = read.value().cloned().unwrap_or_default();
    drop(read);
    rsx! {
        PageHead {
            title: "Requests",
            lede: "What was asked for on this cluster, and what admission answered.",
            actions: rsx! {
                Link { class: "btn", to: Route::Run {}, "Start something" }
            },
        }
        ReadNotice { notice }
        if known {
            Panel {
                title: "Requests",
                meta: match all.len() {
                    0 => "none yet".to_string(),
                    1 => "the only one".to_string(),
                    n => format!("the last {n} · newest first"),
                },
                if all.is_empty() {
                    p { class: "muted", style: "margin:0", "Nobody has asked this cluster for anything yet." }
                } else {
                    Scroll { label: "Requests",
                        table { class: "table", style: "min-width:760px",
                            thead {
                                tr {
                                    th { style: "width:22%", "Time" }
                                    th { style: "width:16%", "Who" }
                                    th { style: "width:10%", "Request" }
                                    th { style: "width:16%", "Object" }
                                    th { style: "width:12%", "Answer" }
                                    th { "Detail" }
                                    th { style: "width:16%", "Record" }
                                }
                            }
                            tbody {
                                for e in all {
                                    tr { key: "{e.source.name()}{e.seq}",
                                        td { class: "mono", {stamp(e.at_ms)} }
                                        td { "{e.who}" }
                                        td { "{e.what}" }
                                        td { class: "mono", "{e.object}" }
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
                                        td { class: "muted", "{e.detail}" }
                                        td { class: "mono",
                                            if let Some(from) = e.why {
                                                Link { to: Route::Why { from: from.clone() }, title: "Why", "{from}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
