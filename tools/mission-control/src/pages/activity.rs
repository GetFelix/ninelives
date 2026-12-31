//! Activity: what the cluster was asked for, and admission's answers. Why and
//! Audit are the other two tabs of the same entry.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::audit::Outcome;
use crate::feed::{Feed, short_principal, stamp};
use crate::ui::{Panel, ReadNotice, Scroll};

/// What the table of `count` requests is called.
fn listed(count: usize) -> String {
    match count {
        0 => "None yet".to_string(),
        1 => "The only one".to_string(),
        n => format!("The last {n}, newest first"),
    }
}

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
                title: listed(all.len()),
                if all.is_empty() {
                    p { class: "muted", style: "margin:0", "Nobody has asked this cluster for anything yet." }
                } else {
                    Scroll { label: "Requests",
                        table { class: "table fitted",
                            thead {
                                tr {
                                    th { "Time" }
                                    th { "Who" }
                                    th { "Request" }
                                    th { "Object" }
                                    th { "Answer" }
                                    th { class: "rest", "Detail" }
                                    th { "Record" }
                                }
                            }
                            tbody {
                                for e in all {
                                    tr { key: "{e.source.name()}{e.seq}",
                                        td { class: "mono", {stamp(e.at_ms)} }
                                        td { class: "mono xs", title: "{e.who}", {short_principal(&e.who)} }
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
                                        td { class: "rest muted", "{e.detail}" }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_table_is_called_by_what_it_holds() {
        assert_eq!(listed(0), "None yet");
        assert_eq!(listed(1), "The only one");
        assert_eq!(listed(6), "The last 6, newest first");
    }
}
