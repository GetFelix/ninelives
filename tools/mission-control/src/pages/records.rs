//! What a program of a cluster wrote last, and the machines it ran on. Read
//! when its page opens, on a connection of its own, as Why does.

use dioxus::prelude::*;

use crate::Route;
use crate::connect::First;
use crate::trail::{self, offset};
use crate::ui::{Panel, Scroll};

/// `written` is its last output as the live pages know it.
#[component]
pub(super) fn Records(workload: String, #[props(!optional)] written: Option<String>) -> Element {
    let on = use_context::<First>().cluster;
    let id = use_hook(|| workload.clone());
    // The resource does not say when it starts again.
    let mut reading = use_signal(|| true);
    let mut found = use_resource(move || {
        let (on, id) = (on(), id.clone());
        async move {
            let history = trail::history(on, id).await;
            reading.set(false);
            history
        }
    });
    let known = found.read();
    let newest = match &*known {
        Some(Ok(h)) => h.rows.first().and_then(|r| offset(&r.at)),
        _ => None,
    };
    let newer = newest.is_some() && written.as_deref().and_then(offset) > newest;
    rsx! {
        div { class: "actions", style: "margin-top:var(--space-4);margin-bottom:var(--space-4)",
            button {
                class: "btn",
                disabled: reading(),
                onclick: move |_| {
                    reading.set(true);
                    found.restart();
                },
                "Read its records again"
            }
            span { class: "muted xs", role: "status",
                if reading() {
                    "Reading what {workload} wrote…"
                } else if newer {
                    "It has written more since."
                }
            }
        }
        match &*known {
            None => rsx! {},
            Some(Err(why)) => rsx! {
                p { class: "callout", role: "status", "{why}" }
            },
            Some(Ok(h)) => rsx! {
                Panel { title: "Claims",
                    p { class: "note", style: "margin-top:0",
                        "A machine writes a claim when it takes the program, to start it or from another machine. The name is the claim's own word. The publisher is what the broker recorded."
                    }
                    if h.moves.is_empty() {
                        p { style: "margin:0", "There is no claim in the records read." }
                    } else {
                        Scroll { label: "Claims",
                            table { class: "table",
                                thead {
                                    tr {
                                        th { "Time" }
                                        th { "Machine, as it says" }
                                        th { "Published by" }
                                        th { class: "num", "Epoch" }
                                        th { "Record" }
                                    }
                                }
                                tbody {
                                    for m in h.moves.iter() {
                                        tr { key: "{m.at}",
                                            td { class: "mono", "{m.time}" }
                                            td { class: "mono", "{m.node}" }
                                            td { class: "mono", "{m.publisher}" }
                                            td { class: "num", "{m.epoch}" }
                                            td { class: "mono",
                                                Link { to: Route::Why { from: m.at.clone() }, "{m.at}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Panel { title: "Records", meta: format!("the last {} · newest first", h.rows.len()),
                    p { class: "note", style: "margin-top:0", "{h.read}" }
                    if !h.rows.is_empty() {
                        Scroll { label: "Records",
                            table { class: "table",
                                thead {
                                    tr {
                                        th { "Time" }
                                        th { "Record" }
                                        th { "What" }
                                        th { "Payload" }
                                    }
                                }
                                tbody {
                                    for r in h.rows.iter() {
                                        tr { key: "{r.at}",
                                            td { class: "mono", "{r.time}" }
                                            td { class: "mono",
                                                Link { to: Route::Why { from: r.at.clone() }, "{r.at}" }
                                            }
                                            td { "{r.kind}" }
                                            td { class: "mono", "{r.body}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
        }
    }
}
