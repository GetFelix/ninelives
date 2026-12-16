//! The frame around every page: the sidebar with the three groups of pages,
//! and the top bar with search and the LIVE / REPLAY button.

use dioxus::prelude::*;

use crate::data;
use crate::{MARK, Moment, Route};

#[derive(Clone, Copy, PartialEq)]
enum Icon {
    Overview,
    Cluster,
    Capacity,
    Workloads,
    Why,
    Run,
    Stats,
}

fn icon(which: Icon) -> Element {
    let attrs = |inner: Element| {
        rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                "aria-hidden": "true",
                {inner}
            }
        }
    };
    attrs(match which {
        Icon::Overview => rsx! {
            rect { x: "3", y: "3", width: "7", height: "7", rx: "2" }
            rect { x: "14", y: "3", width: "7", height: "7", rx: "2" }
            rect { x: "3", y: "14", width: "7", height: "7", rx: "2" }
            rect { x: "14", y: "14", width: "7", height: "7", rx: "2" }
        },
        Icon::Cluster => rsx! {
            rect { x: "3", y: "4", width: "18", height: "6", rx: "2" }
            rect { x: "3", y: "14", width: "18", height: "6", rx: "2" }
            path { d: "M7 7h.01M7 17h.01" }
        },
        Icon::Capacity => rsx! {
            path { d: "M4 17a8 8 0 1 1 16 0" }
            path { d: "M12 17l4-5" }
        },
        Icon::Workloads => rsx! {
            path { d: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" }
        },
        Icon::Why => rsx! {
            circle { cx: "6", cy: "5", r: "2" }
            circle { cx: "6", cy: "19", r: "2" }
            circle { cx: "18", cy: "12", r: "2" }
            path { d: "M6 7v10M8 6c6 0 8 2 8 4" }
        },
        Icon::Run => rsx! {
            path { d: "M7 5l12 7-12 7z" }
        },
        Icon::Stats => rsx! {
            path { d: "M5 20V11M10 20V5M15 20v-7M20 20V9" }
        },
    })
}

struct Group {
    name: &'static str,
    head: &'static str,
    pages: &'static [(Icon, &'static str, Option<u32>)],
}

const GROUPS: [Group; 3] = [
    Group {
        name: "Watch",
        head: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16zM12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4z",
        pages: &[
            (Icon::Overview, "Overview", Some(3)),
            (Icon::Cluster, "Cluster", None),
            (Icon::Capacity, "Capacity", None),
        ],
    },
    Group {
        name: "Work",
        head: "M4 7h16M4 12h10M4 17h6",
        pages: &[
            (Icon::Workloads, "Workloads", Some(10)),
            (Icon::Why, "Why", None),
            (Icon::Run, "Run", None),
        ],
    },
    Group {
        name: "Measure",
        head: "M4 20h16M7 16V9M12 16V5M17 16v-4",
        pages: &[(Icon::Stats, "Stats", None)],
    },
];

fn route_of(which: Icon) -> Route {
    match which {
        Icon::Overview => Route::Overview {},
        Icon::Cluster => Route::Cluster {},
        Icon::Capacity => Route::Capacity {},
        Icon::Workloads => Route::Workloads {},
        Icon::Why => Route::Why {},
        Icon::Run => Route::Run {},
        Icon::Stats => Route::Stats {},
    }
}

/// Machines a search can jump to.
const MACHINE_IDS: [&str; 9] = [
    "core-1",
    "core-2",
    "core-3",
    "storage-1",
    "storage-2",
    "worker-1",
    "worker-2",
    "worker-3",
    "gpu-1",
];

#[component]
pub(crate) fn Shell() -> Element {
    let mut moment = use_context::<Moment>();
    let nav = use_navigator();
    let route = use_route::<Route>();
    let mut query = use_signal(String::new);
    let mut miss = use_signal(|| false);

    // Keys from the mockup: [ and ] step the timeline, L goes back to live,
    // Ctrl K jumps to the search box. Read in the page so they work wherever
    // focus is, except while typing.
    use_hook(move || {
        spawn(async move {
            let mut keys = document::eval(
                r#"document.addEventListener('keydown', (e) => {
                    const typing = e.target && e.target.closest && e.target.closest('input, textarea, select');
                    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
                        e.preventDefault();
                        const s = document.getElementById('jump');
                        if (s) { s.focus(); s.select(); }
                        return;
                    }
                    if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
                    if (e.key === '[' || e.key === ']' || e.key === 'l' || e.key === 'L') dioxus.send(e.key);
                });"#,
            );
            while let Ok(key) = keys.recv::<String>().await {
                let now = *moment.at.peek();
                let next = match key.as_str() {
                    "[" => now.saturating_sub(30),
                    "]" => now.saturating_add(30).min(data::SPAN_S),
                    _ => data::SPAN_S,
                };
                moment.at.set(next);
            }
        });
    });

    let mut jump = move || {
        let q = query.read().trim().to_lowercase();
        if q.is_empty() {
            return;
        }
        if let Some(w) = data::workloads()
            .into_iter()
            .find(|w| w.name.contains(q.as_str()))
        {
            moment.workload.set(Some(w.name.to_string()));
            nav.push(Route::Workloads {});
            query.set(String::new());
            miss.set(false);
        } else if MACHINE_IDS.iter().any(|m| m.contains(q.as_str())) {
            nav.push(Route::Cluster {});
            query.set(String::new());
            miss.set(false);
        } else if q.contains('@') {
            nav.push(Route::Why {});
            query.set(String::new());
            miss.set(false);
        } else {
            miss.set(true);
        }
    };

    let live = moment.live();
    let at = *moment.at.read();
    let (pos_text, pos_title, dot) = if live {
        (
            "LIVE · 14:05:00 · sys.intake @1,043".to_string(),
            "Following the log as it is written".to_string(),
            "width:8px;height:8px;border-radius:4px;background:var(--ok);display:inline-block",
        )
    } else {
        (
            format!("REPLAY · {} · back to live", data::clock(at)),
            format!(
                "Showing the cluster as the log stood at {}",
                data::clock(at)
            ),
            "width:8px;height:8px;border:1px solid var(--muted);display:inline-block",
        )
    };
    let replays_here = matches!(route, Route::Cluster {} | Route::Why {});

    rsx! {
        div { class: "shell",
            aside { class: "side",
                Link { class: "brand", to: Route::Overview {},
                    span { class: "brand-dot",
                        img { src: MARK, alt: "", width: "18", height: "18" }
                    }
                    span { class: "name", "NineLives" }
                }
                for group in GROUPS.iter() {
                    div { key: "{group.name}h", class: "nav-h",
                        svg {
                            view_box: "0 0 24 24",
                            width: "14",
                            height: "14",
                            fill: "none",
                            stroke: "currentColor",
                            stroke_width: "2",
                            "aria-hidden": "true",
                            path { d: group.head }
                        }
                        {group.name}
                    }
                    nav { class: "nav", "aria-label": group.name,
                        for (which , label , count) in group.pages.iter().copied() {
                            Link { key: "{label}", to: route_of(which), active_class: "on",
                                {icon(which)}
                                {label}
                                if let Some(n) = count {
                                    span { class: "count", "{n}" }
                                }
                            }
                        }
                    }
                }
                div { class: "me",
                    span { class: "avatar", "G" }
                    span {
                        "gabriel@getfelix"
                        br {}
                        "submitter, viewer"
                    }
                }
            }
            div {
                header { class: "top",
                    label { class: "search",
                        svg {
                            view_box: "0 0 24 24",
                            width: "16",
                            height: "16",
                            fill: "none",
                            stroke: "currentColor",
                            stroke_width: "2",
                            "aria-hidden": "true",
                            circle { cx: "11", cy: "11", r: "6" }
                            path { d: "M20 20l-4-4" }
                        }
                        input {
                            id: "jump",
                            r#type: "search",
                            placeholder: "Jump to a workload, machine or record",
                            "aria-label": "Jump to a workload, machine or record",
                            value: "{query}",
                            oninput: move |e| {
                                query.set(e.value());
                                miss.set(false);
                            },
                            onkeydown: move |e| {
                                if e.key() == Key::Enter {
                                    jump();
                                }
                            },
                        }
                        if miss() {
                            span { class: "xs muted", "no match" }
                        } else {
                            kbd { "Ctrl K" }
                        }
                    }
                    div { class: "top-end",
                        span {
                            class: "chip new",
                            title: "Every figure in this build is a fixed sample; it reads no cluster yet",
                            "Sample data"
                        }
                        button {
                            class: "pos",
                            title: pos_title,
                            onclick: move |_| moment.at.set(data::SPAN_S),
                            span { style: dot }
                            span { {pos_text} }
                        }
                    }
                }
                main { class: "page",
                    if !live && !replays_here {
                        p { class: "callout calm", style: "margin-top:var(--space-4)",
                            "This page shows live figures. In this sample only Cluster and Why look back to {data::clock(at)}."
                        }
                    }
                    Outlet::<Route> {}
                }
            }
        }
    }
}
