//! Why: follow a record back, step by step, to the input that caused it.

use dioxus::prelude::*;

use super::PageHead;
use crate::connect::First;
use crate::data;
use crate::feed::Feed;
use crate::trail::{self, Held, Hop, Trail};
use crate::ui::Panel;
use crate::{Moment, Route};

/// The tree glyph for hop `i`: the start, a branch, or the last branch.
fn glyph(hops: &[Hop], i: usize) -> &'static str {
    let Some(h) = hops.get(i) else { return "" };
    if h.depth == 0 {
        return "●";
    }
    match hops.get(i.saturating_add(1)) {
        Some(next) if next.depth >= h.depth => "├─",
        _ => "└─",
    }
}

fn indent(depth: u8) -> String {
    // A long walk stays inside its panel.
    let w = 24.0 + 24.0 * f64::from(depth.min(6));
    format!(
        "display:inline-block;flex:none;width:{w}px;text-align:right;padding-right:var(--space-2)"
    )
}

#[component]
pub(crate) fn Why(from: String) -> Element {
    if use_context::<Feed>().whole {
        rsx! {
            Sample { from }
        }
    } else {
        rsx! {
            OnCluster { from }
        }
    }
}

#[component]
fn Sample(from: String) -> Element {
    let mut moment = use_context::<Moment>();
    let mut start = use_signal(|| 0usize);
    let mut picked = use_signal(|| 0usize);
    let all = use_hook(trail::sample);
    let Some(chain) = all.get(start()).cloned() else {
        return rsx! {};
    };
    let at = chain
        .hops
        .get(picked())
        .map_or(String::new(), |h| h.time.clone());
    let off_line = data::on_timeline(&at).is_none();
    let labels: Vec<String> = all.iter().map(|t| t.label.clone()).collect();
    let known = all.clone();

    // Picking a step moves every page to that moment, when the sample's
    // timeline reaches it; the first step of the first chain is live.
    let go = use_callback(move |(c, i): (usize, usize)| {
        start.set(c);
        picked.set(i);
        let at = if c == 0 && i == 0 {
            Some(data::SPAN_S)
        } else {
            all.get(c)
                .and_then(|t| t.hops.get(i))
                .and_then(|h| data::on_timeline(&h.time))
        };
        if let Some(at) = at {
            moment.at.set(at);
        }
    });

    let absent = !from.is_empty() && trail::find(&known, &from).is_none();
    use_effect(use_reactive((&from,), move |(from,)| {
        if let Some(found) = trail::find(&known, &from) {
            go(found);
        }
    }));

    rsx! {
        PageHead {
            title: "Why",
            lede: "Follow a record back, step by step, to the input that caused it. Pick a step to see the cluster at that moment.",
            actions: rsx! { Same { start: chain.start.clone() } },
        }

        Panel {
            title: "Start from",
            meta: "pick a record, or press Why on any record elsewhere".to_string(),
            if absent {
                p { class: "note", role: "status", "{from} is not in the sample. It has these:" }
            }
            div { class: "seg", style: "flex-wrap:wrap",
                for (c , label) in labels.into_iter().enumerate() {
                    button {
                        key: "{c}",
                        class: if c == start() { "btn on" } else { "btn" },
                        onclick: move |_| go((c, 0)),
                        {label}
                    }
                }
            }
        }

        Steps {
            trail: chain,
            picked: picked(),
            pick: move |i| go((start(), i)),
            if off_line {
                p { class: "note",
                    "{at} is before the 25 minutes this sample's timeline covers, so the other pages stay where they were."
                }
            }
            div { class: "actions", style: "margin-top:var(--space-3)",
                Link { class: "btn", to: Route::Cluster {}, "Open Cluster at this step" }
                Link {
                    class: "btn",
                    to: Route::Workloads {},
                    onclick: move |_| moment.workload.set(Some("temp-alerts".to_string())),
                    "Open in Workloads"
                }
            }
        }
    }
}

/// The same walk from a terminal.
#[component]
fn Same(start: String) -> Element {
    rsx! {
        span { class: "muted xs",
            "Same as "
            span { class: "mono", "fx why {start}" }
            " in a terminal"
        }
    }
}

/// Any record of a cluster, followed when the page is opened on it.
#[component]
fn OnCluster(from: String) -> Element {
    let feed = use_context::<Feed>();
    let on = use_context::<First>().cluster;
    let nav = use_navigator();
    let mut moment = use_context::<Moment>();
    let mut asked = use_signal(|| from.clone());
    let mut text = use_signal(|| from.clone());
    let mut picked = use_signal(|| 0usize);
    let mut bad = use_signal(|| false);
    // The field keeps its own text, as the search field in shell.rs does.
    let mut fields = use_signal(|| 0u32);
    // The page stays when only the record in its address changes.
    if *asked.peek() != from {
        asked.set(from.clone());
        if *text.peek() != from {
            text.set(from.clone());
            let n = *fields.peek();
            fields.set(n.wrapping_add(1));
        }
        picked.set(0);
        bad.set(false);
    }
    let mut found = use_resource(move || {
        let (on, start) = (on(), asked());
        async move {
            if start.is_empty() {
                return None;
            }
            Some(trail::follow(on, start).await)
        }
    });
    let reading = !found.finished();
    let mut go = move || {
        let place = trail::place(&text.peek());
        match place {
            Some(start) if start == *asked.peek() => {
                bad.set(false);
                found.restart();
            }
            Some(from) => {
                // As the address will have it, so the field is not replaced
                // under the cursor.
                text.set(from.clone());
                nav.push(Route::Why { from });
            }
            None => bad.set(true),
        }
    };
    // Something to start from: what each workload wrote last.
    let latest: Vec<(String, String)> = feed
        .workloads
        .read()
        .value()
        .into_iter()
        .flatten()
        .filter_map(|w| Some((w.name.clone(), w.written.clone()?)))
        .take(8)
        .collect();
    let answer = found.read().clone().flatten().filter(|_| !reading);
    let by = answer
        .as_ref()
        .and_then(|a| a.as_ref().ok()?.hops.get(picked())?.workload.clone());

    rsx! {
        PageHead {
            title: "Why",
            lede: "Follow a record back, step by step, to the input that caused it.",
            actions: rsx! {
                if !from.is_empty() {
                    Same { start: from.clone() }
                }
            },
        }

        Panel {
            title: "Start from",
            meta: "a workload's record is /proc/<workload>@<offset>".to_string(),
            form {
                style: "display:flex;gap:var(--space-2);flex-wrap:wrap",
                onsubmit: move |e| {
                    e.prevent_default();
                    go();
                },
                for n in [fields()] {
                    input {
                        key: "{n}",
                        class: "input",
                        style: "flex:1 1 220px;width:auto",
                        spellcheck: "false",
                        autocomplete: "off",
                        "aria-label": "Record",
                        "aria-invalid": bad(),
                        placeholder: "/proc/<workload>@<offset>",
                        initial_value: "{text}",
                        oninput: move |e| {
                            text.set(e.value());
                            bad.set(false);
                        },
                    }
                }
                button { class: "btn primary", r#type: "submit", "Follow" }
            }
            if bad() {
                p { class: "note bad", role: "alert",
                    "Write a record as a path and an offset: /proc/<workload>@41, /stream/<stream>@41 or /sys/intake@41."
                }
            }
            if !latest.is_empty() {
                p { class: "muted xs", style: "margin:var(--space-3) 0 var(--space-2)", "Or the last record of" }
                div { class: "actions", style: "flex-wrap:wrap",
                    for (name , from) in latest {
                        Link { key: "{name}", class: "btn mono", to: Route::Why { from }, "{name}" }
                    }
                }
            }
        }

        if reading && !from.is_empty() {
            p { class: "muted", role: "status", "Reading {from} and what led to it." }
        }
        match answer {
            Some(Ok(trail)) => rsx! {
                Steps {
                    trail,
                    picked: picked(),
                    pick: move |i| picked.set(i),
                    if let Some(name) = by {
                        div { class: "actions", style: "margin-top:var(--space-3)",
                            Link {
                                class: "btn",
                                to: Route::Workloads {},
                                onclick: move |_| moment.workload.set(Some(name.clone())),
                                "Open in Workloads"
                            }
                        }
                    }
                }
            },
            Some(Err(why)) => rsx! {
                div { class: "callout", role: "alert",
                    "{from} could not be followed. {why}"
                }
            },
            None => rsx! {},
        }
    }
}

/// A walk's records beside the one that is picked. `children` go under it.
#[component]
fn Steps(trail: Trail, picked: usize, pick: EventHandler<usize>, children: Element) -> Element {
    let hi = picked.min(trail.hops.len().saturating_sub(1));
    let Some(h) = trail.hops.get(hi).cloned() else {
        return rsx! {
            div { class: "callout", role: "alert", "{trail.foot}" }
        };
    };
    let first = trail.hops.first().map_or("", |f| f.at.as_str());
    let n = trail.hops.len();
    let head = format!("{n} step{} from {first}", if n > 1 { "s" } else { "" });
    let (check, check_style) = match h.held {
        Held::Unchecked(why) => (format!("not checked: {why}"), "color:var(--muted)"),
        Held::Yes => ("yes".to_string(), "color:var(--text)"),
        Held::No => (
            "no: someone else published it".to_string(),
            "color:var(--danger)",
        ),
    };
    rsx! {
        div { class: "cols-even",
            Panel {
                title: "Chain",
                meta: format!("{head} · press a step to see it"),
                for (i , x) in trail.hops.iter().enumerate() {
                    button {
                        key: "{x.at}",
                        class: if i == hi { "list-row sel" } else { "list-row" },
                        style: "align-items:flex-start;padding-left:0;min-height:44px",
                        onclick: move |_| pick(i),
                        span {
                            class: "mono dim",
                            style: indent(x.depth),
                            {glyph(&trail.hops, i)}
                        }
                        span {
                            span { class: if i == hi { "mono strong" } else { "mono" }, "{x.at}" }
                            span { class: "muted", " · {x.kind}" }
                            span { class: "mono xs dim", style: "display:block", "{x.by} · {x.time}" }
                        }
                    }
                }
                p { class: if trail.complete { "note" } else { "note bad" }, "{trail.foot}" }
            }

            section { class: "panel",
                div { class: "panel-head",
                    h2 { class: "panel-title mono", "{h.at}" }
                    span { class: "panel-meta", "{h.time}" }
                }
                if !h.body.is_empty() {
                    pre { class: "code", style: "margin-bottom:var(--space-3)", "{h.body}" }
                }
                dl { class: "kv",
                    dt { "Publisher" }
                    dd { "{h.publisher}" }
                    dt { "Holder at that offset" }
                    dd { "{h.holder}" }
                    dt { "Publisher is the holder" }
                    dd { style: check_style, "{check}" }
                    for (name , value) in h.more {
                        dt { "{name}" }
                        dd { "{value}" }
                    }
                }
                p { class: "note",
                    "The broker records who published each record. Comparing it with the claim in force at that offset shows whether the record came from the machine that held the lease."
                }
                {children}
            }
        }
    }
}
