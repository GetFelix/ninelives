//! Why: follow a record back, step by step, to the input that caused it.

use dioxus::prelude::*;

use super::PageHead;
use crate::connect::First;
use crate::data;
use crate::feed::Feed;
use crate::replay::{self, DiffKind, SpeculativeRules};
use crate::trail::{self, Held, Hop, Trail};
use crate::ui::{Kpi, Panel, Scroll};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum WhyTab {
    Provenance,
    Replay,
}

#[component]
pub(crate) fn Why(from: String) -> Element {
    let mut tab = use_signal(|| WhyTab::Provenance);
    let whole = use_context::<Feed>().whole;
    rsx! {
        nav { class: "tabbar", "aria-label": "Why and replay views",
            a {
                href: "#",
                class: if tab() == WhyTab::Provenance { "on" } else { "" },
                onclick: move |e| {
                    e.prevent_default();
                    tab.set(WhyTab::Provenance);
                },
                "Provenance Trail (fx why)"
            }
            a {
                href: "#",
                class: if tab() == WhyTab::Replay { "on" } else { "" },
                onclick: move |e| {
                    e.prevent_default();
                    tab.set(WhyTab::Replay);
                },
                "Speculative Replay & Diff (fx what-if)"
            }
        }
        match tab() {
            WhyTab::Provenance if whole => rsx! { Sample { from } },
            WhyTab::Provenance => rsx! { OnCluster { from } },
            WhyTab::Replay => rsx! { ReplayInspector {} },
        }
    }
}

/// Interactive Speculative Replay & Side-by-Side Diff Inspector (`fx what-if`)
/// across Wasm workloads and hybrid `nl-door` + `nl-runner` VMs.
#[component]
fn ReplayInspector() -> Element {
    let all = use_hook(replay::scenarios);
    let mut selected = use_signal(|| 0usize);
    let initial = all
        .first()
        .map(|s| s.baseline_rules.clone())
        .unwrap_or(SpeculativeRules {
            threshold: 1000,
            repeat_on_unknown: false,
            candidate_label: "baseline".to_string(),
        });
    let mut threshold_text = use_signal(|| initial.threshold.to_string());
    let mut repeat_on = use_signal(|| initial.repeat_on_unknown);

    let Some(scenario) = all.get(selected()).cloned() else {
        return rsx! {};
    };
    let rules = SpeculativeRules {
        threshold: threshold_text
            .read()
            .trim()
            .parse::<u64>()
            .unwrap_or(scenario.baseline_rules.threshold),
        repeat_on_unknown: repeat_on(),
        candidate_label: format!(
            "candidate (threshold={}, repeat={})",
            threshold_text.read().trim(),
            repeat_on()
        ),
    };
    let cmp = scenario.compare(&rules);
    let cli = scenario.cli_command(&rules);

    rsx! {
        PageHead {
            title: "Speculative Replay & Diff",
            lede: "Fork a recorded execution log under new rules or door retry policies, replay offline with zero side effects and zero VMs running, and inspect every diverged output side by side.",
            actions: rsx! {
                button {
                    class: "btn",
                    onclick: {
                        let base = scenario.baseline_rules.clone();
                        move |_| {
                            threshold_text.set(base.threshold.to_string());
                            repeat_on.set(base.repeat_on_unknown);
                        }
                    },
                    "Reset to baseline"
                }
            },
        }
        Panel {
            title: "Recorded execution trail".to_string(),
            meta: cmp.provenance_digest.clone(),
            div { class: "actions", style: "margin-bottom:var(--space-3);flex-wrap:wrap",
                for (idx, sc) in all.iter().enumerate() {
                    {
                        let base = sc.baseline_rules.clone();
                        let title = sc.title.clone();
                        rsx! {
                            button {
                                key: "{sc.id}",
                                class: if selected() == idx { "btn primary" } else { "btn" },
                                onclick: move |_| {
                                    selected.set(idx);
                                    threshold_text.set(base.threshold.to_string());
                                    repeat_on.set(base.repeat_on_unknown);
                                },
                                "{title}"
                            }
                        }
                    }
                }
            }
            div { class: "actions", style: "align-items:center;flex-wrap:wrap;gap:var(--space-3)",
                label { style: "display:inline-flex;align-items:center;gap:8px",
                    span { class: "strong", "{scenario.threshold_label} ({scenario.threshold_unit}):" }
                    input {
                        class: "input mono",
                        style: "max-width:130px",
                        value: "{threshold_text}",
                        oninput: move |e| threshold_text.set(e.value()),
                    }
                }
                if scenario.is_door {
                    label { style: "display:inline-flex;align-items:center;gap:6px",
                        input {
                            r#type: "checkbox",
                            checked: repeat_on(),
                            onchange: move |e| repeat_on.set(e.checked()),
                        }
                        "Retry lost in-flight VM calls while deadline allows (R5 repeat)"
                    }
                }
            }
        }
        div { class: "kpis", style: "margin-bottom:var(--space-3)",
            Kpi {
                label: "Records replayed",
                value: cmp.rows.len().to_string(),
                "deterministic offline replay"
            }
            Kpi {
                label: "Diverged outputs",
                value: cmp.changed_count.to_string(),
                if cmp.changed_count > 0 { "behavior changed under new rules" } else { "identical to recorded log" }
            }
            Kpi {
                label: "Unchanged outputs",
                value: cmp.unchanged_count.to_string(),
                "matched baseline verbatim"
            }
            Kpi {
                label: "Effects replayed",
                value: cmp.replayed_effects.to_string(),
                "from log (0 VMs / 0 side effects)"
            }
        }
        Panel {
            title: format!("Side-by-side output diff · {}", cmp.workload),
            meta: cmp.baseline_label.clone(),
            Scroll { label: "Speculative replay diff",
                table { class: "table dense", style: "width:100%;table-layout:auto",
                    thead {
                        tr {
                            th { style: "width:64px", "Offset" }
                            th { style: "width:25%", "Input" }
                            th { style: "width:19%", "Recorded Effect" }
                            th { style: "width:22%", "Baseline Output" }
                            th { style: "width:22%", "Speculative Output" }
                            th { style: "width:84px", "Diff" }
                        }
                    }
                    tbody {
                        for row in cmp.rows.iter() {
                            tr { key: "{row.offset}",
                                td { class: "mono xs", style: "white-space:nowrap", "@{row.offset}" }
                                td { class: "xs", style: "white-space:normal;overflow-wrap:anywhere", "{row.input_summary}" }
                                td { class: "mono xs muted", style: "white-space:normal;overflow-wrap:anywhere",
                                    {row.recorded_effect.as_deref().unwrap_or("–")}
                                }
                                td { class: "mono xs", style: "white-space:normal;overflow-wrap:anywhere", "{row.baseline_output}" }
                                td {
                                    class: if row.kind == DiffKind::Changed { "mono xs strong" } else { "mono xs" },
                                    style: "white-space:normal;overflow-wrap:anywhere",
                                    "{row.speculative_output}"
                                }
                                td { style: "white-space:nowrap",
                                    match row.kind {
                                        DiffKind::Unchanged => rsx! { span { class: "chip", "same" } },
                                        DiffKind::Changed => rsx! { span { class: "chip ok", "changed" } },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Panel {
            title: "Run identically from CLI".to_string(),
            pre { class: "code", "{cli}" }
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
                    to: Route::Programs {},
                    onclick: move |_| moment.workload.set(Some("temp-alerts".to_string())),
                    "Open in Programs"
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
    // Something to start from: what each program wrote last.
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
            meta: "a program's record is /proc/<program>@<offset>".to_string(),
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
                        placeholder: "/proc/<program>@<offset>",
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
                    "Write a record as a path and an offset: /proc/<program>@41, /stream/<stream>@41 or /sys/intake@41."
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
                                to: Route::Programs {},
                                onclick: move |_| moment.workload.set(Some(name.clone())),
                                "Open in Programs"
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
