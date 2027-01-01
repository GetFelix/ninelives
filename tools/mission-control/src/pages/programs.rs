//! Programs: every program, its holder and how far behind it is, and the
//! detail of the one picked. felixd and the code call them workloads.

use std::rc::Rc;

use dioxus::prelude::*;

use super::PageHead;
use super::inputs::Inputs;
use super::records::Records;
use crate::connect::First;
use crate::data::{self, EFFECTS, RAW_9407, RECORDS, Stand, Tally, Workload};
use crate::feed::{Feed, Place};
use crate::rows::{self, ShowMore};
use crate::start::{Action, Stopper};
use crate::trail::{self, History, offset};
use crate::ui::{Kpi, Panel, ReadNotice, Scroll};
use crate::{Moment, Route};

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Records,
    Leases,
    Effects,
    Spec,
    State,
}

const TABS: [(Tab, &str); 5] = [
    (Tab::Records, "Records"),
    (Tab::Leases, "Lease history"),
    (Tab::Effects, "Effects"),
    (Tab::Spec, "Spec"),
    (Tab::State, "State"),
];

/// Bytes as hex, 16 to a line, at most `max` bytes.
fn hex_of(text: &str, max: usize) -> String {
    data::hex(text.as_bytes().get(..max).unwrap_or(text.as_bytes()))
}

/// What the list says of a program that misses data.
fn no_data(w: &Workload) -> &'static str {
    if w.misses_data() {
        "no data comes in"
    } else {
        ""
    }
}

/// Whether the program matches every word of the filter.
fn keeps(w: &Workload, filter: &str) -> bool {
    let hay = format!("{} {} {} {}", w.name, w.holder, w.state, no_data(w)).to_lowercase();
    filter
        .to_lowercase()
        .split_whitespace()
        .all(|word| hay.contains(word))
}

#[component]
pub(crate) fn Programs() -> Element {
    let mut moment = use_context::<Moment>();
    let mut tab = use_signal(|| Tab::Records);
    let rec_sel = use_signal(|| 9412u32);
    let show_hex = use_signal(|| false);
    // The program and action whose button was pressed. By name, as the rows can move.
    let mut confirm = use_signal(|| None::<(String, crate::start::Action)>);
    let mut opener = use_signal(|| None::<Rc<MountedData>>);
    let stopper = use_context::<Stopper>();
    let place = use_context::<Place>();
    let state_at = use_signal(|| 9412u32);
    // The field keeps its own text (no `value`), as the search box does.
    let mut filter = use_signal(String::new);
    let mut asked = use_signal(|| rows::PAGE);

    let feed = use_context::<Feed>();
    let read = feed.workloads.read();
    let notice = read.notice("programs");
    let all = read.value().cloned().unwrap_or_default();
    drop(read);
    let tally = Tally::of(&all);
    let (most, most_unit, most_by) = tally.most();
    let picked = moment
        .workload
        .read()
        .clone()
        .unwrap_or_else(|| "temp-alerts".to_string());
    let w = all
        .iter()
        .find(|w| w.name == picked)
        .or_else(|| all.iter().find(|w| w.name == "temp-alerts"))
        .or(all.first())
        .cloned();
    let Some(w) = w else {
        return rsx! {
            PageHead {
                title: "Programs",
                lede: "Every program, its holder and how far behind it is. felixd calls them workloads.",
            }
            ReadNotice { notice }
        };
    };
    // The sample knows more of a program than the list says.
    let whole = feed.whole;
    let is_ta = whole && w.name == "temp-alerts";
    let is_cam = whole && w.name == "cam-dedupe";
    let state = if whole && w.name == "temp-stats" {
        "running · moved from worker-2 at 13:52:19".to_string()
    } else if w.system {
        format!("{} · system", w.state)
    } else {
        w.state.clone()
    };
    let lease = if is_cam {
        "never claimed"
    } else if is_ta {
        "renewed 3.2 s ago, ends in 6.8 s"
    } else {
        "renewed under 10 s ago"
    };
    let submitted = if is_ta {
        "gabriel@getfelix at /sys/intake@1031"
    } else if is_cam {
        "gabriel@getfelix at /sys/intake@1040"
    } else {
        "sample"
    };
    let spec = if is_ta {
        "/sys/specs@311"
    } else if is_cam {
        "none: rejected before a spec was written"
    } else {
        "sample"
    };
    let copies = if is_ta { "3" } else { "…" };
    let stop_req = format!(
        "sys.intake ← {{\"format\":1,\"id\":\"{}\",\"spec\":{{…,\"state\":\"stopped\"}},\"module_bytes\":…,\"replication_factor\":{copies}}}",
        w.name
    );
    let stop_text = format!(
        "Stop asks admission to retire {}. {} Its output stream stays in the log.",
        w.name,
        if w.holder == "none" {
            "Nothing holds it now.".to_string()
        } else {
            format!("{} lets the lease end.", w.holder)
        }
    );

    let wanted = filter();
    let matching: Vec<&Workload> = all.iter().filter(|w| keeps(w, &wanted)).collect();
    let drawn = rows::drawn(matching.len(), asked());
    let can_stop = !place.sample() && !w.system && w.stand != Stand::Stopped;
    let can_start = !place.sample() && !w.system && w.stand == Stand::Stopped;
    let can_remove = !place.sample() && !w.system && w.stand == Stand::Stopped;
    let last = stopper.last.read().clone();
    let last = last.filter(|l| l.is_of(&place, &w.name));
    let asking = stopper.asking();
    let waits = asking && last.is_some();
    let confirming = confirm
        .read()
        .as_ref()
        .filter(|(name, _)| name == &w.name)
        .map(|(_, action)| *action);
    // Said only while the confirmation is closed, so an old answer is not read
    // as the next one's.
    let answer = last.filter(|_| confirming.is_none()).and_then(|l| {
        let decision = l.halted.decision().map(str::to_string);
        l.halted.said(l.action, &l.id).map(|said| (said, decision))
    });
    // Closes the confirmation and gives the opener button the focus back.
    let mut close = move || {
        confirm.set(None);
        if let Some(stop) = opener.peek().clone() {
            spawn(async move {
                // Failing to focus leaves the focus where it was.
                let _ = stop.set_focus(true).await;
            });
        }
    };

    rsx! {
        PageHead {
            title: "Programs",
            lede: if whole { "Every program, its holder and how far behind it is. felixd calls them workloads. Pick one to see its records, lease history, effects, spec and state.".to_string() } else { "Every program, its holder and how far behind it is. felixd calls them workloads.".to_string() },
            actions: rsx! {
                if whole {
                    Link { class: "btn", to: Route::Run {}, "Run new work" }
                }
            },
        }

        ReadNotice { notice }

        div { class: "kpis",
            Kpi {
                label: "Programs",
                value: "{tally.all}",
                hero: "primary",
                "{tally.running} running"
            }
            Kpi {
                label: "Need an operator",
                value: "{tally.need_operator}",
                spark: if whole { vec![0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 1.0, 1.0] } else { vec![] },
                if whole {
                    span { class: "bad", "cam-dedupe since 13:58" }
                } else {
                    "of {tally.all}"
                }
            }
            Kpi {
                label: "Most behind",
                value: most,
                small: most_unit.to_string(),
                spark: if whole { vec![0.0, 1.7, 5.0, 8.3, 10.8, 14.9, 17.4, 19.0, 21.5, 23.2, 24.0, 24.0] } else { vec![] },
                {most_by}
            }
            if whole {
                Kpi {
                    label: "Effects in flight",
                    value: "2",
                    spark: vec![0.0, 1.0, 2.0, 1.0, 0.0, 1.0, 1.0, 2.0, 1.0, 0.0, 1.0, 1.0],
                    "p95 1.4 s"
                }
            } else {
                Kpi {
                    label: "Behind",
                    value: "{tally.behind}",
                    "by more than {data::KEEPS_UP} records"
                    if tally.unsure > 0 {
                        ", {tally.unsure} more may be"
                    }
                }
            }
        }

        div { class: "toolbar",
            input {
                class: "input filter",
                r#type: "search",
                placeholder: "Filter: name, holder, state…",
                "aria-label": "Filter programs",
                oninput: move |e: FormEvent| {
                    filter.set(e.value());
                    asked.set(rows::PAGE);
                },
            }
        }

        Panel {
            title: "All programs",
            meta: format!("{} · needs you first · press a row to open it below", tally.all),
            Scroll { label: "All programs",
                table { class: "table", style: "min-width:680px",
                    thead {
                        tr {
                            th { style: "width:20%", "Program" }
                            th { style: "width:14%", "Holder" }
                            th { class: "num", style: "width:8%", "Epoch" }
                            th { style: "width:30%", "State" }
                            th { class: "num", style: "width:12%", "Input lag" }
                            th { class: "num", style: "width:16%", "Last output" }
                        }
                    }
                    tbody {
                        for row in matching.iter().take(drawn).copied().cloned() {
                            tr {
                                key: "{row.name}",
                                class: if row.name == w.name { "click sel" } else { "click" },
                                onclick: {
                                    let name = row.name.clone();
                                    move |_| {
                                        moment.workload.set(Some(name.clone()));
                                        confirm.set(None);
                                    }
                                },
                                td { class: "mono",
                                    Link {
                                        class: "row-name",
                                        to: Route::Program { name: row.name.clone() },
                                        "{row.name}"
                                    }
                                    if row.system {
                                        " "
                                        span { class: "dim", "system" }
                                    }
                                }
                                td { class: if row.needs_operator() { "mono dim" } else { "mono" }, "{row.holder}" }
                                td { class: if row.needs_operator() { "num dim" } else { "num" }, "{row.epoch}" }
                                td { class: if row.needs_operator() { "warn" } else { "" },
                                    "{row.state}"
                                    if row.misses_data() {
                                        " · "
                                        span { class: "warn", {no_data(&row)} }
                                    }
                                }
                                td { class: if row.needs_operator() { "num dim" } else { "num" }, "{row.lag}" }
                                td { class: if row.needs_operator() { "num dim" } else { "num" }, "{row.last}" }
                            }
                        }
                    }
                }
            }
            if matching.is_empty() {
                p { class: "note", "No program matches “{wanted}”." }
            }
            ShowMore {
                shown: drawn,
                all: matching.len(),
                onmore: move |_| asked.set(rows::after(drawn)),
            }
        }

        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title mono", "{w.name}" }
                if !whole {
                    div { class: "actions",
                        Link {
                            class: "btn primary",
                            to: Route::Program { name: w.name.clone() },
                            "Open program page"
                        }
                        if can_stop {
                            button {
                                // Not `disabled`, which would drop the focus.
                                class: if waits { "btn off" } else { "btn" },
                                "aria-disabled": if waits { "true" } else { "false" },
                                onmounted: move |e| opener.set(Some(e.data())),
                                onclick: {
                                    let name = w.name.clone();
                                    move |_| {
                                        if !waits {
                                            moment.workload.set(Some(name.clone()));
                                            confirm.set(Some((name.clone(), Action::Stop)));
                                        }
                                    }
                                },
                                "Stop"
                            }
                        }
                        if can_start {
                            button {
                                // Not `disabled`, which would drop the focus.
                                class: if waits { "btn off" } else { "btn" },
                                "aria-disabled": if waits { "true" } else { "false" },
                                onmounted: move |e| opener.set(Some(e.data())),
                                onclick: {
                                    let name = w.name.clone();
                                    move |_| {
                                        if !waits {
                                            moment.workload.set(Some(name.clone()));
                                            confirm.set(Some((name.clone(), Action::Start)));
                                        }
                                    }
                                },
                                "Start again"
                            }
                        }
                        if can_remove {
                            button {
                                // Not `disabled`, which would drop the focus.
                                class: if waits { "btn off" } else { "btn" },
                                "aria-disabled": if waits { "true" } else { "false" },
                                onmounted: move |e| opener.set(Some(e.data())),
                                onclick: {
                                    let name = w.name.clone();
                                    move |_| {
                                        if !waits {
                                            moment.workload.set(Some(name.clone()));
                                            confirm.set(Some((name.clone(), Action::Remove)));
                                        }
                                    }
                                },
                                "Remove"
                            }
                        }
                        if let Some(from) = w.written.clone() {
                            Link { class: "btn", to: Route::Why { from }, "Why its last output" }
                        }
                    }
                }
                if whole {
                    div { class: "actions",
                        Link { class: "btn primary", to: Route::Program { name: w.name.clone() }, "Open program page" }
                        Link { class: "btn", to: Route::why(), "Why" }
                        Link { class: "btn", to: Route::Run {}, "Change spec" }
                        button {
                            class: "btn",
                            onclick: {
                                let name = w.name.clone();
                                move |_| confirm.set(Some((name.clone(), Action::Stop)))
                            },
                            "Stop"
                        }
                    }
                }
            }
            dl { class: "kv",
                dt { "Path" }
                dd { class: "mono", "/proc/{w.name}" }
                dt { "State" }
                dd { {state} }
                dt { "Holder" }
                dd { "{w.holder} · epoch {w.epoch}" }
                if whole {
                    dt { "Lease" }
                    dd { {lease} }
                }
                dt { "Input lag" }
                dd { "{w.lag}" }
                if whole {
                    dt { "Submitted by" }
                    dd { {submitted} }
                    dt { "Spec" }
                    dd { {spec} }
                } else {
                    dt { "Last output" }
                    dd { "{w.last}" }
                }
            }
            if let Some(trouble) = w.trouble.clone() {
                div {
                    class: "callout",
                    style: "margin-top:var(--space-4)",
                    role: "group",
                    "aria-label": "Why {w.name} doesn't run",
                    p { style: "margin:0",
                        span { class: "strong", "Why it doesn't run. " }
                        "{trouble.why}"
                    }
                    p { style: "margin:var(--space-2) 0 0",
                        span { class: "strong", "What to do. " }
                        "{trouble.next}"
                    }
                }
            }
            if let Some(action) = confirming.filter(|action| match action {
                Action::Stop => can_stop,
                Action::Start => can_start,
                Action::Remove => can_remove,
            }) {
                div {
                    class: "callout",
                    style: "margin-top:var(--space-4)",
                    role: "group",
                    "aria-label": match action {
                        Action::Stop => format!("Stop {}", w.name),
                        Action::Start => format!("Start {} again", w.name),
                        Action::Remove => format!("Remove {}", w.name),
                    },
                    tabindex: "-1",
                    onmounted: move |e| async move {
                        let _ = e.set_focus(true).await;
                    },
                    onkeydown: move |e| {
                        if e.key() == Key::Escape {
                            close();
                        }
                    },
                    div {
                        match action {
                            Action::Stop => format!(
                                "{} stops. Its streams and records stay. Start it again from here or with fx start to go on from where it stopped.",
                                w.name
                            ),
                            Action::Start => format!(
                                "{} starts again from where it stopped, with the streams, records and settings it had.",
                                w.name
                            ),
                            Action::Remove => format!(
                                "{} is removed from the cluster's workloads list. Its past streams and spec history stay in the log.",
                                w.name
                            ),
                        }
                    }
                    pre {
                        class: "code",
                        style: "margin:var(--space-2) 0",
                        match action {
                            Action::Stop => format!("fx stop /proc/{}", w.name),
                            Action::Start => format!("fx start /proc/{}", w.name),
                            Action::Remove => format!("fx rm /proc/{}", w.name),
                        }
                    }
                    div { class: "actions",
                        button {
                            class: if asking { "btn off" } else { "btn primary" },
                            disabled: asking,
                            onclick: {
                                let name = w.name.clone();
                                move |_| {
                                    stopper.send.call((action, name.clone()));
                                    close();
                                }
                            },
                            match action {
                                Action::Stop => format!("Stop {}", w.name),
                                Action::Start => format!("Start {} again", w.name),
                                Action::Remove => format!("Remove {}", w.name),
                            }
                        }
                        button { class: "btn", onclick: move |_| close(), "Cancel" }
                        if asking {
                            span { class: "xs muted", "Another request is waiting for its answer." }
                        }
                    }
                }
            }
            if !place.sample() {
                p { class: "note", role: "status",
                    if waits {
                        "Waiting for admission's answer…"
                    }
                }
            }
            if let Some(((fine, title, detail), decision)) = answer {
                div {
                    class: if fine { "callout calm" } else { "callout" },
                    style: "margin-top:var(--space-4)",
                    role: "alert",
                    span { class: "strong", {title} }
                    " {detail}"
                    if let Some(from) = decision {
                        " Admission's answer: "
                        Link { class: "mono", to: Route::Why { from: from.clone() }, {from.clone()} }
                    }
                }
            }
            if whole && confirming.is_some() {
                div { class: "callout", style: "margin-top:var(--space-4)",
                    div { {stop_text} }
                    pre { class: "code", style: "margin:var(--space-2) 0", {stop_req} }
                    div { class: "actions", style: "align-items:center",
                        button {
                            class: "btn primary",
                            disabled: true,
                            title: "This build reads no cluster, so it sends nothing",
                            "Send stop request"
                        }
                        button { class: "btn", onclick: move |_| confirm.set(None), "Cancel" }
                    }
                    p { class: "note",
                        "This is sample data, so nothing is sent. This is the shape of the request."
                    }
                }
            }
            if is_cam {
                div { class: "callout", style: "margin-top:var(--space-4)",
                    "Admission rejected this request with module_missing: the module was never stored, so no machine can run it. Send it again with the module on "
                    Link { to: Route::Run {}, "Run" }
                    "."
                }
            }
            if whole && !is_ta && !is_cam {
                p { class: "note",
                    "The sample has records for temp-alerts only. Open temp-alerts to see the records, lease history, effects, spec and state views."
                }
            }
        }

        if !w.inputs.is_empty() {
            // Its key starts it afresh for another program.
            for name in [w.name.clone()] {
                Inputs {
                    key: "{name}",
                    id: name.clone(),
                    inputs: w.inputs.clone(),
                    change: !place.sample() && !w.system && w.stand != Stand::Unknown,
                }
            }
        }

        if !whole && !w.spec.is_empty() {
            Panel { title: "Spec",
                dl { class: "kv",
                    for (name , value) in w.spec.iter() {
                        dt { "{name}" }
                        dd { class: "mono",
                            // Only felixd's own value, never a record's words.
                            if let Some(from) = trail::place(value).filter(|_| *name == "Record") {
                                Link { to: Route::Why { from }, "{value}" }
                            } else {
                                "{value}"
                            }
                        }
                    }
                }
            }
        }
        if !whole {
            // Its key starts it afresh for another program.
            for name in [w.name.clone()] {
                Records { key: "{name}", workload: name.clone(), written: w.written.clone() }
            }
        }

        if is_ta {
            nav {
                class: "tabbar",
                "aria-label": "Program views",
                style: "margin-top:var(--space-4)",
                for (t , label) in TABS {
                    a {
                        key: "{label}",
                        href: "#",
                        class: if t == tab() { "on" } else { "" },
                        onclick: move |e| {
                            e.prevent_default();
                            tab.set(t);
                        },
                        {label}
                    }
                }
            }
            match tab() {
                Tab::Records => rsx! {
                    RecordsView { rec_sel, show_hex }
                },
                Tab::Leases => rsx! {
                    LeasesView {}
                },
                Tab::Effects => rsx! {
                    EffectsView {}
                },
                Tab::Spec => rsx! {
                    SpecView {}
                },
                Tab::State => rsx! {
                    StateView { state_at }
                },
            }
        }
    }
}

#[component]
fn RecordsView(rec_sel: Signal<u32>, show_hex: Signal<bool>) -> Element {
    let sel = rec_sel();
    let Some(cur) = RECORDS.iter().find(|r| r.off == sel).or(RECORDS.first()) else {
        return rsx! {};
    };
    let hex = show_hex() || cur.undecodable();
    let body = if cur.undecodable() {
        data::hex(&RAW_9407)
    } else if hex {
        hex_of(cur.body, 60)
    } else {
        cur.body.to_string()
    };
    rsx! {
        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "Records" }
                span { class: "panel-meta",
                    "/proc/temp-alerts · showing 10 of 9,413, @9,403 to @9,412"
                }
            }
            div { class: "cols-even",
                div {
                    div { style: "display:grid;grid-template-columns:72px 76px minmax(0,1fr);padding:var(--space-2);border-bottom:1px solid var(--line)",
                        span { class: "label", "Offset" }
                        span { class: "label", "Time" }
                        span { class: "label", "Record" }
                    }
                    for r in RECORDS.iter() {
                        button {
                            key: "{r.off}",
                            class: if r.off == sel { "list-row sel" } else { "list-row" },
                            style: if r.undecodable() { "display:grid;grid-template-columns:72px 76px minmax(0,1fr);color:var(--muted)" } else { "display:grid;grid-template-columns:72px 76px minmax(0,1fr)" },
                            onclick: move |_| {
                                rec_sel.set(r.off);
                                show_hex.set(r.undecodable());
                            },
                            span { class: "mono", "@{data::thousands(u64::from(r.off))}" }
                            span { class: "mono dim", {r.time} }
                            span { style: "overflow:hidden;text-overflow:ellipsis;white-space:nowrap",
                                {r.sum}
                            }
                        }
                    }
                }
                div {
                    div { class: "panel-head", style: "margin-top:var(--space-2)",
                        span { class: "mono strong",
                            "@{data::thousands(u64::from(cur.off))} · {cur.kind}"
                        }
                        div { class: "seg",
                            button {
                                class: if hex { "btn" } else { "btn on" },
                                disabled: cur.undecodable(),
                                onclick: move |_| show_hex.set(false),
                                "Decoded"
                            }
                            button {
                                class: if hex { "btn on" } else { "btn" },
                                onclick: move |_| show_hex.set(true),
                                "Raw hex"
                            }
                        }
                    }
                    if !cur.note.is_empty() {
                        div { class: "callout", style: "margin-bottom:var(--space-2)", {cur.note} }
                    }
                    // Record bodies are text nodes, never markup, so a record
                    // cannot add anything to this page.
                    pre { class: "code", {body} }
                    p { class: "note", {cur.meta} }
                }
            }
        }
    }
}

#[component]
fn LeasesView() -> Element {
    rsx! {
        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "Lease history" }
                span { class: "panel-meta", "newest first · from claim records on /proc/temp-alerts" }
            }
            Scroll { label: "Lease history",
                table { class: "table", style: "min-width:640px",
                    thead {
                        tr {
                            th { "Epoch" }
                            th { "Holder" }
                            th { "From" }
                            th { "Until" }
                            th { "Why it changed" }
                            th { class: "num", "Claim record" }
                        }
                    }
                    tbody {
                        tr {
                            td { class: "mono", "2" }
                            td { class: "mono", "worker-3" }
                            td { class: "mono", "13:21:44" }
                            td { class: "mono strong", "holding" }
                            td { "worker-1 was drained by gabriel@getfelix" }
                            td { class: "num",
                                Link { to: Route::why(), "@8,120" }
                            }
                        }
                        tr {
                            td { class: "mono", "1" }
                            td { class: "mono", "worker-1" }
                            td { class: "mono", "12:02:10" }
                            td { class: "mono", "13:21:40" }
                            td { "first claim after admission" }
                            td { class: "num", "@0" }
                        }
                    }
                }
            }
            p { class: "note", "A gap between Until and the next From is time with no holder. Here it was 4 s." }
        }
    }
}

#[component]
fn EffectsView() -> Element {
    rsx! {
        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "Effects" }
                span { class: "panel-meta",
                    span { class: "swatch", style: "background:var(--line-strong)" }
                    "waiting   "
                    span { class: "swatch", style: "background:var(--accent-2-ink)" }
                    "running   "
                    span { class: "swatch", style: "border:1px dashed var(--danger)" }
                    "timed out · last 8"
                }
            }
            div { style: "display:grid;grid-template-columns:76px minmax(0,1fr) 180px;gap:0 var(--space-3)",
                span { class: "label", style: "padding:var(--space-1) 0", "Request" }
                div {
                    class: "mono xs dim",
                    style: "display:flex;justify-content:space-between;padding:var(--space-1) 0",
                    span { "0 s" }
                    span { "1 s" }
                    span { "2 s" }
                    span { "3 s" }
                }
                span { class: "label", style: "padding:var(--space-1) 0", "Outcome" }
            }
            for (i , (off , wait , run , out)) in EFFECTS.iter().copied().enumerate() {
                {
                    let tout = out.starts_with("timeout");
                    let err = out.starts_with("error");
                    let w = wait / 3.2 * 100.0;
                    let r = run.min(3.2 - wait) / 3.2 * 100.0;
                    let look = if tout {
                        "border:1px dashed var(--danger);background:none"
                    } else if err {
                        "background:var(--subtle)"
                    } else {
                        "background:var(--accent-2-ink)"
                    };
                    let color = if tout {
                        "var(--danger)"
                    } else if err {
                        "var(--text)"
                    } else {
                        "var(--muted)"
                    };
                    rsx! {
                        div {
                            key: "{i}",
                            style: "display:grid;grid-template-columns:76px minmax(0,1fr) 180px;gap:0 var(--space-3);border-top:1px solid var(--line);align-items:center;min-height:28px",
                            span { class: "mono xs", "@{data::thousands(u64::from(off))}" }
                            div { style: "position:relative;height:26px",
                                div { style: "position:absolute;top:9px;height:8px;left:0;width:{w}%;background:var(--line-strong)" }
                                div { style: "position:absolute;top:9px;height:8px;left:{w}%;width:{r}%;{look}" }
                            }
                            span { class: "mono xs", style: "color:{color}", {out} }
                        }
                    }
                }
            }
            p { class: "note",
                "Each request is ninelives:inference/run@0.1.0 on gpu-1. The request is a record on wl.temp-alerts.out and the response a record on wl.temp-alerts.resp; replay reads both and never sends the request again."
            }
        }
    }
}

#[component]
fn SpecView() -> Element {
    let rows = [
        ("Module", "sha256:9c1f…e07a · 2.4 MiB"),
        ("Input", "/proc/temp-stats"),
        ("Fuel per record", "50,000,000"),
        ("Memory", "64 MiB"),
        ("Snapshot", "every 1,000 records"),
        ("Replicas", "3"),
        ("Effects allowed", "ninelives:inference/run@0.1.0"),
    ];
    rsx! {
        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "Spec" }
                span { class: "panel-meta", "/sys/specs@311 · admitted at /proc/admission@408" }
            }
            dl { class: "kv",
                for (k , v) in rows {
                    dt { key: "{k}", {k} }
                    dd { {v} }
                }
            }
        }
    }
}

#[component]
fn StateView(state_at: Signal<u32>) -> Element {
    let at = state_at();
    let replayed = 412u32.saturating_add(at.saturating_sub(9400));
    rsx! {
        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "State" }
                span { class: "panel-meta", "after a chosen record · rebuilt from the nearest snapshot" }
            }
            div { style: "display:grid;grid-template-columns:72px minmax(0,1fr) 72px;gap:var(--space-2);align-items:center;max-width:720px",
                span { class: "mono", "@9,400" }
                input {
                    class: "range",
                    r#type: "range",
                    min: "9400",
                    max: "9412",
                    step: "1",
                    value: "{at}",
                    "aria-label": "Record offset",
                    oninput: move |e| {
                        if let Ok(v) = e.value().parse::<u32>() {
                            state_at.set(v.clamp(9400, 9412));
                        }
                    },
                }
                span { class: "mono", style: "text-align:right", "@9,412" }
            }
            pre { class: "code", style: "max-width:720px", {data::temp_alerts_state(at)} }
            p { class: "note",
                "From snapshot @9,000, then {replayed} records replayed. Same as "
                span { class: "mono", "fx at temp-alerts @{data::thousands(u64::from(at))}" }
                "."
            }
        }
    }
}

/// Bins record timestamps (ms) into `bins` evenly spaced counts across their
/// time span. Returns `(counts, peak, span_s)` or `None` when fewer than 2
/// timestamps exist or all share the same millisecond.
fn activity_bins(timestamps_ms: &[u64], bins: usize) -> Option<(Vec<u32>, u32, u64)> {
    if timestamps_ms.len() < 2 || bins == 0 {
        return None;
    }
    let min_ms = *timestamps_ms.iter().min()?;
    let max_ms = *timestamps_ms.iter().max()?;
    let span_ms = max_ms.saturating_sub(min_ms);
    if span_ms == 0 {
        return None;
    }
    let mut counts = vec![0u32; bins];
    for &ts in timestamps_ms {
        let rel = ts.saturating_sub(min_ms);
        let idx = usize::try_from(
            u128::from(rel)
                .saturating_mul(bins as u128)
                .checked_div(u128::from(span_ms).saturating_add(1))
                .unwrap_or(0),
        )
        .unwrap_or(0)
        .min(bins.saturating_sub(1));
        if let Some(slot) = counts.get_mut(idx) {
            *slot = slot.saturating_add(1);
        }
    }
    let peak = counts.iter().copied().max().unwrap_or(1).max(1);
    let span_s = (span_ms / 1000).max(1);
    Some((counts, peak, span_s))
}

fn throughput_summary(timestamps_ms: &[u64]) -> String {
    if timestamps_ms.len() < 2 {
        return "recent output stream".to_string();
    }
    let Some((min_ms, max_ms)) = timestamps_ms
        .iter()
        .copied()
        .min()
        .zip(timestamps_ms.iter().copied().max())
    else {
        return "recent output stream".to_string();
    };
    let span_ms = max_ms.saturating_sub(min_ms);
    if span_ms == 0 {
        return format!("{} records in same ms", timestamps_ms.len());
    }
    let rate = (timestamps_ms.len() as f64) / (span_ms as f64 / 1000.0);
    let span_s = span_ms / 1000;
    let window = if span_s >= 3600 {
        format!("{}h {}m", span_s / 3600, (span_s % 3600) / 60)
    } else if span_s >= 60 {
        format!("{}m {}s", span_s / 60, span_s % 60)
    } else {
        format!("{}s", span_s.max(1))
    };
    format!("{rate:.2} rec/s over {window}")
}

#[component]
fn OutputActivityChart(workload: String, timestamps_ms: Vec<u64>) -> Element {
    let Some((counts, peak, span_s)) = activity_bins(&timestamps_ms, 24) else {
        return rsx! {};
    };
    let total = timestamps_ms.len();
    let window = if span_s >= 3600 {
        format!("{}h {}m", span_s / 3600, (span_s % 3600) / 60)
    } else if span_s >= 60 {
        format!("{}m {}s", span_s / 60, span_s % 60)
    } else {
        format!("{span_s}s")
    };
    let bar_w = 100.0 / (counts.len() as f64);
    rsx! {
        div { class: "vm-chart", style: "margin-bottom:var(--space-4)",
            div { class: "vm-chart-head",
                span { class: "strong", "Output activity" }
                span { class: "xs muted mono",
                    "{total} records across {window} · peak {peak}/bucket"
                }
            }
            svg {
                class: "vm-chart-svg",
                view_box: "0 0 240 64",
                preserve_aspect_ratio: "none",
                role: "img",
                "aria-label": "Output record cadence for {workload}: {total} records over {window}, peak {peak} per bucket",
                for (i, count) in counts.iter().enumerate() {
                    {
                        let x = (i as f64) * (240.0 / counts.len() as f64) + 1.0;
                        let w = (240.0 / counts.len() as f64 - 2.0).max(2.0);
                        let h = if *count == 0 {
                            2.0
                        } else {
                            ((*count as f64 / peak as f64) * 56.0).max(4.0)
                        };
                        let y = 62.0 - h;
                        let fill = if *count == 0 {
                            "var(--line-strong)"
                        } else {
                            "var(--accent)"
                        };
                        let _ = bar_w;
                        rsx! {
                            rect {
                                key: "{i}",
                                x: "{x:.1}",
                                y: "{y:.1}",
                                width: "{w:.1}",
                                height: "{h:.1}",
                                rx: "1.5",
                                fill: "{fill}",
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Dedicated detail page for a single program (`/programs/:name`), with live
/// KPIs, activity chart, output tail, lease history, effect calls & responses,
/// spec & inputs, and state snapshot inspection.
#[component]
pub(crate) fn Program(name: String) -> Element {
    let mut moment = use_context::<Moment>();
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let stopper = use_context::<Stopper>();
    let on = use_context::<First>().cluster;

    let mut tab = use_signal(|| Tab::Records);
    let rec_sel = use_signal(|| 9412u32);
    let show_hex = use_signal(|| false);
    let state_at = use_signal(|| 9412u32);
    let mut confirm = use_signal(|| None::<Action>);
    let mut opener = use_signal(|| None::<Rc<MountedData>>);

    let name_for_effect = name.clone();
    use_effect(use_reactive((&name_for_effect,), move |(n,)| {
        moment.workload.set(Some(n));
    }));

    let read = feed.workloads.read();
    let notice = read.notice("programs");
    let all = read.value().cloned().unwrap_or_default();
    let workloads_ready = read.value().is_some();
    drop(read);

    let w = all.iter().find(|w| w.name == name).cloned();
    let whole = feed.whole;

    let mut reading = use_signal(|| true);
    let name_for_load = name.clone();
    let mut found_history = use_resource(move || {
        let (on, id) = (on(), name_for_load.clone());
        async move {
            let res = trail::history(on, id).await;
            reading.set(false);
            res
        }
    });

    let back = rsx! {
        Link { class: "btn", to: Route::Programs {}, "All programs" }
    };

    let Some(w) = w else {
        return rsx! {
            PageHead {
                title: name.clone(),
                lede: format!("/proc/{name}"),
                actions: back,
            }
            ReadNotice { notice }
            if workloads_ready {
                Panel { title: "No such program".to_string(),
                    p { style: "margin:0",
                        "There is no program called “{name}” in this namespace."
                    }
                }
            }
        };
    };

    let is_ta = whole && w.name == "temp-alerts";
    let state_text = if w.system {
        format!("{} · system", w.state)
    } else {
        w.state.clone()
    };
    let can_stop = !place.sample() && !w.system && w.stand != Stand::Stopped;
    let can_start = !place.sample() && !w.system && w.stand == Stand::Stopped;
    let can_remove = !place.sample() && !w.system && w.stand == Stand::Stopped;
    let last = stopper
        .last
        .read()
        .clone()
        .filter(|l| l.is_of(&place, &w.name));
    let asking = stopper.asking();
    let waits = asking && last.is_some();
    let confirming = confirm();
    let answer = last.filter(|_| confirming.is_none()).and_then(|l| {
        let decision = l.halted.decision().map(str::to_string);
        l.halted.said(l.action, &l.id).map(|said| (said, decision))
    });
    let mut close = move || {
        confirm.set(None);
        if let Some(btn) = opener.peek().clone() {
            spawn(async move {
                let _ = btn.set_focus(true).await;
            });
        }
    };

    let hist_guard = found_history.read();
    let hist_opt: Option<History> = match &*hist_guard {
        Some(Ok(h)) => Some(h.clone()),
        _ => None,
    };
    let hist_err: Option<String> = match &*hist_guard {
        Some(Err(e)) => Some(e.clone()),
        _ => None,
    };
    drop(hist_guard);

    let newest = hist_opt
        .as_ref()
        .and_then(|h| h.rows.first())
        .and_then(|r| offset(&r.at));
    let newer = newest.is_some() && w.written.as_deref().and_then(offset) > newest;

    let output_kpi_value = hist_opt
        .as_ref()
        .map(|h| format!("@{}", data::thousands(h.tail)))
        .unwrap_or_else(|| w.last.clone());
    let output_kpi_sub = hist_opt
        .as_ref()
        .map(|h| throughput_summary(&h.timestamps_ms))
        .unwrap_or_else(|| "last output offset".to_string());
    let effects_kpi_value = hist_opt
        .as_ref()
        .map(|h| {
            format!(
                "{} / {}",
                data::thousands(h.calls_total),
                data::thousands(h.snapshots_total)
            )
        })
        .unwrap_or_else(|| "—".to_string());
    let effects_kpi_sub = match hist_opt.as_ref().and_then(|h| h.snapshot.as_ref()) {
        Some(s) => format!("calls / snaps · latest {} ({})", s.size_label, s.time),
        None => "effect calls / state snapshots".to_string(),
    };

    let actions = rsx! {
        crate::copy::PathPill { path: format!("/proc/{}", w.name) }
        if can_stop {
            button {
                class: if waits { "btn off" } else { "btn" },
                "aria-disabled": if waits { "true" } else { "false" },
                onmounted: move |e| opener.set(Some(e.data())),
                onclick: move |_| {
                    if !waits {
                        confirm.set(Some(Action::Stop));
                    }
                },
                "Stop"
            }
        }
        if can_start {
            button {
                class: if waits { "btn off" } else { "btn" },
                "aria-disabled": if waits { "true" } else { "false" },
                onmounted: move |e| opener.set(Some(e.data())),
                onclick: move |_| {
                    if !waits {
                        confirm.set(Some(Action::Start));
                    }
                },
                "Start again"
            }
        }
        if can_remove {
            button {
                class: if waits { "btn off" } else { "btn" },
                "aria-disabled": if waits { "true" } else { "false" },
                onmounted: move |e| opener.set(Some(e.data())),
                onclick: move |_| {
                    if !waits {
                        confirm.set(Some(Action::Remove));
                    }
                },
                "Remove"
            }
        }
        if let Some(from) = w.written.clone() {
            Link { class: "btn", to: Route::Why { from }, "Why its last output" }
        }
        Link { class: "btn", to: Route::Programs {}, "All programs" }
    };

    rsx! {
        PageHead {
            title: w.name.clone(),
            lede: format!("/proc/{} · {} · holder {} (epoch {})", w.name, state_text, w.holder, w.epoch),
            actions,
        }
        ReadNotice { notice }

        if let Some(trouble) = w.trouble.clone() {
            div {
                class: "callout",
                style: "margin-bottom:var(--space-4)",
                role: "group",
                "aria-label": "Why {w.name} doesn't run",
                p { style: "margin:0",
                    span { class: "strong", "Why it doesn't run. " }
                    "{trouble.why}"
                }
                p { style: "margin:var(--space-2) 0 0",
                    span { class: "strong", "What to do. " }
                    "{trouble.next}"
                }
            }
        }

        if let Some(action) = confirming.filter(|action| match action {
            Action::Stop => can_stop,
            Action::Start => can_start,
            Action::Remove => can_remove,
        }) {
            div {
                class: "callout",
                style: "margin-bottom:var(--space-4)",
                role: "group",
                "aria-label": match action {
                    Action::Stop => format!("Stop {}", w.name),
                    Action::Start => format!("Start {} again", w.name),
                    Action::Remove => format!("Remove {}", w.name),
                },
                tabindex: "-1",
                onmounted: move |e| async move {
                    let _ = e.set_focus(true).await;
                },
                onkeydown: move |e| {
                    if e.key() == Key::Escape {
                        close();
                    }
                },
                div {
                    match action {
                        Action::Stop => format!(
                            "{} stops. Its streams and records stay. Start it again from here or with fx start.",
                            w.name
                        ),
                        Action::Start => format!(
                            "{} starts again from where it stopped, with the streams, records and settings it had.",
                            w.name
                        ),
                        Action::Remove => format!(
                            "{} is removed from the cluster's workloads list. Its past streams and spec history stay in the log.",
                            w.name
                        ),
                    }
                }
                div { style: "margin:var(--space-2) 0",
                    crate::copy::CodeBlock {
                        code: match action {
                            Action::Stop => format!("fx stop /proc/{}", w.name),
                            Action::Start => format!("fx start /proc/{}", w.name),
                            Action::Remove => format!("fx rm /proc/{}", w.name),
                        },
                        aria_label: Some("Copy fx command".to_string()),
                    }
                }
                div { class: "actions",
                    button {
                        class: if asking { "btn off" } else { "btn primary" },
                        disabled: asking,
                        onclick: {
                            let target = w.name.clone();
                            move |_| {
                                stopper.send.call((action, target.clone()));
                                close();
                            }
                        },
                        match action {
                            Action::Stop => format!("Stop {}", w.name),
                            Action::Start => format!("Start {} again", w.name),
                            Action::Remove => format!("Remove {}", w.name),
                        }
                    }
                    button { class: "btn", onclick: move |_| close(), "Cancel" }
                }
            }
        }

        if let Some(((fine, title, detail), decision)) = answer {
            div {
                class: if fine { "callout calm" } else { "callout" },
                style: "margin-bottom:var(--space-4)",
                role: "alert",
                span { class: "strong", {title} }
                " {detail}"
                if let Some(from) = decision {
                    " Admission's answer: "
                    Link { class: "mono", to: Route::Why { from: from.clone() }, {from.clone()} }
                }
            }
        }

        div { class: "kpis compact-kpis",
            Kpi {
                label: "State",
                value: w.state.clone(),
                hero: "primary",
                "{w.holder} · epoch {w.epoch}"
            }
            Kpi {
                label: "Input lag",
                value: w.lag.clone(),
                if w.lag == "0" { "up to date" } else { "records behind" }
            }
            Kpi {
                label: "Output tail",
                value: output_kpi_value,
                "{output_kpi_sub}"
            }
            Kpi {
                label: "Effects / Snapshots",
                value: effects_kpi_value,
                "{effects_kpi_sub}"
            }
        }

        if let Some(h) = &hist_opt {
            OutputActivityChart {
                workload: w.name.clone(),
                timestamps_ms: h.timestamps_ms.clone(),
            }
        }

        div { class: "actions", style: "margin-bottom:var(--space-3)",
            button {
                class: "btn",
                disabled: reading(),
                onclick: move |_| {
                    reading.set(true);
                    found_history.restart();
                },
                "Refresh streams"
            }
            span { class: "muted xs", role: "status",
                if reading() {
                    "Reading output, effects, and snapshot streams for {w.name}…"
                } else if newer {
                    "New output records have been written since the last read."
                } else if let Some(h) = &hist_opt {
                    "{h.read}"
                }
            }
        }

        nav {
            class: "tabbar",
            "aria-label": "Program views",
            style: "margin-bottom:var(--space-4)",
            for (t, label) in TABS {
                a {
                    key: "{label}",
                    href: "#",
                    class: if t == tab() { "on" } else { "" },
                    onclick: move |e| {
                        e.prevent_default();
                        tab.set(t);
                    },
                    {label}
                }
            }
        }

        if is_ta {
            match tab() {
                Tab::Records => rsx! { RecordsView { rec_sel, show_hex } },
                Tab::Leases => rsx! { LeasesView {} },
                Tab::Effects => rsx! { EffectsView {} },
                Tab::Spec => rsx! { SpecView {} },
                Tab::State => rsx! { StateView { state_at } },
            }
        } else {
            match tab() {
                Tab::Records => rsx! {
                    if let Some(why) = &hist_err {
                        p { class: "callout", role: "status", "{why}" }
                    }
                    if let Some(h) = &hist_opt {
                        Panel { title: "Output tail", meta: format!("the last {} · newest first", h.rows.len()),
                            p { class: "note", style: "margin-top:0", "{h.read}" }
                            if h.rows.is_empty() {
                                p { style: "margin:0", "No output records written yet." }
                            } else {
                                Scroll { label: "Output tail",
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
                    }
                },
                Tab::Leases => rsx! {
                    if let Some(h) = &hist_opt {
                        Panel { title: "Lease history", meta: format!("{} claims in read window", h.moves.len()),
                            p { class: "note", style: "margin-top:0",
                                "A machine writes a claim when it takes the program, to start it or take over from another machine."
                            }
                            if h.moves.is_empty() {
                                p { style: "margin:0", "There is no claim in the records read. Current holder: {w.holder}, epoch {w.epoch}." }
                            } else {
                                Scroll { label: "Lease history",
                                    table { class: "table",
                                        thead {
                                            tr {
                                                th { "Time" }
                                                th { "Machine" }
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
                    } else if let Some(why) = &hist_err {
                        p { class: "callout", role: "status", "{why}" }
                    }
                },
                Tab::Effects => rsx! {
                    if let Some(h) = &hist_opt {
                        Panel {
                            title: "Effect calls & responses",
                            meta: format!("{} calls · {} responses", data::thousands(h.calls_total), data::thousands(h.responses_total)),
                            if h.effects.is_empty() {
                                p { style: "margin:0",
                                    "No effect calls recorded on "
                                    code { class: "mono", "wl.{w.name}.calls" }
                                    " or "
                                    code { class: "mono", "wl.{w.name}.resp" }
                                    ". Pure deterministic programs produce outputs from input streams without external effect calls."
                                }
                            } else {
                                Scroll { label: "Effect calls and responses",
                                    table { class: "table",
                                        thead {
                                            tr {
                                                th { "Direction" }
                                                th { "Time" }
                                                th { "Record" }
                                                th { "Kind" }
                                                th { "Details" }
                                            }
                                        }
                                        tbody {
                                            for e in h.effects.iter() {
                                                tr { key: "{e.at}",
                                                    td {
                                                        span { class: "chip", "{e.direction}" }
                                                    }
                                                    td { class: "mono", "{e.time}" }
                                                    td { class: "mono",
                                                        Link { to: Route::Why { from: e.at.clone() }, "{e.at}" }
                                                    }
                                                    td { "{e.kind}" }
                                                    td { class: "mono", "{e.detail}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else if let Some(why) = &hist_err {
                        p { class: "callout", role: "status", "{why}" }
                    }
                },
                Tab::Spec => rsx! {
                    if !w.inputs.is_empty() {
                        for id in [w.name.clone()] {
                            Inputs {
                                key: "{id}",
                                id: id.clone(),
                                inputs: w.inputs.clone(),
                                change: !place.sample() && !w.system && w.stand != Stand::Unknown,
                            }
                        }
                    }
                    Panel { title: "Spec",
                        if w.spec.is_empty() {
                            p { style: "margin:0", "No spec metadata loaded for {w.name}." }
                        } else {
                            dl { class: "kv",
                                for (k, v) in w.spec.iter() {
                                    dt { "{k}" }
                                    dd { class: "mono",
                                        if let Some(from) = trail::place(v).filter(|_| *k == "Record") {
                                            Link { to: Route::Why { from }, "{v}" }
                                        } else {
                                            "{v}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                Tab::State => rsx! {
                    if let Some(h) = &hist_opt {
                        Panel {
                            title: "Latest state snapshot",
                            meta: format!("{} records on wl.{}.snap", data::thousands(h.snapshots_total), w.name),
                            if let Some(snap) = &h.snapshot {
                                dl { class: "kv", style: "margin-bottom:var(--space-3)",
                                    dt { "Snapshot record" }
                                    dd { class: "mono", "wl.{w.name}.snap@{snap.offset}" }
                                    dt { "Captured" }
                                    dd { class: "mono", "{snap.time}" }
                                    dt { "Lease epoch" }
                                    dd { class: "mono", "{snap.epoch}" }
                                    dt { "Next input step" }
                                    dd { class: "mono", "@{data::thousands(snap.input_offset)}" }
                                    dt { "Output tail" }
                                    dd { class: "mono", "@{data::thousands(snap.output_tail)}" }
                                    dt { "State size" }
                                    dd { class: "mono", "{snap.size_label}" }
                                }
                                p { class: "note", style: "margin:0 0 var(--space-2) 0",
                                    if snap.is_rendering {
                                        "Human-readable state rendering emitted by the workload:"
                                    } else {
                                        "Encoded snapshot state preview:"
                                    }
                                }
                                pre {
                                    class: "code",
                                    style: "max-height:420px;overflow:auto",
                                    tabindex: "0",
                                    role: "region",
                                    "aria-label": "State snapshot preview for {w.name}",
                                    "{snap.preview}"
                                }
                            } else {
                                p { style: "margin:0",
                                    "No state snapshot recorded yet on "
                                    code { class: "mono", "wl.{w.name}.snap" }
                                    ". Workloads write snapshots periodically and on clean handoff."
                                }
                            }
                        }
                    } else if let Some(why) = &hist_err {
                        p { class: "callout", role: "status", "{why}" }
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_matches_name_holder_and_state() {
        let all = data::workloads();
        let hit = |f: &str| all.iter().filter(|w| keeps(w, f)).count();
        assert_eq!(hit(""), 10);
        assert_eq!(hit("Temp worker-3"), 2);
        assert_eq!(hit("needs operator"), 1);
        assert_eq!(hit("no-such"), 0);
    }

    #[test]
    fn activity_bins_buckets_timestamps_and_handles_sparse_inputs() {
        assert!(activity_bins(&[], 24).is_none());
        assert!(activity_bins(&[1000], 24).is_none());
        assert!(activity_bins(&[1000, 1000], 24).is_none());
        let (counts, peak, span_s) = activity_bins(&[1_000, 2_000, 2_500, 11_000], 10).unwrap();
        assert_eq!(counts.len(), 10);
        assert_eq!(counts.iter().sum::<u32>(), 4);
        assert_eq!(peak, 2);
        assert_eq!(span_s, 10);
    }
}
