//! Programs: every program, its holder and how far behind it is, and the
//! detail of the one picked. felixd and the code call them workloads.

use std::rc::Rc;

use dioxus::prelude::*;

use super::PageHead;
use super::inputs::Inputs;
use super::records::Records;
use crate::data::{self, EFFECTS, RAW_9407, RECORDS, Stand, Tally, Workload};
use crate::feed::{Feed, Place};
use crate::rows::{self, ShowMore};
use crate::start::{Action, Stopper};
use crate::trail;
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
                                    // For the keyboard. Its press goes up to the row's.
                                    button {
                                        class: "row-name",
                                        "aria-pressed": if row.name == w.name { "true" } else { "false" },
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
                if !whole && (w.written.is_some() || can_stop || can_start || can_remove) {
                    div { class: "actions",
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
            if !whole {
                p { class: "note",
                    "Its effect calls and its state are not available here yet."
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
}
