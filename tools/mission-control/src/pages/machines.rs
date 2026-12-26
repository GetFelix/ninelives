//! Machines: every machine in the cluster as one dense table. The sample's
//! has the actions 0014 offers on any selection, a bulk one previewed as one
//! request per machine plus admission's verdict on the set (decision 0016,
//! item 6); nothing is sent in this build. A cluster's is in `found`.

pub(super) mod found;

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::data::{self, Machine};
use crate::feed::Feed;
use crate::plan::{self, Op, Verdict};
use crate::teams::Session;
use crate::ui::{Panel, Scroll};
use crate::view::{Col, Group, View};

fn state(m: &Machine) -> (&'static str, &'static str) {
    if m.lost() {
        ("bad", "lost")
    } else if m.cpu_pct.unwrap_or(0) >= 80 || m.mem_pct.unwrap_or(0) >= 80 {
        ("warn", "busy")
    } else {
        ("ok", "up")
    }
}

fn pct(v: Option<u32>) -> String {
    v.map_or_else(|| "–".to_string(), |p| format!("{p}%"))
}

fn leases(m: &Machine) -> String {
    match m.slots {
        Some(n) => format!("{} / {n}", m.slots_used),
        None => "executor".to_string(),
    }
}

/// Rows that match every word of the filter.
fn keeps(m: &Machine, filter: &str) -> bool {
    let hay = format!("{} {} {} {}", m.id, m.role_text, m.role.group(), state(m).1).to_lowercase();
    filter
        .to_lowercase()
        .split_whitespace()
        .all(|w| hay.contains(w))
}

fn sort(rows: &mut [Machine], col: Col, desc: bool) {
    rows.sort_by(|a, b| {
        let o = match col {
            Col::State => state(a).1.cmp(state(b).1),
            Col::Machine => a.id.cmp(b.id),
            Col::Role => a.role.group().cmp(b.role.group()),
            Col::Cpu => a.cpu_pct.cmp(&b.cpu_pct),
            Col::Memory => a.mem_pct.cmp(&b.mem_pct),
            Col::Disk => a.disk_pct.cmp(&b.disk_pct),
            Col::Leases => a.slots_used.cmp(&b.slots_used),
            Col::Report => a.last_report.cmp(b.last_report),
        };
        if desc { o.reverse() } else { o }
    });
}

/// The rows under one heading each.
fn grouped(rows: Vec<Machine>, by: Group) -> Vec<(String, Vec<Machine>)> {
    match by {
        Group::Flat => vec![(String::new(), rows)],
        Group::Role => data::Role::ALL
            .iter()
            .map(|r| {
                (
                    r.group().to_string(),
                    rows.iter().filter(|m| m.role == *r).cloned().collect(),
                )
            })
            .filter(|(_, v): &(String, Vec<Machine>)| !v.is_empty())
            .collect(),
        Group::State => ["lost", "busy", "up"]
            .iter()
            .map(|s| {
                (
                    s.to_string(),
                    rows.iter().filter(|m| state(m).1 == *s).cloned().collect(),
                )
            })
            .filter(|(_, v): &(String, Vec<Machine>)| !v.is_empty())
            .collect(),
    }
}

fn act_for(op: Op, id: &str) -> Act {
    match op {
        Op::Drain => Act::Drain(id.to_string()),
        Op::Reboot => Act::Reboot(id.to_string()),
        Op::PowerOff => Act::PowerOff(id.to_string()),
    }
}

#[component]
pub(crate) fn Machines(view: View) -> Element {
    if use_context::<Feed>().whole {
        rsx! { Sample { view } }
    } else {
        rsx! { found::Machines { view } }
    }
}

#[component]
fn Sample(view: View) -> Element {
    let mut session = use_context::<Signal<Session>>();
    let nav = use_navigator();
    let mut op = use_signal(|| None::<Op>);
    let mut cols_open = use_signal(|| false);

    let s = session.read().clone();
    let all = data::machines();

    if let Err(missing) = s.may(&Act::Datacenter) {
        return rsx! {
            PageHead {
                title: "Machines".to_string(),
                lede: "Every machine in the cluster, and what you can do to them.".to_string(),
            }
            Panel { title: "Machines are cluster scope".to_string(),
                p {
                    "Your role in {s.tenant} does not reach the cluster, so this page has nothing to show. {missing}, which only the operator tenant can grant."
                }
            }
        };
    }

    let mut rows: Vec<Machine> = all
        .iter()
        .filter(|m| keeps(m, &view.filter))
        .cloned()
        .collect();
    sort(&mut rows, view.sort, view.desc);
    let shown_ids: Vec<String> = rows.iter().map(|m| m.id.to_string()).collect();
    let groups = grouped(rows, view.group);

    let selected = s.selected.clone();
    let all_on = !shown_ids.is_empty() && shown_ids.iter().all(|id| selected.contains(id));

    let go = move |v: View| {
        nav.replace(Route::Machines { view: v });
    };

    // What each operation needs for every selected machine.
    let gates: Vec<(Op, Result<(), String>)> = Op::ALL
        .iter()
        .map(|o| {
            let gate = selected
                .iter()
                .map(|id| s.may(&act_for(*o, id)))
                .find(|r| r.is_err())
                .unwrap_or(Ok(()));
            (*o, gate)
        })
        .collect();

    let preview = op().map(|o| plan::plan(o, &selected, &all, "set-7f3a"));
    let lost = all.iter().filter(|m| m.lost()).count();
    let link = format!("/machines?view={}", view.encode());

    rsx! {
        PageHead {
            title: "Machines".to_string(),
            lede: format!(
                "{} machines in lab-west, {lost} lost. Select any of them to drain, reboot or power off together; each action is one request per machine, and admission judges them as a set.",
                all.len(),
            ),
        }
        div { class: "toolbar",
            input {
                class: "input filter",
                r#type: "search",
                placeholder: "Filter: worker, core, lost…",
                "aria-label": "Filter machines",
                value: "{view.filter}",
                oninput: {
                    let view = view.clone();
                    move |e: FormEvent| go(View { filter: e.value(), ..view.clone() })
                },
            }
            div { class: "seg", role: "group", "aria-label": "Group rows",
                for g in Group::ALL {
                    button {
                        key: "{g.id()}",
                        class: if view.group == g { "btn on" } else { "btn" },
                        "aria-pressed": view.group == g,
                        onclick: {
                            let view = view.clone();
                            move |_| go(View { group: g, ..view.clone() })
                        },
                        {g.title()}
                    }
                }
            }
            div { class: "menu",
                button {
                    class: "btn",
                    "aria-expanded": cols_open(),
                    onclick: move |_| cols_open.toggle(),
                    "Columns"
                }
                if cols_open() {
                    div { class: "menu-pop",
                        for c in Col::ALL {
                            label { key: "{c.id()}", class: "menu-item",
                                input {
                                    r#type: "checkbox",
                                    checked: view.cols.contains(&c),
                                    disabled: c == Col::Machine,
                                    onchange: {
                                        let view = view.clone();
                                        move |_| {
                                            let mut cols: Vec<Col> = Col::ALL
                                                .into_iter()
                                                .filter(|x| (*x == c) != view.cols.contains(x))
                                                .collect();
                                            if cols.is_empty() {
                                                cols.push(Col::Machine);
                                            }
                                            go(View { cols, ..view.clone() });
                                        }
                                    },
                                }
                                {c.title()}
                            }
                        }
                    }
                }
            }
            span { class: "xs muted view-link", title: "This view is its address: bookmark it or send it",
                "Link to this view: "
                span { class: "mono", "{link}" }
            }
        }
        if !selected.is_empty() {
            div { class: "bulk", role: "toolbar", "aria-label": "Act on the selected machines",
                span { class: "strong", "{selected.len()} selected" }
                for (o , gate) in gates.iter().cloned() {
                    button {
                        key: "{o.name()}",
                        class: if gate.is_ok() { if op() == Some(o) { "btn on" } else { "btn" } } else { "btn off" },
                        disabled: gate.is_err(),
                        title: gate.clone().err().unwrap_or_else(|| format!("Plan a {} for each selected machine", o.name().to_lowercase())),
                        onclick: move |_| op.set(Some(o)),
                        {o.name()}
                        "…"
                    }
                }
                button {
                    class: "btn",
                    onclick: move |_| {
                        session.write().selected.clear();
                        op.set(None);
                    },
                    "Clear"
                }
                if let Some((_, Err(why))) = gates.iter().find(|(_, g)| g.is_err()) {
                    span { class: "xs muted", "Greyed out: {why}." }
                }
            }
        }
        if let Some(p) = preview.clone() {
            Panel {
                title: format!("{} {} machines: preview", p.op.name(), p.rows.len()),
                meta: format!("set {}", p.set_id),
                if let Some(why) = p.set_refusal.clone() {
                    p { class: "callout", role: "alert",
                        span { class: "strong", "Admission would refuse the set: " }
                        "{why}. Nothing in it would be sent, though each machine is fine on its own."
                    }
                }
                Scroll { label: "Preview",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Machine" }
                                th { "Request" }
                                th { "Verdict" }
                            }
                        }
                        tbody {
                            for (id , verdict) in p.rows.iter().cloned() {
                                tr { key: "{id}",
                                    td { class: "mono", "{id}" }
                                    td { class: "mono xs", "{p.op.request()} · set {p.set_id}" }
                                    td {
                                        match verdict {
                                            Verdict::Ok => rsx! {
                                                span { class: "chip ok", "would be admitted" }
                                            },
                                            Verdict::Refused(why) => rsx! {
                                                span { class: "chip danger", "refused" }
                                                span { class: "xs muted", " {why}" }
                                            },
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: "btn off",
                        disabled: true,
                        title: "Sending is off in this build: it reads no cluster yet",
                        "Send {p.sendable()} requests"
                    }
                    button { class: "btn", onclick: move |_| op.set(None), "Close" }
                    span { class: "xs muted",
                        "Each request is sent on its own with your credentials; a refusal stops the rest and shows which went."
                    }
                }
            }
        }
        section { class: "panel flush",
            Scroll { label: "Machines",
                table { class: "table dense sticky",
                    thead {
                        tr {
                            th { class: "check",
                                input {
                                    r#type: "checkbox",
                                    "aria-label": "Select every shown machine",
                                    checked: all_on,
                                    onchange: {
                                        let shown = shown_ids.clone();
                                        move |_| {
                                            let mut w = session.write();
                                            if all_on {
                                                w.selected.retain(|id| !shown.contains(id));
                                            } else {
                                                for id in &shown {
                                                    if !w.selected.contains(id) {
                                                        w.selected.push(id.clone());
                                                    }
                                                }
                                            }
                                        }
                                    },
                                }
                            }
                            for c in view.cols.iter().copied() {
                                th {
                                    key: "{c.id()}",
                                    class: if c.essential() { "" } else { "opt" },
                                    "aria-sort": if view.sort == c { if view.desc { "descending" } else { "ascending" } } else { "none" },
                                    button {
                                        class: "th-sort",
                                        onclick: {
                                            let view = view.clone();
                                            move |_| {
                                                let desc = view.sort == c && !view.desc;
                                                go(View { sort: c, desc, ..view.clone() })
                                            }
                                        },
                                        {c.title()}
                                        if view.sort == c {
                                            if view.desc {
                                                " ↓"
                                            } else {
                                                " ↑"
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    tbody {
                        for (head , machines) in groups {
                            if !head.is_empty() {
                                tr { key: "h-{head}", class: "group-row",
                                    td { colspan: view.cols.len().saturating_add(1),
                                        "{head} "
                                        span { class: "muted", "· {machines.len()}" }
                                    }
                                }
                            }
                            for m in machines {
                                MachineRow {
                                    key: "{m.id}",
                                    m: m.clone(),
                                    cols: view.cols.clone(),
                                    on: selected.iter().any(|id| id == m.id),
                                }
                            }
                        }
                    }
                }
            }
            if shown_ids.is_empty() {
                p { class: "note", style: "padding:var(--space-3)", "No machine matches “{view.filter}”." }
            }
        }
    }
}

#[component]
fn MachineRow(m: Machine, cols: Vec<Col>, on: bool) -> Element {
    let mut session = use_context::<Signal<Session>>();
    let id = m.id.to_string();
    let (cls, word) = state(&m);
    let toggle = move |_| {
        let mut w = session.write();
        if let Some(at) = w.selected.iter().position(|x| *x == id) {
            w.selected.remove(at);
        } else {
            w.selected.push(id.clone());
        }
    };
    rsx! {
        tr { class: if on { "sel" } else { "" },
            td { class: "check",
                input {
                    r#type: "checkbox",
                    "aria-label": "Select {m.id}",
                    checked: on,
                    onchange: toggle,
                }
            }
            for c in cols {
                td { key: "{c.id()}", class: if c.essential() { "" } else { "opt" },
                    match c {
                        Col::State => rsx! {
                            span { class: "t-dot {cls}" }
                            span { class: if cls == "bad" { "bad" } else { "" }, " {word}" }
                        },
                        Col::Machine => rsx! {
                            Link { class: "mono strong", to: Route::Node { id: m.id.to_string() }, "{m.id}" }
                        },
                        Col::Role => rsx! {
                            span { class: "muted", "{m.role_text}" }
                        },
                        Col::Cpu => rsx! {
                            span { class: "mono", "{pct(m.cpu_pct)}" }
                        },
                        Col::Memory => rsx! {
                            span { class: "mono", "{pct(m.mem_pct)}" }
                        },
                        Col::Disk => rsx! {
                            span { class: "mono", "{pct(m.disk_pct)}" }
                        },
                        Col::Leases => rsx! {
                            span { class: "mono", "{leases(&m)}" }
                        },
                        Col::Report => rsx! {
                            span { class: if m.lost() { "bad" } else { "muted" }, "{m.last_report}" }
                        },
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
    fn filter_matches_every_word() {
        let ms = data::machines();
        let hit =
            |f: &str| -> Vec<&str> { ms.iter().filter(|m| keeps(m, f)).map(|m| m.id).collect() };
        assert_eq!(hit("lost"), ["worker-2"]);
        assert_eq!(hit("CORE voter leader"), ["core-1"]);
        assert_eq!(hit("").len(), ms.len());
    }

    #[test]
    fn sorting_puts_the_lost_machine_last_by_cpu_descending() {
        let mut ms = data::machines();
        sort(&mut ms, Col::Cpu, true);
        assert_eq!(ms.last().map(|m| m.id), Some("worker-2"));
    }

    #[test]
    fn grouping_keeps_every_row_once() {
        for g in Group::ALL {
            let n: usize = grouped(data::machines(), g)
                .iter()
                .map(|(_, v)| v.len())
                .sum();
            assert_eq!(n, data::machines().len(), "{g:?}");
        }
    }
}
