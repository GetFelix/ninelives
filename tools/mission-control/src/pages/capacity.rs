//! Capacity: how much room is left, where each figure comes from, and what
//! happens if a machine is lost.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::chart;
use crate::data::{self, Machine, Role};
use crate::ui::{Bar, Gauge, Panel, Scroll};

#[derive(Clone, Copy, PartialEq)]
enum Metric {
    Cpu,
    Mem,
    Disk,
    Net,
    Slots,
}

impl Metric {
    const ALL: [Metric; 5] = [
        Metric::Cpu,
        Metric::Mem,
        Metric::Disk,
        Metric::Net,
        Metric::Slots,
    ];

    fn label(self) -> &'static str {
        match self {
            Metric::Cpu => "CPU",
            Metric::Mem => "MEM",
            Metric::Disk => "DISK",
            Metric::Net => "NET IN",
            Metric::Slots => "SLOTS",
        }
    }
}

/// Step 0 (empty) to 6 on the sequential scale for a fraction of full.
fn step(f: f64) -> u32 {
    if f <= 0.0 {
        0
    } else {
        (f * 6.0).ceil().clamp(1.0, 6.0) as u32
    }
}

const CELL: &str = "width:112px;height:56px;padding:var(--space-2);";

/// (value text, style, title) for one machine's cell.
fn cell(m: &Machine, metric: Metric) -> (String, String, String) {
    if m.lost() {
        return (
            "lost".to_string(),
            format!(
                "{CELL}border:1px dashed var(--line-strong);color:var(--subtle);background:repeating-linear-gradient(45deg,var(--raised) 0 2px,transparent 2px 6px)"
            ),
            format!("{}: no report since 13:52:02", m.id),
        );
    }
    let (v, f, text) = match metric {
        Metric::Cpu => (m.cpu_pct.map(f64::from), 100.0, "%"),
        Metric::Mem => (m.mem_pct.map(f64::from), 100.0, "%"),
        Metric::Disk => (m.disk_pct.map(f64::from), 100.0, "%"),
        Metric::Net => (m.net_in, 50.0, " MB/s"),
        Metric::Slots => (m.slots.map(|_| f64::from(m.slots_used)), 0.0, ""),
    };
    let Some(v) = v else {
        return (
            "n/a".to_string(),
            format!("{CELL}border:1px solid var(--line);color:var(--subtle)"),
            format!("{}: no lease slots", m.id),
        );
    };
    let (frac, val) = match (metric, m.slots) {
        (Metric::Slots, Some(n)) if n > 0 => (v / f64::from(n), format!("{v}/{n}")),
        _ => (v / f, format!("{v}{text}")),
    };
    let k = step(frac);
    let bg = if k == 0 {
        "var(--inset)".to_string()
    } else {
        format!("var(--seq-{k})")
    };
    let fg = if k >= 4 {
        "var(--on-seq-high)"
    } else {
        "var(--text)"
    };
    let hot = metric != Metric::Net && frac >= 0.8;
    let outline = if hot {
        "outline:2px solid var(--danger);outline-offset:-2px"
    } else {
        ""
    };
    (
        val.clone(),
        format!("{CELL}background:{bg};color:{fg};{outline}"),
        format!("{} {} {val}", m.id, metric.label()),
    )
}

/// Lease slots per machine: (used, total). worker-2 is already gone and gpu-1
/// has none.
const SLOTS: [(&str, u32, u32); 7] = [
    ("core-1", 1, 2),
    ("core-2", 1, 2),
    ("core-3", 0, 2),
    ("storage-1", 2, 8),
    ("storage-2", 1, 8),
    ("worker-1", 2, 8),
    ("worker-3", 2, 8),
];

/// Where the leases of `lose` would go: slots used afterwards per machine,
/// how many could not be placed, and free slots left among the survivors that
/// could take them. Core machines only take over from core machines.
pub(crate) fn redistribute(lose: &str) -> (Vec<(&'static str, u32, u32)>, u32, u32) {
    let is_core = |id: &str| id.starts_with("core");
    let mut left = SLOTS.iter().find(|s| s.0 == lose).map_or(0, |s| s.1);
    let mut after: Vec<(&'static str, u32, u32)> =
        SLOTS.iter().filter(|s| s.0 != lose).copied().collect();
    let mut order: Vec<usize> = (0..after.len())
        .filter(|i| after.get(*i).is_some_and(|s| is_core(s.0) == is_core(lose)))
        .collect();
    order.sort_by(|a, b| {
        let fill = |i: &usize| {
            after
                .get(*i)
                .map_or(1.0, |s| f64::from(s.1) / f64::from(s.2.max(1)))
        };
        fill(a).total_cmp(&fill(b))
    });
    let mut moved = true;
    while left > 0 && moved {
        moved = false;
        for i in &order {
            if let Some(s) = after.get_mut(*i)
                && left > 0
                && s.1 < s.2
            {
                s.1 = s.1.saturating_add(1);
                left = left.saturating_sub(1);
                moved = true;
            }
        }
    }
    let free = order
        .iter()
        .filter_map(|i| after.get(*i))
        .fold(0u32, |a, s| a.saturating_add(s.2.saturating_sub(s.1)));
    (after, left, free)
}

#[component]
pub(crate) fn Capacity() -> Element {
    let mut metric = use_signal(|| Metric::Cpu);
    let mut lose = use_signal(|| "worker-3");
    let machines = data::machines();
    let metric_now = *metric.read();
    let lose_now = *lose.read();

    let before = SLOTS.iter().find(|s| s.0 == lose_now).map_or(0, |s| s.1);
    let (after, left, free) = redistribute(lose_now);
    let fits = left == 0;
    let head = if before == 0 {
        format!("{lose_now} holds no leases. Nothing moves.")
    } else if fits {
        format!(
            "{before} lease{} would move. They fit.",
            if before > 1 { "s" } else { "" }
        )
    } else {
        format!("Not enough slots: {left} would wait.")
    };
    let body = if lose_now.starts_with("core") {
        format!(
            "Raft keeps quorum with 2 of 3 voters. System programs move to the other core machines. {free} core slots stay free."
        )
    } else {
        format!(
            "Leases end 10 s after the last renewal; another machine claims at the next epoch. {free} worker and storage slots stay free, with worker-2 already gone."
        )
    };

    let (scale, unit) = match metric_now {
        Metric::Net => (50.0, " MB/s"),
        Metric::Slots => (100.0, "% full"),
        _ => (100.0, "%"),
    };
    let edge = |k: u32| (scale * f64::from(k) / 6.0).round();

    rsx! {
        PageHead {
            title: "Capacity",
            lede: "How much room is left, where each figure comes from, and what happens if a machine is lost.",
        }

        Panel {
            title: "At a glance",
            meta: "whole cluster · 14:05:00 · red at 80% or more".to_string(),
            div { class: "gauges",
                Gauge { label: "CPU", pct: 39, sub: "56 of 144 cores" }
                Gauge { label: "Memory", pct: 52, sub: "324 of 624 GiB" }
                Gauge { label: "Lease slots", pct: 24, sub: "9 of 38" }
                Gauge { label: "Log disk", pct: 37, sub: "148 of 400 GiB" }
                Gauge { label: "GPU memory", pct: 81, sub: "gpu-1, 13 of 16 GiB" }
                Gauge { label: "Network", pct: 22, sub: "2.2 of 10 Gbit/s peak link" }
            }
        }

        Panel {
            title: "Used and total",
            meta: "whole cluster · 8 of 9 machines reporting".to_string(),
            Scroll { label: "Used and total",
                table { class: "table", style: "min-width:620px",
                    thead {
                        tr {
                            th { style: "width:20%", "Resource" }
                            th { class: "num", style: "width:16%", "Used" }
                            th { class: "num", style: "width:14%", "Total" }
                            th { style: "width:24%" }
                            th { style: "width:26%", "Comes from" }
                        }
                    }
                    tbody {
                        UsedRow {
                            name: "CPU",
                            used: "56 cores",
                            total: "144",
                            pct: 39.0,
                            from: "collector, per machine",
                        }
                        UsedRow {
                            name: "Memory",
                            used: "324 GiB",
                            total: "624 GiB",
                            pct: 52.0,
                            from: "collector, per machine",
                        }
                        UsedRow {
                            name: "Lease slots",
                            tag: "logical",
                            used: "9",
                            total: "38",
                            pct: 24.0,
                            from: "claim records, wl.*.out",
                        }
                        UsedRow {
                            name: "Log storage",
                            used: "3.4 TiB",
                            total: "9.1 TiB",
                            pct: 37.0,
                            from: "Felix metrics, loopback only",
                        }
                        UsedRow {
                            name: "GPU memory",
                            tag: "1 × L4",
                            used: "19.4 GiB",
                            total: "24 GiB",
                            pct: 81.0,
                            from: "hardware facts, felixd#60",
                        }
                        tr {
                            td { "Raft voters" }
                            td { class: "num", "3" }
                            td { class: "num", "3" }
                            td { class: "mono xs muted", "leader core-1 · term 41" }
                            td { class: "mono xs muted", "Felix metrics, loopback only" }
                        }
                    }
                }
            }
            p { class: "note",
                "A machine that stops reporting leaves the totals: worker-2 (32 cores, 128 GiB, 8 slots) stopped at 13:52:02."
            }
        }

        div { class: "cols",
            Panel {
                title: "Cell map",
                meta: "one cell per machine · brighter = more used".to_string(),
                div {
                    class: "seg",
                    role: "group",
                    "aria-label": "Metric",
                    style: "margin-bottom:var(--space-3)",
                    for x in Metric::ALL {
                        button {
                            key: "{x.label()}",
                            class: if x == metric_now { "btn on" } else { "btn" },
                            onclick: move |_| metric.set(x),
                            {x.label()}
                        }
                    }
                }
                for role in Role::ALL {
                    div {
                        key: "{role.group()}",
                        style: "display:grid;grid-template-columns:84px minmax(0,1fr);gap:var(--space-2);align-items:start;margin-bottom:var(--space-2)",
                        span { class: "label", style: "padding-top:var(--space-2)",
                            if role == Role::Executor {
                                "Executors"
                            } else {
                                {role.group()}
                            }
                        }
                        div { style: "display:flex;flex-wrap:wrap;gap:var(--space-1)",
                            for m in machines.iter().filter(|m| m.role == role) {
                                {
                                    let (val, style, title) = cell(m, metric_now);
                                    rsx! {
                                        div { key: "{m.id}", style, title,
                                            div { class: "mono xs", {m.id} }
                                            div { class: "mono", style: "font-weight:500", {val} }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "legend", style: "margin-top:var(--space-3)",
                    for k in 1..=6u32 {
                        span { key: "{k}",
                            span { style: "display:inline-block;width:28px;height:12px;border-radius:3px;vertical-align:middle;margin-right:var(--space-1);background:var(--seq-{k})" }
                            "{edge(k.saturating_sub(1))} to {edge(k)}{unit}"
                        }
                    }
                    span { "Red outline: 80% or more" }
                }
            }

            Panel { title: "If one machine is lost", meta: "pick a machine".to_string(),
                {
                    let vm_cluster = crate::ha_sim::sample_readiness();
                    let vm_loss = crate::ha_sim::simulate_sample_loss(lose_now);
                    let cluster_tag = if vm_cluster.ready {
                        format!(
                            "Cluster N+1 ready · {} replicated VM{} protected",
                            vm_cluster.protected_vms,
                            if vm_cluster.protected_vms == 1 { "" } else { "s" }
                        )
                    } else {
                        format!(
                            "Cluster N+1 at risk · {} waiting, {} local-only",
                            vm_cluster.waiting_vms, vm_cluster.lost_vms
                        )
                    };
                    rsx! {
                        div { class: "seg", style: "margin-bottom:var(--space-3);flex-wrap:wrap",
                            for (id , _ , _) in SLOTS {
                                button {
                                    key: "{id}",
                                    class: if id == lose_now { "btn on" } else { "btn" },
                                    onclick: move |_| lose.set(id),
                                    {id}
                                }
                            }
                        }
                        div { class: if fits && vm_loss.ready { "callout calm" } else { "callout" },
                            div { class: "strong", {head} }
                            div { class: "muted", style: "margin-top:var(--space-1)", {body} }
                            div { class: "mono xs muted", style: "margin-top:var(--space-2)", {cluster_tag} }
                        }
                        if !vm_loss.outcomes.is_empty() {
                            div { style: "margin-top:var(--space-3)",
                                div { style: "display:flex;justify-content:space-between;padding:var(--space-2);border-bottom:1px solid var(--line)",
                                    span { class: "label", "VM on {lose_now}" }
                                    span { class: "label", "Simulated failover (vm-ha)" }
                                }
                                for o in vm_loss.outcomes {
                                    {
                                        let fate = crate::ha_sim::fate_label(&o.outcome);
                                        let ok = matches!(
                                            o.outcome,
                                            nl_vm_ha::SimulatedOutcome::WillMove { .. }
                                        );
                                        rsx! {
                                            div {
                                                key: "{o.vm}",
                                                style: "display:flex;justify-content:space-between;gap:var(--space-3);padding:6px var(--space-2);border-bottom:1px solid var(--line)",
                                                span { class: "mono", "{o.vm} ({o.vcpus} vCPU)" }
                                                span {
                                                    class: if ok { "mono ok" } else { "mono warn" },
                                                    {fate}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        div { style: "margin-top:var(--space-3)",
                            div { style: "display:flex;justify-content:space-between;padding:var(--space-2);border-bottom:1px solid var(--line)",
                                span { class: "label", "Machine" }
                                span { class: "label", "Slots after" }
                            }
                            for (id , used , total) in after {
                                {
                                    let changed = SLOTS.iter().any(|s| s.0 == id && s.1 != used);
                                    rsx! {
                                        div {
                                            key: "{id}",
                                            style: "display:flex;justify-content:space-between;padding:6px var(--space-2);border-bottom:1px solid var(--line)",
                                            span { class: "mono", {id} }
                                            span {
                                                class: "mono",
                                                style: if changed { "color:var(--text)" } else { "color:var(--muted)" },
                                                "{used} / {total}"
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

        Panel { title: "Can't be placed", meta: "work waiting for room".to_string(),
            dl { class: "kv",
                dt { "cam-dedupe" }
                dd {
                    span { class: "warn", "module_missing" }
                    span { class: "muted",
                        " · not a capacity problem: the module was never stored, so it needs a new submit on "
                        Link { to: Route::Run {}, "Run" }
                        "."
                    }
                }
                dt { "Waiting for a slot" }
                dd { "0 programs" }
                dt { "Waiting for a GPU" }
                dd { "0 requests" }
            }
        }

        Panel { title: "Machines", meta: "9 · sorted by role".to_string(),
            Scroll { label: "Machines",
                table { class: "table", style: "min-width:860px",
                    thead {
                        tr {
                            th { "Machine" }
                            th { "Role" }
                            th { class: "num", "Cores" }
                            th { class: "num", "CPU" }
                            th { class: "num", "Memory" }
                            th { class: "num", "Disk" }
                            th { class: "num", "Net in / out" }
                            th { class: "num", "Slots" }
                            th { "Last report" }
                        }
                    }
                    tbody {
                        for m in machines.iter() {
                            tr { key: "{m.id}", class: if m.lost() { "dim" } else { "" },
                                td { class: "mono", {m.id} }
                                td { {m.role_text} }
                                td { class: "num", "{m.cores}" }
                                td { class: "num", {pct_or_none(m.cpu_pct)} }
                                td { class: "num", {m.mem_text} }
                                td { class: "num", {pct_or_none(m.disk_pct)} }
                                td { class: "num",
                                    match (m.net_in, m.net_out) {
                                        (Some(i), Some(o)) => format!("{} / {} MB/s", mb(i), mb(o)),
                                        _ => "none".to_string(),
                                    }
                                }
                                td { class: "num",
                                    match m.slots {
                                        Some(n) => format!("{} / {n}", m.slots_used),
                                        None => "none".to_string(),
                                    }
                                }
                                td { class: if m.lost() { "mono warn" } else { "mono muted" }, {m.last_report} }
                            }
                        }
                    }
                }
            }
        }

        Panel {
            title: "Network",
            meta: "in (solid) and out (dashed) · last 25 min · same scale, 0 to 50 MB/s".to_string(),
            div { style: "display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:var(--space-1) var(--space-5)",
                for (i , m) in machines.iter().enumerate() {
                    {
                        let seed = i as f64;
                        let (pin, pout, last) = match (m.net_in, m.net_out) {
                            (Some(a), Some(b)) => (
                                chart::wave(seed, a, (a * 0.2).max(0.6)),
                                chart::wave(seed + 7.0, b, (b * 0.2).max(0.5)),
                                format!("{} / {}", mb(a), mb(b)),
                            ),
                            _ => (lost_trace(), "0,24 48,24".to_string(), "lost 13:52".to_string()),
                        };
                        rsx! {
                            div {
                                key: "{m.id}",
                                style: "display:grid;grid-template-columns:76px minmax(0,1fr) 84px;gap:var(--space-2);align-items:center;border-bottom:1px solid var(--line);padding:var(--space-1) 0",
                                span { class: "mono xs", {m.id} }
                                svg {
                                    view_box: "0 0 100 24",
                                    preserve_aspect_ratio: "none",
                                    style: "width:100%;height:24px;display:block",
                                    polyline {
                                        points: pin,
                                        fill: "none",
                                        stroke: "var(--series-1)",
                                        stroke_width: "1.2",
                                        vector_effect: "non-scaling-stroke",
                                    }
                                    polyline {
                                        points: pout,
                                        fill: "none",
                                        stroke: "var(--muted)",
                                        stroke_width: "1",
                                        stroke_dasharray: "3 2",
                                        vector_effect: "non-scaling-stroke",
                                    }
                                }
                                span { class: "mono xs", style: "text-align:right", {last} }
                            }
                        }
                    }
                }
            }
        }
        p { class: "note",
            "CPU, memory, disk and network need the collector to push machine reports over mTLS; its read path is not designed yet. Lease slots come from the log alone."
        }
    }
}

fn pct_or_none(v: Option<u32>) -> String {
    v.map_or("none".to_string(), |v| format!("{v}%"))
}

/// MB/s as the mockup writes them: one decimal under 10, whole above.
fn mb(v: f64) -> String {
    if v < 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.0}")
    }
}

/// worker-2's inbound traffic until it stopped, then nothing.
fn lost_trace() -> String {
    (0..=50)
        .map(|j| {
            let y = if j < 24 {
                24.0 - (10.0 + 3.0 * (f64::from(j) / 3.0).sin()) / 50.0 * 24.0
            } else {
                24.0
            };
            format!("{},{y:.1}", f64::from(j) * 2.0)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[component]
fn UsedRow(
    name: &'static str,
    #[props(default)] tag: Option<&'static str>,
    used: &'static str,
    total: &'static str,
    pct: f64,
    from: &'static str,
) -> Element {
    rsx! {
        tr {
            td {
                {name}
                if let Some(t) = tag {
                    " "
                    span { class: "dim", {t} }
                }
            }
            td { class: "num", {used} }
            td { class: "num", {total} }
            td {
                Bar { pct }
            }
            td { class: "mono xs muted", {from} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losing_worker_3_moves_two_leases_and_they_fit() {
        let (after, left, _) = redistribute("worker-3");
        assert_eq!(left, 0);
        assert!(after.iter().all(|s| s.0 != "worker-3"));
        let used: u32 = after
            .iter()
            .filter(|s| !s.0.starts_with("core"))
            .map(|s| s.1)
            .sum();
        assert_eq!(used, 5 + 2);
    }

    #[test]
    fn core_leases_stay_on_core_machines() {
        let (after, left, free) = redistribute("core-1");
        assert_eq!(left, 0);
        let core: u32 = after
            .iter()
            .filter(|s| s.0.starts_with("core"))
            .map(|s| s.1)
            .sum();
        assert_eq!(core, 2);
        assert_eq!(free, 2);
    }

    #[test]
    fn steps_cover_the_scale() {
        assert_eq!(step(0.0), 0);
        assert_eq!(step(0.01), 1);
        assert_eq!(step(0.5), 3);
        assert_eq!(step(1.0), 6);
        assert_eq!(step(3.0), 6);
    }
}
