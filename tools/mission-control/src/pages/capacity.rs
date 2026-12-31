//! Capacity: how much room is left, where each figure comes from, and what
//! happens if a machine is lost.

use dioxus::prelude::*;

use super::PageHead;
use super::cluster::host_group;
use super::machines::found as live_machine;
use crate::Route;
use crate::chart;
use crate::data::{self, Machine, Role, Stand, Workload};
use crate::feed::{Feed, Host, Report};
use crate::networks::kept::Kept as NetworksKept;
use crate::ui::{Bar, Gauge, Panel, ReadNotice, Scroll};
use crate::vms::{self, Vm};
use crate::volumes::kept::Kept as VolumesKept;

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
    if use_context::<Feed>().whole {
        rsx! { Sample {} }
    } else {
        rsx! { Live {} }
    }
}

#[component]
fn Sample() -> Element {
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

#[derive(Clone, Copy, PartialEq)]
enum LiveMetric {
    Slots,
    Vcpus,
    Memory,
}

impl LiveMetric {
    const ALL: [LiveMetric; 3] = [LiveMetric::Slots, LiveMetric::Vcpus, LiveMetric::Memory];

    fn label(self) -> &'static str {
        match self {
            LiveMetric::Slots => "SLOTS",
            LiveMetric::Vcpus => "VM vCPU",
            LiveMetric::Memory => "VM RAM",
        }
    }
}

const LIVE_GROUPS: [&str; 5] = ["Core", "Storage", "Workers", "Effect executors", "Machines"];

/// (host_id, before_used, after_used, total_slots)
type LiveSlotRow = (String, usize, usize, usize);

/// Simulates redistributing lease slots from `lose` across surviving reporting
/// hosts in the same scheduling tier (Core vs non-Core).
pub(crate) fn redistribute_live(hosts: &[Host], lose: &str) -> (Vec<LiveSlotRow>, usize, usize) {
    let losing = hosts.iter().find(|h| h.id == lose);
    let lose_is_core = losing.is_some_and(|h| host_group(h) == "Core");
    let mut left = losing.map_or(0, |h| h.holds);
    let mut after: Vec<LiveSlotRow> = hosts
        .iter()
        .filter(|h| h.id != lose && !h.lost)
        .filter_map(|h| {
            let cap = match &h.report {
                Report::Read(says) => says.max,
                _ => 0,
            };
            (cap > 0).then(|| (h.id.clone(), h.holds, h.holds, cap))
        })
        .collect();
    let mut order: Vec<usize> = (0..after.len())
        .filter(|i| {
            after
                .get(*i)
                .and_then(|row| hosts.iter().find(|h| h.id == row.0))
                .is_some_and(|h| (host_group(h) == "Core") == lose_is_core && !h.draining)
        })
        .collect();
    order.sort_by(|a, b| {
        let fill = |i: &usize| {
            after
                .get(*i)
                .map_or(1.0, |s| s.2 as f64 / s.3.max(1) as f64)
        };
        fill(a).total_cmp(&fill(b))
    });
    let mut moved = true;
    while left > 0 && moved {
        moved = false;
        for i in &order {
            if let Some(s) = after.get_mut(*i)
                && left > 0
                && s.2 < s.3
            {
                s.2 = s.2.saturating_add(1);
                left = left.saturating_sub(1);
                moved = true;
            }
        }
    }
    let free = order
        .iter()
        .filter_map(|i| after.get(*i))
        .fold(0usize, |a, s| a.saturating_add(s.3.saturating_sub(s.2)));
    (after, left, free)
}

fn live_pct_u32(used: u64, total: u64) -> u32 {
    if total == 0 {
        0
    } else {
        ((used as f64 / total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u32
    }
}

fn live_cell(h: &Host, host_vms: &[&Vm], metric: LiveMetric) -> (String, String, String) {
    if h.lost {
        return (
            "lost".to_string(),
            format!(
                "{CELL}border:1px dashed var(--line-strong);color:var(--subtle);background:repeating-linear-gradient(45deg,var(--raised) 0 2px,transparent 2px 6px)"
            ),
            format!("{}: stopped reporting", h.id),
        );
    }
    let (slots_cap, cores, mem_bytes) = match &h.report {
        Report::Read(says) => (says.max, says.cores, says.memory_bytes),
        _ => (0, None, None),
    };
    let (vm_vcpus, vm_mem_mib) = host_vms.iter().fold((0u64, 0u64), |(c, m), v| {
        let Some(wants) = v.run.as_ref().and_then(|r| r.wants()) else {
            return (c, m);
        };
        (
            c.saturating_add(wants.vcpus),
            m.saturating_add(wants.memory_mib),
        )
    });
    let (frac, val): (Option<f64>, String) = match metric {
        LiveMetric::Slots => {
            if slots_cap > 0 {
                (
                    Some(h.holds as f64 / slots_cap as f64),
                    format!("{}/{slots_cap}", h.holds),
                )
            } else {
                (None, "n/a".to_string())
            }
        }
        LiveMetric::Vcpus => match cores.filter(|c| *c > 0) {
            Some(c) => (
                Some(vm_vcpus as f64 / f64::from(c)),
                format!("{vm_vcpus}/{c}c"),
            ),
            None => (None, "n/a".to_string()),
        },
        LiveMetric::Memory => match mem_bytes.filter(|b| *b > 0) {
            Some(b) => {
                let total_mib = (b / (1024 * 1024)).max(1);
                let frac = vm_mem_mib as f64 / total_mib as f64;
                let alloc = crate::run::size(vm_mem_mib.saturating_mul(1024 * 1024));
                (Some(frac), alloc)
            }
            None => (None, "n/a".to_string()),
        },
    };
    let Some(frac) = frac else {
        return (
            val,
            format!("{CELL}border:1px solid var(--line);color:var(--subtle)"),
            format!("{}: not reported", h.id),
        );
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
    let outline = if frac >= 0.8 {
        "outline:2px solid var(--danger);outline-offset:-2px"
    } else {
        ""
    };
    (
        val.clone(),
        format!("{CELL}background:{bg};color:{fg};{outline}"),
        format!("{} {} {val}", h.id, metric.label()),
    )
}

fn pool_size(kept: &NetworksKept) -> u64 {
    kept.networks.iter().fold(0u64, |acc, entry| {
        let Ok(net) = &entry.record else {
            return acc;
        };
        let lo = u32::from(net.pool.0);
        let hi = u32::from(net.pool.1);
        let span = u64::from(hi.saturating_sub(lo)).saturating_add(1);
        acc.saturating_add(span)
    })
}

#[component]
fn LiveUsedRow(
    name: String,
    #[props(default)] tag: Option<String>,
    used: String,
    total: String,
    pct: f64,
    from: String,
) -> Element {
    rsx! {
        tr {
            td {
                "{name}"
                if let Some(t) = tag {
                    " "
                    span { class: "dim", "{t}" }
                }
            }
            td { class: "num", "{used}" }
            td { class: "num", "{total}" }
            td {
                Bar { pct }
            }
            td { class: "mono xs muted", "{from}" }
        }
    }
}

#[component]
fn Live() -> Element {
    let feed = use_context::<Feed>();
    let mut metric = use_signal(|| LiveMetric::Slots);
    let mut picked_lose = use_signal(|| None::<String>);

    let m_read = feed.machines.read();
    let hosts_known = m_read.value().is_some();
    let hosts_stale = m_read.stale();
    let mut hosts: Vec<Host> = m_read.value().cloned().unwrap_or_default();
    drop(m_read);
    hosts.sort_by(|a, b| a.id.cmp(&b.id));

    let w_read = feed.workloads.read();
    let workloads: Vec<Workload> = w_read.value().cloned().unwrap_or_default();
    drop(w_read);

    let p_read = feed.placed.read();
    let run_read = feed.runs.read();
    let vms = vms::joined(p_read.value(), run_read.value());
    drop(p_read);
    drop(run_read);

    let v_read = feed.volumes.read();
    let volumes: Option<VolumesKept> = v_read.value().cloned();
    drop(v_read);

    let n_read = feed.networks.read();
    let networks: Option<NetworksKept> = n_read.value().cloned();
    drop(n_read);

    let reporting_hosts: Vec<&Host> = hosts.iter().filter(|h| !h.lost).collect();
    let total_hosts = hosts.len();
    let reporting_n = reporting_hosts.len();

    let (used_slots, total_slots, total_cores, total_mem_bytes) =
        reporting_hosts
            .iter()
            .fold((0usize, 0usize, 0u64, 0u64), |(u, s, c, m), h| {
                let (cap, cores, mem) = match &h.report {
                    Report::Read(says) => (
                        says.max,
                        u64::from(says.cores.unwrap_or(0)),
                        says.memory_bytes.unwrap_or(0),
                    ),
                    _ => (0, 0, 0),
                };
                (
                    u.saturating_add(h.holds),
                    s.saturating_add(cap),
                    c.saturating_add(cores),
                    m.saturating_add(mem),
                )
            });

    let (vm_vcpus, vm_mem_bytes) = vms.iter().fold((0u64, 0u64), |(c, m), v| {
        let Some(wants) = v.run.as_ref().and_then(|r| r.wants()) else {
            return (c, m);
        };
        (
            c.saturating_add(wants.vcpus),
            m.saturating_add(wants.memory_mib.saturating_mul(1024 * 1024)),
        )
    });

    let (vol_count, vol_replicated, vol_bytes) =
        volumes.as_ref().map_or((0usize, 0usize, 0u64), |k| {
            k.volumes
                .iter()
                .fold((0usize, 0usize, 0u64), |(n, rep, bytes), e| {
                    let Ok(rec) = &e.record else {
                        return (n, rep, bytes);
                    };
                    if rec.deleting {
                        return (n, rep, bytes);
                    }
                    let r = usize::from(rec.twice || rec.storage.is_some());
                    (
                        n.saturating_add(1),
                        rep.saturating_add(r),
                        bytes.saturating_add(rec.length),
                    )
                })
        });

    let (net_leases, net_pool, net_count) = networks.as_ref().map_or((0usize, 0u64, 0usize), |k| {
        let assigned = k.leases.iter().filter(|l| l.leased.is_some()).count();
        (assigned, pool_size(k), k.networks.len())
    });

    let slot_pct = live_pct_u32(
        u64::try_from(used_slots).unwrap_or(u64::MAX),
        u64::try_from(total_slots).unwrap_or(u64::MAX),
    );
    let vcpu_pct = live_pct_u32(vm_vcpus, total_cores);
    let mem_pct = live_pct_u32(vm_mem_bytes, total_mem_bytes);
    let host_pct = live_pct_u32(
        u64::try_from(reporting_n).unwrap_or(u64::MAX),
        u64::try_from(total_hosts).unwrap_or(u64::MAX),
    );
    let lease_pct = live_pct_u32(u64::try_from(net_leases).unwrap_or(u64::MAX), net_pool);
    let rep_pct = live_pct_u32(
        u64::try_from(vol_replicated).unwrap_or(u64::MAX),
        u64::try_from(vol_count).unwrap_or(u64::MAX),
    );

    let default_lose = reporting_hosts
        .iter()
        .find(|h| host_group(h) == "Workers")
        .or_else(|| reporting_hosts.first())
        .map(|h| h.id.clone());
    let lose_now = picked_lose
        .read()
        .clone()
        .filter(|id| reporting_hosts.iter().any(|h| h.id == *id))
        .or(default_lose);

    let metric_now = *metric.read();
    let edge = |k: u32| (100.0 * f64::from(k) / 6.0).round();

    let blocked_workloads: Vec<&Workload> = workloads
        .iter()
        .filter(|w| matches!(w.stand, Stand::NeedsYou | Stand::Waits))
        .collect();
    let refused_vms: Vec<(&str, &str)> = vms
        .iter()
        .filter_map(|v| v.refused().map(|why| (v.name.as_str(), why)))
        .collect();

    let notices = feed.notices();

    rsx! {
        PageHead {
            title: "Capacity",
            lede: "Reported cluster capacity, live VM and lease allocations, and what happens if one machine is lost.",
        }

        for n in notices {
            ReadNotice { key: "{n.title}", notice: Some(n) }
        }

        if hosts_known && !hosts.is_empty() {
            Panel {
                title: "At a glance",
                meta: format!("{reporting_n} of {total_hosts} machines reporting · red at 80% or more"),
                div { class: "gauges",
                    Gauge {
                        label: "Lease slots",
                        pct: slot_pct,
                        sub: format!("{used_slots} of {total_slots}"),
                    }
                    Gauge {
                        label: "VM vCPUs",
                        pct: vcpu_pct,
                        sub: if total_cores > 0 {
                            format!("{vm_vcpus} of {total_cores} cores")
                        } else {
                            format!("{vm_vcpus} allocated")
                        },
                    }
                    Gauge {
                        label: "VM memory",
                        pct: mem_pct,
                        sub: if total_mem_bytes > 0 {
                            format!(
                                "{} of {}",
                                crate::run::size(vm_mem_bytes),
                                crate::run::size(total_mem_bytes)
                            )
                        } else {
                            format!("{} allocated", crate::run::size(vm_mem_bytes))
                        },
                    }
                    Gauge {
                        label: "Machines up",
                        pct: host_pct,
                        sub: format!("{reporting_n} of {total_hosts} reporting"),
                        higher_is_better: true,
                    }
                    if net_pool > 0 {
                        Gauge {
                            label: "IP leases",
                            pct: lease_pct,
                            sub: format!("{net_leases} of {net_pool} across {net_count} net{}", if net_count == 1 { "" } else { "s" }),
                        }
                    }
                    if vol_count > 0 {
                        Gauge {
                            label: "Replicated vols",
                            pct: rep_pct,
                            sub: format!("{vol_replicated} of {vol_count} · {}", crate::run::size(vol_bytes)),
                            higher_is_better: true,
                        }
                    }
                }
            }

            Panel {
                title: "Used and total",
                meta: format!("{reporting_n} of {total_hosts} machines reporting"),
                Scroll { label: "Used and total",
                    table { class: "table", style: "min-width:620px",
                        thead {
                            tr {
                                th { style: "width:22%", "Resource" }
                                th { class: "num", style: "width:16%", "Used" }
                                th { class: "num", style: "width:14%", "Total" }
                                th { style: "width:22%" }
                                th { style: "width:26%", "Comes from" }
                            }
                        }
                        tbody {
                            LiveUsedRow {
                                name: "Lease slots".to_string(),
                                tag: Some("logical".to_string()),
                                used: used_slots.to_string(),
                                total: total_slots.to_string(),
                                pct: f64::from(slot_pct),
                                from: "nodes & workloads caches".to_string(),
                            }
                            LiveUsedRow {
                                name: "VM vCPUs".to_string(),
                                tag: Some("allocated".to_string()),
                                used: format!("{vm_vcpus} vCPU"),
                                total: if total_cores > 0 {
                                    format!("{total_cores} cores")
                                } else {
                                    "not reported".to_string()
                                },
                                pct: f64::from(vcpu_pct),
                                from: "vm-placement & nodes cache".to_string(),
                            }
                            LiveUsedRow {
                                name: "VM memory".to_string(),
                                tag: Some("allocated".to_string()),
                                used: crate::run::size(vm_mem_bytes),
                                total: if total_mem_bytes > 0 {
                                    crate::run::size(total_mem_bytes)
                                } else {
                                    "not reported".to_string()
                                },
                                pct: f64::from(mem_pct),
                                from: "vm-placement & nodes cache".to_string(),
                            }
                            LiveUsedRow {
                                name: "Volumes".to_string(),
                                tag: Some(format!("{vol_replicated} replicated")),
                                used: format!("{vol_count} ({})", crate::run::size(vol_bytes)),
                                total: format!("{vol_count} active"),
                                pct: f64::from(rep_pct),
                                from: "wl.vm-placement.out".to_string(),
                            }
                            LiveUsedRow {
                                name: "Network leases".to_string(),
                                tag: Some(format!("{net_count} network{}", if net_count == 1 { "" } else { "s" })),
                                used: net_leases.to_string(),
                                total: if net_pool > 0 {
                                    net_pool.to_string()
                                } else {
                                    "–".to_string()
                                },
                                pct: f64::from(lease_pct),
                                from: "wl.ipam.out".to_string(),
                            }
                        }
                    }
                }
            }

            div { class: "cols",
                Panel {
                    title: "Cell map",
                    meta: "one cell per machine · brighter = more allocated".to_string(),
                    div {
                        class: "seg",
                        role: "group",
                        "aria-label": "Metric",
                        style: "margin-bottom:var(--space-3)",
                        for x in LiveMetric::ALL {
                            button {
                                key: "{x.label()}",
                                class: if x == metric_now { "btn on" } else { "btn" },
                                onclick: move |_| metric.set(x),
                                {x.label()}
                            }
                        }
                    }
                    for group in LIVE_GROUPS {
                        {
                            let members: Vec<&Host> = hosts
                                .iter()
                                .filter(|h| host_group(h) == group)
                                .collect();
                            if members.is_empty() {
                                rsx! {}
                            } else {
                                rsx! {
                                    div {
                                        key: "{group}",
                                        style: "display:grid;grid-template-columns:84px minmax(0,1fr);gap:var(--space-2);align-items:start;margin-bottom:var(--space-2)",
                                        span { class: "label", style: "padding-top:var(--space-2)", "{group}" }
                                        div { style: "display:flex;flex-wrap:wrap;gap:var(--space-1)",
                                            for h in members {
                                                {
                                                    let host_vms: Vec<&Vm> = vms
                                                        .iter()
                                                        .filter(|v| v.host() == Some(h.id.as_str()))
                                                        .collect();
                                                    let (val, style, title) = live_cell(h, &host_vms, metric_now);
                                                    rsx! {
                                                        Link {
                                                            key: "{h.id}",
                                                            to: Route::Node { id: h.id.clone() },
                                                            style: "{style};text-decoration:none;display:block",
                                                            title,
                                                            div { class: "mono xs", "{h.id}" }
                                                            div { class: "mono", style: "font-weight:500", "{val}" }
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
                    div { class: "legend", style: "margin-top:var(--space-3)",
                        for k in 1..=6u32 {
                            span { key: "{k}",
                                span { style: "display:inline-block;width:28px;height:12px;border-radius:3px;vertical-align:middle;margin-right:var(--space-1);background:var(--seq-{k})" }
                                "{edge(k.saturating_sub(1))} to {edge(k)}%"
                            }
                        }
                        span { "Red outline: 80% or more" }
                    }
                }

                Panel { title: "If one machine is lost", meta: "live failover simulator".to_string(),
                    if let Some(lose_id) = lose_now {
                        {
                            let before = hosts
                                .iter()
                                .find(|h| h.id == lose_id)
                                .map_or(0, |h| h.holds);
                            let (after, left, free) = redistribute_live(&hosts, &lose_id);
                            let fits = left == 0;
                            let vm_cluster = crate::ha_sim::live_readiness(&hosts, &vms, volumes.as_ref());
                            let vm_loss = crate::ha_sim::simulate_live_loss(
                                &hosts,
                                &vms,
                                volumes.as_ref(),
                                &lose_id,
                            );
                            let head = if before == 0 && vm_loss.outcomes.is_empty() {
                                format!("{lose_id} holds no leases or running VMs. Nothing moves.")
                            } else if fits {
                                format!(
                                    "{before} lease{} would move. They fit.",
                                    if before == 1 { "" } else { "s" }
                                )
                            } else {
                                format!("Not enough slots: {left} lease{} would wait.", if left == 1 { "" } else { "s" })
                            };
                            let is_core = hosts
                                .iter()
                                .find(|h| h.id == lose_id)
                                .is_some_and(|h| host_group(h) == "Core");
                            let body = if is_core {
                                format!(
                                    "System programs move to surviving core machines. {free} core slots stay free."
                                )
                            } else {
                                format!(
                                    "Leases expire after missed renewals and surviving peers claim at the next epoch. {free} slots stay free."
                                )
                            };
                            let cluster_tag = if vms.is_empty() {
                                "No running VMs placed on this cluster yet".to_string()
                            } else if vm_cluster.ready {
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
                                    for h in &reporting_hosts {
                                        {
                                            let id = h.id.clone();
                                            let on = id == lose_id;
                                            rsx! {
                                                button {
                                                    key: "{id}",
                                                    class: if on { "btn on" } else { "btn" },
                                                    onclick: move |_| picked_lose.set(Some(id.clone())),
                                                    "{h.id}"
                                                }
                                            }
                                        }
                                    }
                                }
                                div { class: if fits && vm_loss.ready { "callout calm" } else { "callout" },
                                    div { class: "strong", "{head}" }
                                    div { class: "muted", style: "margin-top:var(--space-1)", "{body}" }
                                    div { class: "mono xs muted", style: "margin-top:var(--space-2)", "{cluster_tag}" }
                                }
                                if !vm_loss.outcomes.is_empty() {
                                    div { style: "margin-top:var(--space-3)",
                                        div { style: "display:flex;justify-content:space-between;padding:var(--space-2);border-bottom:1px solid var(--line)",
                                            span { class: "label", "VM on {lose_id}" }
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
                                                            "{fate}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                if !after.is_empty() {
                                    div { style: "margin-top:var(--space-3)",
                                        div { style: "display:flex;justify-content:space-between;padding:var(--space-2);border-bottom:1px solid var(--line)",
                                            span { class: "label", "Surviving machine" }
                                            span { class: "label", "Slots after" }
                                        }
                                        for (id , prev , used , total) in after {
                                            div {
                                                key: "{id}",
                                                style: "display:flex;justify-content:space-between;padding:6px var(--space-2);border-bottom:1px solid var(--line)",
                                                span { class: "mono", "{id}" }
                                                span {
                                                    class: "mono",
                                                    style: if prev != used { "color:var(--text)" } else { "color:var(--muted)" },
                                                    "{used} / {total}"
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        p { class: "muted", style: "margin:0", "No reporting machines available to simulate." }
                    }
                }
            }

            Panel { title: "Can't be placed", meta: "work waiting or refused".to_string(),
                if blocked_workloads.is_empty() && refused_vms.is_empty() {
                    p { class: "muted", style: "margin:0", "All submitted programs and virtual machines are placed." }
                } else {
                    dl { class: "kv",
                        for w in blocked_workloads {
                            dt { key: "w-dt-{w.name}", class: "mono", "{w.name}" }
                            dd {
                                span { class: "warn", "{w.state}" }
                                if let Some(t) = &w.trouble {
                                    span { class: "muted", " · {t.why}" }
                                }
                            }
                        }
                        for (name , why) in refused_vms {
                            dt { key: "v-dt-{name}", class: "mono", "vm:{name}" }
                            dd {
                                span { class: "warn", "refused" }
                                span { class: "muted", " · {why}" }
                            }
                        }
                    }
                }
            }

            Panel { title: "Machines", meta: format!("{total_hosts} reporting or seen"),
                Scroll { label: "Machines",
                    table { class: "table", style: "min-width:740px",
                        thead {
                            tr {
                                th { "State" }
                                th { "Machine" }
                                th { "Group" }
                                th { class: "num", "Cores" }
                                th { class: "num", "Memory" }
                                th { class: "num", "Slots" }
                                th { class: "num", "VMs" }
                                th { "Last seen" }
                            }
                        }
                        tbody {
                            for h in &hosts {
                                {
                                    let (_, dot, word) = live_machine::state(h);
                                    let (cores_s, mem_s, slots_s) = match &h.report {
                                        Report::Read(says) => (
                                            says.cores.map_or_else(|| "–".to_string(), |c| c.to_string()),
                                            says.memory_bytes.map_or_else(|| "–".to_string(), crate::run::size),
                                            format!("{} / {}", h.holds, says.max),
                                        ),
                                        _ => ("–".to_string(), "–".to_string(), h.holds.to_string()),
                                    };
                                    let host_vm_n = vms
                                        .iter()
                                        .filter(|v| v.host() == Some(h.id.as_str()))
                                        .count();
                                    rsx! {
                                        tr { key: "{h.id}", class: if h.lost { "dim" } else { "" },
                                            td {
                                                span { class: if hosts_stale { "t-dot dim" } else { "t-dot {dot}" } }
                                                " {word}"
                                            }
                                            td {
                                                Link {
                                                    class: "mono strong",
                                                    to: Route::Node { id: h.id.clone() },
                                                    "{h.id}"
                                                }
                                            }
                                            td { {host_group(h)} }
                                            td { class: "num mono", "{cores_s}" }
                                            td { class: "num mono", "{mem_s}" }
                                            td { class: "num mono", "{slots_s}" }
                                            td { class: "num mono", "{host_vm_n}" }
                                            td { class: if h.lost { "mono warn" } else { "mono muted" },
                                                {live_machine::last_seen(h, hosts_stale)}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else if hosts_known {
            Panel { title: "No machines yet".to_string(),
                p { class: "muted", style: "margin:0", "No machines are reporting to this cluster yet." }
            }
        }

        p { class: "note",
            "Live allocations and lease slots come from this cluster's nodes cache, workloads cache, vm-placement and IPAM records. Live host CPU%, disk% and network throughput time-series require the telemetry collector."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::Says;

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

    #[test]
    fn live_redistribution_respects_core_and_worker_tiers() {
        let mk = |id: &str, holds: usize, max: usize| Host {
            id: id.to_string(),
            group: "Machines".to_string(),
            lost: false,
            word: "reporting".to_string(),
            draining: false,
            holds,
            report: Report::Read(Box::new(Says {
                version: "0.2.0".to_string(),
                max,
                held: holds,
                blocked: false,
                acked_drain: false,
                claims: "all",
                labels: Vec::new(),
                serves: Vec::new(),
                abi: None,
                reads: 14,
                cores: Some(4),
                memory_bytes: Some(4 * 1_073_741_824),
                boot: None,
            })),
        };
        let hosts = vec![
            mk("core-1", 4, 8),
            mk("core-2", 2, 8),
            mk("compute-1", 1, 64),
            mk("compute-2", 0, 64),
        ];
        let (after, left, free) = redistribute_live(&hosts, "core-1");
        assert_eq!(left, 0);
        assert_eq!(free, 2);
        let core2 = after.iter().find(|r| r.0 == "core-2").map(|r| r.2);
        assert_eq!(core2, Some(6));
        let comp1 = after.iter().find(|r| r.0 == "compute-1").map(|r| r.2);
        assert_eq!(comp1, Some(1));
    }
}
