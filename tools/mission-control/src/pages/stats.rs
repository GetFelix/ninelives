//! Stats: how the cluster behaved over a time range, counted from records in
//! the log.

use std::collections::BTreeMap;

use dioxus::prelude::*;

use super::PageHead;
use super::cluster::host_group;
use crate::audit::{Entry as AuditEntry, Outcome};
use crate::chart::Lcg;
use crate::data::{self, Stand, Workload};
use crate::feed::{Feed, Host, Report};
use crate::ui::{Bar, Kpi, Panel, ReadNotice, Scroll};
use crate::vms;
use crate::volumes::kept::Kept as VolumesKept;
use crate::{Moment, Route};

#[derive(Clone, Copy, PartialEq)]
enum Range {
    Hour,
    Day,
    Week,
}

impl Range {
    const ALL: [Range; 3] = [Range::Hour, Range::Day, Range::Week];

    fn label(self) -> &'static str {
        match self {
            Range::Hour => "1h",
            Range::Day => "24h",
            Range::Week => "7d",
        }
    }

    fn hours(self) -> u32 {
        match self {
            Range::Hour => 1,
            Range::Day => 24,
            Range::Week => 168,
        }
    }

    /// (full text, axis start, axis middle, short name)
    fn text(self) -> (&'static str, &'static str, &'static str, &'static str) {
        match self {
            Range::Hour => ("13:05 to 14:05 today", "13:05", "13:35", "last hour"),
            Range::Day => (
                "14:05 yesterday to 14:05 today",
                "yesterday 14:05",
                "02:05",
                "last 24 h",
            ),
            Range::Week => (
                "Dec 7 14:05 to Dec 14 14:05",
                "Dec 7",
                "Dec 11",
                "last 7 days",
            ),
        }
    }

    /// Counts are the 24 h sample scaled to the range.
    fn scale(self) -> f64 {
        match self {
            Range::Hour => 0.06,
            Range::Day => 1.0,
            Range::Week => 7.0,
        }
    }
}

const COLS: u32 = 48;
const ROWS: u32 = 10;

/// One heatmap cell: (requests, timed out). Columns run oldest to newest; row
/// 9 is 3 s and more, where requests time out.
pub(crate) fn heat(rng: &mut Lcg) -> Vec<(u32, bool)> {
    let mut cells = Vec::new();
    for c in 0..COLS {
        let busy = 0.6 + 0.4 * (f64::from(c) / 7.0).sin();
        for r in 0..ROWS {
            let row = (ROWS - 1).saturating_sub(r);
            let n = match row {
                3..=5 => {
                    let peak = if row == 4 { 9.0 } else { 4.0 };
                    (peak * busy * (0.6 + rng.sample())).round()
                }
                2 | 6 => (1.6 * busy * rng.sample()).round(),
                9 => {
                    if rng.sample() > 0.86 {
                        1.0 + rng.sample().round()
                    } else {
                        0.0
                    }
                }
                7 => {
                    if c > 30 && c < 34 {
                        3.0
                    } else if rng.sample() > 0.85 {
                        1.0
                    } else {
                        0.0
                    }
                }
                _ => 0.0,
            };
            cells.push((n.max(0.0) as u32, row == 9));
        }
    }
    cells
}

/// A made-up count series of 48 values in `0..=1`, with an optional spike.
fn series(rng: &mut Lcg, base: f64, amp: f64, spike: Option<f64>) -> Vec<f64> {
    (0..COLS)
        .map(|i| {
            let i = f64::from(i);
            let mut x =
                base + amp * (i / 5.0 + base * 3.0).sin() * 0.5 + amp * (rng.sample() - 0.5) * 0.6;
            if spike.is_some_and(|s| (i - s).abs() < 1.0) {
                x = 0.95;
            }
            x.clamp(0.0, 1.0)
        })
        .collect()
}

fn points(values: &[f64]) -> String {
    let last = values.len().saturating_sub(1).max(1) as f64;
    values
        .iter()
        .enumerate()
        .map(|(i, v)| format!("{:.1},{:.1}", i as f64 / last * 100.0, 22.0 - v * 20.0))
        .collect::<Vec<_>>()
        .join(" ")
}

struct Row {
    label: &'static str,
    pts: String,
    total: String,
    detail: String,
    mark: Option<f64>,
}

#[component]
pub(crate) fn Stats() -> Element {
    if use_context::<Feed>().whole {
        rsx! { Sample {} }
    } else {
        rsx! { Live {} }
    }
}

#[component]
fn Sample() -> Element {
    let mut range = use_signal(|| Range::Day);
    let r = range();
    let (full, axis0, axis1, short) = r.text();
    let k = r.scale();
    let s = |n: f64| data::thousands((n * k).round().max(0.0) as u64);
    let fx_total = match r {
        Range::Hour => "77",
        Range::Day => "1,284",
        Range::Week => "8,960",
    };

    let mut rng = Lcg::new(7u32.saturating_add(r.hours()));
    let cells = heat(&mut rng);
    let fail_at = if r == Range::Hour { 23.0 } else { 46.0 };
    let rows = [
        Row {
            label: "Records written / min",
            pts: points(&series(&mut rng, 0.55, 0.4, None)),
            total: match r {
                Range::Hour => "4,210",
                Range::Day => "3,980",
                Range::Week => "3,890",
            }
            .to_string(),
            detail: "per min, mean".to_string(),
            mark: None,
        },
        Row {
            label: "Intake requests",
            pts: points(&series(&mut rng, 0.2, 0.3, None)),
            total: s(37.0),
            detail: format!("accepted {} · rejected {}", s(33.0), s(4.0)),
            mark: None,
        },
        Row {
            label: "Rejections",
            pts: points(&series(&mut rng, 0.05, 0.15, None)),
            total: s(4.0),
            detail: "see Admission".to_string(),
            mark: None,
        },
        Row {
            label: "Failovers",
            pts: points(&series(&mut rng, 0.02, 0.05, Some(fail_at))),
            total: s(3.0),
            detail: "last: temp-stats 13:52".to_string(),
            mark: Some(if r == Range::Hour { 48.9 } else { 97.9 }),
        },
        Row {
            label: "Effect outcomes",
            pts: points(&series(&mut rng, 0.5, 0.35, None)),
            total: format!("{} ok", s(1262.0)),
            detail: format!(
                "timeout {} · error {} · unknown {} · backpressure 0",
                s(14.0),
                s(6.0),
                s(2.0)
            ),
            mark: None,
        },
        Row {
            label: "Machines reporting",
            pts: points(
                &(0..COLS)
                    .map(|i| if f64::from(i) >= fail_at { 0.85 } else { 0.95 })
                    .collect::<Vec<_>>(),
            ),
            total: "8 of 9".to_string(),
            detail: "worker-2 since 13:52".to_string(),
            mark: None,
        },
    ];
    let heat_note = if r == Range::Hour {
        "The short rise near 1 s at 13:52 is temp-stats moving to worker-3."
    } else {
        "Most requests take 200 to 500 ms."
    };

    rsx! {
        PageHead {
            title: "Stats",
            lede: "How the cluster behaved over a time range, counted from records in the log.",
            actions: rsx! {
                div { class: "seg", role: "group", "aria-label": "Time range",
                    for x in Range::ALL {
                        button {
                            key: "{x.label()}",
                            class: if x == r { "btn on" } else { "btn" },
                            onclick: move |_| range.set(x),
                            {x.label()}
                        }
                    }
                }
            },
        }

        p { class: "note", style: "margin:0 0 var(--space-4)",
            "Range: "
            span { class: "mono", "{full} · America/Los_Angeles" }
        }

        div { class: "kpis",
            Kpi {
                label: "Effect time p95",
                value: "1.4",
                small: "s".to_string(),
                hero: "primary",
                {short}
            }
            Kpi {
                label: "Effect time p50",
                value: "340",
                small: "ms".to_string(),
                spark: vec![24.0, 18.0, 15.0, 12.0, 6.0, 9.0, 4.8, 3.0, 1.2, 0.0, 0.6, 0.0],
                {short}
            }
            Kpi {
                label: "Timeouts",
                value: s(14.0),
                small: format!("of {fx_total}"),
                spark: vec![0.0, 1.7, 1.7, 3.4, 5.1, 8.6, 10.3, 13.7, 15.4, 18.9, 22.3, 24.0],
                {short}
            }
            Kpi {
                label: "Failovers",
                value: s(3.0),
                spark: vec![0.0, 0.0, 8.0, 8.0, 8.0, 8.0, 16.0, 16.0, 16.0, 16.0, 16.0, 24.0],
                {short}
            }
        }

        section { class: "panel",
            div { class: "panel-head",
                h2 { class: "panel-title", "Effect latency" }
                span { class: "panel-meta",
                    "request to response · p50 "
                    span { class: "strong", "340 ms" }
                    " · p95 "
                    span { class: "strong", "1.4 s" }
                    " · {fx_total} requests"
                }
            }
            div { style: "display:grid;grid-template-columns:52px minmax(0,1fr);gap:var(--space-2)",
                div {
                    class: "mono xs dim",
                    style: "display:flex;flex-direction:column;justify-content:space-between;text-align:right;height:160px",
                    span { "3 s+" }
                    span { "1 s" }
                    span { "300 ms" }
                    span { "100 ms" }
                }
                div { style: "display:grid;grid-template-columns:repeat(48,minmax(0,1fr));grid-template-rows:repeat(10,16px);grid-auto-flow:column;gap:1px",
                    for (i , (n , timeout)) in cells.into_iter().enumerate() {
                        div {
                            key: "{i}",
                            style: cell_style(n, timeout),
                            title: if timeout { format!("{n} requests, timed out") } else { format!("{n} requests") },
                        }
                    }
                }
                span {}
                div {
                    class: "mono xs dim",
                    style: "display:flex;justify-content:space-between",
                    span { {axis0} }
                    span { {axis1} }
                    span { "now" }
                }
                span {}
                div { class: "legend",
                    "Requests per cell: "
                    for k in 1..=6u32 {
                        span { key: "{k}",
                            span { class: "swatch", style: "background:var(--seq-{k})" }
                            if k == 6 {
                                "6 or more"
                            } else {
                                "{k}"
                            }
                        }
                    }
                    span {
                        span { class: "swatch", style: "background:var(--danger)" }
                        "timed out"
                    }
                }
            }
            p { class: "note",
                "Each cell counts requests; brighter is more. The red cells along the top are timeouts. {heat_note}"
            }
        }

        Panel {
            title: "Counts",
            meta: "same time axis as above · a red line marks a failover".to_string(),
            for row in rows {
                div {
                    key: "{row.label}",
                    class: "count-row",
                    span { {row.label} }
                    svg {
                        view_box: "0 0 100 24",
                        preserve_aspect_ratio: "none",
                        style: "width:100%;height:24px;display:block",
                        polyline {
                            points: row.pts,
                            fill: "none",
                            stroke: "var(--accent-2-ink)",
                            stroke_width: "1.2",
                            vector_effect: "non-scaling-stroke",
                        }
                        if let Some(x) = row.mark {
                            line {
                                x1: "{x}",
                                x2: "{x}",
                                y1: "0",
                                y2: "24",
                                stroke: "var(--danger)",
                                stroke_width: "1",
                                vector_effect: "non-scaling-stroke",
                            }
                        }
                    }
                    span { class: "mono xs",
                        span { class: "strong", {row.total} }
                        " "
                        span { class: "muted", {row.detail} }
                    }
                }
            }
        }

        div { class: "cols",
            Panel { title: "Input lag", meta: "records behind now · worst first".to_string(),
                Scroll { label: "Input lag",
                    table { class: "table", style: "min-width:520px",
                        thead {
                            tr {
                                th { "Program" }
                                th { class: "num", "Behind" }
                                th { class: "num", "Worst in range" }
                                th { "When" }
                            }
                        }
                        tbody {
                            for (w , behind , worst , when) in LAG {
                                tr { key: "{w}",
                                    td { class: "mono", {w} }
                                    td { class: "num", {behind} }
                                    td { class: "num", {worst} }
                                    td { class: "muted", {when} }
                                }
                            }
                        }
                    }
                }
            }
            Panel { title: "Admission", meta: short.to_string(),
                dl { class: "kv",
                    dt { "Requests" }
                    dd { {s(37.0)} }
                    dt { "Accepted" }
                    dd { {s(33.0)} }
                    dt { "Rejected" }
                    dd { {s(4.0)} }
                    dt { class: "dim", style: "padding-left:var(--space-4)", "not_permitted" }
                    dd { class: "muted", {s(2.0)} }
                    dt { class: "dim", style: "padding-left:var(--space-4)", "invalid_inputs" }
                    dd { class: "muted", {s(1.0)} }
                    dt { class: "dim", style: "padding-left:var(--space-4)", "module_missing" }
                    dd { class: "muted", {s(1.0)} }
                }
            }
        }
        p { class: "note", style: "margin-bottom:var(--surface-gap)",
            "Everything on this page would be counted from records in the log, so it can replay to any point; here it is a fixed sample. Step time, fuel used and snapshot size live on the felixd metrics endpoint, which a client can't reach yet."
        }
        super::usage::Usage {}
    }
}

const LAG: [(&str, &str, &str, &str); 6] = [
    (
        "line-4-vision",
        "41 frames",
        "63",
        "14:03, waiting on inference",
    ),
    ("ingest-sensors", "14", "220", "09:12, storage-1 compaction"),
    ("orders-fold", "3", "18", "11:40"),
    ("temp-alerts", "2", "9", "13:52, temp-stats moved"),
    ("temp-stats", "0", "6", "13:52, no holder for 12 s"),
    ("billing-fold", "0", "2", "10:05"),
];

fn cell_style(n: u32, timeout: bool) -> String {
    match (n, timeout) {
        (0, _) => "background:var(--inset)".to_string(),
        (1, true) => "background:var(--danger-soft)".to_string(),
        (_, true) => "background:var(--danger)".to_string(),
        (n, false) => format!("background:var(--seq-{})", n.min(6)),
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct RequestKindStat {
    kind: String,
    total: usize,
    done: usize,
    refused: usize,
}

fn summarize_requests(entries: &[AuditEntry]) -> Vec<RequestKindStat> {
    let mut by_kind: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    for e in entries {
        let key = if e.what.is_empty() {
            "other".to_string()
        } else {
            e.what.clone()
        };
        let slot = by_kind.entry(key).or_insert((0, 0, 0));
        slot.0 = slot.0.saturating_add(1);
        match e.outcome {
            Outcome::Done => slot.1 = slot.1.saturating_add(1),
            Outcome::Refused => slot.2 = slot.2.saturating_add(1),
            Outcome::Waiting | Outcome::Unknown => {}
        }
    }
    let mut out: Vec<RequestKindStat> = by_kind
        .into_iter()
        .map(|(kind, (total, done, refused))| RequestKindStat {
            kind,
            total,
            done,
            refused,
        })
        .collect();
    out.sort_by(|a, b| b.total.cmp(&a.total).then_with(|| a.kind.cmp(&b.kind)));
    out
}

fn refusal_reasons(entries: &[AuditEntry]) -> Vec<(String, usize)> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for e in entries.iter().filter(|e| e.outcome == Outcome::Refused) {
        let reason = e
            .detail
            .split(':')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("refused")
            .to_string();
        let slot = counts.entry(reason).or_insert(0);
        *slot = slot.saturating_add(1);
    }
    let mut out: Vec<(String, usize)> = counts.into_iter().collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    out
}

#[component]
fn Live() -> Element {
    let feed = use_context::<Feed>();
    let mut moment = use_context::<Moment>();

    let r_read = feed.requests.read();
    let requests_known = r_read.value().is_some();
    let requests: Vec<AuditEntry> = r_read.value().cloned().unwrap_or_default();
    drop(r_read);

    let w_read = feed.workloads.read();
    let workloads_known = w_read.value().is_some();
    let mut workloads: Vec<Workload> = w_read.value().cloned().unwrap_or_default();
    drop(w_read);

    let m_read = feed.machines.read();
    let hosts_known = m_read.value().is_some();
    let mut hosts: Vec<Host> = m_read.value().cloned().unwrap_or_default();
    drop(m_read);
    hosts.sort_by(|a, b| b.holds.cmp(&a.holds).then_with(|| a.id.cmp(&b.id)));

    let p_read = feed.placed.read();
    let run_read = feed.runs.read();
    let vms_known = p_read.value().is_some() || run_read.value().is_some();
    let runs_known = run_read.value().is_some();
    let vms = vms::joined(p_read.value(), run_read.value());
    drop(p_read);
    drop(run_read);

    let v_read = feed.volumes.read();
    let volumes: Option<VolumesKept> = v_read.value().cloned();
    drop(v_read);

    let down: Vec<String> = hosts
        .iter()
        .filter(|h| h.lost)
        .map(|h| h.id.clone())
        .collect();

    let total_reqs = requests.len();
    let done = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Done)
        .count();
    let refused = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Refused)
        .count();
    let waiting = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Waiting)
        .count();
    let unknown = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Unknown)
        .count();
    let decided = done.saturating_add(refused);
    let accept_pct = if decided > 0 {
        Some(((done as f64 / decided as f64) * 100.0).round() as u32)
    } else {
        None
    };

    let kinds = summarize_requests(&requests);
    let max_kind = kinds.first().map_or(1, |k| k.total.max(1));
    let reasons = refusal_reasons(&requests);

    let running_w = workloads.iter().filter(|w| w.stand == Stand::Runs).count();
    let behind_w = workloads.iter().filter(|w| w.falls_behind()).count();
    let need_w = workloads
        .iter()
        .filter(|w| w.stand == Stand::NeedsYou)
        .count();

    workloads.sort_by(|a, b| {
        let lag_a = a.behind.map_or((0, 0), |l| (l.at_least, l.at_most));
        let lag_b = b.behind.map_or((0, 0), |l| (l.at_least, l.at_most));
        lag_b.cmp(&lag_a).then_with(|| a.name.cmp(&b.name))
    });

    let vms_total = vms.len();
    let vms_running = vms
        .iter()
        .filter(|v| v.stand(runs_known, &down).word == "running")
        .count();
    let (vol_count, vol_bytes) = volumes.as_ref().map_or((0usize, 0u64), |k| {
        k.volumes.iter().fold((0usize, 0u64), |(n, bytes), e| {
            let Ok(rec) = &e.record else {
                return (n, bytes);
            };
            if rec.deleting {
                return (n, bytes);
            }
            (n.saturating_add(1), bytes.saturating_add(rec.length))
        })
    });

    let notices = feed.notices();

    rsx! {
        PageHead {
            title: "Stats",
            lede: "Live cluster activity, admission outcomes, program lag and machine lease load from the log and caches.",
        }

        for n in notices {
            ReadNotice { key: "{n.title}", notice: Some(n) }
        }

        div { class: "kpis",
            Kpi {
                label: "Requests observed",
                value: if requests_known { total_reqs.to_string() } else { "–".to_string() },
                hero: "primary",
                if !requests_known {
                    "not known"
                } else {
                    "{done} accepted · {refused} refused · {waiting} waiting"
                }
            }
            Kpi {
                label: "Acceptance rate",
                value: accept_pct.map_or_else(|| "–".to_string(), |p| p.to_string()),
                small: accept_pct.map(|_| "%".to_string()),
                if decided > 0 {
                    "{done} of {decided} decided"
                } else {
                    "no decisions yet"
                }
            }
            Kpi {
                label: "Programs running",
                value: if workloads_known { running_w.to_string() } else { "–".to_string() },
                small: if workloads_known { Some(format!("of {}", workloads.len())) } else { None },
                if !workloads_known {
                    "not known"
                } else if need_w > 0 {
                    "{need_w} need operator · {behind_w} behind"
                } else if behind_w > 0 {
                    "{behind_w} falling behind"
                } else {
                    "all keeping up"
                }
            }
            Kpi {
                label: "Virtual machines",
                value: if vms_known { vms_running.to_string() } else { "–".to_string() },
                small: if vms_known { Some(format!("of {vms_total}")) } else { None },
                if vol_count > 0 {
                    {
                        format!(
                            "{vol_count} volume{} · {}",
                            if vol_count == 1 { "" } else { "s" },
                            crate::run::size(vol_bytes)
                        )
                    }
                } else {
                    "no volumes yet"
                }
            }
        }

        div { class: "cols",
            Panel {
                title: "Requests by kind",
                meta: if requests_known {
                    format!("{total_reqs} observed")
                } else {
                    "intake & node ops".to_string()
                },
                if !requests_known {
                    p { class: "muted", style: "margin:0", "Waiting for the request log." }
                } else if kinds.is_empty() {
                    p { class: "muted", style: "margin:0", "No cluster requests recorded yet." }
                } else {
                    Scroll { label: "Requests by kind",
                        table { class: "table",
                            thead {
                                tr {
                                    th { "Kind" }
                                    th { class: "num", "Count" }
                                    th { style: "width:32%" }
                                    th { class: "num", "Accepted / Refused" }
                                }
                            }
                            tbody {
                                for k in kinds.iter().take(12) {
                                    {
                                        let pct = (k.total as f64 / max_kind as f64 * 100.0).clamp(0.0, 100.0);
                                        rsx! {
                                            tr { key: "{k.kind}",
                                                td { class: "mono", "{k.kind}" }
                                                td { class: "num mono", "{k.total}" }
                                                td {
                                                    Bar { pct }
                                                }
                                                td { class: "num mono xs",
                                                    span { class: "ok", "{k.done}" }
                                                    " / "
                                                    span { class: if k.refused > 0 { "bad" } else { "muted" }, "{k.refused}" }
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

            Panel {
                title: "Admission",
                meta: if requests_known {
                    "observed log window".to_string()
                } else {
                    "not known".to_string()
                },
                if !requests_known {
                    p { class: "muted", style: "margin:0", "Waiting for admission records." }
                } else {
                    dl {
                        class: "kv",
                        style: "grid-template-columns:minmax(0,1fr) auto",
                        dt { "Requests" }
                        dd { class: "num", "{total_reqs}" }
                        dt { "Accepted" }
                        dd { class: "num", "{done}" }
                        dt { "Refused" }
                        dd { class: "num", "{refused}" }
                        for (reason , count) in reasons.iter().take(5) {
                            dt {
                                key: "r-dt-{reason}",
                                class: "dim",
                                style: "padding-left:var(--space-3);min-width:0;overflow-wrap:anywhere",
                                "{reason}"
                            }
                            dd { class: "num muted", "{count}" }
                        }
                        if waiting > 0 {
                            dt { "Waiting" }
                            dd { class: "num", "{waiting}" }
                        }
                        if unknown > 0 {
                            dt { "Not known" }
                            dd { class: "num", "{unknown}" }
                        }
                    }
                }
                p { class: "note",
                    "Inspect individual decisions on "
                    Link { to: Route::Activity {}, "Requests" }
                    " or "
                    Link { to: Route::Audit {}, "Audit" }
                    "."
                }
            }
        }

        div { class: "cols",
            Panel {
                title: "Input lag",
                meta: "records behind now · worst first".to_string(),
                if !workloads_known {
                    p { class: "muted", style: "margin:0", "Waiting for the program list." }
                } else if workloads.is_empty() {
                    p { class: "muted", style: "margin:0", "No programs are running on this cluster yet." }
                } else {
                    Scroll { label: "Input lag",
                        table { class: "table",
                            thead {
                                tr {
                                    th { "Program" }
                                    th { "Holder" }
                                    th { class: "num", "Behind" }
                                    th { "State" }
                                }
                            }
                            tbody {
                                for w in workloads.iter().take(20) {
                                    {
                                        let name = w.name.clone();
                                        rsx! {
                                            tr { key: "{w.name}",
                                                td { class: "mono",
                                                    Link {
                                                        to: Route::Programs {},
                                                        onclick: move |_| moment.workload.set(Some(name.clone())),
                                                        "{w.name}"
                                                    }
                                                }
                                                td { class: "mono muted", "{w.holder}" }
                                                td { class: "num mono", "{w.lag}" }
                                                td { class: if w.needs_operator() { "bad" } else { "muted" }, "{w.state}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            Panel {
                title: "Machine lease load",
                meta: "busiest first".to_string(),
                if !hosts_known {
                    p { class: "muted", style: "margin:0", "Waiting for the machine list." }
                } else if hosts.is_empty() {
                    p { class: "muted", style: "margin:0", "No machines reporting yet." }
                } else {
                    Scroll { label: "Machine lease load",
                        table { class: "table",
                            thead {
                                tr {
                                    th { "Machine" }
                                    th { "Group" }
                                    th { class: "num", "Slots" }
                                    th { style: "width:28%" }
                                    th { class: "num", "VMs" }
                                }
                            }
                            tbody {
                                for h in &hosts {
                                    {
                                        let cap = match &h.report {
                                            Report::Read(says) => says.max,
                                            _ => 0,
                                        };
                                        let pct = if cap > 0 {
                                            (h.holds as f64 / cap as f64 * 100.0).clamp(0.0, 100.0)
                                        } else {
                                            0.0
                                        };
                                        let host_vm_n = vms
                                            .iter()
                                            .filter(|v| v.host() == Some(h.id.as_str()))
                                            .count();
                                        rsx! {
                                            tr { key: "{h.id}", class: if h.lost { "dim" } else { "" },
                                                td {
                                                    Link {
                                                        class: "mono strong",
                                                        to: Route::Node { id: h.id.clone() },
                                                        "{h.id}"
                                                    }
                                                }
                                                td { {host_group(h)} }
                                                td { class: "num mono",
                                                    if cap > 0 {
                                                        "{h.holds} / {cap}"
                                                    } else {
                                                        "{h.holds}"
                                                    }
                                                }
                                                td {
                                                    Bar { pct }
                                                }
                                                td { class: "num mono", "{host_vm_n}" }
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

        crate::telemetry::ClusterTelemetrySection { compact: false }

        p { class: "note",
            "Live statistics from this cluster's request log, workloads cache, nodes cache, VM placement, and figures/alerts Prometheus telemetry views."
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Source;

    #[test]
    fn heatmap_has_every_cell() {
        assert_eq!(heat(&mut Lcg::new(31)).len(), 480);
    }

    #[test]
    fn only_the_top_row_times_out() {
        let cells = heat(&mut Lcg::new(31));
        for (i, (_, t)) in cells.iter().enumerate() {
            assert_eq!(*t, i % 10 == 0, "cell {i}");
        }
    }

    #[test]
    fn summarize_requests_groups_and_orders_live_entries() {
        let mk = |seq: u64, what: &str, outcome: Outcome, detail: &str| AuditEntry {
            source: Source::Intake,
            seq,
            at_ms: 1_000,
            who: "op".to_string(),
            what: what.to_string(),
            object: "x".to_string(),
            outcome,
            detail: detail.to_string(),
            why: None,
            verification: None,
        };
        let entries = vec![
            mk(1, "vm/start", Outcome::Done, ""),
            mk(
                2,
                "app/start",
                Outcome::Refused,
                "no_grant: missing app.start",
            ),
            mk(3, "vm/start", Outcome::Done, ""),
            mk(4, "app/start", Outcome::Done, ""),
            mk(
                5,
                "app/start",
                Outcome::Refused,
                "no_grant: missing image.read",
            ),
        ];
        let kinds = summarize_requests(&entries);
        assert_eq!(kinds.len(), 2);
        assert_eq!(kinds.first().map(|k| k.kind.as_str()), Some("app/start"));
        assert_eq!(
            kinds.first().map(|k| (k.total, k.done, k.refused)),
            Some((3, 1, 2))
        );
        assert_eq!(kinds.get(1).map(|k| k.kind.as_str()), Some("vm/start"));
        let reasons = refusal_reasons(&entries);
        assert_eq!(reasons, vec![("no_grant".to_string(), 2)]);
    }
}
