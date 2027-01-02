//! Overview: where the cluster stands and what needs you, with one card per
//! page.

use dioxus::prelude::*;

use super::PageHead;
use crate::audit::Outcome;
use crate::data::{Stand, Tally, Workload};
use crate::feed::{Feed, Host, Read, Report};
use crate::networks::kept::Kept as NetworksKept;
use crate::rows::{self, ShowMore};
use crate::ui::{AreaChart, Donut, Gauge, Kpi, Panel, Part, ReadNotice, Scroll};
use crate::vms;
use crate::volumes::kept::Kept as VolumesKept;
use crate::{Moment, Route};

/// Effect time p95 over the last 24 h, one value an hour, seconds.
pub(crate) const EFFECT_P95: [f64; 24] = [
    1.2, 1.3, 1.1, 1.0, 0.9, 0.8, 0.8, 0.9, 1.1, 1.5, 1.7, 1.4, 1.2, 1.1, 1.0, 1.2, 1.3, 1.1, 1.0,
    0.9, 1.0, 1.1, 1.0, 1.0,
];
pub(crate) const DAY_LABELS: [&str; 7] = [
    "14:00", "18:00", "22:00", "02:00", "06:00", "10:00", "14:00",
];

struct Section {
    name: &'static str,
    to: Route,
    q: &'static str,
    kv: [(&'static str, String); 3],
}

fn sections(tally: Option<&Tally>) -> [Section; 6] {
    let known = |f: fn(&Tally) -> String| tally.map_or_else(|| "not known".to_string(), f);
    [
        Section {
            name: "Cluster",
            to: Route::Cluster {},
            q: "Which machines are up, and what runs where?",
            kv: [
                ("Machines", "8 of 9 reporting".to_string()),
                (
                    "Programs",
                    known(|t| format!("{} running, {}", t.running, t.needing("an operator"))),
                ),
                ("Last move", "temp-stats, 13:52:19".to_string()),
            ],
        },
        Section {
            name: "Capacity",
            to: Route::Capacity {},
            q: "How much room is left?",
            kv: [
                ("CPU", "39% of 144 cores".to_string()),
                ("Memory", "52% of 624 GiB".to_string()),
                ("Lease slots", "9 of 38 used".to_string()),
            ],
        },
        Section {
            name: "Programs",
            to: Route::Programs {},
            q: "Is each program keeping up?",
            kv: [
                ("Programs", known(|t| t.all.to_string())),
                ("Most behind", known(Tally::furthest)),
                ("Effects in flight", "2".to_string()),
            ],
        },
        Section {
            name: "Why",
            to: Route::why(),
            q: "What caused this record?",
            kv: [
                ("Start from", "any record".to_string()),
                ("Example", "temp-alerts @9,412".to_string()),
                ("Steps back", "2".to_string()),
            ],
        },
        Section {
            name: "Run",
            to: Route::Run {},
            q: "How do I start new work?",
            kv: [
                ("Last request", "line-4-vision".to_string()),
                ("Decision", "accepted, 14:01:30".to_string()),
                ("Rejected, 24 h", "4 of 37".to_string()),
            ],
        },
        Section {
            name: "Stats",
            to: Route::Stats {},
            q: "How did the last day go?",
            kv: [
                ("Effect time p95", "1.4 s".to_string()),
                ("Timeouts", "14 of 1,284".to_string()),
                ("Failovers", "3".to_string()),
            ],
        },
    ]
}

/// One thing that needs a person: what happened, since when, and the page that
/// shows it.
pub(crate) struct Need {
    pub(crate) what: String,
    pub(crate) detail: String,
    /// When, if the records it is worked out from say so.
    pub(crate) since: Option<String>,
    pub(crate) page: Route,
    pub(crate) page_name: &'static str,
    /// The program the page opens on.
    pub(crate) program: Option<String>,
}

/// What needs a person now.
pub(crate) struct Needs {
    pub(crate) items: Vec<Need>,
    /// Everything it is worked out from was read, and is current.
    pub(crate) sure: bool,
}

/// What needs a person, newest first. The top bar counts these.
pub(crate) fn needs(feed: &Feed) -> Needs {
    if feed.whole {
        return Needs {
            items: sample_needs(),
            sure: true,
        };
    }
    let mut found = found_needs(&feed.workloads.read(), &feed.machines.read());
    if let Some(runs) = feed.runs.read().value() {
        for (name, run) in &runs.vms {
            if let (Ok(wants), Some(Ok(seen))) = (&run.wants, &run.seen)
                && wants.on
                && seen.state == "crashed"
            {
                let mut detail_parts = Vec::new();
                if let Some(exit) = &seen.exit {
                    detail_parts.push(exit.clone());
                }
                if let Some(n) = seen.crashes.filter(|&n| n > 0) {
                    detail_parts.push(format!("crash #{n}"));
                }
                let detail = if detail_parts.is_empty() {
                    format!("Ended unexpectedly on {}; retrying.", seen.host)
                } else {
                    format!(
                        "Ended unexpectedly on {} ({}); retrying.",
                        seen.host,
                        detail_parts.join(", ")
                    )
                };
                found.items.push(Need {
                    what: format!("VM {name} crashed."),
                    detail,
                    since: None,
                    page: Route::Resource {
                        noun: "vm".to_string(),
                        name: name.clone(),
                    },
                    page_name: "VM",
                    program: None,
                });
            }
        }
    }
    found
}

fn sample_needs() -> Vec<Need> {
    let need = |what: &str, detail: &str, since: &str, page, page_name| Need {
        what: what.to_string(),
        detail: detail.to_string(),
        since: Some(since.to_string()),
        page,
        page_name,
        program: None,
    };
    vec![
        need(
            "cam-dedupe needs an operator.",
            "Its module was never stored (module_missing), so no machine can run it.",
            "13:58:40",
            Route::Programs {},
            "Programs",
        ),
        need(
            "orders-fold no longer gets data from /stream/orders.",
            "Nothing came for 7 minutes 48 seconds. It is expected at least every 2 minutes.",
            "13:57:12",
            Route::Programs {},
            "Programs",
        ),
        need(
            "worker-2 stopped reporting.",
            "Its lease on temp-stats ran out and worker-3 took it over 12 s later.",
            "13:52:02",
            Route::Cluster {},
            "Cluster",
        ),
        need(
            "GPU memory on gpu-1 is at 81%.",
            "Inference requests still finish; a second vision program may not fit.",
            "13:40:00",
            Route::Capacity {},
            "Capacity",
        ),
    ]
}

/// The programs and machines that need a person, as far as they were read.
fn found_needs(workloads: &Read<Vec<Workload>>, machines: &Read<Vec<Host>>) -> Needs {
    let stuck = workloads
        .value()
        .into_iter()
        .flatten()
        .filter(|w| w.needs_operator());
    // Their programs run, and wait for what does not come.
    let silent = workloads.value().into_iter().flatten();
    let silent = silent.flat_map(|w| {
        let late = w.inputs.iter();
        late.filter_map(move |i| Some((w, i.alert(&w.name)?, i.expected.as_ref()?.last.clone())))
    });
    let lost = machines.value().into_iter().flatten().filter(|m| m.lost);
    Needs {
        items: stuck
            .map(|w| Need {
                what: format!("{} needs an operator.", w.name),
                detail: format!("State: {}.", w.state),
                since: None,
                page: Route::Programs {},
                page_name: "Programs",
                program: Some(w.name.clone()),
            })
            .chain(silent.map(|(w, (what, detail), since)| Need {
                what,
                detail,
                since,
                page: Route::Programs {},
                page_name: "Programs",
                program: Some(w.name.clone()),
            }))
            .chain(lost.map(|m| Need {
                what: format!("{} stopped reporting.", m.id),
                detail: "What it held moves to another machine when its leases end.".to_string(),
                since: None,
                page: Route::Node { id: m.id.clone() },
                page_name: "Machine",
                program: None,
            }))
            .collect(),
        // One that could not be read may need someone too.
        sure: workloads.current()
            && machines.current()
            && !workloads
                .value()
                .into_iter()
                .flatten()
                .any(|w| w.stand == Stand::Unknown),
    }
}

#[component]
pub(crate) fn Overview() -> Element {
    let mut moment = use_context::<Moment>();
    let feed = use_context::<Feed>();
    let whole = feed.whole;
    let Needs { items: needs, sure } = needs(&feed);
    let dated = needs.iter().any(|n| n.since.is_some());
    let mut asked = use_signal(|| rows::PAGE);
    let all_needs = needs.len();
    let drawn = rows::drawn(all_needs, asked());
    let hosts = feed.machines.read();
    let (up, of_hosts, lost, lost_count) = match hosts.value() {
        Some(all) => {
            let lost_n = all.iter().filter(|h| h.lost).count();
            (
                all.len().saturating_sub(lost_n).to_string(),
                format!("of {}", all.len()),
                format!("{lost_n} stopped reporting"),
                lost_n,
            )
        }
        None => ("–".to_string(), String::new(), "not known".to_string(), 0),
    };
    drop(hosts);
    let read = feed.workloads.read();
    let old = read.stale();
    let tally = read.value().map(|all| Tally::of(all));
    let sections = sections(tally.as_ref());
    drop(read);
    let (running, of_all, need, need_op) = match &tally {
        Some(t) => (
            t.running.to_string(),
            format!("of {}", t.all),
            t.needing("an operator"),
            t.need_operator,
        ),
        None => ("–".to_string(), String::new(), "not known".to_string(), 0),
    };
    let (most, most_unit, most_by, any_behind) = tally.as_ref().map_or_else(
        || ("–".to_string(), "", "not known".to_string(), false),
        |t| {
            let (m, u, b) = t.most();
            (m, u, b, t.behind > 0)
        },
    );
    let requests = feed.requests.read();
    let (waiting, refused, refused_count) = match requests.value() {
        Some(all) => {
            let count = |o: Outcome| all.iter().filter(|e| e.outcome == o).count();
            let ref_n = count(Outcome::Refused);
            (
                count(Outcome::Waiting).to_string(),
                format!("{ref_n} refused"),
                ref_n,
            )
        }
        None => ("–".to_string(), "not known".to_string(), 0),
    };
    drop(requests);
    let none = tally.as_ref().is_some_and(|t| t.all == 0);
    let parts = tally.map(|tally| {
        let mut parts = vec![
            Part {
                label: "Keeping up",
                count: tally.keeping_up(),
                color: "var(--series-1)",
            },
            Part {
                label: "Behind",
                count: tally.behind,
                color: "var(--series-2)",
            },
            Part {
                label: "Needs an operator",
                count: tally.need_operator,
                color: "var(--danger)",
            },
        ];
        // The sample has none of these.
        for (label, count) in [
            ("May be behind", tally.unsure),
            ("Not running", tally.idle),
            ("Not known", tally.unknown),
        ] {
            if count > 0 {
                parts.push(Part {
                    label,
                    count,
                    color: "var(--muted)",
                });
            }
        }
        parts
    });
    rsx! {
        PageHead {
            title: "Mission control",
            lede: if whole { "Where the cluster stands and what needs you. Each section below sums up one page; open it for the detail.".to_string() } else { "Where the cluster stands and what needs you.".to_string() },
        }

        for n in feed.notices() {
            ReadNotice { key: "{n.title}", notice: Some(n) }
        }

        div { class: "kpis",
            Kpi {
                label: "Programs running",
                value: running,
                small: of_all,
                hero: "primary",
                tone: if need_op > 0 { Some("danger") } else { Some("ok") },
                spark: whole.then(|| vec![8.0, 9.0, 9.0, 9.0, 10.0, 10.0, 9.0, 9.0, 9.0, 9.0, 9.0, 9.0]),
                if need_op > 0 {
                    span { class: "bad", "{need}" }
                } else {
                    "{need}"
                }
            }
            if whole {
                Kpi {
                    label: "Effect time p95",
                    value: "1.4",
                    small: "s".to_string(),
                    hero: "secondary",
                    spark: EFFECT_P95.to_vec(),
                    "down from 1.7 s yesterday"
                }
                Kpi {
                    label: "Machines reporting",
                    value: up,
                    small: of_hosts,
                    tone: if lost_count > 0 { Some("danger") } else { Some("ok") },
                    spark: vec![9.0, 9.0, 9.0, 9.0, 9.0, 9.0, 9.0, 9.0, 9.0, 8.0, 8.0, 8.0],
                    span { class: "bad", "worker-2 stopped at 13:52" }
                }
                Kpi {
                    label: "CPU in use",
                    value: "39",
                    small: "%".to_string(),
                    spark: vec![30.0, 32.0, 34.0, 33.0, 37.0, 40.0, 43.0, 39.0, 36.0, 35.0, 37.0, 38.0],
                    "of 144 cores, 88 free"
                }
            } else {
                Kpi {
                    label: "Machines reporting",
                    value: up,
                    small: of_hosts,
                    hero: "secondary",
                    tone: if lost_count > 0 { Some("danger") } else { Some("ok") },
                    if lost_count > 0 {
                        span { class: "bad", "{lost}" }
                    } else {
                        "{lost}"
                    }
                }
                Kpi {
                    label: "Most behind",
                    value: most,
                    small: most_unit.to_string(),
                    tone: if any_behind { Some("warn") } else { None },
                    {most_by}
                }
                Kpi {
                    label: "Requests waiting",
                    value: waiting,
                    tone: if refused_count > 0 { Some("warn") } else { None },
                    if refused_count > 0 {
                        span { class: "bad", "{refused}" }
                    } else {
                        "{refused}"
                    }
                }
            }
        }

        div { class: "cols",
            Panel {
                title: "Needs you",
                meta: if whole { format!("{} items · newest first", needs.len()) } else if sure || !needs.is_empty() { format!("{} item{}", needs.len(), if needs.len() == 1 { "" } else { "s" }) } else { "not known".to_string() },
                style: "margin-bottom:0".to_string(),
                if !sure {
                    p { class: "note", "Programs or machines are not read or not current, so this list may be wrong." }
                } else if needs.is_empty() {
                    p { class: "note", "Nothing needs you." }
                }
                if !needs.is_empty() {
                Scroll { label: "Needs you",
                    table { class: "table", style: "min-width:560px",
                        thead {
                            tr {
                                th { style: "width:60%", "What" }
                                if dated {
                                    th { style: "width:20%", "Since" }
                                }
                                th { style: "width:20%", "Where" }
                            }
                        }
                        tbody {
                            for n in needs.into_iter().take(drawn) {
                                tr { key: "{n.what}",
                                    td {
                                        span { class: "warn", {n.what} }
                                        " {n.detail}"
                                    }
                                    if dated {
                                        td { class: "mono", {n.since.unwrap_or_else(|| "–".to_string())} }
                                    }
                                    td {
                                        Link {
                                            to: n.page,
                                            onclick: move |_| {
                                                if let Some(name) = n.program.clone() {
                                                    moment.workload.set(Some(name));
                                                }
                                            },
                                            {n.page_name}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                ShowMore {
                    shown: drawn,
                    all: all_needs,
                    onmore: move |_| asked.set(rows::after(drawn)),
                }
                }
            }
            Panel {
                title: "Programs by state",
                meta: "Open Programs".to_string(),
                meta_link: Route::Programs {},
                if none {
                    p { class: "note",
                        if old {
                            "There were none when last read."
                        } else {
                            "There are no programs."
                        }
                    }
                } else if let Some(parts) = parts {
                    Donut { parts, noun: "programs" }
                } else {
                    p { class: "note", "Not known: the programs have not been read." }
                }
            }
        }

        if whole {
        div { class: "cols",
            Panel { title: "Effect time, p95", meta: "last 24 h · seconds".to_string(),
                AreaChart {
                    values: EFFECT_P95.to_vec(),
                    lo: 0.8,
                    hi: 1.7,
                    x_labels: DAY_LABELS.to_vec(),
                    id: "ga1",
                    peak_unit: "s",
                }
                p { class: "note",
                    "The rise around 23:00 is the failover on worker-5. "
                    Link { to: Route::Stats {}, "Open Stats" }
                }
            }
            Panel {
                title: "Capacity",
                meta: "Open Capacity".to_string(),
                meta_link: Route::Capacity {},
                div {
                    class: "gauges",
                    style: "grid-template-columns:repeat(2,minmax(0,1fr))",
                    Gauge { label: "CPU", pct: 39, sub: "56 of 144 cores" }
                    Gauge { label: "Memory", pct: 52, sub: "324 of 624 GiB" }
                    Gauge { label: "Lease slots", pct: 24, sub: "9 of 38" }
                    Gauge { label: "GPU memory", pct: 81, sub: "gpu-1" }
                }
            }
        }

        div { class: "cols-3",
            for s in sections {
                section { key: "{s.name}", class: "panel",
                    div { class: "panel-head",
                        h2 { class: "panel-title",
                            Link { to: s.to.clone(), {s.name} }
                        }
                    }
                    p { class: "muted", style: "margin:0 0 var(--space-3)", {s.q} }
                    dl { class: "kv",
                        for (k , v) in s.kv {
                            dt { key: "{k}", {k} }
                            dd { {v} }
                        }
                    }
                    p { style: "margin:var(--space-3) 0 0",
                        Link { to: s.to, "Open {s.name}" }
                    }
                }
            }
        }

        Panel { title: "How to use mission control",
            ol { style: "margin:0;padding-left:20px;max-width:820px",
                li { style: "margin-bottom:var(--space-2)",
                    span { class: "strong", "Move between pages" }
                    " with the menu on the left. It is the same on every page, and Overview always brings you back here."
                }
                li { style: "margin-bottom:var(--space-2)",
                    span { class: "strong",
                        "The button in the top bar shows which moment you are looking at."
                    }
                    " LIVE follows the log as it is written. On Cluster, move the timeline to look back; the button then says REPLAY, and pressing it returns to live."
                }
                li { style: "margin-bottom:var(--space-2)",
                    span { class: "strong", "Colour means state." }
                    " Red, with a word beside it, is something that needs you. Green is healthy or live. Cyan and lavender are only amounts and series, and violet marks what is selected. A faint, dashed machine stopped reporting."
                }
                li { style: "margin-bottom:var(--space-2)",
                    span { class: "strong", "Nothing here sends anything yet." }
                    " Submit on Run and Stop on a program show the exact request they would write to sys.intake, and stop there; admission would decide."
                }
                li {
                    span { class: "strong", "Keys:" }
                    " "
                    kbd { "[" }
                    " "
                    kbd { "]" }
                    " step the timeline, "
                    kbd { "L" }
                    " back to live, "
                    kbd { "Ctrl K" }
                    " jump to a program, machine, page or path from the search box."
                }
            }
            p { class: "note",
                "Sample cluster and sample data throughout. Nothing here reads or writes a real cluster yet."
            }
        }
        } else {
            LiveSummary {}
        }
    }
}

fn live_pct(used: u64, total: u64) -> u32 {
    if total == 0 {
        0
    } else {
        ((used as f64 / total as f64) * 100.0)
            .round()
            .clamp(0.0, 100.0) as u32
    }
}

#[component]
fn LiveSummary() -> Element {
    let feed = use_context::<Feed>();

    let m_read = feed.machines.read();
    let hosts_known = m_read.value().is_some();
    let hosts: Vec<Host> = m_read.value().cloned().unwrap_or_default();
    drop(m_read);

    let w_read = feed.workloads.read();
    let workloads_known = w_read.value().is_some();
    let workloads: Vec<Workload> = w_read.value().cloned().unwrap_or_default();
    drop(w_read);

    let r_read = feed.requests.read();
    let requests_known = r_read.value().is_some();
    let requests = r_read.value().cloned().unwrap_or_default();
    drop(r_read);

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

    let n_read = feed.networks.read();
    let networks: Option<NetworksKept> = n_read.value().cloned();
    drop(n_read);

    let total_hosts = hosts.len();
    let reporting = hosts.iter().filter(|h| !h.lost).count();
    let down: Vec<String> = hosts
        .iter()
        .filter(|h| h.lost)
        .map(|h| h.id.clone())
        .collect();

    let (used_slots, total_slots, total_cores, total_mem_bytes) = hosts
        .iter()
        .filter(|h| !h.lost)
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

    let vms_total = vms.len();
    let vms_running = vms
        .iter()
        .filter(|v| v.stand(runs_known, &down).word == "running")
        .count();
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
                    (
                        n.saturating_add(1),
                        rep.saturating_add(usize::from(rec.twice || rec.storage.is_some())),
                        bytes.saturating_add(rec.length),
                    )
                })
        });

    let (net_leases, net_count) = networks.as_ref().map_or((0usize, 0usize), |k| {
        (
            k.leases.iter().filter(|l| l.leased.is_some()).count(),
            k.networks.len(),
        )
    });

    let running_w = workloads.iter().filter(|w| w.stand == Stand::Runs).count();
    let req_total = requests.len();
    let req_done = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Done)
        .count();
    let req_refused = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Refused)
        .count();

    let slot_pct = live_pct(
        u64::try_from(used_slots).unwrap_or(u64::MAX),
        u64::try_from(total_slots).unwrap_or(u64::MAX),
    );
    let vcpu_pct = live_pct(vm_vcpus, total_cores);
    let mem_pct = live_pct(vm_mem_bytes, total_mem_bytes);
    let host_pct = live_pct(
        u64::try_from(reporting).unwrap_or(u64::MAX),
        u64::try_from(total_hosts).unwrap_or(u64::MAX),
    );

    let live_sections = [
        Section {
            name: "Cluster",
            to: Route::Cluster {},
            q: "Which machines are up, and what runs where?",
            kv: [
                (
                    "Machines",
                    if hosts_known {
                        format!("{reporting} of {total_hosts} reporting")
                    } else {
                        "not known".to_string()
                    },
                ),
                (
                    "Lease slots",
                    if hosts_known {
                        format!("{used_slots} of {total_slots}")
                    } else {
                        "not known".to_string()
                    },
                ),
                (
                    "Virtual machines",
                    if vms_known {
                        format!("{vms_running} running of {vms_total}")
                    } else {
                        "not known".to_string()
                    },
                ),
            ],
        },
        Section {
            name: "Capacity",
            to: Route::Capacity {},
            q: "How much room is left, and what if a machine stops?",
            kv: [
                (
                    "VM vCPUs",
                    if total_cores > 0 {
                        format!("{vm_vcpus} of {total_cores} cores")
                    } else {
                        format!("{vm_vcpus} allocated")
                    },
                ),
                (
                    "VM memory",
                    if total_mem_bytes > 0 {
                        format!(
                            "{} of {}",
                            crate::run::size(vm_mem_bytes),
                            crate::run::size(total_mem_bytes)
                        )
                    } else {
                        crate::run::size(vm_mem_bytes)
                    },
                ),
                (
                    "Volumes",
                    if volumes.is_some() {
                        format!("{vol_count} ({vol_replicated} replicated)")
                    } else {
                        "not known".to_string()
                    },
                ),
            ],
        },
        Section {
            name: "Stats",
            to: Route::Stats {},
            q: "How are admission, programs and machines behaving?",
            kv: [
                (
                    "Requests",
                    if requests_known {
                        req_total.to_string()
                    } else {
                        "not known".to_string()
                    },
                ),
                (
                    "Accepted",
                    if requests_known {
                        format!("{req_done} accepted · {req_refused} refused")
                    } else {
                        "not known".to_string()
                    },
                ),
                (
                    "Programs",
                    if workloads_known {
                        format!("{running_w} of {} running", workloads.len())
                    } else {
                        "not known".to_string()
                    },
                ),
            ],
        },
    ];

    rsx! {
        div { class: "cols",
            Panel {
                title: "Virtual machines & storage",
                meta: "Open Virtual machines".to_string(),
                meta_link: Route::Resources { noun: "vm".to_string() },
                dl {
                    class: "kv",
                    style: "grid-template-columns:minmax(0,1fr) auto",
                    dt { "Virtual machines" }
                    dd { class: "num",
                        if vms_known {
                            "{vms_running} running of {vms_total}"
                        } else {
                            "not known"
                        }
                    }
                    dt { "VM compute allocated" }
                    dd { class: "num",
                        if vms_known {
                            "{vm_vcpus} vCPU · {crate::run::size(vm_mem_bytes)}"
                        } else {
                            "not known"
                        }
                    }
                    dt { "Volumes" }
                    dd { class: "num",
                        if volumes.is_some() {
                            "{vol_count} ({crate::run::size(vol_bytes)}, {vol_replicated} replicated)"
                        } else {
                            "not known"
                        }
                    }
                    dt { "Network leases" }
                    dd { class: "num",
                        if networks.is_some() {
                            {format!("{net_leases} across {net_count} network{}", if net_count == 1 { "" } else { "s" })}
                        } else {
                            "not known"
                        }
                    }
                }
                div { class: "acts", style: "margin-top:var(--space-4)",
                    Link {
                        class: "btn primary",
                        to: Route::Library {
                            find: Default::default(),
                        },
                        "Launch an app"
                    }
                    Link {
                        class: "btn",
                        to: Route::Create { noun: "vm".to_string() },
                        "Create VM"
                    }
                }
            }

            Panel {
                title: "Capacity",
                meta: "Open Capacity".to_string(),
                meta_link: Route::Capacity {},
                if hosts_known {
                    div {
                        class: "gauges",
                        style: "grid-template-columns:repeat(2,minmax(0,1fr))",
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
                            sub: format!("{reporting} of {total_hosts}"),
                            higher_is_better: true,
                        }
                    }
                } else {
                    p { class: "note", "Waiting for the cluster's machine list." }
                }
            }
        }

        div { class: "cols-3",
            for s in live_sections {
                section { key: "{s.name}", class: "panel",
                    div { class: "panel-head",
                        h2 { class: "panel-title",
                            Link { to: s.to.clone(), {s.name} }
                        }
                    }
                    p { class: "muted", style: "margin:0 0 var(--space-3)", {s.q} }
                    dl {
                        class: "kv",
                        style: "grid-template-columns:minmax(0,1fr) auto",
                        for (k , v) in s.kv {
                            dt { key: "{k}", {k} }
                            dd { class: "num", {v} }
                        }
                    }
                    p { style: "margin:var(--space-3) 0 0",
                        Link { to: s.to, "Open {s.name}" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;
    use crate::feed::Problem;

    fn read<T>(value: T) -> Read<T> {
        Read::Ready { value, at: 0 }
    }

    fn failed<T>(read: Read<T>) -> Read<T> {
        let why = "closed".to_string();
        read.then(Err(Problem::Failed { why }), 1)
    }

    #[test]
    fn a_stuck_workload_and_a_lost_machine_need_you() {
        let n = found_needs(&read(data::workloads()), &read(data::hosts()));
        let what: Vec<_> = n.items.iter().map(|n| n.what.as_str()).collect();
        assert_eq!(
            what,
            [
                "cam-dedupe needs an operator.",
                "orders-fold no longer gets data from /stream/orders.",
                "worker-2 stopped reporting."
            ]
        );
        // Each leads to where it is shown, and a lost machine to its own page.
        let pages: Vec<_> = n.items.iter().map(|n| n.page.to_string()).collect();
        assert_eq!(pages, ["/programs", "/programs", "/machines/worker-2"]);
        let programs: Vec<_> = n.items.iter().map(|n| n.program.as_deref()).collect();
        assert_eq!(programs, [Some("cam-dedupe"), Some("orders-fold"), None]);
        assert!(n.sure);
    }

    #[test]
    fn nothing_needs_you_only_when_both_lists_are_current() {
        assert!(found_needs(&read(vec![]), &read(vec![])).sure);
        for n in [
            found_needs(&Read::Loading, &read(vec![])),
            found_needs(&read(vec![]), &Read::Loading),
            found_needs(&failed(read(vec![])), &read(vec![])),
            found_needs(&read(vec![]), &failed(read(vec![]))),
        ] {
            assert!(n.items.is_empty());
            assert!(!n.sure);
        }
    }

    #[test]
    fn sample_cluster_card_matches_operator_wording() {
        let tally = Tally::of(&data::workloads());
        let cards = sections(Some(&tally));
        let cluster = cards.iter().find(|s| s.name == "Cluster").unwrap();
        let programs = cluster.kv.iter().find(|(k, _)| *k == "Programs").unwrap();
        assert_eq!(programs.1, "9 running, 1 needs an operator");
        assert_eq!(sample_needs().len(), 4);
    }
}
