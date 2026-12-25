//! Overview: where the cluster stands and what needs you, with one card per
//! page.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::data::Tally;
use crate::feed::Feed;
use crate::ui::{AreaChart, Donut, Gauge, Kpi, Panel, Part, ReadNotice, Scroll};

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
                    "Workloads",
                    known(|t| format!("{} running, {}", t.running(), t.needing("you"))),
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
            name: "Workloads",
            to: Route::Workloads {},
            q: "Is each workload keeping up?",
            kv: [
                ("Workloads", known(|t| t.all.to_string())),
                (
                    "Most behind",
                    known(|t| {
                        t.most_behind
                            .as_ref()
                            .map_or_else(|| "none".to_string(), |(name, n)| format!("{name}, {n}"))
                    }),
                ),
                ("Effects in flight", "2".to_string()),
            ],
        },
        Section {
            name: "Why",
            to: Route::Why {},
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
    what: &'static str,
    detail: &'static str,
    since: &'static str,
    page: Route,
    page_name: &'static str,
}

/// What needs a person now, newest first. The top bar counts these.
pub(crate) fn needs() -> [Need; 3] {
    [
        Need {
            what: "cam-dedupe needs an operator.",
            detail: "Its module was never stored (module_missing), so no machine can run it.",
            since: "13:58:40",
            page: Route::Workloads {},
            page_name: "Workloads",
        },
        Need {
            what: "worker-2 stopped reporting.",
            detail: "Its lease on temp-stats ran out and worker-3 took it over 12 s later.",
            since: "13:52:02",
            page: Route::Cluster {},
            page_name: "Cluster",
        },
        Need {
            what: "GPU memory on gpu-1 is at 81%.",
            detail: "Inference requests still finish; a second vision workload may not fit.",
            since: "13:40:00",
            page: Route::Capacity {},
            page_name: "Capacity",
        },
    ]
}

#[component]
pub(crate) fn Overview() -> Element {
    let needs = needs();
    let feed = use_context::<Feed>();
    let read = feed.workloads.read();
    let notice = read.notice("workloads");
    let tally = read.value().map(|all| Tally::of(all));
    let sections = sections(tally.as_ref());
    drop(read);
    let (running, of_all, need) = match &tally {
        Some(t) => (
            t.running().to_string(),
            format!("of {}", t.all),
            t.needing("an operator"),
        ),
        None => ("–".to_string(), String::new(), "not known".to_string()),
    };
    let parts = tally.map(|tally| {
        vec![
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
        ]
    });
    rsx! {
        PageHead {
            title: "Mission control",
            lede: "Where the cluster stands and what needs you. Each section below sums up one page; open it for the detail.",
        }

        ReadNotice { notice }

        div { class: "kpis",
            Kpi {
                label: "Workloads running",
                value: running,
                small: of_all,
                hero: "primary",
                {need}
            }
            Kpi {
                label: "Effect time p95",
                value: "1.4",
                small: "s".to_string(),
                hero: "secondary",
                "down from 1.7 s yesterday"
            }
            Kpi {
                label: "Machines reporting",
                value: "8",
                small: "of 9".to_string(),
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
        }

        div { class: "cols",
            Panel {
                title: "Needs you",
                meta: format!("{} items · newest first", needs.len()),
                style: "margin-bottom:0".to_string(),
                Scroll { label: "Needs you",
                    table { class: "table", style: "min-width:560px",
                        thead {
                            tr {
                                th { style: "width:60%", "What" }
                                th { style: "width:20%", "Since" }
                                th { style: "width:20%", "Where" }
                            }
                        }
                        tbody {
                            for n in needs {
                                tr { key: "{n.what}",
                                    td {
                                        span { class: "warn", {n.what} }
                                        " {n.detail}"
                                    }
                                    td { class: "mono", {n.since} }
                                    td {
                                        Link { to: n.page, {n.page_name} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Panel {
                title: "Workloads by state",
                meta: "Open Workloads".to_string(),
                meta_link: Route::Workloads {},
                if let Some(parts) = parts {
                    Donut { parts, noun: "workloads" }
                } else {
                    p { class: "note", "Not known: the workloads have not been read." }
                }
            }
        }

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
                    " with the menu on the left, grouped into Watch, Work and Measure. It is the same on every page, and Overview always brings you back here."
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
                    " Submit on Run and Stop on a workload show the exact request they would write to sys.intake, and stop there; admission would decide."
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
                    " jump to a workload, machine or record from the search box."
                }
            }
            p { class: "note",
                "Sample cluster and sample data throughout. Nothing here reads or writes a real cluster yet."
            }
        }
    }
}
