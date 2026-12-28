//! Overview: where the cluster stands and what needs you, with one card per
//! page.

use dioxus::prelude::*;

use super::PageHead;
use crate::audit::Outcome;
use crate::data::{Stand, Tally, Workload};
use crate::feed::{Feed, Host, Read};
use crate::rows::{self, ShowMore};
use crate::ui::{AreaChart, Donut, Gauge, Kpi, Panel, Part, ReadNotice, Scroll};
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
                    known(|t| format!("{} running, {}", t.running, t.needing("you"))),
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
    what: String,
    detail: String,
    /// When, if the records it is worked out from say so.
    since: Option<String>,
    page: Route,
    page_name: &'static str,
    /// The program the page opens on.
    program: Option<String>,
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
    found_needs(&feed.workloads.read(), &feed.machines.read())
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
    let (up, of_hosts, lost) = match hosts.value() {
        Some(all) => {
            let lost = all.iter().filter(|h| h.lost).count();
            (
                all.len().saturating_sub(lost).to_string(),
                format!("of {}", all.len()),
                format!("{lost} stopped reporting"),
            )
        }
        None => ("–".to_string(), String::new(), "not known".to_string()),
    };
    drop(hosts);
    let read = feed.workloads.read();
    let old = read.stale();
    let tally = read.value().map(|all| Tally::of(all));
    let sections = sections(tally.as_ref());
    drop(read);
    let (running, of_all, need) = match &tally {
        Some(t) => (
            t.running.to_string(),
            format!("of {}", t.all),
            t.needing("an operator"),
        ),
        None => ("–".to_string(), String::new(), "not known".to_string()),
    };
    let (most, most_unit, most_by) = tally.as_ref().map_or_else(
        || ("–".to_string(), "", "not known".to_string()),
        Tally::most,
    );
    let requests = feed.requests.read();
    let (waiting, refused) = match requests.value() {
        Some(all) => {
            let count = |o: Outcome| all.iter().filter(|e| e.outcome == o).count();
            (
                count(Outcome::Waiting).to_string(),
                format!("{} refused", count(Outcome::Refused)),
            )
        }
        None => ("–".to_string(), "not known".to_string()),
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
                {need}
            }
            if whole {
                Kpi {
                    label: "Effect time p95",
                    value: "1.4",
                    small: "s".to_string(),
                    hero: "secondary",
                    "down from 1.7 s yesterday"
                }
                Kpi {
                    label: "Machines reporting",
                    value: up,
                    small: of_hosts,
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
                    {lost}
                }
                Kpi {
                    label: "Most behind",
                    value: most,
                    small: most_unit.to_string(),
                    {most_by}
                }
                Kpi {
                    label: "Requests waiting",
                    value: waiting,
                    {refused}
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
}
