//! Cluster: which machines are up and what each one runs, at any moment of
//! the timeline.

use dioxus::prelude::*;

use super::PageHead;
use super::machines::found as live_machine;
use crate::audit::{Entry as AuditEntry, Outcome};
use crate::data::{
    self, ADMIT_S, EVENTS, LOST_S, MOVED_S, Machine, Role, SPAN_S, Stand, TAIL, Workload,
};
use crate::feed::{Feed, Host, Report, clock_utc, short_principal, stamp};
use crate::ui::{Kpi, Panel, ReadNotice};
use crate::vms::{self, Vm};
use crate::{Moment, Route};

const CELLS: u32 = 50;
const CELL_S: u32 = 30;
const SHADES: [&str; 3] = ["var(--raised)", "var(--accent-2)", "var(--series-1)"];
const HATCH: &str = "repeating-linear-gradient(45deg,var(--line-strong) 0 2px,transparent 2px 5px)";

/// Position on the timeline as a percentage of its width.
fn pct(s: u32) -> f64 {
    f64::from(s) / f64::from(SPAN_S) * 100.0
}

/// Events closer than this share one marker: on a phone their markers would
/// be too close to press one and not the other.
const NEAR_S: u32 = 180;

/// A marker over the timeline: one event, or several close together.
#[derive(Clone, Debug, PartialEq)]
struct Marker {
    events: Vec<u32>,
    short: &'static str,
    title: String,
}

impl Marker {
    fn first(&self) -> u32 {
        self.events.first().copied().unwrap_or_default()
    }

    fn last(&self) -> u32 {
        self.events.last().copied().unwrap_or_default()
    }

    /// Where pressing it goes from `now`: its first event, and from one of
    /// its events the next, so every event can be reached.
    fn press(&self, now: u32) -> u32 {
        let here = self.events.iter().position(|at| *at == now);
        here.and_then(|i| self.events.get(i.saturating_add(1)))
            .copied()
            .unwrap_or_else(|| self.first())
    }

    /// The label is right of the line, or left of it in the last third so it
    /// stays inside the panel.
    fn label_left(&self) -> bool {
        pct(self.last()) > 66.0
    }

    /// The event the label sits at, so it runs over none of the others.
    fn line(&self) -> u32 {
        if self.label_left() {
            self.first()
        } else {
            self.last()
        }
    }

    fn style(&self) -> String {
        let p = pct(self.line());
        if self.label_left() {
            format!(
                "right:calc({:.2}% - 1px);border-right:2px solid var(--muted)",
                100.0 - p
            )
        } else {
            format!("left:calc({p:.2}% - 1px);border-left:2px solid var(--muted)")
        }
    }
}

fn markers(events: &[data::Event]) -> Vec<Marker> {
    let mut out: Vec<Marker> = Vec::new();
    for ev in events {
        match out.last_mut() {
            Some(m) if ev.at.abs_diff(m.last()) < NEAR_S => {
                m.events.push(ev.at);
                m.title = format!("{}\n{}", m.title, ev.label);
            }
            _ => out.push(Marker {
                events: vec![ev.at],
                short: ev.short,
                title: ev.label.to_string(),
            }),
        }
    }
    out
}

/// One strip of the timeline: a 30 s cell per stop, shaded by how many
/// workloads the machine held, hatched where it was not reporting.
fn strip(m: &Machine) -> String {
    let stops: Vec<String> = (0..CELLS)
        .map(|i| {
            let mid = i.saturating_mul(CELL_S).saturating_add(CELL_S / 2);
            let shade = if m.role == Role::Executor {
                // The executor holds no leases; it serves requests in bursts.
                if i % 3 == 0 { SHADES[2] } else { SHADES[1] }
            } else {
                match data::held(m.id, mid) {
                    None => "transparent",
                    Some(h) => SHADES.get(h.len().min(2)).copied().unwrap_or(SHADES[0]),
                }
            };
            let from = f64::from(i) * 2.0;
            format!("{shade} {from}% {}%", from + 2.0)
        })
        .collect();
    format!(
        "height:16px;cursor:pointer;background:linear-gradient(to right,{}),{HATCH}",
        stops.join(",")
    )
}

fn slot_style(slots: Option<u32>, used: usize) -> String {
    match slots {
        Some(n) if n > 0 => {
            let fill = (used as f64 / f64::from(n) * 100.0).clamp(0.0, 100.0);
            let cell = 100.0 / f64::from(n);
            let mask = format!(
                "repeating-linear-gradient(to right,#000 0 calc({cell}% - 2px),transparent calc({cell}% - 2px) {cell}%)"
            );
            format!(
                "height:8px;background:linear-gradient(to right,var(--series-1) 0 {fill}%,var(--line) {fill}% 100%);-webkit-mask:{mask};mask:{mask}"
            )
        }
        _ => "height:8px;border-top:1px dashed var(--line-strong);margin-top:4px".to_string(),
    }
}

fn pick_style(on: bool) -> String {
    let border = if on { "var(--text)" } else { "transparent" };
    format!(
        "display:flex;gap:6px;align-items:center;background:none;border:1px solid {border};color:var(--text);font:var(--text-xs)/16px var(--font-mono);padding:2px 4px;min-height:28px;cursor:pointer;text-align:left"
    )
}

const NOTE_ON: &str =
    "color:var(--text);border-left:2px solid var(--accent);padding-left:var(--space-2)";

/// Role heading for a live cluster host. Live `nodes` records do not carry a
/// fixed role enum, so we use the sample group when present and fall back to
/// conventional node names and reported capabilities.
pub(crate) fn host_group(host: &Host) -> &'static str {
    match host.group.as_str() {
        "Core" => return "Core",
        "Storage" => return "Storage",
        "Workers" => return "Workers",
        "Effect executors" => return "Effect executors",
        _ => {}
    }
    if host.id.starts_with("core") {
        "Core"
    } else if host.id.starts_with("storage") {
        "Storage"
    } else if host.id.starts_with("compute") || host.id.starts_with("worker") {
        "Workers"
    } else if let Report::Read(says) = &host.report
        && !says.serves.is_empty()
        && says.max == 0
    {
        "Effect executors"
    } else {
        "Machines"
    }
}

const LIVE_GROUPS: [&str; 5] = ["Core", "Storage", "Workers", "Effect executors", "Machines"];

#[derive(Clone, PartialEq, Eq)]
enum LivePick {
    Program(String),
    Vm(String),
}

#[component]
pub(crate) fn Cluster() -> Element {
    if use_context::<Feed>().whole {
        rsx! { Sample {} }
    } else {
        rsx! { Live {} }
    }
}

#[component]
fn Sample() -> Element {
    let mut moment = use_context::<Moment>();
    let mut sel = use_signal(|| None::<String>);
    let at = *moment.at.read();
    let live = moment.live();
    let machines = data::machines();

    // Click anywhere on a strip to move there. A click gives its place in the
    // strip but not the strip's width, which comes from the mounted element;
    // every strip is as wide as the last.
    let mut mounted = use_signal(|| None::<std::rc::Rc<MountedData>>);
    let seek = move |e: Event<MouseData>| {
        let x = e.element_coordinates().x;
        let Some(strip) = mounted.peek().clone() else {
            return;
        };
        spawn(async move {
            let width = strip.get_client_rect().await.map(|r| r.width());
            if let Some(w) = width.ok().filter(|w| *w > 0.0) {
                let f = (x / w).clamp(0.0, 1.0);
                let s = (f * f64::from(SPAN_S)).round() as u32;
                moment.at.set(s.min(SPAN_S));
            }
        });
    };

    let reporting = if at < LOST_S { 9 } else { 8 };
    let (used, live_slots) =
        machines
            .iter()
            .fold((0usize, 0u32), |(u, l), m| match data::held(m.id, at) {
                Some(h) => (
                    u.saturating_add(h.len()),
                    l.saturating_add(m.slots.unwrap_or(0)),
                ),
                None => (u, l),
            });
    let totals = format!("{reporting} of 9 machines reporting · {used}/{live_slots} lease slots");

    let sel_now = sel.read().clone();
    let sel_line = match sel_now.as_deref() {
        None => "Press a program in a machine to see where it ran".to_string(),
        Some("temp-stats") => format!(
            "temp-stats · {}",
            if at < LOST_S {
                "held by worker-2 at epoch 4"
            } else if at < MOVED_S {
                "no holder: worker-2's lease ran out at 13:52:07"
            } else {
                "worker-3 at epoch 5 since 13:52:19, before that worker-2 at epoch 4"
            }
        ),
        Some(w) => format!(
            "{w} · {}",
            if w == "line-4-vision" && at < ADMIT_S {
                "not submitted at this position"
            } else {
                "one holder in this window"
            }
        ),
    };

    let seen: Vec<_> = TAIL.iter().filter(|r| r.0 <= at).collect();
    let seen_n = seen.len();
    let tail: Vec<_> = seen.into_iter().rev().take(7).collect();

    let legend = if live {
        "Showing the cluster live. Drag the position, or press a strip or a marker, to look back."
            .to_string()
    } else {
        format!(
            "Showing {}. Nothing is written while you look back; press the REPLAY button at the top to return to live.",
            data::clock(at)
        )
    };

    rsx! {
        PageHead {
            title: "Cluster",
            lede: "Which machines are up and what each one runs. Move along the timeline to see the cluster at any past moment.",
        }

        div { class: "kpis",
            Kpi {
                label: "Machines reporting",
                value: "{reporting}",
                small: "of 9".to_string(),
                hero: "primary",
                if at < LOST_S {
                    "all reporting"
                } else {
                    "worker-2 stopped at 13:52"
                }
            }
            Kpi {
                label: "Programs placed",
                value: "9",
                small: "of 10".to_string(),
                spark: vec![8.0, 8.0, 9.0, 9.0, 9.0, 10.0, 10.0, 10.0, 10.0, 9.0, 9.0, 9.0],
                span { class: "bad", "cam-dedupe waits for its module" }
            }
            Kpi {
                label: "Lease moves, 24 h",
                value: "3",
                spark: vec![0.0, 0.0, 1.0, 1.0, 1.0, 1.0, 2.0, 2.0, 2.0, 2.0, 2.0, 3.0],
                "last: temp-stats at 13:52:19"
            }
            Kpi {
                label: "Log head",
                value: "1,043",
                spark: vec![0.0, 2.5, 5.0, 8.4, 10.4, 13.4, 15.3, 17.3, 19.3, 20.8, 22.8, 24.0],
                span { class: "good", "sys.intake, 3 of 3 replicas in step" }
            }
        }

        Panel {
            title: "Timeline",
            meta: "13:40:00 to 14:05:00 · one cell per 30 s · shade = programs held".to_string(),
            div { style: "position:relative",
                div { style: "position:relative;height:24px;margin-left:96px",
                    for x in markers(&EVENTS).into_iter().flat_map(|m| { let line = m.line(); m.events.into_iter().filter(move |x| *x != line) }) {
                        span {
                            key: "line-{x}",
                            "aria-hidden": "true",
                            style: "position:absolute;top:0;height:24px;left:calc({pct(x):.2}% - 1px);border-left:2px solid var(--muted)",
                        }
                    }
                    for m in markers(&EVENTS) {
                        button {
                            key: "{m.first()}",
                            class: "marker",
                            title: m.title.clone(),
                            style: "position:absolute;top:0;height:24px;border:0;{m.style()};background:none;color:var(--muted);font:var(--text-xs)/16px var(--font-mono);padding:0 4px;cursor:pointer;white-space:nowrap",
                            onclick: {
                                let m = m.clone();
                                move |_| {
                                    let now = (moment.at)();
                                    moment.at.set(m.press(now));
                                }
                            },
                            {m.short}
                        }
                    }
                }
                for m in machines.iter() {
                    div {
                        key: "{m.id}",
                        style: "display:grid;grid-template-columns:96px minmax(0,1fr);align-items:center;height:18px;margin-bottom:2px",
                        span { class: "mono xs muted", {m.id} }
                        div {
                            class: "strip",
                            style: strip(m),
                            title: "{m.id}: click to move the position",
                            onmounted: move |e| mounted.set(Some(e.data())),
                            onclick: seek,
                        }
                    }
                }
                div { style: "position:absolute;left:96px;right:0;top:24px;bottom:0;pointer-events:none",
                    div { style: "position:absolute;top:0;bottom:0;width:2px;background:var(--accent-2-ink);left:calc({pct(at)}% - 1px)" }
                }
            }
            div { style: "display:grid;grid-template-columns:96px minmax(0,1fr);align-items:center;margin-top:var(--space-2)",
                label { r#for: "scrub", class: "label", "Position" }
                input {
                    id: "scrub",
                    class: "range",
                    r#type: "range",
                    min: "0",
                    max: "{SPAN_S}",
                    step: "15",
                    value: "{at}",
                    oninput: move |e| {
                        if let Ok(s) = e.value().parse::<u32>() {
                            moment.at.set(s.min(SPAN_S));
                        }
                    },
                }
            }
            p { class: "note", {legend} }
            p { class: "note",
                span { class: "swatch", style: "background:var(--raised)" }
                "idle   "
                span { class: "swatch", style: "background:var(--accent-2)" }
                "1 program   "
                span { class: "swatch", style: "background:var(--series-1)" }
                "2 programs   "
                span { class: "swatch", style: "background:{HATCH}" }
                "not reporting"
            }
        }

        div { class: "cols",
            Panel { title: "Machines", meta: totals,
                for role in Role::ALL {
                    div { key: "{role.group()}", style: "margin-bottom:var(--space-4)",
                        div { class: "label", style: "margin-bottom:var(--space-2)", {role.group()} }
                        div { style: "display:flex;flex-wrap:wrap;gap:var(--space-2)",
                            for m in machines.iter().filter(|m| m.role == role).cloned() {
                                MachineBox { key: "{m.id}", m, at, sel }
                            }
                        }
                    }
                }
                p { class: "note",
                    "{sel_line}. "
                    if let Some(w) = sel_now.clone() {
                        Link {
                            to: Route::Programs {},
                            onclick: move |_| moment.workload.set(Some(w.clone())),
                            "Open in Programs"
                        }
                        " · "
                        Link { to: Route::why(), "Why" }
                        " · "
                        a {
                            href: "#",
                            onclick: move |e| {
                                e.prevent_default();
                                sel.set(None);
                            },
                            "Clear"
                        }
                    }
                }
            }

            Panel {
                title: "Log tail",
                meta: format!("newest first · {seen_n} of {} sample records", TAIL.len()),
                div { style: "display:grid;grid-template-columns:76px minmax(0,1fr);gap:0 var(--space-3);padding:var(--space-2);border-bottom:1px solid var(--line)",
                    span { class: "label", "Time" }
                    span { class: "label", "Record" }
                }
                for (i , r) in tail.into_iter().enumerate() {
                    div {
                        key: "{r.1}",
                        style: "display:grid;grid-template-columns:76px minmax(0,1fr);gap:0 var(--space-3);padding:6px var(--space-2);border-bottom:1px solid var(--line);{newest(i)}",
                        span { class: "mono", {data::clock(r.0)} }
                        span {
                            span { class: "mono", style: "word-break:break-all", {r.1} }
                            span { class: "muted", " · {r.2}" }
                            span { class: "mono xs dim", style: "display:block", {r.3} }
                        }
                    }
                }
                p { class: "note",
                    "Every program, with its holder and lag, is on "
                    Link { to: Route::Programs {}, "Programs" }
                    "."
                }
            }
        }
        p { class: "note",
            "Sample cluster. The position is shared with every page, and the top-bar button returns to live."
        }
    }
}

fn newest(i: usize) -> &'static str {
    if i == 0 {
        "box-shadow:inset 2px 0 0 var(--danger)"
    } else {
        ""
    }
}

#[component]
fn MachineBox(m: Machine, at: u32, sel: Signal<Option<String>>) -> Element {
    let held = data::held(m.id, at);
    let lost = held.is_none();
    let list = held.unwrap_or_default();
    let basis: u32 = match m.cores {
        0..=8 => 170,
        9..=16 => 220,
        17..=24 => 260,
        _ => 300,
    };
    let max_w = f64::from(basis) * 1.6;
    let border = if lost {
        "dashed var(--line-strong)"
    } else {
        "solid var(--line)"
    };
    let fade = if lost { "opacity:.55;" } else { "" };
    // worker-2's figures from before it stopped, when looking back.
    let (cpu, mem) = if m.id == "worker-2" && !lost {
        (Some(data::WORKER_2_BEFORE.0), Some(data::WORKER_2_BEFORE.1))
    } else if lost {
        (None, None)
    } else {
        (m.cpu_pct, m.mem_pct)
    };
    let sel_now = sel.read().clone();
    let serving = matches!(sel_now.as_deref(), Some("temp-alerts" | "line-4-vision"));
    let (note, note_style) = if lost && sel_now.as_deref() == Some("temp-stats") {
        (
            "held temp-stats at epoch 4 until 13:52:07".to_string(),
            NOTE_ON,
        )
    } else if lost {
        (
            "no report since 13:52:02 · lease on temp-stats ran out".to_string(),
            "color:var(--muted)",
        )
    } else if m.role == Role::Executor {
        let what = match sel_now.as_deref() {
            Some(w) if serving => format!("serving {w}"),
            _ => "2 requests in flight".to_string(),
        };
        (
            format!("ninelives:inference/run · {what}"),
            if serving {
                NOTE_ON
            } else {
                "color:var(--muted)"
            },
        )
    } else {
        (String::new(), "color:var(--muted)")
    };
    let slot_text = match m.slots {
        Some(n) => format!("{}/{n}", list.len()),
        None => "none".to_string(),
    };
    let bar = |v: Option<u32>| {
        let w = v.unwrap_or(0);
        let red = if w >= 80 {
            "background:var(--danger)"
        } else {
            ""
        };
        (
            format!("width:{w}%;{red}"),
            v.map_or("none".to_string(), |v| format!("{v}%")),
        )
    };
    let (cpu_w, cpu_t) = bar(cpu);
    let (mem_w, mem_t) = bar(mem);

    rsx! {
        div { style: "flex:1 1 {basis}px;max-width:{max_w}px;border:1px {border};padding:var(--space-3);{fade}",
            div { style: "display:flex;justify-content:space-between;gap:var(--space-2)",
                span { class: "mono strong", {m.id} }
                span { class: "mono xs dim", "{m.cores}c {m.mem_gib}G" }
            }
            div {
                class: "xs mono",
                style: "display:grid;grid-template-columns:34px minmax(0,1fr) 44px;gap:var(--space-1) var(--space-2);align-items:center;margin-top:var(--space-2)",
                span { class: "dim", "slots" }
                div { style: slot_style(m.slots, list.len()) }
                span { style: "text-align:right", {slot_text} }
                span { class: "dim", "cpu" }
                div { class: "bar",
                    i { style: cpu_w }
                }
                span { style: "text-align:right", {cpu_t} }
                span { class: "dim", "mem" }
                div { class: "bar",
                    i { style: mem_w }
                }
                span { style: "text-align:right", {mem_t} }
            }
            div { style: "margin-top:var(--space-2);display:flex;flex-direction:column;gap:2px",
                for (name , epoch) in list.iter().copied() {
                    button {
                        key: "{name}",
                        style: pick_style(sel_now.as_deref() == Some(name)),
                        onclick: move |_| {
                            let next = if sel.peek().as_deref() == Some(name) {
                                None
                            } else {
                                Some(name.to_string())
                            };
                            sel.set(next);
                        },
                        span { class: "swatch", style: "background:var(--series-1)" }
                        span { {name} }
                        span { class: "dim", "e{epoch}" }
                    }
                }
                if !note.is_empty() {
                    span { class: "mono xs", style: note_style, {note} }
                }
            }
        }
    }
}

fn format_gib_mib(mib: u64) -> String {
    if mib >= 1024 {
        let gib = mib as f64 / 1024.0;
        if (gib.round() - gib).abs() < 0.05 {
            format!("{} GiB", gib.round() as u64)
        } else {
            format!("{gib:.1} GiB")
        }
    } else {
        format!("{mib} MiB")
    }
}

fn live_bar_style(used: u64, total: u64) -> String {
    let pct = if total > 0 {
        (used as f64 / total as f64 * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    };
    let red = if pct >= 80.0 {
        "background:var(--danger)"
    } else {
        ""
    };
    format!("width:{pct:.0}%;{red}")
}

#[component]
fn Live() -> Element {
    let feed = use_context::<Feed>();
    let mut moment = use_context::<Moment>();
    let mut sel = use_signal(|| None::<LivePick>);

    let m_read = feed.machines.read();
    let hosts_known = m_read.value().is_some();
    let hosts_stale = m_read.stale();
    let mut hosts: Vec<Host> = m_read.value().cloned().unwrap_or_default();
    drop(m_read);
    hosts.sort_by(|a, b| a.id.cmp(&b.id));

    let w_read = feed.workloads.read();
    let workloads_known = w_read.value().is_some();
    let workloads: Vec<Workload> = w_read.value().cloned().unwrap_or_default();
    drop(w_read);

    let r_read = feed.requests.read();
    let requests_known = r_read.value().is_some();
    let requests: Vec<AuditEntry> = r_read.value().cloned().unwrap_or_default();
    drop(r_read);

    let p_read = feed.placed.read();
    let run_read = feed.runs.read();
    let vms_known = p_read.value().is_some() || run_read.value().is_some();
    let runs_known = run_read.value().is_some();
    let vms = vms::joined(p_read.value(), run_read.value());
    drop(p_read);
    drop(run_read);

    let down: Vec<String> = hosts
        .iter()
        .filter(|h| h.lost)
        .map(|h| h.id.clone())
        .collect();

    let total_hosts = hosts.len();
    let reporting = hosts.iter().filter(|h| !h.lost).count();
    let lost_n = total_hosts.saturating_sub(reporting);
    let draining_n = hosts.iter().filter(|h| !h.lost && h.draining).count();

    let (used_slots, total_slots) = hosts.iter().fold((0usize, 0usize), |(u, t), h| {
        if h.lost {
            return (u, t);
        }
        let cap = match &h.report {
            Report::Read(says) => says.max,
            _ => 0,
        };
        (u.saturating_add(h.holds), t.saturating_add(cap))
    });

    let running_workloads = workloads.iter().filter(|w| w.stand == Stand::Runs).count();
    let need_workloads = workloads
        .iter()
        .filter(|w| w.stand == Stand::NeedsYou)
        .count();
    let waiting_workloads = workloads.iter().filter(|w| w.stand == Stand::Waits).count();

    let vms_total = vms.len();
    let vms_running = vms
        .iter()
        .filter(|v| v.stand(runs_known, &down).word == "running")
        .count();
    let (vm_vcpus_total, vm_mem_mib_total) = vms.iter().fold((0u64, 0u64), |(c, m), v| {
        let Some(wants) = v.run.as_ref().and_then(|r| r.wants()) else {
            return (c, m);
        };
        (
            c.saturating_add(wants.vcpus),
            m.saturating_add(wants.memory_mib),
        )
    });

    let req_total = requests.len();
    let req_done = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Done)
        .count();
    let req_refused = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Refused)
        .count();
    let tail: Vec<AuditEntry> = requests.iter().take(10).cloned().collect();

    let host_sub = if !hosts_known {
        "not known".to_string()
    } else if total_hosts == 0 {
        "no machines reporting yet".to_string()
    } else if lost_n > 0 {
        format!(
            "{lost_n} stopped reporting{}",
            if draining_n > 0 {
                format!(" · {draining_n} draining")
            } else {
                String::new()
            }
        )
    } else if draining_n > 0 {
        format!("{draining_n} draining")
    } else {
        "all reporting".to_string()
    };

    let program_sub = if !workloads_known {
        "not known".to_string()
    } else if workloads.is_empty() {
        "no programs submitted yet".to_string()
    } else if need_workloads > 0 {
        format!("{need_workloads} need an operator")
    } else if waiting_workloads > 0 {
        format!("{waiting_workloads} waiting for a machine")
    } else {
        "all placed".to_string()
    };

    let vm_sub = if !vms_known {
        "not known".to_string()
    } else if vms_total == 0 {
        "none placed yet".to_string()
    } else {
        format!(
            "{vm_vcpus_total} vCPU · {} allocated",
            format_gib_mib(vm_mem_mib_total)
        )
    };

    let req_sub = if !requests_known {
        "not known".to_string()
    } else if req_total == 0 {
        "none yet".to_string()
    } else {
        format!("{req_done} accepted · {req_refused} refused")
    };

    let totals = if vms_total > 0 {
        format!(
            "{reporting} of {total_hosts} reporting · {used_slots}/{total_slots} lease slots · {vms_running}/{vms_total} VMs running"
        )
    } else {
        format!("{reporting} of {total_hosts} reporting · {used_slots}/{total_slots} lease slots")
    };

    let sel_now = sel.read().clone();
    let sel_summary = match &sel_now {
        None => "Press a program or virtual machine to inspect it".to_string(),
        Some(LivePick::Program(name)) => {
            if let Some(w) = workloads.iter().find(|w| w.name == *name) {
                format!(
                    "{} · held by {} at epoch {} ({})",
                    w.name, w.holder, w.epoch, w.state
                )
            } else {
                format!("{name} · no longer in the latest read")
            }
        }
        Some(LivePick::Vm(name)) => {
            if let Some(v) = vms.iter().find(|v| v.name == *name) {
                let st = v.stand(runs_known, &down);
                let on = v.host().unwrap_or("unplaced");
                if let Some(wants) = v.run.as_ref().and_then(|r| r.wants()) {
                    format!(
                        "{} · {} on {} ({} vCPU, {})",
                        v.name,
                        st.word,
                        on,
                        wants.vcpus,
                        format_gib_mib(wants.memory_mib)
                    )
                } else {
                    format!("{} · {} on {}", v.name, st.word, on)
                }
            } else {
                format!("{name} · no longer in the latest read")
            }
        }
    };

    let notices = feed.notices();

    rsx! {
        PageHead {
            title: "Cluster",
            lede: "Which machines are reporting now, what programs and virtual machines each runs, and the latest requests.",
        }

        for n in notices {
            ReadNotice { key: "{n.title}", notice: Some(n) }
        }

        div { class: "kpis",
            Kpi {
                label: "Machines reporting",
                value: if hosts_known { reporting.to_string() } else { "–".to_string() },
                small: if hosts_known { Some(format!("of {total_hosts}")) } else { None },
                hero: "primary",
                span { class: if lost_n > 0 { "bad" } else { "" }, {host_sub} }
            }
            Kpi {
                label: "Programs placed",
                value: if workloads_known { running_workloads.to_string() } else { "–".to_string() },
                small: if workloads_known { Some(format!("of {}", workloads.len())) } else { None },
                span { class: if need_workloads > 0 { "bad" } else { "" }, {program_sub} }
            }
            Kpi {
                label: "Virtual machines",
                value: if vms_known { vms_running.to_string() } else { "–".to_string() },
                small: if vms_known { Some(format!("of {vms_total}")) } else { None },
                {vm_sub}
            }
            Kpi {
                label: "Recent requests",
                value: if requests_known { req_total.to_string() } else { "–".to_string() },
                {req_sub}
            }
        }

        div { class: "cols",
            Panel { title: "Machines", meta: totals,
                if !hosts_known {
                    p { class: "muted", style: "margin:0", "Waiting for the cluster's machine list." }
                } else if hosts.is_empty() {
                    p { class: "muted", style: "margin:0", "No machines are reporting to this cluster yet." }
                } else {
                    for group in LIVE_GROUPS {
                        {
                            let members: Vec<Host> = hosts
                                .iter()
                                .filter(|h| host_group(h) == group)
                                .cloned()
                                .collect();
                            if members.is_empty() {
                                rsx! {}
                            } else {
                                rsx! {
                                    div { key: "{group}", style: "margin-bottom:var(--space-4)",
                                        div { class: "label", style: "margin-bottom:var(--space-2)", "{group}" }
                                        div { style: "display:flex;flex-wrap:wrap;gap:var(--space-2)",
                                            for h in members {
                                                {
                                                    let held_programs: Vec<Workload> = workloads
                                                        .iter()
                                                        .filter(|w| w.holder == h.id)
                                                        .cloned()
                                                        .collect();
                                                    let host_vms: Vec<Vm> = vms
                                                        .iter()
                                                        .filter(|v| v.host() == Some(h.id.as_str()))
                                                        .cloned()
                                                        .collect();
                                                    rsx! {
                                                        LiveMachineBox {
                                                            key: "{h.id}",
                                                            host: h,
                                                            stale: hosts_stale,
                                                            programs: held_programs,
                                                            vms: host_vms,
                                                            runs_known,
                                                            down: down.clone(),
                                                            sel,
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
                    p { class: "note",
                        "{sel_summary}. "
                        match sel_now.clone() {
                            Some(LivePick::Program(name)) => {
                                let written = workloads
                                    .iter()
                                    .find(|w| w.name == name)
                                    .and_then(|w| w.written.clone());
                                rsx! {
                                    Link {
                                        to: Route::Programs {},
                                        onclick: move |_| moment.workload.set(Some(name.clone())),
                                        "Open in Programs"
                                    }
                                    if let Some(from) = written {
                                        " · "
                                        Link { to: Route::Why { from }, "Why" }
                                    }
                                    " · "
                                    a {
                                        href: "#",
                                        onclick: move |e| {
                                            e.prevent_default();
                                            sel.set(None);
                                        },
                                        "Clear"
                                    }
                                }
                            }
                            Some(LivePick::Vm(name)) => rsx! {
                                Link {
                                    to: Route::Resource {
                                        noun: "vm".to_string(),
                                        name,
                                    },
                                    "Open virtual machine"
                                }
                                " · "
                                a {
                                    href: "#",
                                    onclick: move |e| {
                                        e.prevent_default();
                                        sel.set(None);
                                    },
                                    "Clear"
                                }
                            },
                            None => rsx! {},
                        }
                    }
                }
            }

            Panel {
                title: "Log tail",
                meta: if requests_known {
                    format!("newest first · UTC · {} observed", req_total)
                } else {
                    "requests".to_string()
                },
                if !requests_known {
                    p { class: "muted", style: "margin:0", "Waiting for the request log." }
                } else if tail.is_empty() {
                    p { class: "muted", style: "margin:0", "No cluster requests recorded yet." }
                } else {
                    div { style: "display:grid;grid-template-columns:68px minmax(0,1fr);gap:0 var(--space-3);padding:var(--space-2);border-bottom:1px solid var(--line)",
                        span { class: "label", "Time" }
                        span { class: "label", "Request" }
                    }
                    div {
                        tabindex: "0",
                        role: "region",
                        "aria-label": "Cluster request log",
                        style: "max-height:540px;overflow-y:auto;overflow-x:hidden",
                        for (i , e) in tail.into_iter().enumerate() {
                            {
                                let full_time = stamp(e.at_ms);
                                let clock = clock_utc(e.at_ms);
                                let who_short = short_principal(&e.who);
                                let accent = match (i == 0, e.outcome) {
                                    (_, Outcome::Refused) => "box-shadow:inset 2px 0 0 var(--danger);",
                                    (true, Outcome::Done) => "box-shadow:inset 2px 0 0 var(--ok);",
                                    (true, _) => "box-shadow:inset 2px 0 0 var(--accent);",
                                    _ => "",
                                };
                                rsx! {
                                    div {
                                        key: "{e.source.name()}-{e.seq}",
                                        style: "display:grid;grid-template-columns:68px minmax(0,1fr);gap:0 var(--space-3);padding:8px var(--space-2);border-bottom:1px solid var(--line);align-items:start;{accent}",
                                        span {
                                            class: "mono xs dim",
                                            style: "white-space:nowrap;padding-top:2px",
                                            title: "{full_time}",
                                            "{clock}"
                                        }
                                        div { style: "min-width:0;overflow-wrap:anywhere",
                                            div { style: "display:flex;align-items:flex-start;justify-content:space-between;gap:8px;min-width:0",
                                                span { style: "min-width:0;overflow-wrap:anywhere;line-height:1.35",
                                                    span { class: "mono strong", "{e.what}" }
                                                    if !e.object.is_empty() {
                                                        span { class: "mono muted", " {e.object}" }
                                                    }
                                                }
                                                span {
                                                    class: match e.outcome {
                                                        Outcome::Refused => "chip danger",
                                                        Outcome::Done => "chip ok",
                                                        Outcome::Waiting | Outcome::Unknown => "chip",
                                                    },
                                                    style: "flex-shrink:0",
                                                    "{e.outcome.name()}"
                                                }
                                            }
                                            div { class: "mono xs dim", style: "margin-top:3px;min-width:0;overflow-wrap:anywhere;line-height:1.45",
                                                span { title: "{e.who}", "{who_short}" }
                                                if !e.detail.is_empty() {
                                                    " · {e.detail}"
                                                }
                                                if let Some(from) = e.why {
                                                    " · "
                                                    Link { to: Route::Why { from: from.clone() }, "{from}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                p { class: "note",
                    "Every request is on "
                    Link { to: Route::Activity {}, "Requests" }
                    ", and every program on "
                    Link { to: Route::Programs {}, "Programs" }
                    "."
                }
            }
        }

        crate::telemetry::ClusterTelemetrySection { compact: true }

        p { class: "note",
            "Live view from this cluster's nodes cache, workloads cache, VM placement, request log, and figures Prometheus telemetry. Historical lease replay is only available in the sample cluster."
        }
    }
}

#[component]
fn LiveMachineBox(
    host: Host,
    stale: bool,
    programs: Vec<Workload>,
    vms: Vec<Vm>,
    runs_known: bool,
    down: Vec<String>,
    mut sel: Signal<Option<LivePick>>,
) -> Element {
    let (_, dot, word) = live_machine::state(&host);
    let lost = host.lost;
    let border = if lost {
        "dashed var(--line-strong)"
    } else {
        "solid var(--line)"
    };
    let fade = if lost { "opacity:.6;" } else { "" };

    let (slots_cap, cores, mem_bytes, version) = match &host.report {
        Report::Read(says) => (
            u32::try_from(says.max).ok().filter(|n| *n > 0),
            says.cores,
            says.memory_bytes,
            Some(says.version.as_str()),
        ),
        _ => (None, None, None, None),
    };

    let hw_text = match (cores, mem_bytes) {
        (Some(c), Some(b)) => format!("{c}c {}", crate::run::size(b)),
        (Some(c), None) => format!("{c}c"),
        (None, Some(b)) => crate::run::size(b),
        (None, None) => version.unwrap_or(word).to_string(),
    };

    let slot_text = match slots_cap {
        Some(n) => format!("{}/{n}", host.holds),
        None => format!("{}", host.holds),
    };

    let (vm_vcpus, vm_mem_mib) = vms.iter().fold((0u64, 0u64), |(c, m), v| {
        let Some(wants) = v.run.as_ref().and_then(|r| r.wants()) else {
            return (c, m);
        };
        (
            c.saturating_add(wants.vcpus),
            m.saturating_add(wants.memory_mib),
        )
    });

    let sel_now = sel.read().clone();

    rsx! {
        div { style: "flex:1 1 220px;max-width:340px;border:1px {border};padding:var(--space-3);{fade}",
            div { style: "display:flex;justify-content:space-between;align-items:baseline;gap:var(--space-2)",
                span {
                    span { class: if stale { "t-dot dim" } else { "t-dot {dot}" } }
                    " "
                    Link {
                        class: "mono strong",
                        to: Route::Node { id: host.id.clone() },
                        "{host.id}"
                    }
                }
                span { class: "mono xs dim", {hw_text} }
            }
            div {
                class: "xs mono",
                style: "display:grid;grid-template-columns:40px minmax(0,1fr) 56px;gap:var(--space-1) var(--space-2);align-items:center;margin-top:var(--space-2)",
                span { class: "dim", "slots" }
                div { style: slot_style(slots_cap, host.holds) }
                span { style: "text-align:right", {slot_text} }
                if !vms.is_empty() {
                    if let Some(c) = cores.filter(|c| *c > 0) {
                        span { class: "dim", "vCPU" }
                        div { class: "bar",
                            i { style: live_bar_style(vm_vcpus, u64::from(c)) }
                        }
                        span { style: "text-align:right", "{vm_vcpus}/{c}" }
                    }
                    if let Some(b) = mem_bytes.filter(|b| *b > 0) {
                        {
                            let total_mib = b / (1024 * 1024);
                            rsx! {
                                span { class: "dim", "RAM" }
                                div { class: "bar",
                                    i { style: live_bar_style(vm_mem_mib, total_mib) }
                                }
                                span { style: "text-align:right", "{format_gib_mib(vm_mem_mib)}" }
                            }
                        }
                    }
                }
            }
            div { style: "margin-top:var(--space-2);display:flex;flex-direction:column;gap:2px",
                for w in programs {
                    {
                        let pick = LivePick::Program(w.name.clone());
                        let on = sel_now.as_ref() == Some(&pick);
                        let name = w.name.clone();
                        rsx! {
                            button {
                                key: "prog-{w.name}",
                                style: pick_style(on),
                                onclick: move |_| {
                                    let target = LivePick::Program(name.clone());
                                    let next = if sel.peek().as_ref() == Some(&target) {
                                        None
                                    } else {
                                        Some(target)
                                    };
                                    sel.set(next);
                                },
                                span { class: "swatch", style: "background:var(--series-1)" }
                                span { "{w.name}" }
                                span { class: "dim", "e{w.epoch}" }
                            }
                        }
                    }
                }
                for v in vms {
                    {
                        let pick = LivePick::Vm(v.name.clone());
                        let on = sel_now.as_ref() == Some(&pick);
                        let st = v.stand(runs_known, &down);
                        let name = v.name.clone();
                        rsx! {
                            button {
                                key: "vm-{v.name}",
                                style: pick_style(on),
                                onclick: move |_| {
                                    let target = LivePick::Vm(name.clone());
                                    let next = if sel.peek().as_ref() == Some(&target) {
                                        None
                                    } else {
                                        Some(target)
                                    };
                                    sel.set(next);
                                },
                                span { class: "swatch", style: "background:var(--accent-2)" }
                                span { "vm:{v.name}" }
                                span { class: if st.dot == "bad" { "bad" } else { "dim" }, "{st.word}" }
                            }
                        }
                    }
                }
                if lost {
                    span { class: "mono xs", style: "color:var(--muted)",
                        "{word} · {live_machine::last_seen(&host, stale)}"
                    }
                } else if host.draining {
                    span { class: "mono xs", style: "color:var(--muted)", "draining" }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn marker(events: &[u32]) -> Marker {
        Marker {
            events: events.to_vec(),
            short: "",
            title: String::new(),
        }
    }

    #[test]
    fn events_too_close_to_press_apart_share_a_marker() {
        let found = markers(&EVENTS);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].events, [LOST_S, MOVED_S]);
        assert!(found[0].title.contains("stops reporting"));
        assert!(found[0].title.contains("epoch 5"));
        assert!(found[1].first() - found[0].last() >= NEAR_S);
    }

    #[test]
    fn pressing_a_marker_reaches_each_of_its_events() {
        let shared = marker(&[700, 720, 760]);
        assert_eq!(shared.press(SPAN_S), 700);
        assert_eq!(shared.press(710), 700);
        assert_eq!(shared.press(700), 720);
        assert_eq!(shared.press(720), 760);
        assert_eq!(shared.press(760), 700);
        assert_eq!(marker(&[700]).press(700), 700);
    }

    #[test]
    fn a_label_runs_over_none_of_its_markers_lines() {
        // Right of the last line, or left of the first near the right edge.
        assert_eq!(marker(&[700, 740]).line(), 740);
        assert_eq!(marker(&[1200, 1240]).line(), 1200);
        let across = marker(&[960, 1010]);
        assert!(across.label_left());
        assert_eq!(across.line(), 960);
        assert!(across.style().starts_with("right:"));
    }

    #[test]
    fn host_group_classifies_live_and_sample_nodes() {
        let mk = |id: &str, group: &str| Host {
            id: id.to_string(),
            group: group.to_string(),
            lost: false,
            word: String::new(),
            draining: false,
            holds: 0,
            report: Report::Gone { seen: None },
        };
        assert_eq!(host_group(&mk("core-1", "Machines")), "Core");
        assert_eq!(host_group(&mk("storage-1", "Machines")), "Storage");
        assert_eq!(host_group(&mk("compute-1", "Machines")), "Workers");
        assert_eq!(host_group(&mk("worker-3", "Machines")), "Workers");
        assert_eq!(host_group(&mk("node-a", "Machines")), "Machines");
        assert_eq!(
            host_group(&mk("gpu-1", "Effect executors")),
            "Effect executors"
        );
    }
}
