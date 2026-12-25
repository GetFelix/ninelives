//! Cluster: which machines are up and what each one runs, at any moment of
//! the timeline.

use dioxus::prelude::*;

use super::PageHead;
use crate::data::{self, ADMIT_S, EVENTS, LOST_S, MOVED_S, Machine, Role, SPAN_S, TAIL};
use crate::ui::{Kpi, Panel};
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
            let fill = used as f64 / f64::from(n) * 100.0;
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

#[component]
pub(crate) fn Cluster() -> Element {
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
        None => "Press a workload in a machine to see where it ran".to_string(),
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
            actions: rsx! {
                Link { class: "btn", to: Route::Capacity {}, "Capacity" }
            },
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
                label: "Workloads placed",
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
            meta: "13:40:00 to 14:05:00 · one cell per 30 s · shade = workloads held".to_string(),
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
                "1 workload   "
                span { class: "swatch", style: "background:var(--series-1)" }
                "2 workloads   "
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
                            to: Route::Workloads {},
                            onclick: move |_| moment.workload.set(Some(w.clone())),
                            "Open in Workloads"
                        }
                        " · "
                        Link { to: Route::Why {}, "Why" }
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
                    "Every workload, with its holder and lag, is on "
                    Link { to: Route::Workloads {}, "Workloads" }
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
}
