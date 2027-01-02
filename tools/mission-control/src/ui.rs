//! The design language's components, as the mockup draws them: KPI cards,
//! panels, gauges, the donut, sparklines and the area chart.

use dioxus::prelude::*;

use crate::chart;
use crate::feed::Notice;

/// A KPI card. `hero` is `"primary"` or `"secondary"` for accent-hairline cards,
/// and `tone` is `"ok"`, `"warn"`, or `"danger"` for semantic status accents.
#[component]
pub(crate) fn Kpi(
    label: String,
    value: String,
    #[props(default)] small: Option<String>,
    #[props(default)] hero: Option<&'static str>,
    #[props(default)] tone: Option<&'static str>,
    #[props(default)] spark: Option<Vec<f64>>,
    children: Element,
) -> Element {
    let class = if hero.is_some() { "kpi hero" } else { "kpi" };
    rsx! {
        div { class, "data-hero": hero, "data-tone": tone,
            span { class: "label", {label} }
            span { class: "stat-value",
                {value}
                if let Some(s) = small {
                    small { {s} }
                }
            }
            span { class: "kpi-sub", {children} }
            if let Some(values) = spark.filter(|v| !v.is_empty()) {
                {
                    let end = chart::spark_end(&values);
                    let stroke = match tone {
                        Some("danger") => "var(--danger)",
                        Some("warn") => "var(--warn)",
                        Some("ok") => "var(--ok)",
                        _ => "var(--series-1)",
                    };
                    rsx! {
                        svg {
                            view_box: "0 0 100 32",
                            preserve_aspect_ratio: "none",
                            "aria-hidden": "true",
                            polygon {
                                points: chart::spark_area(&values),
                                style: "fill:{stroke};fill-opacity:0.12",
                            }
                            polyline {
                                points: chart::spark(&values),
                                fill: "none",
                                style: "stroke:{stroke}",
                                stroke_width: "1.6",
                                stroke_linecap: "round",
                                stroke_linejoin: "round",
                                vector_effect: "non-scaling-stroke",
                            }
                            if let Some((ex, ey)) = end {
                                circle {
                                    cx: "{ex:.1}",
                                    cy: "{ey:.1}",
                                    r: "2.2",
                                    style: "fill:{stroke}",
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Says that what is below is old or missing, and why. Nothing when it is
/// current.
#[component]
pub(crate) fn ReadNotice(#[props(!optional)] notice: Option<Notice>) -> Element {
    let Some(n) = notice else {
        return rsx! {};
    };
    rsx! {
        div {
            class: if n.bad { "callout" } else { "callout calm" },
            role: "status",
            style: "margin-bottom:var(--space-3)",
            span { class: "strong", {n.title} }
            " {n.detail}"
        }
    }
}

/// A titled panel. `meta` sits at the right of the heading.
#[component]
pub(crate) fn Panel(
    title: String,
    #[props(default)] meta: Option<String>,
    #[props(default)] meta_link: Option<crate::Route>,
    #[props(default)] style: Option<String>,
    children: Element,
) -> Element {
    rsx! {
        section { class: "panel", style,
            div { class: "panel-head",
                h2 { class: "panel-title", {title} }
                match (meta, meta_link) {
                    (Some(m), Some(to)) => rsx! { Link { class: "panel-meta", to, {m} } },
                    (Some(m), None) => rsx! { span { class: "panel-meta", {m} } },
                    _ => rsx! {},
                }
            }
            {children}
        }
    }
}

/// A 240° gauge. For utilization gauges (`higher_is_better = false`), it turns
/// red with a chip at 80% or more. For availability/health gauges
/// (`higher_is_better = true`, e.g. "Machines up"), 100% is green and below 80%
/// is red.
#[component]
pub(crate) fn Gauge(
    label: String,
    pct: u32,
    sub: String,
    #[props(default = false)] higher_is_better: bool,
) -> Element {
    let danger = if higher_is_better {
        pct < 80
    } else {
        pct >= 80
    };
    let stroke = if danger {
        "var(--danger)"
    } else if higher_is_better {
        if pct >= 100 {
            "var(--ok)"
        } else {
            "var(--warn)"
        }
    } else {
        "var(--series-1)"
    };
    let chip_text = if higher_is_better {
        "Below 80%"
    } else {
        "80% or more"
    };
    let aria = format!("{label} {pct}%, {sub}");
    rsx! {
        div { class: "gauge",
            div { class: "gauge-dial",
                svg { view_box: "0 0 120 100", role: "img", "aria-label": aria,
                    path {
                        d: chart::GAUGE_ARC,
                        fill: "none",
                        style: "stroke:var(--inset-strong);stroke-width:var(--gauge-stroke)",
                        stroke_linecap: "round",
                    }
                    path {
                        d: chart::GAUGE_ARC,
                        fill: "none",
                        style: "stroke:{stroke};stroke-width:var(--gauge-stroke)",
                        stroke_linecap: "round",
                        stroke_dasharray: chart::gauge_dash(f64::from(pct)),
                    }
                }
                div { class: "gauge-value",
                    "{pct}"
                    small { "%" }
                }
            }
            div { class: "label", {label} }
            div { class: "xs muted", {sub} }
            if danger {
                " "
                span { class: "chip danger", style: "height:20px", "{chip_text}" }
            }
        }
    }
}

/// One part of a donut: label, count and colour.
#[derive(Clone, PartialEq)]
pub(crate) struct Part {
    pub(crate) label: &'static str,
    pub(crate) count: u32,
    pub(crate) color: &'static str,
}

/// A donut with the total in the middle and a legend beside it.
#[component]
pub(crate) fn Donut(parts: Vec<Part>, noun: String) -> Element {
    let total: u32 = parts.iter().map(|p| p.count).fold(0, u32::saturating_add);
    let shares: Vec<f64> = parts.iter().map(|p| f64::from(p.count)).collect();
    let segs = chart::donut(&shares);
    let rows: Vec<(Part, (String, String))> = parts.iter().cloned().zip(segs).collect();
    let pct = |n: u32| (f64::from(n) / f64::from(total.max(1)) * 100.0).round();
    rsx! {
        div { style: "display:flex;flex-wrap:wrap;align-items:center;gap:var(--space-5)",
            div { style: "position:relative;width:140px;height:140px;flex:none",
                svg {
                    view_box: "0 0 100 100",
                    width: "140",
                    height: "140",
                    role: "img",
                    "aria-label": "{noun} by state",
                    circle {
                        cx: "50",
                        cy: "50",
                        r: "40",
                        fill: "none",
                        style: "stroke:var(--line)",
                        stroke_width: "12",
                    }
                    for (part , (dash , off)) in rows.iter().cloned() {
                        circle {
                            key: "{part.label}",
                            cx: "50",
                            cy: "50",
                            r: "40",
                            fill: "none",
                            style: "stroke:{part.color}",
                            stroke_width: "12",
                            stroke_dasharray: dash,
                            stroke_dashoffset: off,
                            transform: "rotate(-90 50 50)",
                        }
                    }
                }
                div { style: "position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center",
                    span {
                        class: "kpi-value",
                        style: "font-size:var(--text-2xl);line-height:28px",
                        "{total}"
                    }
                    span { class: "muted xs", "{noun}" }
                }
            }
            div {
                class: "legend",
                style: "flex-direction:column;gap:var(--space-2);font-size:var(--text-md);line-height:20px",
                for (part , _) in rows.into_iter() {
                    span { key: "{part.label}",
                        i { class: "ring", style: "border-color:{part.color}" }
                        "{part.label} "
                        span { class: "strong", "{part.count}" }
                        " "
                        span { class: "muted", "{pct(part.count)}%" }
                    }
                }
            }
        }
    }
}

/// A filled line chart on a fixed scale, drawn the specimen's way: a smooth
/// line over a fading fill, and, when `peak_unit` is given, a glowing dot on
/// the highest point with a "Max" label above it.
#[component]
pub(crate) fn AreaChart(
    values: Vec<f64>,
    lo: f64,
    hi: f64,
    x_labels: Vec<&'static str>,
    id: &'static str,
    #[props(default = "var(--series-1)")] color: &'static str,
    #[props(default)] peak_unit: Option<&'static str>,
    /// How many readings the time axis holds, when `values` may stop short
    /// of its end (a machine that stopped reporting). The line then ends
    /// where the readings do, and the axis keeps its whole span.
    #[props(default)]
    slots: Option<usize>,
) -> Element {
    const W: f64 = 600.0;
    const H: f64 = 160.0;
    // Room above the plot for the Max label.
    const TOP: f64 = 38.0;
    let mut hover = use_signal(|| None::<usize>);
    let w = chart::span(values.len(), slots, W);
    let line = chart::smooth(&values, w, H, lo, hi);
    let fill = chart::smooth_area(&values, w, H, lo, hi);
    let peak = peak_unit.and_then(|unit| {
        chart::peak(&values, w, H, lo, hi).map(|(x, y, v)| {
            // Keep the label inside the chart at either end.
            let lx = x.clamp(44.0, W - 44.0);
            (x, y, lx, format!("Max {v:.1} {unit}"))
        })
    });
    let terminal = values
        .len()
        .checked_sub(1)
        .and_then(|last| chart::point(&values, last, w, H, lo, hi));
    let hovered = hover().and_then(|i| {
        let (x, y, v) = chart::point(&values, i, w, H, lo, hi)?;
        let unit = peak_unit.unwrap_or("");
        let label = if unit.is_empty() {
            format!("{v:.1}")
        } else {
            format!("{v:.1} {unit}")
        };
        let slot_label = if x_labels.len() >= 2 && values.len() > 1 {
            let frac = i as f64 / values.len().saturating_sub(1) as f64;
            if frac <= 0.15 {
                x_labels.first().copied().unwrap_or("")
            } else if frac >= 0.85 {
                x_labels.last().copied().unwrap_or("")
            } else if x_labels.len() >= 3 && (0.35..=0.65).contains(&frac) {
                x_labels.get(1).copied().unwrap_or("")
            } else {
                ""
            }
        } else {
            ""
        };
        Some((i, x, y, label, slot_label))
    });
    let slice_count = values.len().max(1);
    let slice_w = w / slice_count as f64;
    let glow = format!("{id}-glow");
    rsx! {
        div { class: "chart-wrap",
            div { class: "chart-readout",
                if let Some((idx, _, _, val_label, slot_label)) = &hovered {
                    span { class: "chip mono",
                        if slot_label.is_empty() {
                            {format!("#{} · {val_label}", idx.saturating_add(1))}
                        } else {
                            "{slot_label} · {val_label}"
                        }
                    }
                } else if let Some((_, _, v)) = terminal {
                    span { class: "mono xs muted",
                        match peak_unit {
                            Some(unit) => format!("latest {v:.1} {unit}"),
                            None => format!("latest {v:.1}"),
                        }
                    }
                }
            }
            svg {
                view_box: "0 0 600 198",
                style: "width:100%;height:auto;display:block;overflow:visible",
                role: "img",
                "aria-label": "Chart",
                onmouseleave: move |_| hover.set(None),
                defs {
                    linearGradient { id, x1: "0", x2: "0", y1: "0", y2: "1",
                        stop { offset: "0", style: "stop-color:{color};stop-opacity:var(--area-top)" }
                        stop { offset: "1", style: "stop-color:{color};stop-opacity:0" }
                    }
                    filter { id: "{glow}",
                        feGaussianBlur { std_deviation: "3" }
                    }
                }
                g { transform: "translate(0 {TOP})",
                    for y in ["10", "57", "103", "150"] {
                        line {
                            key: "{y}",
                            x1: "0",
                            x2: "600",
                            y1: y,
                            y2: y,
                            style: "stroke:var(--grid)",
                            stroke_width: "1",
                        }
                    }
                    path { d: fill, fill: "url(#{id})" }
                    path {
                        d: line,
                        fill: "none",
                        style: "stroke:{color}",
                        stroke_width: "2",
                        stroke_linecap: "round",
                    }
                    if let Some((tx, ty, _)) = terminal {
                        circle {
                            cx: "{tx:.1}",
                            cy: "{ty:.1}",
                            r: "6",
                            opacity: ".35",
                            style: "fill:{color}",
                            filter: "url(#{glow})",
                        }
                        circle {
                            cx: "{tx:.1}",
                            cy: "{ty:.1}",
                            r: "3",
                            style: "fill:{color}",
                        }
                    }
                    if let Some((x, y, lx, label)) = peak {
                        circle {
                            cx: "{x:.1}",
                            cy: "{y:.1}",
                            r: "9",
                            opacity: ".5",
                            style: "fill:{color}",
                            filter: "url(#{glow})",
                        }
                        circle {
                            cx: "{x:.1}",
                            cy: "{y:.1}",
                            r: "5",
                            style: "fill:var(--card);stroke:{color}",
                            stroke_width: "3",
                        }
                        rect {
                            x: "{lx - 42.0:.1}",
                            y: "{y - 38.0:.1}",
                            width: "84",
                            height: "24",
                            rx: "6",
                            style: "fill:var(--accent)",
                        }
                        path {
                            d: "M{x - 5.0:.1} {y - 14.0:.1} l5 6 l5 -6z",
                            style: "fill:var(--accent)",
                        }
                        text {
                            x: "{lx:.1}",
                            y: "{y - 21.5:.1}",
                            text_anchor: "middle",
                            style: "fill:var(--on-accent);font:var(--weight-bold) 12px var(--font-sans)",
                            {label}
                        }
                    }
                    if let Some((_, hx, hy, _, _)) = &hovered {
                        line {
                            x1: "{hx:.1}",
                            y1: "4",
                            x2: "{hx:.1}",
                            y2: "156",
                            style: "stroke:var(--accent-ink)",
                            stroke_width: "1",
                            stroke_dasharray: "3 3",
                            pointer_events: "none",
                        }
                        circle {
                            cx: "{hx:.1}",
                            cy: "{hy:.1}",
                            r: "7",
                            opacity: ".45",
                            style: "fill:{color}",
                            filter: "url(#{glow})",
                            pointer_events: "none",
                        }
                        circle {
                            cx: "{hx:.1}",
                            cy: "{hy:.1}",
                            r: "4",
                            style: "fill:var(--card);stroke:{color}",
                            stroke_width: "2.5",
                            pointer_events: "none",
                        }
                    }
                    for i in 0..values.len() {
                        rect {
                            key: "hit-{i}",
                            x: "{i as f64 * slice_w:.1}",
                            y: "0",
                            width: "{slice_w.max(2.0):.1}",
                            height: "{H:.1}",
                            fill: "transparent",
                            onmouseenter: move |_| hover.set(Some(i)),
                        }
                    }
                }
            }
            div {
                class: "xs muted",
                style: "display:flex;justify-content:space-between;margin-top:var(--space-1)",
                for l in x_labels.iter().copied() {
                    span { {l} }
                }
            }
        }
    }
}

/// A plain progress bar, red at 80% or more.
#[component]
pub(crate) fn Bar(pct: f64) -> Element {
    let class = if pct >= 80.0 { "bar warn" } else { "bar" };
    rsx! {
        div { class,
            i { style: "width:{pct}%" }
        }
    }
}

/// A wide table's own sideways scroll, so the page never needs one. The keyboard
/// scrolls it once it has focus, and `label` is what a screen reader calls it.
#[component]
pub(crate) fn Scroll(label: String, children: Element) -> Element {
    rsx! {
        div {
            class: "scroll",
            role: "region",
            "aria-label": label,
            tabindex: "0",
            {children}
        }
    }
}

/// `volumes` as `Volumes`, for a name a plugin declares in lower case.
pub(crate) fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}
