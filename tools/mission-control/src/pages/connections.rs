//! Connections: what feeds what, drawn from what the programs' specs say, what
//! goes to the one picked, and the way to feed one program from another
//! (docs/components/connecting.md).

use dioxus::prelude::*;
use nl_library::Entry;
use nl_library::entry::{Kind, Source};
use nl_library::start::USUAL_OUTPUT;

use super::PageHead;
use super::source::{Finds, Newest, finds};
use crate::Route;
use crate::data::{Stand, Workload};
use crate::feed::Feed;
use crate::library;
use crate::links::{self, Drawing, Edge, Node, Read, What};
use crate::peek::{Peek, use_peek};
use crate::ui::{Panel, ReadNotice, Scroll};

/// The size of a node and what is between two, in CSS pixels.
const WIDE: usize = 208;
const HIGH: usize = 84;
const ACROSS: usize = 104;
const DOWN: usize = 20;
/// Above the first row, where the name of an output on its line can be.
const EDGE: usize = 16;

fn left(col: usize) -> usize {
    col.saturating_mul(WIDE.saturating_add(ACROSS))
}

fn top(row: usize) -> usize {
    row.saturating_mul(HIGH.saturating_add(DOWN))
        .saturating_add(EDGE)
}

/// The line of an edge, from the right of one node to the left of the other,
/// and where the name of its output goes.
fn line(from: &Node, to: &Node) -> (String, usize, usize) {
    let (x1, y1) = (
        left(from.col).saturating_add(WIDE),
        top(from.row).saturating_add(HIGH / 2),
    );
    let (x2, y2) = (left(to.col), top(to.row).saturating_add(HIGH / 2));
    let (c1, c2) = (x1.saturating_add(ACROSS / 2), x2.saturating_sub(ACROSS / 2));
    // It names the line where it leaves the others, close to who reads it.
    (
        format!("M{x1} {y1} C{c1} {y1} {c2} {y2} {x2} {y2}"),
        x2.saturating_sub(12),
        y2.saturating_sub(8),
    )
}

#[component]
pub(crate) fn Connections(from: String) -> Element {
    let feed = use_context::<Feed>();
    let nav = use_navigator();
    let mut words = use_signal(String::new);
    let mut picked = use_signal(|| None::<String>);
    let mut asked = use_signal(|| false);

    let read = feed.workloads.read();
    let notice = read.notice("programs");
    let all = read.value().cloned().unwrap_or_default();
    drop(read);
    let drawing = Drawing::of(&all, &words.read());
    let entries = use_hook(library::sample);
    let connecting = asked() || !from.is_empty();
    let shown = picked.read().clone().or_else(|| first(&drawing));
    let detail = shown.and_then(|id| all.iter().find(|w| w.name == id).cloned());
    let some = drawing.of > 0;
    let cut = drawing.drawn < drawing.of;
    let between = drawing.edges.iter().filter(|e| fed(&drawing, e)).count();
    rsx! {
        PageHead {
            title: "Connections",
            lede: "What feeds what. Press + on an app to send its output to another one.",
            actions: rsx! {
                if some && !connecting {
                    button { class: "btn primary", onclick: move |_| asked.set(true), "Connect two apps" }
                }
            },
        }
        ReadNotice { notice }
        if connecting && some {
            Connect {
                key: "{from}",
                from: from.clone(),
                all: all.clone(),
                entries: entries.clone(),
                oncancel: move |(): ()| {
                    asked.set(false);
                    nav.replace(Route::Connections { from: String::new() });
                },
            }
        }
        if some {
            Panel {
                title: counted(drawing.of, between, cut),
                meta: "Records flow left to right".to_string(),
                if cut || !words.read().is_empty() {
                    div { class: "toolbar",
                        input {
                            class: "input filter",
                            r#type: "search",
                            placeholder: "Find an app",
                            "aria-label": "Find an app",
                            oninput: move |e| words.set(e.value()),
                        }
                        span { class: "xs muted", role: "status",
                            "Showing {drawing.drawn} of {drawing.of}"
                        }
                    }
                }
                if drawing.nodes.is_empty() {
                    p { "No app’s name holds that." }
                } else {
                    Map {
                        drawing: drawing.clone(),
                        all: all.clone(),
                        entries: entries.clone(),
                        on: detail.as_ref().map(|w| w.name.clone()),
                        onpick: move |id: String| picked.set(Some(id)),
                    }
                }
            }
        }
        if let Some(w) = detail {
            Detail { key: "{w.name}", w, all, entries }
        }
    }
}

/// The first program that another one feeds.
fn first(drawing: &Drawing) -> Option<String> {
    let edge = drawing.edges.iter().find(|e| fed(drawing, e))?;
    Some(drawing.nodes.get(edge.to)?.name.clone())
}

/// Whether a program writes what the edge stands for.
fn fed(drawing: &Drawing, edge: &Edge) -> bool {
    let from = drawing.nodes.get(edge.from);
    from.is_some_and(|n| n.what != What::Stream)
}

fn counted(apps: usize, between: usize, cut: bool) -> String {
    let one = |n: usize, what: &str| {
        if n == 1 {
            format!("1 {what}")
        } else {
            format!(
                "{} {what}s",
                crate::data::thousands(u64::try_from(n).unwrap_or(0))
            )
        }
    };
    if cut {
        // Only those drawn are counted, so the number would be too small.
        return one(apps, "app");
    }
    format!(
        "{}, {} between them",
        one(apps, "app"),
        one(between, "connection")
    )
}

/// The drawing: a button for each program, and the lines under them.
#[component]
fn Map(
    drawing: Drawing,
    all: Vec<Workload>,
    entries: Vec<Entry>,
    #[props(!optional)] on: Option<String>,
    onpick: EventHandler<String>,
) -> Element {
    // The + of the last column sticks out of it.
    let width = left(drawing.cols).saturating_sub(ACROSS).saturating_add(24);
    let height = top(drawing.rows).saturating_sub(DOWN).saturating_add(4);
    let node = |at: usize| drawing.nodes.get(at);
    let lines: Vec<_> = drawing
        .edges
        .iter()
        .filter_map(|e| {
            let (from, to) = (node(e.from)?, node(e.to)?);
            let lit = on.as_ref() == Some(&to.name) || on.as_ref() == Some(&from.name);
            let (d, x, y) = line(from, to);
            Some((d, x, y, lit, e.output.clone()))
        })
        .collect();
    let feeds = |to: &Node| {
        let at = drawing.nodes.iter().position(|n| n == to);
        let of = drawing.edges.iter().filter(|e| Some(e.to) == at);
        let names: Vec<String> = of
            .filter_map(|e| Some(node(e.from)?.name.clone()))
            .collect();
        names.join(" and ")
    };
    rsx! {
        Scroll { label: "What feeds what",
            div { class: "map", style: "width:{width}px;height:{height}px",
                svg {
                    width: "{width}",
                    height: "{height}",
                    view_box: "0 0 {width} {height}",
                    "aria-hidden": "true",
                    defs {
                        marker {
                            id: "map-end",
                            view_box: "0 0 8 8",
                            "refX": "7",
                            "refY": "4",
                            "markerWidth": "8",
                            "markerHeight": "8",
                            "markerUnits": "userSpaceOnUse",
                            orient: "auto",
                            path { d: "M0 0 L8 4 L0 8 z", class: "map-end" }
                        }
                    }
                    for (i , (d , x , y , lit , output)) in lines.into_iter().enumerate() {
                        path {
                            key: "{i}",
                            d,
                            class: if lit { "map-line on" } else { "map-line" },
                            "marker-end": "url(#map-end)",
                        }
                        if let Some(output) = output {
                            text { x: "{x}", y: "{y}", class: "map-out", {output} }
                        }
                    }
                }
                for n in drawing.nodes.iter() {
                    div {
                        key: "{n.what:?} {n.name}",
                        class: "map-place",
                        style: "left:{left(n.col)}px;top:{top(n.row)}px;width:{WIDE}px;height:{HIGH}px",
                        match n.what {
                            What::Program(i) => match all.get(i) {
                                Some(w) => rsx! {
                                    App {
                                        w: w.clone(),
                                        entry: w.ties.entry(&entries).map(|e| e.name.clone()),
                                        feeds: feeds(n),
                                        on: on.as_ref() == Some(&w.name),
                                        onpick,
                                    }
                                },
                                None => rsx! {},
                            },
                            What::Stream => rsx! {
                                div { class: "map-stream",
                                    span { class: "map-name mono", title: n.name.clone(), {n.name.clone()} }
                                    span { class: "xs muted", "a stream" }
                                }
                            },
                            What::Gone => rsx! {
                                div { class: "map-stream",
                                    span { class: "map-name", title: n.name.clone(), {n.name.clone()} }
                                    span { class: "xs map-gone", "removed" }
                                }
                            },
                        }
                    }
                }
            }
        }
    }
}

#[component]
fn App(
    w: Workload,
    #[props(!optional)] entry: Option<String>,
    feeds: String,
    on: bool,
    onpick: EventHandler<String>,
) -> Element {
    let (dot, word) = links::word(&w);
    let id = w.name.clone();
    let of = entry.unwrap_or_else(|| "Your own program".to_string());
    let reads = if feeds.is_empty() {
        "nothing".to_string()
    } else {
        feeds
    };
    let class = match (on, w.stand) {
        (true, _) => "map-app on",
        (false, Stand::Stopped) => "map-app dim",
        (false, _) => "map-app",
    };
    rsx! {
        button {
            class,
            "aria-pressed": on,
            onclick: move |_| onpick.call(id.clone()),
            span { class: "map-name", {w.name.clone()} }
            span { class: "sr", ", " }
            span { class: "xs muted", {of.clone()} }
            span { class: "sr", ", " }
            span { class: "xs map-word",
                span { class: "t-dot {dot}" }
                {word.clone()}
            }
            span { class: "sr", ", reads {reads}" }
        }
        Link {
            class: "map-add",
            to: Route::Connections { from: w.name.clone() },
            "aria-label": "Send the output of {w.name} to another app",
            "+"
        }
    }
}

/// What goes to the program picked, and where its own output goes.
#[component]
fn Detail(w: Workload, all: Vec<Workload>, entries: Vec<Entry>) -> Element {
    let readers = links::readers(&all, &w.name);
    let one = w.ties.reads.len() == 1;
    rsx! {
        Panel { title: w.name.clone(),
            div { class: "actions",
                Link { class: "btn", to: Route::names(&format!("/proc/{}", w.name)), "Open {w.name}" }
                Link { class: "btn", to: Route::Connections { from: w.name.clone() }, "Send its output on" }
            }
            for read in w.ties.reads.iter() {
                Given {
                    key: "{read.stream}",
                    read: read.clone(),
                    from: read
                        .writer()
                        .and_then(|id| all.iter().find(|w| w.name == id))
                        .cloned(),
                    w: w.clone(),
                    one,
                    entries: entries.clone(),
                }
            }
            h3 { class: "detail-title", "Where its output goes" }
            if readers.is_empty() {
                p { class: "muted", "No app reads it yet." }
            } else {
                ul { class: "plain",
                    for r in readers {
                        li { key: "{r.name}",
                            Link { to: Route::names(&format!("/proc/{}", r.name)), {r.name.clone()} }
                            {
                                let named = r.ties.reads.iter().find(|of| of.writer() == Some(&w.name));
                                let named = named.map_or(USUAL_OUTPUT, |of| of.output.as_str());
                                format!(" reads its output {named}")
                            }
                        }
                    }
                }
            }
            p { class: "note",
                "What an app reads is fixed once it has run. To feed {w.name} from somewhere else, connect the two apps, and a second one starts beside it."
            }
        }
    }
}

/// One of the things a program reads.
#[component]
fn Given(
    read: Read,
    /// The program that writes it, when there is one.
    #[props(!optional)]
    from: Option<Workload>,
    w: Workload,
    /// It reads nothing else, so how far it is is how far it is here.
    one: bool,
    entries: Vec<Entry>,
) -> Element {
    let writer = read.writer().map(str::to_string);
    let peek = use_peek(writer.clone().filter(|_| from.is_some()));
    let title = match &writer {
        Some(id) => format!("{id} → {}", w.name),
        None => format!("{} → {}", read.stream, w.name),
    };
    let across = match &writer {
        Some(_) => format!("Its output {}", read.output),
        None => "Every record of the stream".to_string(),
    };
    let far = match w.behind {
        _ if !one => "It reads several, and is judged on them together".to_string(),
        Some(lag) if lag.at_most == 0 => "It has read them all".to_string(),
        Some(lag) => format!("{lag} records behind"),
        None => format!("Not known: {}", w.state),
    };
    let stops = match (&writer, &from) {
        (None, _) => "It waits until something sends more".to_string(),
        (Some(id), None) => {
            format!(
                "{id} was removed, so nothing new comes. Start {} again on another source.",
                w.name
            )
        }
        (Some(id), Some(from)) if from.stand == Stand::Stopped => {
            format!("{id} is stopped, so nothing new comes until it is started again")
        }
        (Some(id), Some(_)) => {
            format!(
                "If {id} stops, {} waits, and goes on when it is back",
                w.name
            )
        }
    };
    let record = match &peek {
        Some(Peek::Found(written)) => written.iter().find(|r| r.name == read.output).cloned(),
        _ => None,
    };
    let program = w
        .ties
        .entry(&entries)
        .and_then(|e| e.programs.first().cloned());
    let uses: Vec<(String, String, bool)> = record.as_ref().map_or_else(Vec::new, |record| {
        let settings = program.into_iter().flat_map(|p| p.settings);
        let one = |s: nl_library::entry::Setting| {
            let many = s.kind == Kind::Fields;
            if !many && s.kind != Kind::Field {
                return None;
            }
            let set = w.ties.settings.get(&s.id).cloned().or(s.default)?;
            match finds(&set, many, &[record]) {
                Finds::Nothing => None,
                Finds::There(value) => Some((s.label, format!("{set} = {value}"), true)),
                Finds::Missing(at) => Some((s.label, format!("{at} is not there"), false)),
            }
        };
        settings.filter_map(one).collect()
    });
    rsx! {
        h3 { class: "detail-title", {title} }
        dl { class: "kv",
            dt { "What goes across" }
            dd { {across} }
            dt { "How far it is" }
            dd { {far} }
            dt { "If nothing comes" }
            dd { {stops} }
        }
        if writer.is_none() {
            p { class: "note",
                "Feed live MQTT 3.1.1 / 5.0 devices directly into this stream with no bridge: "
                span { class: "mono", "fx stream mount {read.stream} <prefix>/" }
                "."
            }
        }
        if let (Some(id), Some(_)) = (&writer, &from) {
            div { role: "status",
                match &peek {
                    None => rsx! { p { class: "muted", "Reading the newest record…" } },
                    Some(Peek::Failed(why)) => rsx! { p { class: "muted", {why.clone()} } },
                    Some(Peek::Found(_)) => rsx! {
                        Newest { record: record.clone(), from: id.clone(), output: read.output.clone() }
                    },
                }
            }
            if !uses.is_empty() {
                p { class: "xs muted newest-title", "What {w.name} uses of it" }
                div { class: "actions",
                    for (label , said , fine) in uses {
                        span { key: "{label}", class: if fine { "chip ok" } else { "chip danger" },
                            "{label}: {said}"
                        }
                    }
                }
            }
            if let Some(record) = record {
                p {
                    Link { to: Route::Why { from: record.at }, "Why this record" }
                }
            }
        }
    }
}

/// The library's entries that read a stream a person picks.
fn take_input(entries: &[Entry]) -> Vec<Entry> {
    let asks = |e: &&Entry| {
        let mut names = e.programs.iter().flat_map(|p| p.names.iter());
        names.any(|n| n.read == Source::Asked)
    };
    let mut all: Vec<Entry> = entries.iter().filter(asks).cloned().collect();
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all
}

/// Where an output goes: to a new program, or to a second one like one that
/// runs.
#[component]
fn Connect(
    from: String,
    all: Vec<Workload>,
    entries: Vec<Entry>,
    oncancel: EventHandler<()>,
) -> Element {
    let ours: Vec<&Workload> = all.iter().filter(|w| !w.system).collect();
    let first = ours.first().map_or(String::new(), |w| w.name.clone());
    let known = ours.iter().any(|w| w.name == from);
    let mut source = use_signal(|| if known { from.clone() } else { first });
    let mut to = use_signal(String::new);
    let new = take_input(&entries);
    let source_is = all.iter().find(|w| w.name == *source.read());
    let outputs = source_is.map_or_else(Vec::new, |w| w.ties.outputs(&entries));
    let output = outputs.first().map_or(USUAL_OUTPUT, String::as_str);
    let path = links::source(&source.read(), output);
    let chosen = to.read().clone();
    let entry = chosen
        .strip_prefix("new ")
        .and_then(|id| new.iter().find(|e| e.id.to_string() == id));
    let like = chosen
        .strip_prefix("like ")
        .and_then(|id| all.iter().find(|w| w.name == id));
    rsx! {
        Panel { title: "Connect two apps",
            div { class: "connect-two",
                div { class: "setting",
                    label { r#for: "connect-from", "From" }
                    select {
                        class: "input",
                        id: "connect-from",
                        onmounted: move |e| async move {
                            let _ = e.set_focus(true).await;
                        },
                        onchange: move |e| source.set(e.value()),
                        for w in ours.iter() {
                            option { key: "{w.name}", value: w.name.clone(), selected: w.name == *source.read(), {w.name.clone()} }
                        }
                    }
                }
                span { class: "flow-arrow", "aria-hidden": "true" }
                div { class: "setting",
                    label { r#for: "connect-to", "To" }
                    select {
                        class: "input",
                        id: "connect-to",
                        onchange: move |e| to.set(e.value()),
                        option { value: "", selected: chosen.is_empty(), "Pick an app" }
                        optgroup { label: "Start a new one",
                            for e in new.iter() {
                                option { key: "{e.id}", value: "new {e.id}", selected: chosen == format!("new {}", e.id), {e.name.clone()} }
                            }
                        }
                        optgroup { label: "One you have",
                            for w in ours.iter().filter(|w| w.name != *source.read()) {
                                option { key: "{w.name}", value: "like {w.name}", selected: chosen == format!("like {}", w.name), {w.name.clone()} }
                            }
                        }
                    }
                }
            }
            if let Some(entry) = entry {
                p { "{entry.summary}" }
                p { class: "muted",
                    "Next, its settings. The fields that {source} writes are there to pick."
                }
            }
            if let Some(w) = like {
                Second { w: w.clone(), source: source.read().clone(), all: all.clone(), entries: entries.clone() }
            }
            div { class: "acts actions",
                if let Some(entry) = entry {
                    Link { class: "btn primary", to: library::start_with(entry, &path, ""), "Set up {entry.name}" }
                }
                if let Some((w, entry)) = like.and_then(|w| Some((w, w.ties.entry(&entries)?))) {
                    Link { class: "btn primary", to: library::start_with(entry, &path, &w.name), "Set up a second one" }
                }
                button { class: "btn", onclick: move |_| oncancel.call(()), "Cancel" }
            }
        }
    }
}

/// What it takes to feed a program that runs from somewhere else.
#[component]
fn Second(w: Workload, source: String, all: Vec<Workload>, entries: Vec<Entry>) -> Element {
    let id = &w.name;
    if w.ties.reads.iter().any(|r| r.writer() == Some(&source)) {
        return rsx! {
            p { role: "status", "{id} reads {source} already." }
        };
    }
    if w.ties.entry(&entries).is_none() {
        return rsx! {
            p { role: "status",
                "{id} did not come from the library, so it can’t be set up again from here. Start it again on Run, with /proc/{source} as what it reads."
            }
        };
    }
    let readers: Vec<&str> = links::readers(&all, id)
        .iter()
        .map(|r| r.name.as_str())
        .collect();
    let (is, verb) = if readers.len() == 1 {
        ("goes", "reads")
    } else {
        ("go", "read")
    };
    rsx! {
        div { role: "status",
            p { class: "strong", "What an app reads is fixed once it has run, so a second {id} starts beside it." }
            ol { class: "steps",
                li { "It has the same settings and reads {source} from the oldest record kept, so it holds what it would have held from the start." }
                li { "You see both here while it catches up." }
                li { "You stop {id}, or keep both. Nothing stops it for you, and what it wrote stays." }
            }
            if !readers.is_empty() {
                p { class: "muted", {readers.join(" and ")} " {is} on as before and {verb} {id}, not the second one." }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_goes_from_one_node_to_the_next() {
        let at = |col, row| Node {
            name: String::new(),
            what: What::Stream,
            col,
            row,
        };
        let (d, x, y) = line(&at(0, 0), &at(1, 1));
        assert_eq!(d, "M208 58 C260 58 260 162 312 162");
        assert_eq!((x, y), (300, 154));
    }

    #[test]
    fn the_count_is_of_all_or_only_of_the_apps() {
        assert_eq!(counted(1, 1, false), "1 app, 1 connection between them");
        assert_eq!(counted(5, 0, false), "5 apps, 0 connections between them");
        assert_eq!(counted(5_000, 9, true), "5,000 apps");
    }

    #[test]
    fn every_entry_that_reads_a_stream_can_be_sent_one() {
        let entries = library::sample();
        let stream_entries = entries.iter().filter(|e| !e.is_container_only()).count();
        assert_eq!(take_input(&entries).len(), stream_entries);
    }
}
