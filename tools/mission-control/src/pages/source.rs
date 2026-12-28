//! Where a new program's records come from, on the form that starts it: another
//! program's output, a new stream or one there is. The newest record of the
//! program picked says what its fields are, and the settings that name a field
//! are offered them (docs/components/connecting.md).

use std::collections::BTreeMap;

use dioxus::prelude::*;
use nl_library::Entry;
use nl_library::entry::{Name, Source};
use nl_library::places;
use nl_library::start::{Stream, USUAL_OUTPUT, new_stream};

use super::start::{Input, see};
use crate::feed::Feed;
use crate::library;
use crate::library::form::{self, Form};
use crate::links::{self, Ties};
use crate::peek::{Peek, Written, use_peek};
use crate::ui::Panel;

/// The most programs listed before a person has to search.
const LISTED: usize = 8;
/// The most fields of a record shown, and offered beside a setting.
const FIELDS: usize = 12;
/// The most characters shown of one value.
const LONG: usize = 40;

/// Where a program's records come from.
#[component]
pub(super) fn StreamField(
    place: String,
    name: Name,
    /// The new program's.
    id: String,
    #[props(!optional)] fault: Option<String>,
    form: Signal<Form>,
    newest: Signal<BTreeMap<String, Written>>,
) -> Element {
    let (mut form, mut newest) = (form, newest);
    let feed = use_context::<Feed>();
    let named = form.read().streams.get(&place).cloned();
    let source = named.as_deref().and_then(output);
    let new = new_stream(&id);
    // The first there is, so there is always one picked.
    let first = {
        let workloads = feed.workloads.read();
        let mut all = workloads.value().into_iter().flatten();
        all.find(|w| !w.system && w.name != id).map(|w| {
            let outputs = w.ties.outputs(&library::sample());
            links::source(
                &w.name,
                outputs.first().map_or(USUAL_OUTPUT, String::as_str),
            )
        })
    };
    let pick = {
        let place = place.clone();
        move |stream: Option<String>| {
            newest.write().remove(&place);
            let mut form = form.write();
            match stream {
                Some(stream) => form.streams.insert(place.clone(), stream),
                None => form.streams.remove(&place),
            };
        }
    };
    let (mut app, mut fresh, mut there) = (pick.clone(), pick.clone(), pick);
    let (at, left) = (place.clone(), place.clone());
    let none = first.is_none();
    let fresh_one = named.is_none();
    let typed = named.filter(|_| source.is_none());
    rsx! {
        fieldset { class: "choice",
            legend { {name.label.clone()} }
            label {
                input {
                    r#type: "radio",
                    name: "{place}-from",
                    checked: source.is_some(),
                    disabled: none,
                    onchange: move |_| app(first.clone()),
                }
                span {
                    "Another app’s output"
                    span { class: "hint",
                        if none {
                            "No other app is here yet."
                        } else {
                            "It reads every record that app has written, from the oldest kept, and each new one."
                        }
                    }
                }
            }
            if let Some((from, output)) = &source {
                Another {
                    place: place.clone(),
                    id: id.clone(),
                    from: from.clone(),
                    output: output.clone(),
                    fault: fault.clone(),
                    form,
                    newest,
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "{place}-from",
                    checked: fresh_one,
                    onchange: move |_| fresh(None),
                }
                span {
                    "A new stream"
                    span { class: "hint",
                        "Made with it, and empty until something sends records to "
                        span { class: "mono", {new} }
                        "."
                    }
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "{place}-from",
                    checked: !fresh_one && source.is_none(),
                    onchange: move |_| there(Some(String::new())),
                }
                span {
                    "A stream you have"
                    span { class: "hint", "It reads every record there, from the oldest that is kept." }
                }
            }
            if let Some(stream) = typed {
                Input {
                    place: place.clone(),
                    label: "Stream",
                    hint: "Its name, such as plant.temperature.",
                    value: stream,
                    fault,
                    needed: true,
                    onchange: move |text: String| {
                        form.write().streams.insert(at.clone(), text);
                    },
                    onleave: move |(): ()| see(form, &left),
                }
            }
        }
    }
}

/// The program and the output that `text` names, if it names one.
fn output(text: &str) -> Option<(String, String)> {
    match Stream::of(text.trim()) {
        Stream::Output { id, output } => Some((id, output)),
        _ => None,
    }
}

/// The apps there are, the one picked, and what it wrote last.
#[component]
fn Another(
    place: String,
    id: String,
    from: String,
    output: String,
    #[props(!optional)] fault: Option<String>,
    form: Signal<Form>,
    newest: Signal<BTreeMap<String, Written>>,
) -> Element {
    let (mut form, mut newest) = (form, newest);
    let feed = use_context::<Feed>();
    let mut words = use_signal(String::new);
    let entries = use_hook(library::sample);
    let peek = use_peek(Some(from.clone()));

    let workloads = feed.workloads.read();
    let all = workloads.value().map_or(&[][..], Vec::as_slice);
    let ties = all.iter().find(|w| w.name == from).map(|w| w.ties.clone());
    let ties = ties.unwrap_or_default();
    let said = ties.outputs(&entries);
    let written = match &peek {
        Some(Peek::Found(written)) => written.clone(),
        _ => Vec::new(),
    };
    // What it wrote, and until then what its entry says it writes.
    let mut names: Vec<String> = written.iter().map(|w| w.name.clone()).collect();
    if names.is_empty() {
        names.clone_from(&said);
    }
    if !names.contains(&output) {
        names.push(output.clone());
    }
    let found = written.iter().find(|w| w.name == output).cloned();
    let example = found.is_none() && matches!(peek, Some(Peek::Found(_)));
    let shown = found.or_else(|| example.then(|| from_example(&ties, &entries)).flatten());

    // The settings below look into it.
    let at = place.clone();
    use_effect(use_reactive((&shown,), move |(shown,)| {
        let kept = newest.peek().get(&at).cloned();
        if kept != shown {
            match shown {
                Some(shown) => newest.write().insert(at.clone(), shown),
                None => newest.write().remove(&at),
            };
        }
    }));
    // A program from no entry says what it writes only by writing it.
    let (at, own) = (place.clone(), from.clone());
    let instead = written
        .first()
        .filter(|_| output == USUAL_OUTPUT && !written.iter().any(|w| w.name == USUAL_OUTPUT))
        .map(|w| w.name.clone());
    use_effect(use_reactive((&instead,), move |(instead,)| {
        if let Some(name) = instead {
            let source = links::source(&own, &name);
            form.write().streams.insert(at.clone(), source);
        }
    }));

    let needle = words.read().trim().to_lowercase();
    let ours = || all.iter().filter(|w| !w.system && w.name != id);
    let many = ours().nth(LISTED).is_some();
    let holds = || ours().filter(|w| w.name.to_lowercase().contains(&needle));
    // The one picked stays in view.
    let picked = holds().filter(|w| w.name == from);
    let rest = holds().filter(|w| w.name != from);
    let mut rows: Vec<_> = if many {
        picked.chain(rest).take(LISTED).collect()
    } else {
        holds().collect()
    };
    if !many {
        rows.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let more = holds().count().saturating_sub(rows.len());
    let rows: Vec<_> = rows
        .into_iter()
        .map(|w| {
            let entry = w.ties.entry(&entries).map(|e| e.name.clone());
            let (dot, word) = links::word(w);
            let writes = w.ties.outputs(&entries);
            (w.name.clone(), entry, dot, word, writes)
        })
        .collect();
    rsx! {
        div { class: "from-app",
            if many {
                input {
                    class: "input",
                    r#type: "search",
                    placeholder: "Find an app",
                    "aria-label": "Find an app",
                    oninput: move |e| words.set(e.value()),
                }
            }
            div { class: "sources", role: "radiogroup", "aria-label": "App",
                for (name , entry , dot , word , writes) in rows {
                    label { key: "{name}", class: if name == from { "source on" } else { "source" },
                        input {
                            r#type: "radio",
                            name: "{place}-app",
                            checked: name == from,
                            onchange: {
                                let (name, place) = (name.clone(), place.clone());
                                let first = writes.first().cloned();
                                move |_| {
                                    let output = first.as_deref().unwrap_or(USUAL_OUTPUT);
                                    form.write().streams.insert(place.clone(), links::source(&name, output));
                                }
                            },
                        }
                        span { class: "t-dot {dot}" }
                        span { class: "strong", {name.clone()} }
                        span { class: "muted", {entry.unwrap_or_default()} }
                        span { class: "muted source-word", {word} }
                    }
                }
            }
            if more > 0 {
                p { class: "xs muted", "And {more} more. Type a part of its name." }
            }
            if let Some(why) = &fault {
                span { class: "fault", {form::fault(why)} }
            }
            if names.len() > 1 {
                div { class: "seg", role: "group", "aria-label": "Which of its outputs",
                    for name in names {
                        button {
                            key: "{name}",
                            r#type: "button",
                            class: if name == output { "btn on" } else { "btn" },
                            "aria-pressed": name == output,
                            onclick: {
                                let (from, place, name) = (from.clone(), place.clone(), name.clone());
                                move |_| {
                                    form.write().streams.insert(place.clone(), links::source(&from, &name));
                                }
                            },
                            {name.clone()}
                        }
                    }
                }
            }
            div { role: "status",
                match &peek {
                    None => rsx! { p { class: "muted", "Reading its newest record…" } },
                    Some(Peek::Failed(why)) => rsx! { p { class: "muted", {why.clone()} } },
                    Some(Peek::Found(_)) => rsx! {
                        Newest { record: shown, from: from.clone(), output: output.clone() }
                    },
                }
            }
        }
    }
}

/// The last record that the example of its entry writes.
fn from_example(ties: &Ties, entries: &[Entry]) -> Option<Written> {
    let example = ties.entry(entries)?.example.as_ref()?;
    let record = example.steps.iter().rev().find_map(|s| s.out.last())?;
    Some(Written {
        record: record.clone(),
        ..Written::default()
    })
}

/// A program's newest record, taken apart, or that there is none.
#[component]
pub(super) fn Newest(
    #[props(!optional)] record: Option<Written>,
    from: String,
    output: String,
) -> Element {
    let Some(written) = record else {
        return rsx! {
            p { class: "muted", "{from} has written nothing under the name {output} lately." }
        };
    };
    let all = places::places(written.record.as_bytes());
    let more = all.len().saturating_sub(FIELDS);
    let title = if written.at.is_empty() {
        format!("{from} has written nothing yet. An example of what it writes")
    } else {
        format!("Its newest record, {}", written.time)
    };
    rsx! {
        p { class: "xs muted newest-title", {title} }
        if all.is_empty() {
            pre { class: "code", {short(&written.record, 400)} }
            p { class: "xs muted",
                if written.cut {
                    "It is too long to take apart here."
                } else {
                    "It is no JSON object, so it has no fields to pick."
                }
            }
        } else {
            dl { class: "code fields",
                for p in all.into_iter().take(FIELDS) {
                    div { key: "{p.at}",
                        dt { {p.at.clone()} }
                        dd { {short(&p.value.to_string(), LONG)} }
                    }
                }
            }
            if more > 0 {
                p { class: "xs muted", "And {more} more fields." }
            }
        }
    }
}

fn short(text: &str, most: usize) -> String {
    let mut out: String = text.chars().take(most).collect();
    if out.len() < text.len() {
        out.push('…');
    }
    out
}

/// What a setting that names fields finds in the newest record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) enum Finds {
    /// Nothing to look for.
    Nothing,
    /// What is there: one value, or how many fields there are.
    There(String),
    /// The first that isn't there.
    Missing(String),
}

/// Looks `value` up in `records`: one place, or several parted by commas when
/// `many`. A place with `*` in it is not looked up.
pub(super) fn finds(value: &str, many: bool, records: &[&Written]) -> Finds {
    let of = |at: &str| {
        let mut found = records.iter().map(|w| places::at(w.record.as_bytes(), at));
        found.find_map(|value| value)
    };
    let places: Vec<&str> = if many {
        value.split(',').map(str::trim).collect()
    } else {
        vec![value.trim()]
    };
    let whole = |at: &&str| at.starts_with('/') && !(many && at.contains('*'));
    let places: Vec<&str> = places.into_iter().filter(whole).collect();
    match places.as_slice() {
        [] => Finds::Nothing,
        [one] => match of(one) {
            Some(value) => Finds::There(short(&value.to_string(), LONG)),
            None => Finds::Missing((*one).to_string()),
        },
        several => match several.iter().find(|at| of(at).is_none()) {
            Some(at) => Finds::Missing((*at).to_string()),
            None => Finds::There(format!("all {}", several.len())),
        },
    }
}

/// `value` with the place `at`: in its stead, or beside what is there when it
/// takes several. One it has already is taken out.
fn with(value: &str, at: &str, many: bool) -> String {
    if !many {
        return at.to_string();
    }
    let mut places: Vec<&str> = value.split(',').map(str::trim).collect();
    places.retain(|p| !p.is_empty());
    let before = places.len();
    places.retain(|p| *p != at);
    if places.len() == before {
        places.push(at);
    }
    places.join(",")
}

/// Under a setting that names a field: what it finds in the newest record, and
/// the fields there are to pick.
#[component]
pub(super) fn Value(
    label: String,
    value: String,
    #[props(!optional)] left_out: Option<String>,
    many: bool,
    newest: Signal<BTreeMap<String, Written>>,
    onpick: EventHandler<String>,
) -> Element {
    let newest = newest.read();
    let records: Vec<&Written> = newest.values().collect();
    // One left out may name a place itself.
    let looked = if value.trim().is_empty() {
        left_out.unwrap_or_default()
    } else {
        value.clone()
    };
    // Judged as the example has it when the program wrote nothing yet.
    let what = if records.iter().any(|w| w.at.is_empty()) {
        "example"
    } else {
        "newest record"
    };
    let found = finds(&looked, many, &records);
    let mut offered: Vec<String> = Vec::new();
    for written in &records {
        for place in places::places(written.record.as_bytes()) {
            if offered.len() < FIELDS && place.at.len() <= LONG && !offered.contains(&place.at) {
                offered.push(place.at);
            }
        }
    }
    let on = |at: &str| {
        let mut each = value.split(',').map(str::trim);
        if many {
            each.any(|p| p == at)
        } else {
            value.trim() == at
        }
    };
    rsx! {
        div { class: "value",
            span { role: "status",
                match found {
                    Finds::Nothing => rsx! {},
                    Finds::There(value) => rsx! {
                        span { class: "xs in-record", "In the {what}: {value}" }
                    },
                    Finds::Missing(at) => rsx! {
                        span { class: "xs not-in-record", "The {what} has no {at}." }
                    },
                }
            }
            div { class: "value-picks", role: "group", "aria-label": "Fields for {label}",
                for at in offered {
                    button {
                        key: "{at}",
                        r#type: "button",
                        class: if on(&at) { "chip mono on" } else { "chip mono" },
                        "aria-pressed": on(&at),
                        onclick: {
                            let picked = with(&value, &at, many);
                            move |_| onpick.call(picked.clone())
                        },
                        {at.clone()}
                    }
                }
            }
        }
    }
}

/// Each program `filled` would start that reads another's output, with the
/// ones it reads.
pub(super) fn sources(entry: &Entry, filled: &Form) -> Vec<(String, Vec<String>)> {
    let one = |program: &nl_library::entry::Program| {
        let asked = program.names.iter().filter(|n| n.read == Source::Asked);
        let of = asked.filter_map(|n| filled.streams.get(&form::stream(program, &n.name)));
        let from: Vec<String> = of.filter_map(|s| Some(output(s)?.0)).collect();
        let id = nl_library::start::id(&filled.app, &program.name);
        (!from.is_empty()).then_some((id, from))
    };
    entry.programs.iter().filter_map(one).collect()
}

/// What will feed what, beside the form.
#[component]
pub(super) fn Connected(id: String, sources: Vec<String>) -> Element {
    let all = sources.join(" and ");
    rsx! {
        Panel { title: "How it will be connected",
            div { class: "flow",
                div { class: "flow-from",
                    for source in sources.iter() {
                        span { key: "{source}", class: "flow-app", {source.clone()} }
                    }
                }
                span { class: "flow-arrow", "aria-hidden": "true" }
                span { class: "flow-app on", {id.clone()} }
            }
            p { class: "muted", style: "margin-bottom:0",
                "Nothing changes for {all}. If it stops, {id} waits, and goes on when it is back."
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn written(record: &str) -> Written {
        Written {
            record: record.to_string(),
            ..Written::default()
        }
    }

    #[test]
    fn a_field_is_looked_up_in_the_newest_record() {
        let one = written(r#"{"key":"hall","mean":2.41}"#);
        let two = written(r#"{"id":7}"#);
        let both = [&one, &two];
        let there = |value: &str| Finds::There(value.to_string());
        assert_eq!(finds(" /mean ", false, &both), there("2.41"));
        assert_eq!(finds("/id", false, &both), there("7"));
        assert_eq!(
            finds("/value", false, &both),
            Finds::Missing("/value".to_string())
        );
        // As a setting says what it does when it is left out.
        assert_eq!(finds("one thing, all", false, &both), Finds::Nothing);
        assert_eq!(finds("", false, &both), Finds::Nothing);
        assert_eq!(finds("/key, /mean", true, &both), there("all 2"));
        assert_eq!(finds("/key,/*/a", true, &both), there("\"hall\""));
        assert_eq!(
            finds("/key,/no", true, &both),
            Finds::Missing("/no".to_string())
        );
    }

    #[test]
    fn a_pick_takes_the_place_of_one_and_goes_beside_several() {
        assert_eq!(with("/a", "/b", false), "/b");
        assert_eq!(with("", "/b", true), "/b");
        assert_eq!(with("/a, /c", "/b", true), "/a,/c,/b");
        assert_eq!(with("/a,/b,/c", "/b", true), "/a,/c");
    }

    #[test]
    fn what_will_be_connected_is_said_of_other_programs_alone() {
        let entries = library::sample();
        let alert = entries.iter().find(|e| e.id.name == "threshold-alert");
        let alert = alert.unwrap();
        let form = Form::of(alert, |_| false);
        assert_eq!(sources(alert, &form), []);
        let form = form.reading(alert, "/proc/load-summary/summary");
        let want = (
            "threshold-alert".to_string(),
            vec!["load-summary".to_string()],
        );
        assert_eq!(sources(alert, &form), [want]);
    }

    #[test]
    fn the_example_stands_in_for_a_record() {
        let ties = Ties {
            entry: Some("getfelix/rolling-summary".to_string()),
            ..Ties::default()
        };
        let example = from_example(&ties, &library::sample()).unwrap();
        assert!(example.record.contains("mean") && example.at.is_empty());
        assert_eq!(from_example(&Ties::default(), &library::sample()), None);
    }
}
