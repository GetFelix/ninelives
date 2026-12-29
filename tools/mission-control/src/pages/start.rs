//! The form that starts an entry of the library: what a person gives, beside
//! what the cluster still lacks, what will be asked for, and the answer.

use std::collections::BTreeMap;

use dioxus::prelude::*;
use nl_library::Entry;
use nl_library::entry::{Kind, Name, Program, Setting, Source};
use nl_library::start::new_stream;

use super::PageHead;
use super::library::Unknown;
use crate::Route;
use crate::feed::{Feed, Place};
use crate::library;
use crate::library::form::{self, APP, COPIES, Form};
use crate::start::{Ask, Last, Look, Sent, Starter, use_look};
use crate::ui::Panel;

#[component]
pub(crate) fn Start(publisher: String, name: String) -> Element {
    let mut entries = library::sample().into_iter();
    let found = entries.find(|e| e.id.publisher == publisher && e.id.name == name);
    match found {
        Some(entry) => rsx! { Fill { key: "{entry.id}", entry: entry.clone() } },
        None => rsx! { Unknown { publisher, name } },
    }
}

#[component]
fn Fill(entry: Entry) -> Element {
    let feed = use_context::<Feed>();
    let sample = use_context::<Place>().sample();
    let mut starter = use_context::<Starter>();
    let open = {
        let entry = entry.clone();
        move || {
            let workloads = feed.workloads.peek();
            let listed = workloads.value().map_or(&[][..], Vec::as_slice);
            Form::of(&entry, |id| listed.iter().any(|w| w.name == id))
        }
    };
    let mut form = use_signal(open.clone());
    let look = use_look(&entry, form);

    let place = use_context::<Place>();
    let last = starter.last.read().clone();
    let own = |l: &&Last| l.entry == entry.id.to_string() && l.place == place;
    let accepted = |l: &&Last| matches!(l.sent, Sent::Accepted { .. });
    if let Some(last) = last.as_ref().filter(own).filter(accepted) {
        return rsx! {
            Accepted {
                entry: entry.clone(),
                last: last.clone(),
                onagain: move |(): ()| {
                    starter.last.set(None);
                    form.set(open());
                },
            }
        };
    }

    let filled = form.read().clone();
    let problems = filled.problems(&entry);
    let asking = starter.asking();
    let mine = asking && last.as_ref().filter(own).is_some();
    let off = sample || asking || !look.read().ready();
    let wrong = problems.len();
    let said = if sample {
        "This is sample data, so nothing is sent.".to_string()
    } else if mine {
        "Waiting for admission's answer…".to_string()
    } else if asking {
        "Another start is waiting for its answer.".to_string()
    } else if filled.tried && wrong > 0 {
        let fields = if wrong == 1 {
            "field needs"
        } else {
            "fields need"
        };
        format!("{wrong} {fields} a look.")
    } else if off {
        "Off until “Can it start?” says ready.".to_string()
    } else {
        String::new()
    };
    let onsubmit = {
        let entry = entry.clone();
        move |e: FormEvent| {
            e.prevent_default();
            if sample || asking || !look.peek().ready() {
                return;
            }
            form.write().tried = true;
            let form = form.peek().clone();
            if form.problems(&entry).is_empty() {
                starter.send.call(Ask {
                    entry: entry.clone(),
                    form,
                });
            }
        }
    };
    rsx! {
        PageHead {
            title: format!("Start {}", entry.name),
            lede: entry.summary.clone(),
            icon: rsx! {
                crate::library::icons::EntryIcon { entry: entry.clone(), large: true }
            },
            actions: rsx! {
                Link { class: "btn", to: library::page(&entry), "About this entry" }
            },
        }
        form { class: "cols start", novalidate: true, onsubmit,
            div {
                Panel { title: "The basics",
                    Input {
                        place: APP,
                        label: "Name",
                        hint: format!(
                            "a-z, 0-9 and -. It will be listed as {}.",
                            form::ids(&entry, &filled.app).join(", "),
                        ),
                        value: filled.app.clone(),
                        fault: filled.said(&problems, APP).map(str::to_string),
                        needed: true,
                        onchange: move |text: String| form.write().app = text,
                        onleave: move |(): ()| see(form, APP),
                    }
                    for program in entry.programs.iter() {
                        Streams {
                            key: "{program.name}",
                            program: program.clone(),
                            id: nl_library::start::id(&filled.app, &program.name),
                            problems: problems.clone(),
                            form,
                        }
                    }
                    if !entry.is_container_only() {
                        Input {
                            place: COPIES,
                            label: "Copies",
                            hint: form::copies_hint(look.read().room()),
                            value: filled.copies.clone(),
                            fault: filled.said(&problems, COPIES).map(str::to_string),
                            needed: false,
                            onchange: move |text: String| form.write().copies = text,
                            onleave: move |(): ()| see(form, COPIES),
                        }
                    }
                }
                for program in entry.programs.iter().filter(|p| !p.settings.is_empty()) {
                    Settings {
                        key: "{program.name}",
                        program: program.clone(),
                        only: entry.programs.len() == 1,
                        problems: problems.clone(),
                        form,
                    }
                }
            }
            div { class: "start-side",
                Panel { title: "Can it start?",
                    div { role: "status", Looked { look: look.read().clone() } }
                }
                Panel { title: "What will be asked for",
                    p { class: "muted",
                        "One request to admission, sent as you. This command sends the same:"
                    }
                    pre { class: "code", {filled.command(&entry)} }
                    if let Some(last) = last {
                        Answer { last, place }
                    }
                    div { class: "acts",
                        button {
                            class: if off { "btn off" } else { "btn primary" },
                            r#type: "submit",
                            disabled: off,
                            "aria-describedby": "start-said",
                            if mine { "Starting…" } else { "Start" }
                        }
                        span { id: "start-said", class: "xs muted", role: "status", {said} }
                    }
                }
            }
        }
    }
}

fn see(mut form: Signal<Form>, place: &str) {
    if !form.peek().seen.contains(place) {
        form.write().seen.insert(place.to_string());
    }
}

/// What the cluster says about starting it now.
#[component]
fn Looked(look: Look) -> Element {
    match look {
        Look::Looking => rsx! { p { class: "muted", "Looking at the cluster…" } },
        Look::Failed(why) => rsx! {
            div { class: "callout",
                span { class: "strong", "The cluster could not be asked. " }
                "{why} Trying again."
            }
        },
        Look::Found {
            missing, unchecked, ..
        } => rsx! {
            if missing.is_empty() {
                p {
                    span { class: "chip ok", "ready" }
                    " The cluster has what it needs."
                }
            } else {
                p {
                    span { class: "chip danger", "not yet" }
                    " This has to be put right first:"
                }
                ul { class: "plain",
                    for why in missing {
                        li { key: "{why}", "{why}" }
                    }
                }
            }
            if !unchecked.is_empty() {
                p { class: "muted", "Not checked:" }
                ul { class: "plain muted",
                    for what in unchecked {
                        li { key: "{what}", "{what}" }
                    }
                }
            }
        },
    }
}

/// What became of the last request, whichever entry's form it was sent from: a
/// person who left that form still has to be told.
#[component]
fn Answer(last: Last, place: Place) -> Element {
    let app = if last.place == place {
        last.app
    } else {
        format!("{} on {}", last.app, last.place.name())
    };
    let mut fine = false;
    let (title, detail) = match last.sent {
        Sent::Asking => return rsx! {},
        Sent::Accepted { id, .. } => {
            fine = true;
            (
                format!("{app} is started."),
                format!("It is listed as {id}."),
            )
        }
        Sent::Refused { reason, detail } => (
            format!("Admission refused {app}: {reason}."),
            format!("{detail} Nothing was started."),
        ),
        Sent::NotReady(missing) => (format!("{app} was not sent."), missing.join(" ")),
        Sent::Kept(why) => (format!("{app} was not sent."), why),
        Sent::Maybe(why) => (
            format!("{app} may have been asked for."),
            format!("{why} Look for it under Activity before you try again."),
        ),
        // Admission may still take it, so a second try could start two.
        Sent::Unsettled(why) => (
            format!("{app} was asked for."),
            format!(
                "{why} It may run already, or still be accepted. Look for it under Activity before you try again."
            ),
        ),
    };
    rsx! {
        div { class: if fine { "callout calm" } else { "callout" }, role: "alert",
            span { class: "strong", {title} }
            " {detail}"
        }
    }
}

#[component]
fn Accepted(entry: Entry, last: Last, onagain: EventHandler<()>) -> Element {
    let Sent::Accepted {
        id,
        reads,
        output,
        decision,
    } = last.sent
    else {
        return rsx! {};
    };
    let waits = reads.iter().any(|r| r.new);
    let whole = use_context::<Feed>().whole;
    rsx! {
        PageHead {
            title: format!("{} is started", last.app),
            lede: format!("A machine that can run {} takes it next.", entry.name),
            actions: rsx! {
                Link { class: "btn primary", to: Route::names(&format!("/proc/{id}")), "See {id}" }
                button { class: "btn", onclick: move |_| onagain.call(()), "Start another" }
            },
        }
        // The form is gone, and with it what had the focus.
        p {
            class: "callout calm",
            style: "margin:0 0 var(--surface-gap)",
            tabindex: "-1",
            onmounted: move |e| async move {
                let _ = e.set_focus(true).await;
            },
            span { class: "strong", "Started." }
            " Admission accepted {last.app}."
        }
        Panel { title: "What it has",
            dl { class: "kv",
                dt { "Program" }
                dd { class: "mono", {id.clone()} }
                for read in reads.iter() {
                    dt { key: "{read.stream}", "Reads" }
                    dd {
                        span { class: "mono", {read.stream.clone()} }
                        if read.new {
                            span { class: "muted", ", which is new and empty" }
                        }
                    }
                }
                dt { "Writes" }
                dd { class: "mono", {output} }
                dt { "Admission's answer" }
                dd {
                    Link { class: "mono", to: Route::Why { from: decision.clone() }, {decision.clone()} }
                }
            }
        }
        if waits {
            Panel { title: "Next: send it records",
                p {
                    "It has nothing to read until records arrive on its stream, and nothing on the cluster sends any there by itself. What they measure is up to you: it goes by the settings you gave, not by its name. Whatever sends them needs the grant "
                    span { class: "mono", "stream.publish" }
                    " on that stream, which someone who manages access gives."
                }
                // On a cluster Access has nothing to show yet.
                if whole {
                    p { style: "margin-bottom:0",
                        Link { to: Route::Access {}, "Open Access" }
                    }
                }
            }
        }
    }
}

/// Where each stream one program asks for comes from.
#[component]
fn Streams(
    program: Program,
    id: String,
    problems: BTreeMap<String, String>,
    form: Signal<Form>,
) -> Element {
    let filled = form.read();
    rsx! {
        for name in program.names.iter().filter(|n| n.read == Source::Asked) {
            StreamField {
                key: "{name.name}",
                place: form::stream(&program, &name.name),
                name: name.clone(),
                new: new_stream(&id),
                fault: filled
                    .said(&problems, &form::stream(&program, &name.name))
                    .map(str::to_string),
                form,
            }
        }
    }
}

/// The settings of one program.
#[component]
fn Settings(
    program: Program,
    only: bool,
    problems: BTreeMap<String, String>,
    form: Signal<Form>,
) -> Element {
    let title = if only {
        "Settings".to_string()
    } else {
        format!("Settings · {}", program.name)
    };
    let filled = form.read();
    rsx! {
        Panel { title,
            if let Some(why) = problems.get(&form::program(&program)) {
                p { class: "callout", {form::fault(why)} }
            }
            for line in library::needed(&program) {
                p { class: "muted", "{line}" }
            }
            for s in program.settings.iter() {
                SettingField {
                    key: "{s.id}",
                    place: form::setting(&program, &s.id),
                    setting: s.clone(),
                    one_of: program.one_of.iter().any(|ids| ids.contains(&s.id)),
                    fault: filled
                        .said(&problems, &form::setting(&program, &s.id))
                        .map(str::to_string),
                    form,
                }
            }
        }
    }
}

/// Where a program's records come from: a stream made with it, or one there is.
#[component]
fn StreamField(
    place: String,
    name: Name,
    new: String,
    #[props(!optional)] fault: Option<String>,
    form: Signal<Form>,
) -> Element {
    let mut form = form;
    let named = form.read().streams.get(&place).cloned();
    let pick = {
        let place = place.clone();
        move |there: bool| {
            let mut form = form.write();
            if there {
                form.streams.entry(place.clone()).or_default();
            } else {
                form.streams.remove(&place);
            }
        }
    };
    let (mut fresh, mut there) = (pick.clone(), pick);
    let at = place.clone();
    let left = place.clone();
    rsx! {
        fieldset { class: "choice",
            legend { {name.label.clone()} }
            label {
                input {
                    r#type: "radio",
                    name: "{place}-from",
                    checked: named.is_none(),
                    onchange: move |_| fresh(false),
                }
                span {
                    "A new stream"
                    span { class: "hint",
                        "Made with it, and empty until something of yours sends records to "
                        span { class: "mono", {new} }
                        "."
                    }
                }
            }
            label {
                input {
                    r#type: "radio",
                    name: "{place}-from",
                    checked: named.is_some(),
                    onchange: move |_| there(true),
                }
                span {
                    "A stream you have"
                    span { class: "hint", "It reads every record there, from the oldest that is kept." }
                }
            }
            if let Some(stream) = &named {
                Input {
                    place: place.clone(),
                    label: "Stream",
                    hint: "Its name, such as plant.temperature.",
                    value: stream.clone(),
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

#[component]
fn SettingField(
    place: String,
    setting: Setting,
    one_of: bool,
    #[props(!optional)] fault: Option<String>,
    form: Signal<Form>,
) -> Element {
    let mut form = form;
    let value = form.read().settings.get(&place).cloned();
    let (at, left) = (place.clone(), place.clone());
    let left_out = setting.default.as_ref();
    let left_out = left_out.map(|d| format!("If left out: {d}"));
    // "A number" alone says nothing the setting's own words don't.
    let any = Kind::Number {
        min: None,
        max: None,
        whole: false,
    };
    let takes = (setting.kind != any).then(|| library::takes(&setting));
    let hint: Vec<String> = [setting.help.clone(), takes, left_out]
        .into_iter()
        .flatten()
        .map(|part| format!("{}.", part.trim_end_matches('.')))
        .collect();
    rsx! {
        Input {
            place,
            label: setting.label.clone(),
            hint: hint.join(" "),
            value: value.unwrap_or_default(),
            fault,
            needed: setting.required || one_of,
            required: setting.required,
            lines: matches!(setting.kind, Kind::Json),
            onchange: move |text: String| {
                form.write().settings.insert(at.clone(), text);
            },
            onleave: move |(): ()| see(form, &left),
        }
    }
}

/// One field, its hint and what is wrong with it. `needed` leaves out
/// "(optional)"; `required` is said to a screen reader.
#[component]
pub(crate) fn Input(
    place: String,
    label: String,
    hint: String,
    value: String,
    #[props(!optional)] fault: Option<String>,
    needed: bool,
    #[props(default = true)] required: bool,
    #[props(default)] lines: bool,
    onchange: EventHandler<String>,
    onleave: EventHandler<()>,
) -> Element {
    // Dots would do in an id, but not in a selector for one.
    let id = place.replace('.', "-");
    let about = if fault.is_some() {
        format!("{id}-hint {id}-fault")
    } else {
        format!("{id}-hint")
    };
    // `initial_value` keeps fast typing (see the search field in shell.rs).
    // The page is made anew when the form is, so it is never an old one.
    rsx! {
        div { class: "setting",
            label { r#for: "{id}",
                {label}
                if !needed {
                    span { class: "muted", " (optional)" }
                }
            }
            if lines {
                textarea {
                    class: "input mono",
                    id: "{id}",
                    rows: 5,
                    initial_value: value,
                    spellcheck: "false",
                    "aria-describedby": about,
                    "aria-invalid": if fault.is_some() { "true" } else { "false" },
                    "aria-required": if needed && required { "true" } else { "false" },
                    oninput: move |e| onchange.call(e.value()),
                    onblur: move |_| onleave.call(()),
                }
            } else {
                input {
                    class: "input",
                    id: "{id}",
                    initial_value: value,
                    spellcheck: "false",
                    autocomplete: "off",
                    "autocapitalize": "off",
                    "aria-describedby": about,
                    "aria-invalid": if fault.is_some() { "true" } else { "false" },
                    "aria-required": if needed && required { "true" } else { "false" },
                    oninput: move |e| onchange.call(e.value()),
                    onblur: move |_| onleave.call(()),
                }
            }
            span { class: "hint", id: "{id}-hint", {hint} }
            if let Some(why) = &fault {
                span { class: "fault", id: "{id}-fault", {form::fault(why)} }
            }
        }
    }
}
