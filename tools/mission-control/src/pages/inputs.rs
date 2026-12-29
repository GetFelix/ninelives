//! What a program reads and whether its data comes, below the program picked
//! on Programs, and the form that says how often it should.

use std::collections::BTreeMap;
use std::rc::Rc;

use dioxus::prelude::*;

use crate::Route;
use crate::connect::First;
use crate::feed::Place;
use crate::inputs::{self, Change, Changer, Input, UNITS};
use crate::ui::{Panel, Scroll};

/// `change` is whether this person's app can ask for one.
#[component]
pub(super) fn Inputs(id: String, inputs: Vec<Input>, change: bool) -> Element {
    // The input whose form is open, by its number.
    let mut open = use_signal(|| None::<usize>);
    // The buttons that open it, by the same number.
    let mut openers = use_signal(BTreeMap::<usize, Rc<MountedData>>::new);
    // Closes the form and gives the button the focus back.
    let close = use_callback(move |()| {
        let opener = open.take().and_then(|n| openers.peek().get(&n).cloned());
        if let Some(opener) = opener {
            spawn(async move {
                // Failing to focus leaves the focus where it was.
                let _ = opener.set_focus(true).await;
            });
        }
    });
    let place = use_context::<Place>();
    let changer = use_context::<Changer>();
    let last = changer.last.read().clone();
    let last = last.filter(|l| l.place == place && l.change.id == id);
    let waits = changer.asking() && last.is_some();
    let answer = last.filter(|_| open().is_none()).and_then(|l| {
        let decision = l.answer.decision().map(str::to_string);
        l.change.said(&l.answer).map(|said| (said, decision))
    });
    let editing = open().and_then(|n| inputs.iter().find(|i| i.number == n).cloned());
    rsx! {
        Panel { title: "Input data",
            p { class: "note", style: "margin-top:0",
                "Say how often data should come, and Overview warns when it stops. An input without a time is not watched."
            }
            Scroll { label: "Input data",
                table { class: "table", style: "min-width:560px",
                    thead {
                        tr {
                            th { style: "width:32%", "Input" }
                            th { style: "width:14%", "At least every" }
                            th { style: "width:26%", "Now" }
                            th { "Last data" }
                            if change {
                                th { class: "num", style: "width:96px",
                                    span { class: "sr", "Change" }
                                }
                            }
                        }
                    }
                    tbody {
                        for i in inputs.iter().cloned() {
                            tr { key: "{i.number}",
                                td { class: "mono", "{i.path}" }
                                match &i.expected {
                                    Some(e) => rsx! {
                                        td { "{e.words}" }
                                        td { class: if i.late() { "warn" } else { "" }, {e.now.said()} }
                                        td { class: "mono", style: "white-space:nowrap", {e.last.clone().unwrap_or_else(|| "–".to_string())} }
                                    },
                                    None => rsx! {
                                        td { class: "dim", "–" }
                                        td { class: "dim", "not watched" }
                                        td { class: "dim", "–" }
                                    },
                                }
                                if change {
                                    td { class: "num",
                                        button {
                                            // Not `disabled`, which would drop the focus.
                                            class: if waits { "btn off" } else { "btn" },
                                            "aria-disabled": if waits { "true" } else { "false" },
                                            onmounted: move |e| {
                                                openers.with_mut(|all| all.insert(i.number, e.data()));
                                            },
                                            "aria-label": format!("{} how often data should come from {}", if i.expected.is_some() { "Change" } else { "Set" }, i.path),
                                            onclick: move |_| {
                                                if !waits {
                                                    open.set(Some(i.number));
                                                }
                                            },
                                            if i.expected.is_some() { "Change" } else { "Set" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(input) = editing.filter(|_| change) {
                // Its key starts the form afresh for another input.
                for input in [input] {
                    Pace {
                        key: "{input.number}",
                        id: id.clone(),
                        input: input.clone(),
                        close,
                    }
                }
            }
            if change {
                p { class: "note", role: "status",
                    if waits {
                        "Waiting for admission's answer…"
                    }
                }
            }
            if let Some(((fine, title, detail), decision)) = answer {
                div {
                    class: if fine { "callout calm" } else { "callout" },
                    style: "margin-top:var(--space-4)",
                    role: "alert",
                    span { class: "strong", {title} }
                    " {detail}"
                    if let Some(from) = decision {
                        " Admission's answer: "
                        Link { class: "mono", to: Route::Why { from: from.clone() }, {from.clone()} }
                    }
                }
            }
        }
    }
}

/// The form for one input.
#[component]
fn Pace(id: String, input: Input, close: Callback<()>) -> Element {
    let on = use_context::<First>().cluster;
    let changer = use_context::<Changer>();
    let was = input
        .expected
        .as_ref()
        .and_then(|e| inputs::parts(&e.every));
    let watched = input.expected.is_some();
    let mut number = use_signal(|| was.clone().map(|(n, _)| n).unwrap_or_default());
    let mut unit = use_signal(|| was.map_or("s", |(_, u)| u));
    // A new field, by its number, is how its text is replaced.
    let mut field = use_signal(|| 0u32);
    let path = input.path.clone();
    let lately = use_resource(move || {
        let (on, path) = (on.peek().clone(), path.clone());
        async move {
            match on {
                Some(on) => inputs::lately(on, path).await,
                None => Err("no cluster is open".to_string()),
            }
        }
    });
    let every = format!("{}{}", number.read().trim(), unit());
    let allows = inputs::allows(&every);
    let change = Change {
        id: id.clone(),
        input: input.number,
        every: allows.is_ok().then(|| every.clone()),
    };
    let nothing = Change {
        every: None,
        ..change.clone()
    };
    let command = allows.is_ok().then(|| change.command());
    let asking = changer.asking();
    let (typed, off) = (!number.read().is_empty(), asking || allows.is_err());
    let send = move |change: Change| {
        changer.send.call(change);
        close.call(());
    };
    rsx! {
        div {
            class: "callout calm",
            style: "margin-top:var(--space-4)",
            role: "group",
            "aria-label": "How often data should come from {input.path}",
            onkeydown: move |e| {
                if e.key() == Key::Escape {
                    close.call(());
                }
            },
            div { class: "setting",
                label { r#for: "pace-number", "Data from {input.path} should come at least every" }
                div { class: "actions",
                    for n in [field()] {
                        input {
                            key: "{n}",
                            id: "pace-number",
                            class: "input",
                            style: "width:96px",
                            inputmode: "numeric",
                            autocomplete: "off",
                            initial_value: "{number.peek()}",
                            "aria-describedby": "pace-means",
                            "aria-invalid": if typed && allows.is_err() { "true" } else { "false" },
                            onmounted: move |e| async move {
                                let _ = e.set_focus(true).await;
                            },
                            oninput: move |e| number.set(e.value()),
                        }
                    }
                    select {
                        class: "input",
                        style: "width:auto",
                        "aria-label": "Unit",
                        onchange: move |e| {
                            if let Some((u, _)) = UNITS.iter().find(|(u, _)| *u == e.value()) {
                                unit.set(u);
                            }
                        },
                        for (u , words) in UNITS {
                            option { key: "{u}", value: u, selected: unit() == u, {words} }
                        }
                    }
                }
                p { id: "pace-means", class: "note", style: "margin:0",
                    match &allows {
                        Ok(allows) => rsx! { "It warns once nothing came for {allows}." },
                        Err(why) if typed => rsx! { span { class: "warn", "{why}" } },
                        Err(_) => rsx! { "The longest time that is still normal, so a quiet hour at night doesn't warn you." },
                    }
                }
            }
            p { class: "note", role: "status",
                match &*lately.read() {
                    None => rsx! { "Reading how it came lately…" },
                    Some(Err(why)) => rsx! { "How it came lately is not known: {why}." },
                    Some(Ok(l)) => rsx! {
                        match (&l.last, &l.keeps) {
                            (None, _) => rsx! { "Nothing has come yet." },
                            (Some(last), None) => rsx! { "The last came at {last}. There is not enough yet to suggest a time." },
                            (Some(last), Some((n, u, words))) => {
                                let (n, u) = (n.clone(), *u);
                                rsx! {
                                    "Lately it usually came at least every {words}, the last at {last}. "
                                    button {
                                        class: "btn",
                                        onclick: move |_| {
                                            number.set(n.clone());
                                            unit.set(u);
                                            field.with_mut(|f| *f = f.wrapping_add(1));
                                        },
                                        "Use {words}"
                                    }
                                }
                            }
                        }
                    },
                }
            }
            if let Some(command) = command {
                pre { class: "code", style: "margin:var(--space-2) 0", {command} }
            }
            p { class: "note", "To take this up, {id} starts again from its last snapshot. It loses nothing." }
            div { class: "actions", style: "margin-top:var(--space-3)",
                button {
                    class: if off { "btn off" } else { "btn primary" },
                    disabled: off,
                    onclick: move |_| send(change.clone()),
                    "Save"
                }
                if watched {
                    button {
                        class: "btn",
                        disabled: asking,
                        onclick: move |_| send(nothing.clone()),
                        "Stop watching"
                    }
                }
                button { class: "btn", onclick: move |_| close.call(()), "Cancel" }
            }
        }
    }
}
