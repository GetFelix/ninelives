//! Create a plugin's resource: a wizard on Run whose steps the plugin's
//! create action declares and whose fields come from the request type's
//! schema (`form` in the widget set; #334). Plan shows the request and
//! admission's answer before Submit, which is off in this build.
//!
//! This is the sample's. On a cluster the forms are in `resource/make.rs`.

use dioxus::prelude::*;

use super::PageHead;
use super::resource::Make;
use crate::Route;
use crate::access::Act;
use crate::changes::Noun;
use crate::data;
use crate::feed::Feed;
use crate::plugins;
use crate::teams::Session;
use crate::ui::{Panel, Scroll, capitalize};
use crate::wizard::{self, Input};

#[component]
pub(crate) fn Create(noun: String) -> Element {
    let made = Noun::named(&noun).filter(|_| !use_context::<Feed>().whole);
    match made {
        Some(noun) => rsx! {
            // Its key begins another form for another noun.
            for noun in [noun] {
                Make { key: "{noun.noun()}", noun }
            }
        },
        None => rsx! { Sample { noun } },
    }
}

#[component]
fn Sample(noun: String) -> Element {
    let session = use_context::<Signal<Session>>();
    let all = plugins::sample();
    let found = plugins::by_noun(&all, &noun)
        .and_then(|(p, k)| Some((p.clone(), k.clone(), k.action("create")?.clone())));
    let fields = found
        .as_ref()
        .and_then(|(_, _, a)| wizard::schema(a.request))
        .unwrap_or_default();
    let mut values = use_signal({
        let fields = fields.clone();
        move || wizard::defaults(&fields)
    });
    let mut step = use_signal(|| 0usize);

    let Some((plugin, kind, create)) = found else {
        return rsx! {
            PageHead { title: "Create".to_string(), lede: "No enabled plugin can create this.".to_string() }
            Panel { title: "Not here".to_string(), p { "No enabled plugin declares a create action for “{noun}”." } }
        };
    };
    let steps: Vec<&'static str> = create.steps.to_vec();
    let last = steps.len().saturating_sub(1);
    let at = step().min(last);
    let current = steps.get(at).copied().unwrap_or("");
    let planning = step() > last;
    let s = session.read().clone();
    // Admission checks the grant on the object the request names, so a role
    // that holds it on `vm:web-*` may create web-1.
    let may = s.may(&Act::Plugin {
        grant: create.grant.to_string(),
        object: wizard::object(kind.noun, &values.read()),
    });
    let checks = wizard::plan(
        &plugin,
        &fields,
        &values.read(),
        &data::machines(),
        &plugins::objects(),
        may,
    );
    let request = wizard::request(create.request, &fields, &values.read());

    rsx! {
        PageHead {
            title: format!("Create: {}", kind.plural),
            lede: format!("Each step is part of the {} request; Plan shows it and admission's answer before anything is sent.", create.request),
            actions: rsx! {
                Link { class: "btn", to: Route::Run {}, "Back to Run" }
            },
        }
        nav { class: "tabbar", "aria-label": "Steps",
            for (i , name) in steps.iter().copied().enumerate() {
                a {
                    key: "{name}",
                    href: "#",
                    class: if !planning && i == at { "on" } else { "" },
                    onclick: move |e| {
                        e.prevent_default();
                        step.set(i);
                    },
                    "{i.saturating_add(1)}. {capitalize(name)}"
                }
            }
            a {
                href: "#",
                class: if planning { "on" } else { "" },
                onclick: move |e| {
                    e.prevent_default();
                    step.set(steps.len());
                },
                "Plan"
            }
        }
        if planning {
            Panel { title: "Plan".to_string(), meta: format!("fx {} create", kind.noun),
                pre { class: "code", {request} }
                Scroll { label: "Admission checks",
                    table { class: "table dense",
                        tbody {
                            for c in checks.iter().cloned() {
                                tr { key: "{c.what}",
                                    td { "{c.what}" }
                                    td {
                                        match c.result {
                                            Ok(why) => rsx! {
                                                span { class: "chip ok", "ok" }
                                                span { class: "xs muted", " {why}" }
                                            },
                                            Err(why) => rsx! {
                                                span { class: "chip danger", "refused" }
                                                span { class: "xs muted", " {why}" }
                                            },
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button {
                        class: "btn off",
                        disabled: true,
                        title: if wizard::admitted(&checks) { "Sending is off in this build: it reads no cluster yet" } else { "Admission would refuse it" },
                        "Submit"
                    }
                }
            }
        } else {
            Panel { title: capitalize(current),
                div { class: "kv",
                    for f in fields.iter().filter(|f| f.step == current).cloned() {
                        label { key: "{f.name}", r#for: "f-{f.name}", class: "muted", "{f.label}" }
                        match f.input.clone() {
                            Input::Choice(options) => rsx! {
                                select {
                                    id: "f-{f.name}",
                                    class: "input",
                                    onchange: move |e| set(&mut values, f.name, e.value()),
                                    for o in options.iter().copied() {
                                        option { key: "{o}", value: "{o}", selected: value_of(&values.read(), f.name) == o, "{o}" }
                                    }
                                }
                            },
                            Input::Lines => rsx! {
                                textarea {
                                    id: "f-{f.name}",
                                    class: "input mono",
                                    rows: 6,
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                            Input::Number { min, max } => rsx! {
                                input {
                                    id: "f-{f.name}",
                                    class: "input",
                                    r#type: "number",
                                    min: "{min}",
                                    max: "{max}",
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                            Input::Text => rsx! {
                                input {
                                    id: "f-{f.name}",
                                    class: "input",
                                    initial_value: value_of(&values.read(), f.name),
                                    oninput: move |e| set(&mut values, f.name, e.value()),
                                }
                            },
                        }
                    }
                }
                div { class: "actions", style: "margin-top:var(--space-3)",
                    button { class: "btn", onclick: move |_| step.set(at.saturating_add(1)), if at == last { "Plan" } else { "Next" } }
                }
            }
        }
    }
}

fn value_of(values: &wizard::Values, name: &str) -> String {
    values
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

fn set(values: &mut Signal<wizard::Values>, name: &'static str, v: String) {
    let mut w = values.write();
    if let Some(slot) = w.iter_mut().find(|(k, _)| *k == name) {
        slot.1 = v;
    }
}
