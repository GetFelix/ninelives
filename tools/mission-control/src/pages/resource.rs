//! A plugin's resources: the list of one kind and one resource's page, both
//! drawn from the plugin's declarations (docs/plugins.md; #334). The page
//! knows no kind ahead of time: its columns, sections, widgets and actions
//! are what the declaration lists. An action is previewed as its request and
//! admission's grant check; nothing is sent in this build.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::data;
use crate::plugins::{self, Kind, Object, Plugin, Verb, Widget};
use crate::teams::Session;
use crate::ui::{Panel, Scroll, capitalize};
use crate::view::View;

/// A column's text for `o`: its name, state or host, or a field.
fn cell(o: &Object, column: &str) -> String {
    match column {
        "name" => o.name.to_string(),
        "state" => o.state.to_string(),
        "host" => o.host.unwrap_or("–").to_string(),
        "disks" => plugins::under(&plugins::sample(), &plugins::objects(), o)
            .len()
            .to_string(),
        other => o.field(other).unwrap_or("–").to_string(),
    }
}

/// A declared field as people write it: `cpu_type` as "CPU type".
fn label(field: &str) -> String {
    match field {
        "vcpus" => "vCPUs".to_string(),
        "cpu_type" => "CPU type".to_string(),
        "cidr" | "ip" | "mac" | "vlan" => field.to_ascii_uppercase(),
        other => capitalize(&other.replace('_', " ")),
    }
}

fn dot(state: &str) -> &'static str {
    match state {
        "running" | "ready" => "ok",
        "stopped" => "dim",
        _ => "bad",
    }
}

/// The address of a resource's page.
pub(crate) fn link(noun: &str, name: &str) -> Route {
    Route::Resource {
        noun: noun.to_string(),
        name: name.to_string(),
    }
}

/// What a page shows for a noun no enabled plugin declares: nothing to
/// offer, and the hint `fx` gives for an unknown noun.
fn unknown(noun: &str) -> Element {
    let off = plugins::sample()
        .into_iter()
        .find(|p| p.kinds.iter().any(|k| k.noun == noun));
    rsx! {
        PageHead { title: noun.to_string(), lede: "No enabled plugin declares this.".to_string() }
        Panel { title: "Not here".to_string(),
            match off {
                Some(p) => rsx! { p { "{noun} belongs to {p.id}, which is installed but not enabled." } },
                None => rsx! { p { "No plugin in lab-west declares a resource called {noun}." } },
            }
        }
    }
}

#[component]
pub(crate) fn Resources(noun: String) -> Element {
    let all = plugins::sample();
    let Some((plugin, kind)) = plugins::by_noun(&all, &noun) else {
        return unknown(&noun);
    };
    let objects = plugins::objects();
    let rows: Vec<&Object> = objects.iter().filter(|o| o.kind == kind.kind).collect();
    let create = kind.action("create").is_some();
    rsx! {
        PageHead {
            title: kind.plural.to_string(),
            lede: format!("{}, from {} {}.", plugin.summary, plugin.id, plugin.version),
            actions: rsx! {
                if create {
                    Link { class: "btn", to: Route::Create { noun: kind.noun.to_string() }, "Create…" }
                }
            },
        }
        Served { plugin: plugin.clone() }
        section { class: "panel flush",
            Scroll { label: kind.plural.to_string(),
                table { class: "table dense sticky",
                    thead {
                        tr {
                            for c in kind.columns {
                                th { key: "{c}", {label(c)} }
                            }
                        }
                    }
                    tbody {
                        for o in rows {
                            tr { key: "{o.name}",
                                for c in kind.columns {
                                    td { key: "{c}",
                                        if *c == "name" {
                                            Link { class: "mono strong", to: link(kind.noun, o.name), "{o.name}" }
                                        } else if *c == "state" {
                                            span { class: "t-dot {dot(o.state)}" }
                                            " {o.state}"
                                        } else {
                                            span { class: "mono", {cell(o, c)} }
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
}

/// The banner an enabled plugin gets when no machine that is up serves it.
#[component]
fn Served(plugin: Plugin) -> Element {
    if plugins::served(&plugin, &data::machines()) {
        return rsx! {};
    }
    rsx! {
        p { class: "callout", role: "status",
            "No machine that is up runs {plugin.id}. Its resources are shown as last observed, and actions that need its driver are left out until one is up."
        }
    }
}

#[component]
pub(crate) fn Resource(noun: String, name: String) -> Element {
    let session = use_context::<Signal<Session>>();
    let mut picked = use_signal(|| None::<(String, &'static str)>);
    let all = plugins::sample();
    let Some((plugin, kind)) = plugins::by_noun(&all, &noun) else {
        return unknown(&noun);
    };
    let objects = plugins::objects();
    let Some(o) = objects
        .iter()
        .find(|o| o.kind == kind.kind && o.name == name)
        .cloned()
    else {
        return rsx! {
            PageHead { title: name.clone(), lede: kind.plural.to_string() }
            Panel { title: "Not found".to_string(), p { "No {noun} called “{name}”." } }
        };
    };
    let machines = data::machines();
    let offered: Vec<Verb> = plugins::offered(plugin, kind, o.state, &machines)
        .into_iter()
        .cloned()
        .collect();
    let s = session.read().clone();
    // The router reuses this component between resources, so a pick is
    // kept only for the resource it was made on, and only while the action
    // is still offered there.
    let here = format!("{}:{}", kind.noun, o.name);
    let chosen = picked()
        .filter(|(on, _)| *on == here)
        .and_then(|(_, id)| offered.iter().find(|a| a.id == id).cloned());
    let host = o.host.map(|h| h.to_string());

    rsx! {
        PageHead {
            title: o.name.to_string(),
            lede: format!("{} · {}", kind.plural, plugin.id),
            actions: rsx! {
                for a in offered.iter().cloned() {
                    button {
                        key: "{a.id}",
                        class: if chosen.as_ref().is_some_and(|c| c.id == a.id) { "btn on" } else { "btn" },
                        onclick: {
                            let here = here.clone();
                            move |_| picked.set(Some((here.clone(), a.id)))
                        },
                        {capitalize(a.id)}
                        if a.confirm {
                            "…"
                        }
                    }
                }
                Link { class: "btn", to: Route::Resources { noun: kind.noun.to_string() }, "See all" }
            },
        }
        Served { plugin: plugin.clone() }
        div { class: "panel", style: "margin-bottom:var(--surface-gap)",
            span { class: "t-dot {dot(o.state)}" }
            span { class: "strong", " {o.state}" }
            if let Some(h) = host {
                span { class: "muted", " on " }
                Link {
                    class: "mono",
                    to: Route::Machines { view: View { filter: h.clone(), ..View::default() } },
                    "{h}"
                }
            }
        }
        if let Some(a) = chosen {
            ActionPlan { a: a.clone(), o: o.clone(), noun: kind.noun.to_string(), may: s.may(&Act::Plugin { grant: a.grant.to_string(), object: format!("{}:{}", kind.noun, o.name) }), on_close: move |_| picked.set(None) }
        }
        for sec in kind.sections.iter().cloned() {
            SectionView { key: "{sec.title}", title: sec.title.to_string(), widget: sec.widget, fields: sec.fields.iter().map(|f| f.to_string()).collect::<Vec<_>>(), o: o.clone(), kind: kind.clone() }
        }
    }
}

#[component]
fn ActionPlan(
    a: Verb,
    o: Object,
    noun: String,
    may: Result<(), String>,
    on_close: EventHandler<()>,
) -> Element {
    let text = format!(
        "publish sys.intake  {}\n  name  {}\n  kind  {}",
        a.request, o.name, o.kind
    );
    rsx! {
        Panel { title: format!("{} {}: preview", a.id, o.name), meta: format!("fx {noun} {} {}", a.id, o.name),
            pre { class: "code", {text} }
            p {
                match &may {
                    Ok(()) => rsx! {
                        span { class: "chip ok", "would be admitted" }
                        span { class: "xs muted", " admission checks {a.grant} on {noun}:{o.name}" }
                    },
                    Err(missing) => rsx! {
                        span { class: "chip danger", "refused" }
                        span { class: "xs muted", " {missing}" }
                    },
                }
            }
            div { class: "actions",
                button { class: "btn off", disabled: true, title: "Sending is off in this build: it reads no cluster yet", "Send" }
                button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
            }
        }
    }
}

/// One declared section, drawn by its widget.
#[component]
fn SectionView(
    title: String,
    widget: Widget,
    fields: Vec<String>,
    o: Object,
    kind: Kind,
) -> Element {
    let all = plugins::sample();
    let objects = plugins::objects();
    rsx! {
        Panel { title: title.clone(),
            match widget {
                Widget::Fields => rsx! {
                    dl { class: "kv",
                        for f in fields.iter().cloned() {
                            dt { key: "{f}", {label(&f)} }
                            dd { class: "mono", {o.field(&f).unwrap_or("–").to_string()} }
                        }
                    }
                },
                Widget::Table => {
                    let child = fields.first().and_then(|k| plugins::by_kind(&all, k));
                    let rows: Vec<Object> = plugins::under(&all, &objects, &o).into_iter().cloned().collect();
                    match child {
                        None => rsx! { p { class: "note", "The plugin that keeps these is not enabled." } },
                        Some((_, ck)) => rsx! {
                            Scroll { label: ck.plural.to_string(),
                                table { class: "table dense",
                                    thead {
                                        tr {
                                            for c in ck.columns {
                                                th { key: "{c}", {label(c)} }
                                            }
                                        }
                                    }
                                    tbody {
                                        for r in rows {
                                            tr { key: "{r.name}",
                                                for c in ck.columns {
                                                    td { key: "{c}",
                                                        if *c == "name" {
                                                            Link { class: "mono", to: link(ck.noun, r.name), "{r.name}" }
                                                        } else {
                                                            span { class: "mono", {cell(&r, c)} }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        },
                    }
                }
                Widget::History => rsx! {
                    Scroll { label: "History",
                        table { class: "table dense",
                            tbody {
                                for (at , what) in o.history.iter().copied() {
                                    tr { key: "{at}",
                                        td { class: "mono", "{at}" }
                                        td { "{what}" }
                                    }
                                }
                            }
                        }
                    }
                },
                Widget::Why => rsx! {
                    p {
                        "fx why {kind.noun}/{o.name} walks from its observed state to the request, the placement decision and each driver step. "
                        Link { to: Route::Why {}, "Open Why" }
                    }
                },
                Widget::Console => rsx! {
                    p { class: "note",
                        "The console is a terminal stream through the plugin's proxy, which checks your vm.console grant over mutual TLS (#332). It opens once this build reads a cluster."
                    }
                },
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_reads_as_people_write_it() {
        assert_eq!(label("cpu_type"), "CPU type");
        assert_eq!(label("mac"), "MAC");
        assert_eq!(label("snapshot_every"), "Snapshot every");
    }
}
