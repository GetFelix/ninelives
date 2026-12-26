//! A plugin's resources: the list of one kind and one resource's page, both
//! drawn from the plugin's declarations (docs/plugins.md; #334). The page
//! knows no kind ahead of time: its columns, sections, widgets and actions
//! are what the declaration lists. An action is previewed as its request and
//! admission's grant check; nothing is sent in this build.
//!
//! These draw the sample. A cluster's virtual machines, volumes and networks
//! have pages of their own, one module each, and `make` and `change` are the
//! forms that ask for them.

mod change;
mod make;
mod networks;
mod shared;
mod vms;
mod volumes;

use dioxus::prelude::*;

pub(super) use make::Make;

use super::PageHead;
use crate::Route;
use crate::access::Act;
use crate::data;
use crate::feed::Feed;
use crate::plugins::{self, Kind, Object, Plugin, Ref, Verb, Widget, dot};
use crate::teams::Session;
use crate::ui::{Panel, Scroll, capitalize};
use crate::view::View;

/// What `o`, of the kind with this `noun`, has in `column`: its name, state,
/// host or what it is attached to, or a field.
fn cell(o: &Object, noun: &str, column: &str) -> Element {
    let text = match column {
        "name" => {
            return rsx! {
                Link { class: "mono strong", to: link(noun, &o.name), "{o.name}" }
            };
        }
        "state" => {
            return rsx! {
                span { class: "t-dot {dot(o.state)}" }
                " {o.state}"
            };
        }
        "attached" => return links(&o.attached),
        "host" => o.host.as_deref().unwrap_or("–"),
        other => o.field(other).unwrap_or("–"),
    };
    rsx! {
        span { class: "mono", "{text}" }
    }
}

/// The page of `to`, when the plugin that keeps it is enabled.
fn page(to: &Ref) -> Option<Route> {
    let all = plugins::sample();
    plugins::by_kind(&all, to.kind).map(|(_, k)| link(k.noun, &to.name))
}

/// `text`, as a link to `to` when that has a page.
fn leads(text: &str, to: Option<&Ref>) -> Element {
    match to.and_then(page) {
        Some(to) => rsx! {
            Link { class: "mono", to, "{text}" }
        },
        None => rsx! {
            span { class: "mono", "{text}" }
        },
    }
}

/// A link to each of `all`, with commas between them.
fn links(all: &[Ref]) -> Element {
    if all.is_empty() {
        return rsx! {
            span { class: "muted", "nothing" }
        };
    }
    rsx! {
        for (i , to) in all.iter().enumerate() {
            if i > 0 {
                ", "
            }
            {leads(&to.name, Some(to))}
        }
    }
}

/// A declared field as people write it: `cpu_type` as "CPU type".
fn label(field: &str) -> String {
    match field {
        "vcpus" => "vCPUs".to_string(),
        "cpu_type" => "CPU type".to_string(),
        "vlan_or_tunnel" => "VLAN or tunnel".to_string(),
        "attached" => "Attached to".to_string(),
        "dns" => field.to_ascii_uppercase(),
        other => capitalize(&other.replace('_', " ")),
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

/// Whether a cluster's resources of this noun have pages.
pub(super) fn live(noun: &str) -> bool {
    plugins::live()
        .iter()
        .any(|p| p.kinds.iter().any(|k| k.noun == noun))
}

#[component]
pub(crate) fn Resources(noun: String) -> Element {
    if use_context::<Feed>().whole {
        rsx! { SampleList { noun } }
    } else {
        // A cluster's shell opens these pages for these three alone.
        match noun.as_str() {
            "vm" => rsx! { vms::Vms {} },
            "network" => rsx! { networks::Networks {} },
            _ => rsx! { volumes::Volumes {} },
        }
    }
}

#[component]
pub(crate) fn Resource(noun: String, name: String) -> Element {
    if use_context::<Feed>().whole {
        rsx! { SampleOne { noun, name } }
    } else {
        rsx! {
            // The key closes what was opened on the page of another one.
            match noun.as_str() {
                "vm" => rsx! { vms::One { key: "{name}", name } },
                "network" => rsx! { networks::One { key: "{name}", name } },
                _ => rsx! { volumes::Volume { key: "{name}", name } },
            }
        }
    }
}

#[component]
fn SampleList(noun: String) -> Element {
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
                                    td { key: "{c}", {cell(o, kind.noun, c)} }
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
fn SampleOne(noun: String, name: String) -> Element {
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
    let host = o.host.clone();
    // Only a kind that lists what it is attached to can be attached.
    let attaches = kind.columns.contains(&"attached");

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
            if !o.means.is_empty() {
                p { style: "margin:var(--space-2) 0 0", "{o.means}" }
            }
            if attaches {
                p { style: "margin:var(--space-2) 0 0",
                    "Attached to "
                    {links(&o.attached)}
                }
            }
            for note in o.notes.iter() {
                p { key: "{note}", class: "note", "{note}" }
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
                    match child {
                        None => rsx! { p { class: "note", "The plugin that keeps these is not enabled." } },
                        Some((_, ck)) => {
                            let rows = plugins::attached(&objects, ck.kind, &o);
                            // Each row is attached to this page's resource.
                            let columns: Vec<&'static str> = ck.columns.iter().copied().filter(|c| *c != "attached").collect();
                            if rows.is_empty() {
                                rsx! { p { class: "note", "Nothing is attached to it." } }
                            } else {
                                rsx! {
                                    Scroll { label: title.clone(),
                                        table { class: "table dense",
                                            thead {
                                                tr {
                                                    for c in columns.iter().copied() {
                                                        th { key: "{c}", {label(c)} }
                                                    }
                                                }
                                            }
                                            tbody {
                                                for r in rows {
                                                    tr { key: "{r.name}",
                                                        for c in columns.iter().copied() {
                                                            td { key: "{c}", {cell(r, ck.noun, c)} }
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
                Widget::Rows => match o.rows.iter().find(|r| r.title == title) {
                    Some(list) if !list.rows.is_empty() => rsx! {
                        Scroll { label: title.clone(),
                            table { class: "table dense",
                                thead {
                                    tr {
                                        for c in list.columns.iter().copied() {
                                            th { key: "{c}", "{c}" }
                                        }
                                    }
                                }
                                tbody {
                                    for (i , row) in list.rows.iter().enumerate() {
                                        tr { key: "{i}",
                                            for (n , c) in row.iter().enumerate() {
                                                td { key: "{n}", {leads(&c.text, c.to.as_ref())} }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    },
                    Some(list) => rsx! { p { class: "note", "{list.empty}" } },
                    None => rsx! { p { class: "note", "Nothing to list." } },
                },
                Widget::History => rsx! {
                    Scroll { label: "History",
                        table { class: "table dense",
                            tbody {
                                for (at , what) in o.history.iter().cloned() {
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
                        Link { to: Route::why(), "Open Why" }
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
        assert_eq!(label("dns"), "DNS");
        assert_eq!(label("vlan_or_tunnel"), "VLAN or tunnel");
        assert_eq!(label("snapshot_every"), "Snapshot every");
    }

    #[test]
    fn a_resource_leads_to_its_page_while_its_plugin_is_enabled() {
        let volume = Ref::new(plugins::VOLUME, "pgdata");
        assert_eq!(page(&volume), Some(link("volume", "pgdata")));
        assert_eq!(page(&Ref::new("acme:dns/record@1", "db")), None);
    }
}
