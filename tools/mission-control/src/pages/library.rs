//! What can be started: the library's entries, and one entry's page. It says
//! what an entry may see in the client's own words, never the entry's.

use dioxus::prelude::*;
use nl_library::Entry as Kept;
use nl_library::entry::Program;

use super::PageHead;
use crate::Route;
use crate::library;
use crate::ui::{Panel, Scroll};

/// The address of an entry's page.
fn link(entry: &Kept) -> Route {
    Route::Entry {
        publisher: entry.id.publisher.clone(),
        name: entry.id.name.clone(),
    }
}

#[component]
pub(crate) fn Library() -> Element {
    let entries = library::sample();
    rsx! {
        PageHead {
            title: "Library",
            lede: "Workloads ready to start, each checked before it is offered.",
        }
        div { class: "cols-even",
            for e in entries.iter() {
                section { key: "{e.id}", class: "panel",
                    div { class: "panel-head",
                        h2 { class: "panel-title",
                            Link { to: link(e), "{e.name}" }
                        }
                        span { class: "panel-meta", "{e.version}" }
                    }
                    p { "{e.summary}" }
                    p { class: "note", "From {e.id.publisher}, for {library::audience(e)}." }
                }
            }
        }
        p { class: "note",
            "These are the entries kept with NineLives' source. None is offered to a cluster yet."
        }
    }
}

#[component]
pub(crate) fn Entry(publisher: String, name: String) -> Element {
    let entries = library::sample();
    let found = entries
        .iter()
        .find(|e| e.id.publisher == publisher && e.id.name == name);
    let Some(e) = found else {
        return rsx! {
            PageHead { title: name.clone(), lede: "Library" }
            Panel { title: "Not found",
                p { "The library has no entry “{publisher}/{name}”." }
                p { style: "margin-bottom:0",
                    Link { to: Route::Library {}, "See all entries" }
                }
            }
        };
    };
    let figures = library::figures(&e.watch);
    let alerts: Vec<(String, String)> = e
        .watch
        .alerts
        .iter()
        .map(|a| library::alert(a, &e.watch))
        .collect();
    let columns: Vec<String> = e
        .watch
        .table
        .iter()
        .flat_map(|t| t.columns.iter().map(|c| c.label.clone()))
        .collect();
    rsx! {
        PageHead {
            title: e.name.clone(),
            lede: e.summary.clone(),
            actions: rsx! {
                button { class: "btn off", disabled: true, "aria-describedby": "start-off", "Start" }
                Link { class: "btn", to: Route::Library {}, "See all" }
            },
        }
        p { id: "start-off", class: "callout calm", style: "margin:0 0 var(--surface-gap)",
            "Start is off: mission control only reads for now."
        }
        Panel { title: "About",
            dl { class: "kv",
                dt { "Entry" }
                dd { class: "mono", "{e.id}" }
                dt { "Version" }
                dd { "{e.version}" }
                dt { "Publisher" }
                dd { "{e.id.publisher}" }
                dt { "Licence" }
                dd { "{e.licence}" }
                dt { "For" }
                dd { "{library::audience(e)}" }
                dt { "Needs" }
                dd { "felixd that reads record level {e.level} on every machine" }
                if !e.interfaces.is_empty() {
                    dt { "Plugins" }
                    dd { class: "mono", {e.interfaces.join(", ")} }
                }
            }
        }
        for p in e.programs.iter() {
            ProgramPanels { key: "{p.name}", program: p.clone(), only: e.programs.len() == 1 }
        }
        Panel { title: "What its page will show",
            dl { class: "kv",
                dt { "Healthy" }
                dd { {library::healthy(&e.watch.healthy)} }
                for (label , what) in figures {
                    dt { "{label}" }
                    dd { "{what}" }
                }
                if !columns.is_empty() {
                    dt { "Table" }
                    dd { {columns.join(", ")} }
                }
                for (when , says) in alerts {
                    dt { "Alert" }
                    dd { "When {when}: “{says}”" }
                }
            }
        }
    }
}

/// What one program of an entry may see, and what a person can set.
#[component]
fn ProgramPanels(program: Program, only: bool) -> Element {
    // An entry with one program is that program, so its name says nothing.
    let of = if only {
        String::new()
    } else {
        format!(" · {}", program.name)
    };
    rsx! {
        Panel { title: "What it may see{of}",
            dl { class: "kv",
                for (name , what) in library::sees(&program) {
                    dt { class: "mono", "{name}" }
                    dd { "{what}" }
                }
                dt { "Module" }
                dd { class: "mono",
                    match library::module(&program) {
                        Some(hash) => hash.to_string(),
                        None => "not published yet".to_string(),
                    }
                }
            }
            p { class: "note",
                "That is all. It has no network and no files, and reads nothing that is not listed here."
            }
        }
        if !program.settings.is_empty() {
            Panel { title: "Settings{of}",
                Scroll { label: "Settings",
                    table { class: "table",
                        thead {
                            tr {
                                th { "Setting" }
                                th { "Takes" }
                                th { "If left out" }
                            }
                        }
                        tbody {
                            for s in program.settings.iter() {
                                tr { key: "{s.id}",
                                    td {
                                        span { class: "strong", "{s.label}" }
                                        if let Some(help) = &s.help {
                                            div { class: "xs muted", "{help}" }
                                        }
                                    }
                                    td { {library::takes(s)} }
                                    td { {library::left_out(s)} }
                                }
                            }
                        }
                    }
                }
                for line in library::needed(&program) {
                    p { class: "note", "{line}" }
                }
            }
        }
    }
}
