//! What can be started: the library's entries, and one entry's page. It says
//! what an entry may see in the client's own words, never the entry's.

use dioxus::prelude::*;
use nl_library::entry::Program;

use super::PageHead;
use crate::Route;
use crate::feed::Feed;
use crate::library;
use crate::library::find::{Find, Section, about, category, title};
use crate::ui::{Panel, Scroll};

#[component]
pub(crate) fn Library(find: Find) -> Element {
    let nav = use_navigator();
    let feed = use_context::<Feed>();
    let uploaded_images: Option<Vec<String>> = feed.images.read().value().map(|imgs| {
        imgs.iter()
            .filter(|i| i.uploaded() && i.is_disk())
            .map(|i| i.name.clone())
            .collect()
    });
    let entries = library::sample();
    let sections = find.sections(&entries);
    let matches = |s: &Section| s.entries.len();
    let found: usize = sections.iter().map(matches).sum();
    let chosen = |id: &str| find.category.as_deref().is_none_or(|c| c == id);
    let shown: Vec<&Section> = sections
        .iter()
        .filter(|s| chosen(&s.id) && !s.entries.is_empty())
        .collect();
    let os_templates: Vec<&super::OsVmTemplate> = {
        let q = find.words.trim().to_ascii_lowercase();
        super::OS_VM_TEMPLATES
            .iter()
            .filter(|t| {
                q.is_empty()
                    || t.name.to_ascii_lowercase().contains(&q)
                    || t.summary.to_ascii_lowercase().contains(&q)
                    || t.image.to_ascii_lowercase().contains(&q)
                    || "linux os vm virtual machine".contains(&q)
            })
            .collect()
    };
    let show_os = chosen("os") && !os_templates.is_empty();
    let total_found = found.saturating_add(os_templates.len());
    let here: usize = shown
        .iter()
        .map(|s| s.entries.len())
        .sum::<usize>()
        .saturating_add(if show_os { os_templates.len() } else { 0 });
    // Said to a screen reader too, so it is there before it has words.
    let said = if find.searching() {
        format!(
            "Showing {here} of {}",
            entries.len().saturating_add(super::OS_VM_TEMPLATES.len())
        )
    } else {
        String::new()
    };
    let mut tabs: Vec<(Option<String>, String, usize)> =
        std::iter::once((None, "All".to_string(), total_found))
            .chain(
                sections
                    .iter()
                    .map(|s| (Some(s.id.clone()), title(&s.id), s.entries.len())),
            )
            .collect();
    tabs.push((
        Some("os".to_string()),
        "Operating systems".to_string(),
        os_templates.len(),
    ));
    // The box shows what the address says, so a step back undoes a search.
    let go = move |find: Find| {
        nav.replace(Route::Library { find });
    };
    rsx! {
        PageHead {
            title: "Library",
            lede: "Apps, operating system VMs, and durable programs you can start without writing code.",
        }
        div { class: "toolbar",
            input {
                class: "input filter",
                r#type: "search",
                placeholder: "Search names, OS images, settings and what they do",
                "aria-label": "Search the library",
                value: "{find.words}",
                oninput: {
                    let find = find.clone();
                    move |e: FormEvent| go(Find { words: e.value(), ..find.clone() })
                },
            }
            div { class: "seg", role: "group", "aria-label": "Category",
                for (id , name , count) in tabs {
                    button {
                        key: "{id:?}",
                        class: if find.category == id { "btn on" } else { "btn" },
                        "aria-pressed": find.category == id,
                        onclick: {
                            let find = find.clone();
                            move |_| go(Find { category: id.clone(), ..find.clone() })
                        },
                        "{name} "
                        span { class: "count", "{count}" }
                    }
                }
            }
            span { class: "xs muted", role: "status", "{said}" }
        }
        if shown.is_empty() && !show_os {
            Panel { title: "Nothing found",
                p {
                    if !find.searching() {
                        "The library has no such category."
                    } else if let Some(id) = &find.category {
                        "Nothing in {title(id)} matches “{find.words}”."
                    } else {
                        "Nothing in the library matches “{find.words}”."
                    }
                }
                button {
                    class: "btn",
                    onclick: {
                        let words = if total_found > 0 { find.words.clone() } else { String::new() };
                        move |_| go(Find { words: words.clone(), category: None })
                    },
                    if total_found > 0 && find.searching() {
                        "Search every category"
                    } else {
                        "Show all"
                    }
                }
            }
        }
        if show_os {
            section { class: "lib",
                div { class: "lib-head",
                    h2 { "Operating systems" }
                    span { class: "muted", "General-purpose Linux VMs with cloud-init SSH and persistent boot volumes." }
                }
                ul { class: "entries",
                    for t in os_templates.iter() {
                        {
                            let ready = uploaded_images
                                .as_ref()
                                .map(|imgs| imgs.iter().any(|name| name == t.image));
                            rsx! {
                                li { key: "{t.id}", class: "entry",
                                    div { class: "entry-head",
                                        span { class: "entry-icon mono", "{t.badge}" }
                                        div { class: "entry-title",
                                            h3 {
                                                Link {
                                                    to: Route::CreateVmTemplate { template: t.id.to_string() },
                                                    "{t.name}"
                                                }
                                            }
                                            span { class: "xs muted",
                                                "OS Virtual Machine"
                                                match ready {
                                                    Some(true) => rsx! {
                                                        " · "
                                                        span { class: "chip ok", "image ready" }
                                                    },
                                                    Some(false) => rsx! {
                                                        " · "
                                                        span { class: "chip", "import image" }
                                                    },
                                                    None => rsx! {},
                                                }
                                            }
                                        }
                                    }
                                    p { "{t.summary}" }
                                    p { class: "xs muted entry-gives",
                                        "Image: "
                                        span { class: "mono", "{t.image}" }
                                        " · {t.vcpus} vCPU · {t.memory_mib} MiB · {t.size_gib} GiB · user "
                                        span { class: "mono", "{t.user}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        for s in shown {
            section { key: "{s.id}", class: "lib",
                div { class: "lib-head",
                    h2 { {title(&s.id)} }
                    if let Some(about) = about(&s.id) {
                        span { class: "muted", {about} }
                    }
                }
                ul { class: "entries",
                    for e in s.entries.iter() {
                        li { key: "{e.id}", class: "entry",
                            div { class: "entry-head",
                                crate::library::icons::EntryIcon { entry: e.clone() }
                                div { class: "entry-title",
                                    h3 {
                                        Link { to: library::page(e), "{e.name}" }
                                    }
                                    span { class: "xs muted",
                                        if e.is_container_only() {
                                            "Container VM"
                                        } else {
                                            "Durable Wasm"
                                        }
                                    }
                                }
                            }
                            p { "{e.summary}" }
                            p { class: "xs muted entry-gives",
                                "You give: "
                                {library::gives(e).join(" · ")}
                            }
                            if library::start_off(e).is_some() {
                                p { class: "xs muted", "Can't be started yet" }
                            }
                        }
                    }
                }
            }
        }
        p { class: "note",
            "These entries come with mission control."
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
        return rsx! { Unknown { publisher, name } };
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
            icon: rsx! {
                crate::library::icons::EntryIcon { entry: e.clone(), large: true }
            },
            actions: rsx! {
                Link { class: "btn primary", to: library::start(e), "Start" }
                Link { class: "btn", to: Route::Library { find: Find::default() }, "See all" }
            },
        }
        if let Some(why) = library::start_off(e) {
            p { class: "callout calm", style: "margin:0 0 var(--surface-gap)", {why} }
        }
        Panel { title: "About",
            dl { class: "kv",
                dt { "Entry" }
                dd { class: "mono", "{e.id}" }
                dt { "Category" }
                dd {
                    Link {
                        to: Route::Library {
                            find: Find { category: Some(category(e).to_string()), ..Find::default() },
                        },
                        {title(category(e))}
                    }
                }
                dt { "Version" }
                dd { "{e.version}" }
                dt { "Publisher" }
                dd { "{e.id.publisher}" }
                dt { "Licence" }
                dd { "{e.licence}" }
                dt { "For" }
                dd { "{library::audience(e)}" }
                for p in e.programs.iter() {
                    if let Some(c) = &p.container {
                        dt { "Runtime" }
                        dd {
                            "Isolated VM ({c.vcpus} vCPU, {c.memory_mib} MiB RAM, "
                            {format!("{} container{}, {} volume{})",
                                c.containers.len(),
                                if c.containers.len() == 1 { "" } else { "s" },
                                c.volumes.len(),
                                if c.volumes.len() == 1 { "" } else { "s" })}
                        }
                    } else {
                        dt { "Module" }
                        dd { class: "mono", {library::module(p).unwrap_or("not published yet")} }
                    }
                }
                dt { "Needs" }
                dd { "Record level {e.level} or above in felixd on every machine" }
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
                dd {
                    if e.is_container_only() {
                        "Container HTTP health check passes inside the VM"
                    } else {
                        {library::healthy(&e.watch.healthy)}
                    }
                }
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

/// Stands in for an entry the library does not have.
#[component]
pub(super) fn Unknown(publisher: String, name: String) -> Element {
    rsx! {
        PageHead { title: name.clone(), lede: "Library" }
        Panel { title: "Not found",
            p { "The library has no entry “{publisher}/{name}”." }
            p { style: "margin-bottom:0",
                Link { to: Route::Library { find: Find::default() }, "See all entries" }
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
        if let Some(c) = &program.container {
            Panel { title: "Virtual machine{of}",
                dl { class: "kv",
                    for spec in c.containers.iter() {
                        dt { class: "mono", "{spec.name}" }
                        dd { class: "mono", "{spec.image}" }
                    }
                    for vol in c.volumes.iter() {
                        dt { "Volume “{vol.name}”" }
                        dd { "{vol.size_gib} GiB persistent disk" }
                    }
                    for secret in c.generate.iter() {
                        dt { "Generated secret" }
                        dd { class: "mono", "{secret.file} ({secret.bytes} bytes)" }
                    }
                }
                p { class: "note",
                    "Runs inside its own isolated VM via nl-runner with persistent volumes and no access to host credentials."
                }
            }
        } else {
            Panel { title: "What it may see{of}",
                dl { class: "kv",
                    for (name , what) in library::sees(&program) {
                        dt { class: "mono", "{name}" }
                        dd { "{what}" }
                    }
                }
                p { class: "note",
                    "That is all. It has no network and no files, and reads nothing that is not listed here."
                }
            }
        }
        if !program.settings.is_empty() {
            Panel { title: "Settings{of}",
                Scroll { label: "Settings{of}",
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
