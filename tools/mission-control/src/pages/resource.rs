//! A plugin's resources: the list of one kind and one resource's page, both
//! drawn from the plugin's declarations (docs/plugins.md; #334). The page
//! knows no kind ahead of time: its columns, sections, widgets and actions
//! are what the declaration lists. An action is previewed as its request and
//! admission's grant check; nothing is sent in this build.
//!
//! These draw the sample. A cluster's virtual machines, volumes and networks
//! have pages of their own, one module each.

mod backup_restore;
mod networks;
mod shared;
mod vms;
mod volumes;

use dioxus::prelude::*;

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
        match noun.as_str() {
            "vm" => rsx! { vms::One { name } },
            "network" => rsx! { networks::One { name } },
            _ => rsx! { volumes::Volume { name } },
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SampleVmFilter {
    All,
    Running,
    Stopped,
    Attention,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SampleVmTab {
    Overview,
    Monitoring,
    ConsoleAccess,
    StorageNetwork,
    Spec,
    Why,
}

/// Parses `"16 GiB"` -> `16` for sample VM summary KPIs.
fn sample_gib(mem: &str) -> u64 {
    mem.split_whitespace()
        .next()
        .and_then(|n| n.parse::<u64>().ok())
        .unwrap_or(0)
}

#[component]
fn SampleList(noun: String) -> Element {
    let all = plugins::sample();
    let Some((plugin, kind)) = plugins::by_noun(&all, &noun) else {
        return unknown(&noun);
    };
    if kind.noun == "vm" {
        return rsx! { SampleVmList { plugin: plugin.clone(), kind: kind.clone() } };
    }
    let objects = plugins::objects();
    let rows: Vec<&Object> = objects.iter().filter(|o| o.kind == kind.kind).collect();
    let create = kind.action("create").is_some();
    rsx! {
        PageHead {
            title: kind.plural.to_string(),
            lede: format!("{}, from {} {}.", plugin.summary, plugin.id, plugin.version),
            actions: rsx! {
                if create {
                    Link { class: "btn primary", to: Route::Create { noun: kind.noun.to_string() }, "+ Create" }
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

#[component]
fn SampleVmList(plugin: Plugin, kind: Kind) -> Element {
    let mut filter_text = use_signal(String::new);
    let mut filter_kind = use_signal(|| SampleVmFilter::All);
    let mut info_open = use_signal(|| true);
    let mut selected_vm = use_signal(|| None::<String>);
    let mut checked = use_signal(std::collections::BTreeSet::<String>::new);
    let mut preview = use_signal(|| None::<(String, Vec<String>)>);

    let objects = plugins::objects();
    let all_vms: Vec<Object> = objects
        .into_iter()
        .filter(|o| o.kind == kind.kind)
        .collect();

    let running_count = all_vms.iter().filter(|v| v.state == "running").count();
    let attention_count = all_vms
        .iter()
        .filter(|v| matches!(dot(v.state), "bad" | "warn"))
        .count();
    let total_vcpus: u64 = all_vms
        .iter()
        .filter_map(|v| v.field("vcpus").and_then(|n| n.parse::<u64>().ok()))
        .fold(0u64, u64::saturating_add);
    let total_gib: u64 = all_vms
        .iter()
        .filter_map(|v| v.field("memory").map(sample_gib))
        .fold(0u64, u64::saturating_add);

    let needle = filter_text().trim().to_ascii_lowercase();
    let fk = filter_kind();
    let shown: Vec<Object> = all_vms
        .iter()
        .filter(|v| {
            let kind_ok = match fk {
                SampleVmFilter::All => true,
                SampleVmFilter::Running => v.state == "running",
                SampleVmFilter::Stopped => v.state != "running",
                SampleVmFilter::Attention => matches!(dot(v.state), "bad" | "warn"),
            };
            if !kind_ok {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            let host = v.host.as_deref().unwrap_or_default().to_ascii_lowercase();
            v.name.to_ascii_lowercase().contains(&needle)
                || host.contains(&needle)
                || v.state.to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect();

    let active_vm: Option<Object> = selected_vm()
        .and_then(|n| shown.iter().find(|v| v.name == n).cloned())
        .or_else(|| shown.first().cloned());

    let checked_names: Vec<String> = checked()
        .iter()
        .filter(|n| all_vms.iter().any(|v| &v.name == *n))
        .cloned()
        .collect();
    let checked_count = checked_names.len();
    let all_shown_checked =
        !shown.is_empty() && shown.iter().all(|v| checked.read().contains(&v.name));

    rsx! {
        PageHead {
            title: kind.plural.to_string(),
            lede: format!("{}, from {} {}.", plugin.summary, plugin.id, plugin.version),
            actions: rsx! {
                Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ Create VM" }
                Link { class: "btn", to: Route::Library { find: Default::default() }, "App & OS Library" }
            },
        }
        Served { plugin: plugin.clone() }
        div { class: "gcp-action-bar sticky-bar", role: "toolbar", "aria-label": "VM instance actions",
            Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ Create" }
            span { class: "gcp-action-sep", "aria-hidden": "true" }
            button {
                r#type: "button",
                class: "btn",
                disabled: checked_count == 0,
                onclick: {
                    let names = checked_names.clone();
                    move |_| {
                        preview.set(Some(("start".to_string(), names.clone())));
                    }
                },
                "▶ Start"
            }
            button {
                r#type: "button",
                class: "btn",
                disabled: checked_count == 0,
                onclick: {
                    let names = checked_names.clone();
                    move |_| {
                        preview.set(Some(("stop".to_string(), names.clone())));
                    }
                },
                "■ Stop"
            }
            button {
                r#type: "button",
                class: "btn",
                disabled: checked_count == 0,
                onclick: {
                    let names = checked_names.clone();
                    move |_| {
                        preview.set(Some(("restart".to_string(), names.clone())));
                    }
                },
                "↻ Restart"
            }
            if checked_count > 0 {
                span { class: "xs muted", "{checked_count} selected" }
            }
            div { class: "gcp-action-end",
                button {
                    r#type: "button",
                    class: if info_open() { "btn on" } else { "btn" },
                    onclick: move |_| info_open.toggle(),
                    if info_open() { "Hide info panel" } else { "Show info panel" }
                }
            }
        }
        if let Some((verb, targets)) = preview() {
            {
                let cmds = targets
                    .iter()
                    .map(|n| format!("fx vm {verb} {n}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                rsx! {
                    div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                        div { style: "display:flex;justify-content:space-between;align-items:center;gap:var(--space-2);margin-bottom:var(--space-2)",
                            span { class: "strong", "Sample preview · {verb} ({targets.len()})" }
                            button {
                                r#type: "button",
                                class: "btn",
                                onclick: move |_| preview.set(None),
                                "Dismiss"
                            }
                        }
                        crate::copy::CodeBlock {
                            code: cmds,
                            aria_label: Some(format!("Copy fx vm {verb} commands")),
                        }
                        p { class: "note", style: "margin-bottom:0",
                            "Sample mode previews the exact CLI and sys.intake request without sending."
                        }
                    }
                }
            }
        }
        div { class: "kpis compact-kpis",
            crate::ui::Kpi {
                label: "Running".to_string(),
                value: format!("{running_count} / {}", all_vms.len()),
                hero: "primary",
                tone: Some("ok"),
                "active guest instances"
            }
            crate::ui::Kpi {
                label: "Attention".to_string(),
                value: attention_count.to_string(),
                tone: if attention_count > 0 { Some("danger") } else { Some("ok") },
                if attention_count > 0 { "Needs attention" } else { "All healthy" }
            }
            crate::ui::Kpi {
                label: "Allocated vCPUs".to_string(),
                value: total_vcpus.to_string(),
                "across sample fleet"
            }
            crate::ui::Kpi {
                label: "Allocated memory".to_string(),
                value: format!("{total_gib} GiB"),
                "guest RAM reserved"
            }
        }
        div { class: if info_open() { "gcp-split" } else { "gcp-split solo" },
            section { class: "panel flush",
                div { class: "gcp-filter-bar",
                    input {
                        class: "input",
                        r#type: "search",
                        placeholder: "Filter instances by name, node, or state…",
                        "aria-label": "Filter virtual machines",
                        value: "{filter_text}",
                        oninput: move |e| filter_text.set(e.value()),
                    }
                    div { class: "gcp-chip-row", role: "group", "aria-label": "Filter by state",
                        for (fk_item , lbl) in [
                            (SampleVmFilter::All, "All"),
                            (SampleVmFilter::Running, "Running"),
                            (SampleVmFilter::Stopped, "Stopped"),
                            (SampleVmFilter::Attention, "Attention"),
                        ] {
                            button {
                                key: "{lbl}",
                                r#type: "button",
                                class: if fk == fk_item { "gcp-chip-btn on" } else { "gcp-chip-btn" },
                                onclick: move |_| filter_kind.set(fk_item),
                                "{lbl}"
                            }
                        }
                    }
                }
                Scroll { label: "Virtual machines".to_string(),
                    table { class: "table dense sticky",
                        thead {
                            tr {
                                th { class: "check",
                                    input {
                                        r#type: "checkbox",
                                        "aria-label": "Select all visible virtual machines",
                                        checked: all_shown_checked,
                                        onchange: {
                                            let shown_names: Vec<String> = shown.iter().map(|v| v.name.clone()).collect();
                                            move |_| {
                                                let mut set = checked.write();
                                                if all_shown_checked {
                                                    set.clear();
                                                } else {
                                                    for n in &shown_names {
                                                        set.insert(n.clone());
                                                    }
                                                }
                                            }
                                        },
                                    }
                                }
                                th { "State" }
                                th { "Name" }
                                th { "Machine" }
                                th { "vCPUs" }
                                th { "Memory" }
                                th { class: "opt", "Disks" }
                                th { "Actions" }
                            }
                        }
                        tbody {
                            if shown.is_empty() {
                                tr {
                                    td { colspan: "8", class: "muted", "No virtual machines match this filter." }
                                }
                            }
                            for o in shown.iter() {
                                {
                                    let is_selected = active_vm.as_ref().is_some_and(|a| a.name == o.name);
                                    let is_checked = checked.read().contains(&o.name);
                                    let is_on = o.state == "running";
                                    let name_chk = o.name.clone();
                                    let name_row = o.name.clone();
                                    let name_inspect = o.name.clone();
                                    let name_act = o.name.clone();
                                    rsx! {
                                        tr {
                                            key: "{o.name}",
                                            class: if is_selected { "gcp-row-selected" } else { "" },
                                            onclick: move |_| selected_vm.set(Some(name_row.clone())),
                                            td { class: "check",
                                                onclick: move |e| e.stop_propagation(),
                                                input {
                                                    r#type: "checkbox",
                                                    "aria-label": "Select {o.name}",
                                                    checked: is_checked,
                                                    onchange: move |_| {
                                                        let mut set = checked.write();
                                                        if set.contains(&name_chk) {
                                                            set.remove(&name_chk);
                                                        } else {
                                                            set.insert(name_chk.clone());
                                                        }
                                                    },
                                                }
                                            }
                                            td {
                                                span { class: "t-dot {dot(o.state)}" }
                                                " {o.state}"
                                            }
                                            td {
                                                Link { class: "mono strong", to: link("vm", &o.name), "{o.name}" }
                                            }
                                            td {
                                                if let Some(h) = &o.host {
                                                    Link { class: "mono", to: Route::Node { id: h.clone() }, "{h}" }
                                                } else {
                                                    "–"
                                                }
                                            }
                                            td { class: "mono", {o.field("vcpus").unwrap_or("–")} }
                                            td { class: "mono", {o.field("memory").unwrap_or("–")} }
                                            td { class: "opt mono", {o.field("disks").unwrap_or("–")} }
                                            td {
                                                onclick: move |e| e.stop_propagation(),
                                                div { class: "vm-row-actions",
                                                    button {
                                                        r#type: "button",
                                                        class: if is_on { "btn" } else { "btn primary" },
                                                        onclick: move |_| {
                                                            let verb = if is_on { "stop" } else { "start" };
                                                            preview.set(Some((verb.to_string(), vec![name_act.clone()])));
                                                        },
                                                        if is_on { "Stop" } else { "Start" }
                                                    }
                                                    button {
                                                        r#type: "button",
                                                        class: if is_selected && info_open() { "btn on" } else { "btn" },
                                                        "aria-label": "Inspect {o.name}",
                                                        onclick: move |_| {
                                                            selected_vm.set(Some(name_inspect.clone()));
                                                            info_open.set(true);
                                                        },
                                                        "Inspect"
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
            if info_open() {
                if let Some(sel) = active_vm.clone() {
                    {
                        let sel_name = sel.name.clone();
                        let sel_on = sel.state == "running";
                        let sel_act = sel.name.clone();
                        let sel_restart = sel.name.clone();
                        let describe_cmd = format!("fx vm describe {sel_name}");
                        rsx! {
                            aside { class: "gcp-info-panel", "aria-label": "Selected VM quick inspector",
                                div { class: "gcp-info-head",
                                    div {
                                        div { class: "xs muted", "Selected instance" }
                                        div { class: "strong mono", "{sel_name}" }
                                    }
                                    Link { class: "btn", to: link("vm", &sel_name), "Open details →" }
                                }
                                div { class: "gcp-info-body",
                                    crate::copy::PathPill { path: format!("/vm/{sel_name}") }
                                    dl { class: "kv",
                                        dt { "State" }
                                        dd {
                                            span { class: "t-dot {dot(sel.state)}" }
                                            " {sel.state}"
                                        }
                                        dt { "Machine" }
                                        dd { class: "mono",
                                            if let Some(h) = &sel.host {
                                                Link { class: "mono", to: Route::Node { id: h.clone() }, "{h}" }
                                            } else {
                                                "unplaced"
                                            }
                                        }
                                        dt { "Shape" }
                                        dd { class: "mono",
                                            "{sel.field(\"vcpus\").unwrap_or(\"–\")} vCPU · {sel.field(\"memory\").unwrap_or(\"–\")}"
                                        }
                                        dt { "Image" }
                                        dd { class: "mono", {sel.field("image").unwrap_or("–")} }
                                        dt { "Firmware" }
                                        dd { class: "mono", {sel.field("firmware").unwrap_or("–")} }
                                    }
                                    div { class: "acts",
                                        button {
                                            r#type: "button",
                                            class: if sel_on { "btn" } else { "btn primary" },
                                            onclick: move |_| {
                                                let verb = if sel_on { "stop" } else { "start" };
                                                preview.set(Some((verb.to_string(), vec![sel_act.clone()])));
                                            },
                                            if sel_on { "■ Stop" } else { "▶ Start" }
                                        }
                                        button {
                                            r#type: "button",
                                            class: "btn",
                                            onclick: move |_| {
                                                preview.set(Some(("restart".to_string(), vec![sel_restart.clone()])));
                                            },
                                            "↻ Restart"
                                        }
                                    }
                                    div {
                                        div { class: "xs muted", style: "margin-bottom:4px", "Inspect full spec & ports via CLI" }
                                        crate::copy::CodeBlock {
                                            code: describe_cmd,
                                            aria_label: Some(format!("Copy fx vm describe {sel_name}")),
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
            PageHead {
                title: name.clone(),
                path: Some(format!("/{}/{name}", kind.noun)),
                lede: kind.plural.to_string(),
            }
            Panel { title: "Not found".to_string(), p { "No {noun} called “{name}”." } }
        };
    };
    let machines = data::machines();
    let offered: Vec<Verb> = plugins::offered(plugin, kind, o.state, &machines)
        .into_iter()
        .cloned()
        .collect();
    if kind.noun == "vm" {
        return rsx! {
            SampleVmDetail {
                plugin: plugin.clone(),
                kind: kind.clone(),
                o,
                offered,
            }
        };
    }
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
            path: Some(format!("/{}/{}", kind.noun, o.name)),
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
fn SampleVmDetail(plugin: Plugin, kind: Kind, o: Object, offered: Vec<Verb>) -> Element {
    let session = use_context::<Signal<Session>>();
    let mut tab = use_signal(|| SampleVmTab::Overview);
    let mut picked = use_signal(|| None::<(String, &'static str)>);
    let mut open_ui_note = use_signal(|| false);

    let s = session.read().clone();
    let here = format!("vm:{}", o.name);
    let chosen = picked()
        .filter(|(on, _)| *on == here)
        .and_then(|(_, id)| offered.iter().find(|a| a.id == id).cloned());

    let is_on = o.state == "running";
    let state_tone = match dot(o.state) {
        "ok" => Some("ok"),
        "bad" => Some("danger"),
        "warn" => Some("warn"),
        _ => None,
    };
    let vcpus = o.field("vcpus").unwrap_or("–").to_string();
    let mem = o.field("memory").unwrap_or("–").to_string();
    let disks = o.field("disks").unwrap_or("0").to_string();
    let host_label = o.host.clone().unwrap_or_else(|| "unplaced".to_string());
    let has_verb = |id: &str| offered.iter().any(|a| a.id == id);

    let fx_spec_cmds = format!(
        "fx vm describe {name}\nfx vm console {name}\nfx vm snapshot create {name}",
        name = o.name
    );

    rsx! {
        PageHead {
            title: o.name.clone(),
            path: Some(format!("/vm/{}", o.name)),
            lede: format!("Virtual machine · {} {}", plugin.id, plugin.version),
            actions: rsx! {
                Link { class: "btn", to: Route::Resources { noun: "vm".to_string() }, "All virtual machines" }
            },
        }
        Served { plugin: plugin.clone() }
        div { class: "kpis compact-kpis",
            crate::ui::Kpi {
                label: "State".to_string(),
                value: o.state.to_string(),
                hero: "primary",
                tone: state_tone,
                "{host_label}"
            }
            crate::ui::Kpi {
                label: "Compute".to_string(),
                value: format!("{vcpus} vCPU"),
                "{mem}"
            }
            crate::ui::Kpi {
                label: "Storage".to_string(),
                value: format!("{disks} disk{}", if disks == "1" { "" } else { "s" }),
                {o.field("firmware").unwrap_or("uefi").to_string()}
            }
            crate::ui::Kpi {
                label: "Image".to_string(),
                value: o.field("image").unwrap_or("–").to_string(),
                {o.field("cpu_type").unwrap_or("host").to_string()}
            }
        }
        div { class: "gcp-action-bar sticky-bar", role: "toolbar", "aria-label": "Virtual machine actions",
            if !is_on {
                button {
                    r#type: "button",
                    class: "btn primary",
                    disabled: !has_verb("start"),
                    onclick: {
                        let here = here.clone();
                        move |_| picked.set(Some((here.clone(), "start")))
                    },
                    "▶ Start"
                }
            } else {
                button {
                    r#type: "button",
                    class: "btn",
                    disabled: !has_verb("stop"),
                    onclick: {
                        let here = here.clone();
                        move |_| picked.set(Some((here.clone(), "stop")))
                    },
                    "■ Stop"
                }
            }
            button {
                r#type: "button",
                class: "btn",
                disabled: !has_verb("restart") && !has_verb("start"),
                onclick: {
                    let here = here.clone();
                    let verb = if has_verb("restart") { "restart" } else { "start" };
                    move |_| picked.set(Some((here.clone(), verb)))
                },
                "↻ Restart"
            }
            span { class: "gcp-action-sep", "aria-hidden": "true" }
            button {
                r#type: "button",
                class: if open_ui_note() { "btn on" } else { "btn" },
                onclick: move |_| {
                    open_ui_note.toggle();
                    tab.set(SampleVmTab::ConsoleAccess);
                },
                "↗ Open UI"
            }
            button {
                r#type: "button",
                class: if tab() == SampleVmTab::ConsoleAccess { "btn on" } else { "btn" },
                onclick: move |_| tab.set(SampleVmTab::ConsoleAccess),
                ">_ Console"
            }
            button {
                r#type: "button",
                class: if tab() == SampleVmTab::StorageNetwork { "btn on" } else { "btn" },
                onclick: move |_| tab.set(SampleVmTab::StorageNetwork),
                "◎ Snapshot"
            }
        }
        if let Some(a) = chosen {
            ActionPlan {
                a: a.clone(),
                o: o.clone(),
                noun: "vm".to_string(),
                may: s.may(&Act::Plugin {
                    grant: a.grant.to_string(),
                    object: format!("vm:{}", o.name),
                }),
                on_close: move |_| picked.set(None),
            }
        }
        nav { class: "tabbar", "aria-label": "Virtual machine views",
            for (t , lbl) in [
                (SampleVmTab::Overview, "Overview"),
                (SampleVmTab::Monitoring, "Monitoring"),
                (SampleVmTab::ConsoleAccess, "Console & Access"),
                (SampleVmTab::StorageNetwork, "Storage & Network"),
                (SampleVmTab::Spec, "Spec"),
                (SampleVmTab::Why, "Why"),
            ] {
                a {
                    key: "{lbl}",
                    href: "#",
                    class: if tab() == t { "on" } else { "" },
                    onclick: move |e| {
                        e.prevent_default();
                        tab.set(t);
                    },
                    "{lbl}"
                }
            }
        }
        match tab() {
            SampleVmTab::Overview => rsx! {
                Panel { title: "Instance summary".to_string(),
                    span { class: "t-dot {dot(o.state)}" }
                    span { class: "strong", " {o.state}" }
                    if let Some(h) = &o.host {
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
                    for note in o.notes.iter() {
                        p { key: "{note}", class: "note", "{note}" }
                    }
                }
                SectionView {
                    title: "Hardware".to_string(),
                    widget: Widget::Fields,
                    fields: vec![
                        "vcpus".to_string(),
                        "cpu_type".to_string(),
                        "memory".to_string(),
                        "firmware".to_string(),
                        "image".to_string(),
                    ],
                    o: o.clone(),
                    kind: kind.clone(),
                }
            },
            SampleVmTab::Monitoring => rsx! {
                div { class: "cols-even",
                    Panel { title: "Guest CPU %".to_string(), meta: "sample · 1h".to_string(),
                        crate::ui::AreaChart {
                            values: vec![18.0, 21.0, 24.0, 22.0, 29.0, 34.0, 31.0, 27.0, 26.0, 28.0, 25.0, 24.0],
                            lo: 0.0,
                            hi: 100.0,
                            x_labels: vec!["13:05", "13:35", "14:05"],
                            id: "svm-cpu",
                            peak_unit: "%",
                        }
                    }
                    Panel { title: "Guest Memory %".to_string(), meta: "sample · 1h".to_string(),
                        crate::ui::AreaChart {
                            values: vec![42.0, 44.0, 45.0, 46.0, 48.0, 51.0, 50.0, 49.0, 50.0, 52.0, 51.0, 51.0],
                            lo: 0.0,
                            hi: 100.0,
                            x_labels: vec!["13:05", "13:35", "14:05"],
                            id: "svm-mem",
                            color: "var(--series-2)",
                            peak_unit: "%",
                        }
                    }
                    Panel { title: "Disk I/O (KiB/s)".to_string(), meta: "sample · 1h".to_string(),
                        crate::ui::AreaChart {
                            values: vec![110.0, 145.0, 130.0, 190.0, 260.0, 310.0, 220.0, 180.0, 165.0, 195.0, 175.0, 150.0],
                            lo: 0.0,
                            hi: 400.0,
                            x_labels: vec!["13:05", "13:35", "14:05"],
                            id: "svm-disk",
                            color: "var(--series-3)",
                            peak_unit: " KiB/s",
                        }
                    }
                    Panel { title: "Network RX / TX (KiB/s)".to_string(), meta: "sample · 1h".to_string(),
                        crate::ui::AreaChart {
                            values: vec![85.0, 96.0, 120.0, 140.0, 175.0, 210.0, 190.0, 160.0, 145.0, 155.0, 138.0, 128.0],
                            lo: 0.0,
                            hi: 300.0,
                            x_labels: vec!["13:05", "13:35", "14:05"],
                            id: "svm-net",
                            color: "var(--accent)",
                            peak_unit: " KiB/s",
                        }
                    }
                }
            },
            SampleVmTab::ConsoleAccess => rsx! {
                if open_ui_note() {
                    div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                        span { class: "strong", "Open UI · " }
                        "On a live dev cluster, Mission Control starts a local VLAN port-forward over ~/.ninelives-dev/run/switch.sock and opens the guest web UI in your browser."
                    }
                }
                Panel { title: "Serial console & SSH access".to_string(), meta: "mTLS · vm.console".to_string(),
                    p { class: "note", style: "margin-top:0",
                        "The console streams directly through the plugin's proxy, checking your vm.console grant over mutual TLS (#332). Connect to a live cluster to open an interactive session."
                    }
                    crate::copy::CodeBlock {
                        code: format!("fx vm console {}", o.name),
                        aria_label: Some(format!("Copy console command for {}", o.name)),
                    }
                }
            },
            SampleVmTab::StorageNetwork => rsx! {
                SectionView {
                    title: "Disks".to_string(),
                    widget: Widget::Table,
                    fields: vec![plugins::VOLUME.to_string()],
                    o: o.clone(),
                    kind: kind.clone(),
                }
                SectionView {
                    title: "Network cards".to_string(),
                    widget: Widget::Rows,
                    fields: Vec::new(),
                    o: o.clone(),
                    kind: kind.clone(),
                }
                Panel { title: "Snapshots".to_string(), meta: "CLI".to_string(),
                    p { class: "note", style: "margin-top:0",
                        "Create crash-consistent or live volume snapshots and clone new instances from any point in time."
                    }
                    crate::copy::CodeBlock {
                        code: format!("fx vm snapshot create {}", o.name),
                        aria_label: Some(format!("Copy snapshot command for {}", o.name)),
                    }
                }
            },
            SampleVmTab::Spec => rsx! {
                SectionView {
                    title: "Declared specification".to_string(),
                    widget: Widget::Fields,
                    fields: vec![
                        "vcpus".to_string(),
                        "cpu_type".to_string(),
                        "memory".to_string(),
                        "firmware".to_string(),
                        "image".to_string(),
                        "disks".to_string(),
                    ],
                    o: o.clone(),
                    kind: kind.clone(),
                }
                Panel { title: "Equivalent fx commands".to_string(), meta: "CLI".to_string(),
                    crate::copy::CodeBlock {
                        code: fx_spec_cmds,
                        aria_label: Some(format!("Copy fx vm commands for {}", o.name)),
                    }
                }
            },
            SampleVmTab::Why => rsx! {
                SectionView {
                    title: "History".to_string(),
                    widget: Widget::History,
                    fields: Vec::new(),
                    o: o.clone(),
                    kind: kind.clone(),
                }
                SectionView {
                    title: "Why".to_string(),
                    widget: Widget::Why,
                    fields: Vec::new(),
                    o: o.clone(),
                    kind: kind.clone(),
                }
            },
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
