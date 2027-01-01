//! Deployed apps: every app folded from `/app` (admission's accepted
//! `app/start@1` and `app/stop@1` decisions), with live backing VM/program
//! status and links into Library, Virtual machines, Programs, and Why.

use std::collections::HashMap;

use dioxus::prelude::*;

use super::PageHead;
use crate::connect;
use crate::data::Workload;
use crate::feed::{DeployedApp, DeployedTarget, Feed, Place};
use crate::library::find::Find;
use crate::shell::lost_machines;
use crate::ui::{Kpi, Panel, ReadNotice, Scroll};
use crate::vm_ops::{VmActor, VmAsk, VmOutcome};
use crate::vms;
use crate::{Moment, Route};

/// Split `"publisher/name"` into `(publisher, name)` for a Library link.
fn entry_route(entry: &str) -> Option<Route> {
    let (publisher, name) = entry.split_once('/')?;
    if publisher.is_empty() || name.is_empty() {
        return None;
    }
    Some(Route::Entry {
        publisher: publisher.to_string(),
        name: name.to_string(),
    })
}

/// Overall health summary for one deployed app across its backing VMs and workloads.
fn app_stand(
    app: &DeployedApp,
    vm_map: &HashMap<&str, &vms::Vm>,
    wl_map: &HashMap<&str, &Workload>,
    has_runs: bool,
    down: &[String],
) -> (&'static str, String) {
    if app.stopped_at.is_some() {
        return ("dim", "stopped".to_string());
    }
    if app.items.is_empty() {
        return ("ok", "deployed".to_string());
    }
    let mut worst_dot = "ok";
    let mut worst_word = "running".to_string();
    let rank = |dot: &str| match dot {
        "bad" => 3,
        "warn" => 2,
        "dim" => 1,
        _ => 0,
    };
    for (_, target) in &app.items {
        let (dot, word) = match target {
            DeployedTarget::Vm(vm_name) => match vm_map.get(vm_name.as_str()) {
                Some(vm) => {
                    let s = vm.stand(has_runs, down);
                    (s.dot, s.word)
                }
                None if has_runs => ("warn", "pending".to_string()),
                None => ("dim", "not observed".to_string()),
            },
            DeployedTarget::Workload(wl_name) => match wl_map.get(wl_name.as_str()) {
                Some(w) => match w.state.as_str() {
                    "running" | "ready" => ("ok", w.state.clone()),
                    "stopped" => ("dim", "stopped".to_string()),
                    other => ("warn", other.to_string()),
                },
                None => ("warn", "starting".to_string()),
            },
        };
        if rank(dot) > rank(worst_dot) {
            worst_dot = dot;
            worst_word = word;
        }
    }
    (worst_dot, worst_word)
}

#[component]
pub(crate) fn Apps() -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let mut moment = use_context::<Moment>();
    let mut confirm_stop = use_signal(|| None::<String>);

    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();
    let last = actor.last.read().clone();

    let apps_read = feed.apps.read();
    let notice = apps_read.notice("apps");
    let apps = apps_read.value().cloned().unwrap_or_default();
    drop(apps_read);

    let placed_read = feed.placed.read();
    let runs_read = feed.runs.read();
    let machines_read = feed.machines.read();
    let workloads_read = feed.workloads.read();

    let down = machines_read
        .value()
        .map(|h| lost_machines(h))
        .unwrap_or_default();
    let has_runs = runs_read.value().is_some();
    let vms_all = vms::joined(placed_read.value(), runs_read.value());
    let vm_map: HashMap<&str, &vms::Vm> = vms_all.iter().map(|v| (v.name.as_str(), v)).collect();
    let workloads_all = workloads_read.value().cloned().unwrap_or_default();
    let wl_map: HashMap<&str, &Workload> =
        workloads_all.iter().map(|w| (w.name.as_str(), w)).collect();

    let total = apps.len();
    let active = apps.iter().filter(|a| a.stopped_at.is_none()).count();
    let stopped = total.saturating_sub(active);
    let backing_items: usize = apps.iter().map(|a| a.items.len()).sum();

    let needs_attention = apps
        .iter()
        .filter(|a| app_stand(a, &vm_map, &wl_map, has_runs, &down).0 == "bad")
        .count();

    let mut sorted = apps;
    sorted.sort_by(|a, b| {
        a.stopped_at
            .is_some()
            .cmp(&b.stopped_at.is_some())
            .then_with(|| a.name.cmp(&b.name))
    });
    let app_names: Vec<String> = sorted.iter().map(|a| a.name.clone()).collect();

    rsx! {
        PageHead {
            title: "Apps",
            lede: "Installed apps from /app, with their Library package and live backing VMs or programs.",
            actions: rsx! {
                Link {
                    class: "btn primary",
                    to: Route::Library { find: Find::default() },
                    "Browse Library"
                }
            },
        }
        ReadNotice { notice }
        if let Some(last) = &last {
            if last.place == place && app_names.iter().any(|n| n == &last.vm) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting request for {last.vm}…" }
                            " Waiting for admission's decision."
                        }
                    },
                    VmOutcome::Done { title, detail, decision } => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Refused { title, detail, decision } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Error { title, detail } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                        }
                    },
                }
            }
        }
        if let Some(target_app) = confirm_stop() {
            div {
                class: "callout",
                role: "group",
                "aria-label": "Stop app {target_app}",
                style: "margin-bottom:var(--space-3)",
                p { style: "margin:0 0 var(--space-2) 0",
                    span { class: "strong", "Stop app {target_app}? " }
                    "All backing VMs and programs of {target_app} will stop. Volumes and streams stay intact, and you can start {target_app} again from the Library."
                }
                pre { class: "code", style: "margin:0 0 var(--space-2) 0", "fx app stop {target_app}" }
                div { class: "actions",
                    button {
                        class: if asking { "btn off" } else { "btn primary" },
                        disabled: asking,
                        onclick: {
                            let app_name = target_app.clone();
                            move |_| {
                                actor.send.call(VmAsk::AppStop { app: app_name.clone() });
                                confirm_stop.set(None);
                            }
                        },
                        "Confirm stop"
                    }
                    button {
                        class: "btn",
                        onclick: move |_| confirm_stop.set(None),
                        "Cancel"
                    }
                }
            }
        }
        div { class: "kpis",
            Kpi {
                label: "Deployed apps",
                value: format!("{total}"),
                if active == total {
                    "all active"
                } else {
                    "{active} active, {stopped} stopped"
                }
            }
            Kpi {
                label: "Active",
                value: format!("{active}"),
                "from accepted app/start decisions"
            }
            Kpi {
                label: "Backing units",
                value: format!("{backing_items}"),
                "VMs and programs owned by apps"
            }
            Kpi {
                label: "Attention",
                value: format!("{needs_attention}"),
                if needs_attention == 0 {
                    "no crashed or failed backing units"
                } else {
                    "check backing VM or program below"
                }
            }
        }
        if sorted.is_empty() {
            Panel { title: "No apps deployed yet".to_string(),
                p {
                    "Apps started from the Library or with "
                    code { "fx app start" }
                    " appear here as soon as admission accepts them."
                }
                p { style: "margin-bottom:0",
                    Link {
                        class: "btn primary",
                        to: Route::Library { find: Find::default() },
                        "Open Library"
                    }
                }
            }
        } else {
            Panel { title: "Deployed apps (/app)".to_string(),
                Scroll { label: "Deployed apps",
                    table { class: "table",
                        thead {
                            tr {
                                th { "App" }
                                th { "Package" }
                                th { "Status" }
                                th { "Backing VMs & programs" }
                                th { "Decision" }
                                th { "Actions" }
                            }
                        }
                        tbody {
                            for app in sorted {
                                {
                                    let (dot, word) = app_stand(&app, &vm_map, &wl_map, has_runs, &down);
                                    let pkg_route = entry_route(&app.entry);
                                    let start_route = app.entry.split_once('/').map(|(p, n)| Route::Start {
                                        publisher: p.to_string(),
                                        name: n.to_string(),
                                        from: String::new(),
                                        like: String::new(),
                                    });
                                    let decision_offset = app.stopped_at.unwrap_or(app.set_at);
                                    let decision_ref = format!("/proc/admission@{decision_offset}");
                                    let why_route = Route::Why { from: decision_ref.clone() };
                                    let is_stopped = app.stopped_at.is_some();
                                    let stop_name = app.name.clone();
                                    rsx! {
                                        tr { key: "{app.name}",
                                            td {
                                                Link {
                                                    class: "mono strong",
                                                    to: Route::AppDetail { name: app.name.clone() },
                                                    "{app.name}"
                                                }
                                            }
                                            td {
                                                if let Some(to) = pkg_route {
                                                    Link { to, "{app.entry}" }
                                                } else {
                                                    "{app.entry}"
                                                }
                                                span { class: "muted", " {app.version}" }
                                            }
                                            td {
                                                span { class: "state",
                                                    span { class: "dot {dot}" }
                                                    "{word}"
                                                }
                                            }
                                            td {
                                                if app.items.is_empty() {
                                                    span { class: "muted", "none" }
                                                } else {
                                                    div { style: "display:flex;flex-wrap:wrap;gap:6px;align-items:center;",
                                                        for (item_name, target) in app.items.iter() {
                                                            match target {
                                                                DeployedTarget::Vm(vm_name) => {
                                                                    let (vdot, vword, vtip) = match vm_map.get(vm_name.as_str()) {
                                                                        Some(vm) => {
                                                                            let s = vm.stand(has_runs, &down);
                                                                            (s.dot, s.word, s.means)
                                                                        }
                                                                        None if has_runs => (
                                                                            "warn",
                                                                            "pending".to_string(),
                                                                            "Waiting for placement or driver report.".to_string(),
                                                                        ),
                                                                        None => (
                                                                            "dim",
                                                                            "vm".to_string(),
                                                                            String::new(),
                                                                        ),
                                                                    };
                                                                    rsx! {
                                                                        Link {
                                                                            class: "chip",
                                                                            title: "{vtip}",
                                                                            to: Route::Resource {
                                                                                noun: "vm".to_string(),
                                                                                name: vm_name.clone(),
                                                                            },
                                                                            span { class: "dot {vdot}", style: "margin-right:4px;" }
                                                                            "{item_name} → /vm/{vm_name} ({vword})"
                                                                        }
                                                                    }
                                                                }
                                                                DeployedTarget::Workload(wl_name) => {
                                                                    let (wdot, wword) = match wl_map.get(wl_name.as_str()) {
                                                                        Some(w) => {
                                                                            let d = match w.state.as_str() {
                                                                                "running" | "ready" => "ok",
                                                                                "stopped" => "dim",
                                                                                _ => "warn",
                                                                            };
                                                                            (d, w.state.clone())
                                                                        }
                                                                        None => ("warn", "starting".to_string()),
                                                                    };
                                                                    let wl_pick = wl_name.clone();
                                                                    rsx! {
                                                                        Link {
                                                                            class: "chip",
                                                                            to: Route::Program { name: wl_name.clone() },
                                                                            onclick: move |_| moment.workload.set(Some(wl_pick.clone())),
                                                                            span { class: "dot {wdot}", style: "margin-right:4px;" }
                                                                            "{item_name} → /proc/{wl_name} ({wword})"
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            td {
                                                Link {
                                                    class: "mono",
                                                    to: why_route,
                                                    "wl.admission.out@{decision_offset}"
                                                }
                                            }
                                            td {
                                                div { class: "vm-row-actions",
                                                    Link {
                                                        class: "btn",
                                                        to: Route::AppDetail { name: app.name.clone() },
                                                        "Open"
                                                    }
                                                    if !is_stopped {
                                                        button {
                                                            class: if can_send && !asking { "btn" } else { "btn off" },
                                                            disabled: !can_send || asking,
                                                            title: if can_send {
                                                                "Stop this app (ninelives:app/stop@1)"
                                                            } else {
                                                                "Connect to a live cluster to stop apps"
                                                            },
                                                            onclick: move |_| confirm_stop.set(Some(stop_name.clone())),
                                                            "Stop"
                                                        }
                                                    } else if let Some(to) = start_route {
                                                        Link { class: "btn", to, "Start again" }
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
        }
    }
}

/// Dedicated `/apps/:name` detail page (`#507`): status, canonical path pill,
/// backing VMs and programs, lifecycle controls, and `fx app` commands.
#[component]
pub(crate) fn AppDetail(name: String) -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let mut moment = use_context::<Moment>();
    let mut confirm_stop = use_signal(|| false);

    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();
    let last = actor.last.read().clone();

    let apps_read = feed.apps.read();
    let notice = apps_read.notice("apps");
    let apps_known = apps_read.value().is_some();
    let apps_stale = apps_read.stale();
    let found = apps_read
        .value()
        .and_then(|all| all.iter().find(|a| a.name == name).cloned());
    drop(apps_read);

    let placed_read = feed.placed.read();
    let runs_read = feed.runs.read();
    let machines_read = feed.machines.read();
    let workloads_read = feed.workloads.read();

    let down = machines_read
        .value()
        .map(|h| lost_machines(h))
        .unwrap_or_default();
    let has_runs = runs_read.value().is_some();
    let vms_all = vms::joined(placed_read.value(), runs_read.value());
    let vm_map: HashMap<&str, &vms::Vm> = vms_all.iter().map(|v| (v.name.as_str(), v)).collect();
    let workloads_all = workloads_read.value().cloned().unwrap_or_default();
    let wl_map: HashMap<&str, &Workload> =
        workloads_all.iter().map(|w| (w.name.as_str(), w)).collect();

    let back = rsx! {
        Link { class: "btn", to: Route::Apps {}, "All apps" }
        Link { class: "btn", to: Route::Library { find: Find::default() }, "Library" }
    };

    let Some(app) = found else {
        return rsx! {
            PageHead {
                title: name.clone(),
                path: Some(format!("/app/{name}")),
                lede: "Deployed app detail and backing units.".to_string(),
                actions: back,
            }
            ReadNotice { notice }
            if apps_known {
                Panel { title: "No such app".to_string(),
                    p { style: "margin:0",
                        if apps_stale {
                            "“{name}” was not in /app when it was last read."
                        } else {
                            "No deployed app called “{name}” was found in /app."
                        }
                    }
                }
            }
        };
    };

    let (dot, word) = app_stand(&app, &vm_map, &wl_map, has_runs, &down);
    let tone = match dot {
        "bad" => Some("danger"),
        "warn" => Some("warn"),
        "ok" => Some("ok"),
        _ => None,
    };
    let is_stopped = app.stopped_at.is_some();
    let decision_offset = app.stopped_at.unwrap_or(app.set_at);
    let decision_ref = format!("/proc/admission@{decision_offset}");
    let pkg_route = entry_route(&app.entry);
    let start_route = app.entry.split_once('/').map(|(p, n)| Route::Start {
        publisher: p.to_string(),
        name: n.to_string(),
        from: String::new(),
        like: String::new(),
    });
    let app_name_stop = app.name.clone();
    let fx_cmds = format!("fx app status {}\nfx app stop {}", app.name, app.name);

    rsx! {
        PageHead {
            title: app.name.clone(),
            path: Some(format!("/app/{}", app.name)),
            lede: format!(
                "Deployed from {} {} · backing VMs, deterministic programs, and admission history.",
                app.entry, app.version
            ),
            actions: back,
        }
        ReadNotice { notice }
        if let Some(last) = &last {
            if last.place == place && last.vm == app.name {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting request for {app.name}…" }
                            " Waiting for admission's decision."
                        }
                    },
                    VmOutcome::Done { title, detail, decision } => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Refused { title, detail, decision } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                            if let Some(from) = decision {
                                " "
                                Link { class: "mono", to: Route::Why { from: from.clone() }, "{from}" }
                            }
                        }
                    },
                    VmOutcome::Error { title, detail } => rsx! {
                        div { class: "callout", role: "alert", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "{title} " }
                            "{detail}"
                        }
                    },
                }
            }
        }
        div { class: "gcp-action-bar sticky-bar", role: "toolbar", "aria-label": "App actions",
            if !is_stopped {
                button {
                    r#type: "button",
                    class: if can_send && !asking { "btn" } else { "btn off" },
                    disabled: !can_send || asking,
                    title: if can_send {
                        "Stop this app (ninelives:app/stop@1)"
                    } else {
                        "Connect to a live cluster to stop apps"
                    },
                    onclick: move |_| confirm_stop.toggle(),
                    "■ Stop app"
                }
            } else if let Some(to) = start_route.clone() {
                Link { class: "btn primary", to, "▶ Start again" }
            }
            if let Some(to) = pkg_route.clone() {
                Link { class: "btn", to, "Package in Library" }
            }
            Link {
                class: "btn",
                to: Route::Why { from: decision_ref.clone() },
                "Why decision"
            }
        }
        if confirm_stop() {
            div {
                class: "callout",
                role: "group",
                "aria-label": "Confirm stopping {app.name}",
                style: "margin-bottom:var(--space-3)",
                p { style: "margin:0 0 var(--space-2) 0",
                    span { class: "strong", "Stop app {app.name}? " }
                    "All backing VMs and programs of {app.name} will stop. Volumes and streams stay intact."
                }
                crate::copy::CodeBlock {
                    code: format!("fx app stop {}", app.name),
                    aria_label: Some(format!("Copy fx app stop command for {}", app.name)),
                }
                div { class: "actions", style: "margin-top:var(--space-2)",
                    button {
                        r#type: "button",
                        class: if asking { "btn off" } else { "btn primary" },
                        disabled: asking,
                        onclick: move |_| {
                            actor.send.call(VmAsk::AppStop { app: app_name_stop.clone() });
                            confirm_stop.set(false);
                        },
                        "Confirm stop"
                    }
                    button {
                        r#type: "button",
                        class: "btn",
                        onclick: move |_| confirm_stop.set(false),
                        "Cancel"
                    }
                }
            }
        }
        div { class: "kpis compact-kpis",
            Kpi {
                label: "Status",
                value: word,
                hero: "primary",
                tone,
                if is_stopped { "stopped by admission" } else { "active in /app" }
            }
            Kpi {
                label: "Package",
                value: app.entry.clone(),
                "version {app.version}"
            }
            Kpi {
                label: "Backing units",
                value: app.items.len().to_string(),
                "VMs and deterministic programs"
            }
            Kpi {
                label: "Admission record",
                value: format!("@{decision_offset}"),
                "wl.admission.out"
            }
        }
        Panel {
            title: "Backing VMs & programs".to_string(),
            meta: format!("{} unit{}", app.items.len(), if app.items.len() == 1 { "" } else { "s" }),
            if app.items.is_empty() {
                p { class: "note", style: "margin:0", "This app currently has no backing VMs or programs." }
            } else {
                Scroll { label: "App backing units",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Component" }
                                th { "Kind" }
                                th { "Canonical path" }
                                th { "State" }
                                th { "Actions" }
                            }
                        }
                        tbody {
                            for (item_name, target) in app.items.iter() {
                                match target {
                                    DeployedTarget::Vm(vm_name) => {
                                        let (vdot, vword) = match vm_map.get(vm_name.as_str()) {
                                            Some(vm) => {
                                                let s = vm.stand(has_runs, &down);
                                                (s.dot, s.word)
                                            }
                                            None if has_runs => ("warn", "pending".to_string()),
                                            None => ("dim", "virtual machine".to_string()),
                                        };
                                        let vm_route = Route::Resource {
                                            noun: "vm".to_string(),
                                            name: vm_name.clone(),
                                        };
                                        rsx! {
                                            tr { key: "vm-{item_name}-{vm_name}",
                                                td { class: "strong", "{item_name}" }
                                                td { span { class: "chip", "VM" } }
                                                td { class: "mono", "/vm/{vm_name}" }
                                                td {
                                                    span { class: "t-dot {vdot}" }
                                                    " {vword}"
                                                }
                                                td {
                                                    Link { class: "btn", to: vm_route, "Inspect VM →" }
                                                }
                                            }
                                        }
                                    }
                                    DeployedTarget::Workload(wl_name) => {
                                        let (wdot, wword) = match wl_map.get(wl_name.as_str()) {
                                            Some(w) => {
                                                let d = match w.state.as_str() {
                                                    "running" | "ready" => "ok",
                                                    "stopped" => "dim",
                                                    _ => "warn",
                                                };
                                                (d, w.state.clone())
                                            }
                                            None => ("warn", "starting".to_string()),
                                        };
                                        let wl_pick = wl_name.clone();
                                        rsx! {
                                            tr { key: "wl-{item_name}-{wl_name}",
                                                td { class: "strong", "{item_name}" }
                                                td { span { class: "chip", "Program" } }
                                                td { class: "mono", "/proc/{wl_name}" }
                                                td {
                                                    span { class: "t-dot {wdot}" }
                                                    " {wword}"
                                                }
                                                td {
                                                    Link {
                                                        class: "btn",
                                                        to: Route::Program { name: wl_name.clone() },
                                                        onclick: move |_| moment.workload.set(Some(wl_pick.clone())),
                                                        "Open program →"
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
        }
        Panel {
            title: "Equivalent fx commands".to_string(),
            meta: "CLI".to_string(),
            crate::copy::CodeBlock {
                code: fx_cmds,
                aria_label: Some(format!("Copy fx app commands for {}", app.name)),
            }
        }
    }
}
