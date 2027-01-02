//! The form that starts an entry of the library: what a person gives, beside
//! what the cluster still lacks, what will be asked for, and the answer.

use std::collections::BTreeMap;

use dioxus::prelude::*;
use nl_library::Entry;
use nl_library::entry::{Kind, Program, Setting, Source};

use super::PageHead;
use super::library::Unknown;
use super::source::{Connected, StreamField, Value, sources};
use crate::Route;
use crate::feed::{Feed, Place};
use crate::library;
use crate::library::form::{self, APP, COPIES, Form};
use crate::peek::Written;
use crate::start::{Ask, Last, Look, Sent, Starter, use_look};
use crate::ui::Panel;

#[component]
pub(crate) fn Start(publisher: String, name: String, from: String, like: String) -> Element {
    let mut entries = library::sample().into_iter();
    let found = entries.find(|e| e.id.publisher == publisher && e.id.name == name);
    match found {
        Some(entry) => rsx! {
            Fill { key: "{entry.id} {from} {like}", entry: entry.clone(), from, like }
        },
        None => rsx! { Unknown { publisher, name } },
    }
}

#[component]
fn Fill(entry: Entry, from: String, like: String) -> Element {
    let feed = use_context::<Feed>();
    let sample = use_context::<Place>().sample();
    let mut starter = use_context::<Starter>();
    let open = {
        let (entry, like) = (entry.clone(), like.clone());
        move || {
            let workloads = feed.workloads.peek();
            let listed = workloads.value().map_or(&[][..], Vec::as_slice);
            let taken = |id: &str| listed.iter().any(|w| w.name == id);
            let mut form = Form::of(&entry, taken).reading(&entry, &from);
            if let Some(w) = listed.iter().find(|w| w.name == like) {
                form = form.like(&entry, &like, &w.ties.settings, taken);
            }
            // Pre-select the first host-reachable VLAN/LAN network for container apps
            // so users can launch apps in one click without picking an isolated tunnel.
            if let Some(preferred_net) = feed.networks.peek().value().and_then(|nets| {
                nets.networks.iter().find_map(|e| {
                    let rec = e.record.as_ref().ok()?;
                    let is_tunnel = rec.kind == "private" && rec.vlan >= 4096;
                    (!is_tunnel).then(|| e.name.clone())
                })
            }) {
                for program in &entry.programs {
                    if program.settings.iter().any(|s| s.id == "network") {
                        let key = form::setting(program, "network");
                        let empty = form.settings.get(&key).is_none_or(|v| v.trim().is_empty());
                        if empty {
                            form.settings.insert(key, preferred_net.clone());
                        }
                    }
                }
            }
            form
        }
    };
    let mut form = use_signal(open.clone());
    let network_keys: Vec<String> = entry
        .programs
        .iter()
        .filter(|p| p.settings.iter().any(|s| s.id == "network"))
        .map(|p| form::setting(p, "network"))
        .collect();
    let mut auto_net_applied = use_signal(|| false);
    use_effect(move || {
        if *auto_net_applied.read() || network_keys.is_empty() {
            return;
        }
        let preferred = feed.networks.read().value().and_then(|nets| {
            nets.networks.iter().find_map(|e| {
                let rec = e.record.as_ref().ok()?;
                let is_tunnel = rec.kind == "private" && rec.vlan >= 4096;
                (!is_tunnel).then(|| e.name.clone())
            })
        });
        if let Some(preferred_net) = preferred {
            let mut w = form.write();
            for key in &network_keys {
                if w.settings.get(key).is_none_or(|v| v.trim().is_empty()) {
                    w.settings.insert(key.clone(), preferred_net.clone());
                }
            }
            auto_net_applied.set(true);
        }
    });
    // The newest record of each stream that another program writes, by the
    // field that names the stream.
    let newest = use_signal(BTreeMap::<String, Written>::new);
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
        if !like.is_empty() {
            p { class: "callout calm", style: "margin:0 0 var(--surface-gap)",
                span { class: "strong", "{like} goes on as it is. " }
                "What a program reads is fixed once it has run, so this starts a second one with the same settings. It reads from the oldest record that is kept. Stop {like} when you no longer need it."
            }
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
                            newest,
                        }
                    }
                    if let Some(stream) = mqtt_mount_hint_stream(&entry, &filled) {
                        p { class: "note",
                            "Feed live MQTT 3.1.1 / 5.0 sensors directly into Felix with no bridge: "
                            span { class: "mono", "fx stream mount {stream} <prefix>/" }
                            "."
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
                        newest,
                    }
                }
            }
            div { class: "start-side",
                for (id , sources) in sources(&entry, &filled) {
                    Connected { key: "{id}", id, sources }
                }
                Panel { title: "Can it start?",
                    div { role: "status", Looked { look: look.read().clone() } }
                }
                Panel { title: "What will be asked for",
                    p { class: "muted",
                        "One request to admission, sent as you. This command sends the same:"
                    }
                    crate::copy::CodeBlock {
                        code: filled.command(&entry),
                        aria_label: Some("Copy fx command".to_string()),
                    }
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

pub(super) fn see(mut form: Signal<Form>, place: &str) {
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
    let feed = use_context::<Feed>();
    let whole = feed.whole;
    let is_container = entry.is_container_only();
    let placed_host: Option<String> = if is_container {
        feed.placed.read().value().and_then(|p| {
            p.vms
                .iter()
                .find(|(n, _)| n == &id)
                .and_then(|(_, rec)| rec.as_ref().ok().map(|r| r.host.clone()))
        })
    } else {
        None
    };
    rsx! {
        PageHead {
            title: format!("{} is started", last.app),
            lede: if is_container {
                format!("vm-placement schedules {} on a compute node with nl-runner next.", entry.name)
            } else {
                format!("A machine that can run {} takes it next.", entry.name)
            },
            actions: rsx! {
                if is_container {
                    Link {
                        class: "btn primary",
                        to: Route::Resource { noun: "vm".to_string(), name: id.clone() },
                        "Open VM & Containers"
                    }
                    Link {
                        class: "btn",
                        to: Route::Resources { noun: "vm".to_string() },
                        "All virtual machines"
                    }
                } else {
                    Link { class: "btn primary", to: Route::names(&format!("/proc/{id}")), "See {id}" }
                    Link { class: "btn", to: Route::Connections { from: id.clone() }, "Send its output on" }
                }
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
            span { class: "strong", "Accepted by admission." }
            if let Some(host) = &placed_host {
                " {id} is scheduled on {host}."
            } else if is_container {
                " Waiting for vm-placement to schedule {id} (if it does not appear, check capacity on compute nodes or open Admission's answer below)."
            } else {
                " Admission accepted {last.app}."
            }
        }
        Panel { title: "What it has",
            dl { class: "kv",
                if is_container {
                    dt { "Virtual machine" }
                    dd {
                        Link {
                            class: "mono strong",
                            to: Route::Resource { noun: "vm".to_string(), name: id.clone() },
                            {id.clone()}
                        }
                    }
                    dt { "Placement" }
                    dd {
                        if let Some(host) = &placed_host {
                            span { class: "chip ok", "scheduled on {host}" }
                        } else {
                            span { class: "chip warn", "scheduling…" }
                        }
                    }
                    dt { "App" }
                    dd { class: "mono", {last.app.clone()} }
                    dt { "Runtime" }
                    dd { "nl-runner (read-only EROFS container disks)" }
                } else {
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
                }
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
                if entry.category.as_deref() == Some("sensors")
                    && let Some(first) = reads.iter().find(|r| r.new)
                {
                    p { class: "note",
                        "For live MQTT 3.1.1 / 5.0 devices, mount a topic prefix directly onto this stream with no bridge: "
                        span { class: "mono", "fx stream mount {first.stream} <prefix>/" }
                        "."
                    }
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

/// Returns the stream name to show in the native-MQTT mount hint when starting
/// a `"sensors"` library entry on a stream input (not another app's output).
fn mqtt_mount_hint_stream(entry: &Entry, filled: &Form) -> Option<String> {
    if entry.category.as_deref() != Some("sensors") || entry.is_container_only() {
        return None;
    }
    let (program, name) = entry.programs.iter().find_map(|p| {
        p.names
            .iter()
            .find(|n| n.read == Source::Asked)
            .map(|n| (p, n))
    })?;
    let place = form::stream(program, &name.name);
    if let Some(chosen) = filled.streams.get(&place) {
        let trimmed = chosen.trim();
        if matches!(
            nl_library::start::Stream::of(trimmed),
            nl_library::start::Stream::Output { .. }
        ) {
            return None;
        }
        let bare = trimmed.strip_prefix("/stream/").unwrap_or(trimmed);
        if !bare.is_empty() {
            return Some(bare.to_string());
        }
    }
    let id = nl_library::start::id(&filled.app, &program.name);
    Some(nl_library::start::new_stream(&id))
}

/// Where each stream one program asks for comes from.
#[component]
fn Streams(
    program: Program,
    id: String,
    problems: BTreeMap<String, String>,
    form: Signal<Form>,
    newest: Signal<BTreeMap<String, Written>>,
) -> Element {
    let filled = form.read();
    rsx! {
        for name in program.names.iter().filter(|n| n.read == Source::Asked) {
            StreamField {
                key: "{name.name}",
                place: form::stream(&program, &name.name),
                name: name.clone(),
                id: id.clone(),
                fault: filled
                    .said(&problems, &form::stream(&program, &name.name))
                    .map(str::to_string),
                form,
                newest,
            }
        }
    }
}

/// Whether a setting behaves as a boolean flag (`true` / `false` choices or
/// default on a text knob) and should render as an accessible toggle switch.
fn is_boolean_setting(s: &Setting) -> bool {
    if !matches!(s.kind, Kind::Text) {
        return false;
    }
    let bool_choices = s.choices.len() == 2
        && s.choices
            .iter()
            .all(|c| c.eq_ignore_ascii_case("true") || c.eq_ignore_ascii_case("false"));
    let bool_default = s
        .default
        .as_deref()
        .is_some_and(|d| d.eq_ignore_ascii_case("true") || d.eq_ignore_ascii_case("false"));
    bool_choices || bool_default
}

/// Compact scalar settings that pair cleanly in a responsive 2-column grid.
fn is_compact_setting(s: &Setting) -> bool {
    matches!(s.kind, Kind::Number { .. } | Kind::Duration { .. }) || is_boolean_setting(s)
}

/// Groups consecutive compact settings (runs of 2+) into 2-column grids while
/// preserving manifest declaration order.
fn setting_groups(settings: &[Setting]) -> Vec<(bool, Vec<Setting>)> {
    let mut out: Vec<(bool, Vec<Setting>)> = Vec::new();
    let mut compact_run: Vec<Setting> = Vec::new();
    let flush = |run: &mut Vec<Setting>, dst: &mut Vec<(bool, Vec<Setting>)>| {
        if run.len() >= 2 {
            dst.push((true, std::mem::take(run)));
        } else {
            for item in run.drain(..) {
                dst.push((false, vec![item]));
            }
        }
    };
    for s in settings {
        if is_compact_setting(s) {
            compact_run.push(s.clone());
        } else {
            flush(&mut compact_run, &mut out);
            out.push((false, vec![s.clone()]));
        }
    }
    flush(&mut compact_run, &mut out);
    out
}

/// The settings of one program.
#[component]
fn Settings(
    program: Program,
    only: bool,
    problems: BTreeMap<String, String>,
    form: Signal<Form>,
    newest: Signal<BTreeMap<String, Written>>,
) -> Element {
    let title = if only {
        "Settings".to_string()
    } else {
        format!("Settings · {}", program.name)
    };
    let filled = form.read();
    let groups = setting_groups(&program.settings);
    rsx! {
        Panel { title,
            if let Some(why) = problems.get(&form::program(&program)) {
                p { class: "callout", {form::fault(why)} }
            }
            for line in library::needed(&program) {
                p { class: "muted", "{line}" }
            }
            for (gi, (grid, items)) in groups.into_iter().enumerate() {
                if grid {
                    div { key: "g-{gi}", class: "setting-grid",
                        for s in items {
                            SettingField {
                                key: "{s.id}",
                                place: form::setting(&program, &s.id),
                                setting: s.clone(),
                                one_of: program.one_of.iter().any(|ids| ids.contains(&s.id)),
                                fault: filled
                                    .said(&problems, &form::setting(&program, &s.id))
                                    .map(str::to_string),
                                form,
                                newest,
                            }
                        }
                    }
                } else {
                    for s in items {
                        SettingField {
                            key: "{s.id}",
                            place: form::setting(&program, &s.id),
                            setting: s.clone(),
                            one_of: program.one_of.iter().any(|ids| ids.contains(&s.id)),
                            fault: filled
                                .said(&problems, &form::setting(&program, &s.id))
                                .map(str::to_string),
                            form,
                            newest,
                        }
                    }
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
    newest: Signal<BTreeMap<String, Written>>,
) -> Element {
    let mut form = form;
    // A field picked from the record is put in the box by making the box anew.
    let mut made = use_signal(|| 0_u32);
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
    if is_boolean_setting(&setting) {
        let current = value
            .as_deref()
            .filter(|v| !v.is_empty())
            .or(setting.default.as_deref())
            .unwrap_or("false");
        let on = current.eq_ignore_ascii_case("true");
        let id = place.replace('.', "-");
        let about = if fault.is_some() {
            format!("{id}-hint {id}-fault")
        } else {
            format!("{id}-hint")
        };
        let needed = setting.required || one_of;
        return rsx! {
            div { class: "setting-with",
                div { class: "setting",
                    div { class: "switch-row",
                        label { r#for: "{id}",
                            {setting.label.clone()}
                            if !needed {
                                span { class: "muted", " (optional)" }
                            }
                        }
                        button {
                            id: "{id}",
                            r#type: "button",
                            role: "switch",
                            class: if on { "switch on" } else { "switch" },
                            "aria-checked": if on { "true" } else { "false" },
                            "aria-describedby": about,
                            onclick: move |_| {
                                let next = if on { "false" } else { "true" };
                                form.write().settings.insert(at.clone(), next.to_string());
                                see(form, &left);
                            },
                        }
                    }
                    span { class: "hint", id: "{id}-hint", {hint.join(" ")} }
                    if let Some(why) = &fault {
                        span { class: "fault", id: "{id}-fault", {form::fault(why)} }
                    }
                }
            }
        };
    }
    if setting.id == "network" && matches!(setting.kind, Kind::Text) {
        let feed = use_context::<Feed>();
        let available: Vec<(String, String, bool)> = feed
            .networks
            .read()
            .value()
            .map(|nets| {
                let mut rows: Vec<(String, String, bool)> = nets
                    .networks
                    .iter()
                    .filter_map(|e| {
                        let rec = e.record.as_ref().ok()?;
                        let is_tunnel = rec.kind == "private" && rec.vlan >= 4096;
                        let label = if is_tunnel {
                            format!(
                                "{} — Private tunnel (VLAN {}, {} · cluster-internal only)",
                                e.name, rec.vlan, rec.subnet
                            )
                        } else if rec.kind == "lan" || rec.vlan == 0 {
                            format!("{} — LAN ({} · reachable)", e.name, rec.subnet)
                        } else {
                            format!(
                                "{} — VLAN {} ({} · reachable from host)",
                                e.name, rec.vlan, rec.subnet
                            )
                        };
                        Some((e.name.clone(), label, is_tunnel))
                    })
                    .collect();
                // Sort host-reachable VLAN/LAN networks ahead of private tunnels.
                rows.sort_by_key(|(n, _, is_tunnel)| (*is_tunnel, n.clone()));
                rows
            })
            .unwrap_or_default();
        let current = value.clone().unwrap_or_default();
        let selected_tunnel = available
            .iter()
            .find(|(n, _, _)| n == &current)
            .is_some_and(|(_, _, is_tunnel)| *is_tunnel);
        let id = place.replace('.', "-");
        let needed = setting.required || one_of;
        return rsx! {
            div { class: "setting-with",
                div { class: "setting",
                    label { r#for: "{id}",
                        {setting.label.clone()}
                        if !needed {
                            span { class: "muted", " (optional)" }
                        }
                    }
                    if available.is_empty() {
                        div { class: "callout warn", style: "margin-top:var(--space-2)",
                            span { class: "strong", "No cluster networks yet. " }
                            "Create a VLAN network (for example VLAN 120) so this app gets an IP address and can be opened in your browser. "
                            Link { class: "mono", to: Route::Create { noun: "network".to_string() }, "Create VLAN network →" }
                        }
                    } else {
                        select {
                            id: "{id}",
                            class: "input",
                            onchange: {
                                let at = at.clone();
                                let left = left.clone();
                                move |e| {
                                    form.write().settings.insert(at.clone(), e.value());
                                    see(form, &left);
                                }
                            },
                            option {
                                value: "",
                                selected: current.is_empty(),
                                "No network (isolated VM — no browser access)"
                            }
                            for (net_name, label, _) in available.iter() {
                                option {
                                    key: "{net_name}",
                                    value: "{net_name}",
                                    selected: current == *net_name,
                                    "{label}"
                                }
                            }
                        }
                    }
                    if selected_tunnel {
                        div { class: "callout warn", style: "margin-top:var(--space-2)",
                            span { class: "strong", "Private tunnel selected: " }
                            "“{current}” is an encrypted cluster-internal tunnel (VLAN ≥ 4096) and cannot be opened from your computer. Pick a VLAN network or "
                            Link { class: "mono", to: Route::Create { noun: "network".to_string() }, "create a VLAN network" }
                            " for browser access."
                        }
                    }
                    span { class: "hint", id: "{id}-hint", {hint.join(" ")} }
                    if let Some(why) = &fault {
                        span { class: "fault", id: "{id}-fault", {form::fault(why)} }
                    }
                }
            }
        };
    }
    let picks = matches!(setting.kind, Kind::Field | Kind::Fields);
    let (put, many) = (place.clone(), setting.kind == Kind::Fields);
    let said = value.clone().unwrap_or_default();
    rsx! {
        div { class: "setting-with",
            for n in [made()] {
                Input {
                    key: "{n}",
                    place: place.clone(),
                    label: setting.label.clone(),
                    hint: hint.join(" "),
                    value: value.clone().unwrap_or_default(),
                    fault: fault.clone(),
                    needed: setting.required || one_of,
                    required: setting.required,
                    lines: matches!(setting.kind, Kind::Json),
                    onchange: {
                        let at = at.clone();
                        move |text: String| {
                            form.write().settings.insert(at.clone(), text);
                        }
                    },
                    onleave: {
                        let left = left.clone();
                        move |(): ()| see(form, &left)
                    },
                }
            }
            if picks && !newest.read().is_empty() {
                Value {
                    label: setting.label.clone(),
                    value: said,
                    left_out: setting.default.clone(),
                    many,
                    newest,
                    onpick: move |text: String| {
                        form.write().settings.insert(put.clone(), text);
                        *made.write() += 1;
                    },
                }
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(id: &str, kind: Kind, default: Option<&str>) -> Setting {
        Setting {
            id: id.to_string(),
            label: id.to_string(),
            help: None,
            kind,
            default: default.map(str::to_string),
            required: false,
            least: None,
            choices: Vec::new(),
        }
    }

    #[test]
    fn detects_boolean_and_compact_settings() {
        let flag_on = mk("tls", Kind::Text, Some("true"));
        let flag_off = mk("debug", Kind::Text, Some("FALSE"));
        let mut flag_choices = mk("audit", Kind::Text, None);
        flag_choices.choices = vec!["true".to_string(), "false".to_string()];
        let text = mk("host", Kind::Text, Some("localhost"));
        let num = mk(
            "vcpus",
            Kind::Number {
                min: Some(1.0),
                max: Some(16.0),
                whole: true,
            },
            Some("2"),
        );
        let dur = mk("window", Kind::Duration { min: None }, Some("5m"));

        assert!(is_boolean_setting(&flag_on));
        assert!(is_boolean_setting(&flag_off));
        assert!(is_boolean_setting(&flag_choices));
        assert!(!is_boolean_setting(&text));
        assert!(!is_boolean_setting(&num));
        assert!(is_compact_setting(&flag_on));
        assert!(is_compact_setting(&num));
        assert!(is_compact_setting(&dur));
        assert!(!is_compact_setting(&text));
    }

    #[test]
    fn groups_adjacent_compact_settings_preserving_order() {
        let settings = vec![
            mk("name", Kind::Text, None),
            mk(
                "vcpus",
                Kind::Number {
                    min: None,
                    max: None,
                    whole: true,
                },
                Some("2"),
            ),
            mk("window", Kind::Duration { min: None }, Some("1m")),
            mk("tls", Kind::Text, Some("true")),
            mk("extra", Kind::Json, None),
            mk("alone", Kind::Duration { min: None }, Some("30s")),
        ];
        let groups = setting_groups(&settings);
        let summary: Vec<(bool, usize)> = groups.iter().map(|(g, v)| (*g, v.len())).collect();
        assert_eq!(summary, vec![(false, 1), (true, 3), (false, 1), (false, 1)]);
    }

    #[test]
    fn mqtt_mount_hint_shows_only_for_sensor_entries_reading_a_stream() {
        let entries = library::sample();
        let sensor = entries
            .iter()
            .find(|e| e.category.as_deref() == Some("sensors"))
            .expect("shipped sensors entry");
        let other = entries
            .iter()
            .find(|e| e.category.as_deref() != Some("sensors") && !e.is_container_only())
            .expect("non-sensor stream entry");

        let form = Form::of(sensor, |_| false);
        let expected_new = nl_library::start::new_stream(&nl_library::start::id(
            &form.app,
            &sensor.programs[0].name,
        ));
        assert_eq!(mqtt_mount_hint_stream(sensor, &form), Some(expected_new));

        let place = form::stream(&sensor.programs[0], &sensor.programs[0].names[0].name);
        let mut with_existing = form.clone();
        with_existing
            .streams
            .insert(place.clone(), "sensors.raw".to_string());
        assert_eq!(
            mqtt_mount_hint_stream(sensor, &with_existing),
            Some("sensors.raw".to_string())
        );

        let mut with_stream_path = form.clone();
        with_stream_path
            .streams
            .insert(place, "/stream/plant.temp".to_string());
        assert_eq!(
            mqtt_mount_hint_stream(sensor, &with_stream_path),
            Some("plant.temp".to_string())
        );

        let from_app = form.reading(sensor, "/proc/upstream");
        assert_eq!(mqtt_mount_hint_stream(sensor, &from_app), None);

        let other_form = Form::of(other, |_| false);
        assert_eq!(mqtt_mount_hint_stream(other, &other_form), None);
    }
}
