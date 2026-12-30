//! A cluster's virtual machines: fleet summary, lifecycle actions (start, stop,
//! force-stop, restart, migrate, delete), live CPU/memory/disk/network metrics
//! and graphs from `figures`, event/failover history, and interactive serial
//! console.

use dioxus::prelude::*;

use super::link;
use super::shared::{Led, Machines, OnMachine, WhyByFx, size};
use crate::Route;
use crate::chart;
use crate::connect;
use crate::data::thousands;
use crate::feed::{Feed, Notice, Place};
use crate::networks::Lease;
use crate::pages::PageHead;
use crate::ui::{Kpi, Panel, ReadNotice, Scroll};
use crate::vm_ops::{
    self, AppChannelView, AppRuntimeState, ConsoleState, ConsoleTx, MetricRange, VmActor, VmAsk,
    VmHistoryState, VmMetricsState, VmOutcome, VmVerb, fmt_rate, fmt_time_utc,
};
use crate::vms::{self, Record, Stand, Vm, Wants};
use crate::volumes::kept::Kept;

/// The virtual machines and what is known of how they run and of the machines
/// they are on.
struct Look {
    /// Every one that was found. `None` when neither read gave anything.
    vms: Option<Vec<Vm>>,
    /// How they run was read.
    runs: bool,
    stale: bool,
    /// Both reads are there and not old, so what neither tells of is not there.
    current: bool,
    machines: Machines,
    left_out: Vec<String>,
    notices: Vec<Notice>,
}

fn look(feed: &Feed) -> Look {
    let (placed, runs) = (feed.placed.read(), feed.runs.read());
    let hosts = feed.machines.read();
    let known = placed.value().is_some() || runs.value().is_some();
    let all = vms::joined(placed.value(), runs.value());
    let late = hosts
        .notice("machines")
        .filter(|_| !all.is_empty() && !hosts.current());
    let first = placed
        .notice("virtual machines")
        .filter(|_| all.is_empty() || !placed.current());
    let second = runs
        .notice("states of virtual machines")
        .filter(|_| !runs.current());
    Look {
        runs: runs.value().is_some(),
        stale: placed.stale() || runs.stale(),
        current: placed.current() && runs.current(),
        machines: Machines::of(&hosts),
        left_out: vms::left_out(placed.value(), runs.value()),
        notices: first.into_iter().chain(second).chain(late).collect(),
        vms: known.then_some(all),
    }
}

/// How `vm` stands. A machine that is not listed may be down, so nothing on it
/// is called well.
fn stand(vm: &Vm, runs: bool, machines: &Machines) -> Stand {
    let mut stand = vm.stand(runs, &machines.down);
    if stand.dot == "ok" && !machines.lists(vm.host()) {
        stand.dot = "dim";
    }
    stand
}

/// What is wrong with it, where its state does not say.
fn problem(vm: &Vm) -> Option<String> {
    if let Some(Err(why)) = &vm.record {
        return Some(format!("This build cannot read its record: {why}"));
    }
    let host = vm.host().unwrap_or("Its machine");
    vm.refused().map(|why| format!("{host} says: {why}"))
}

/// Those needing attention first, then by name.
fn sort(rows: &mut [Vm], runs: bool, machines: &Machines) {
    let rank = |v: &Vm| stand(v, runs, machines).rank;
    rows.sort_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| a.name.cmp(&b.name)));
}

/// How many there are, and how many have what needs a look.
fn summary(all: &[Vm], runs: bool, machines: &Machines) -> String {
    let mut out = match all.len() {
        1 => "1 virtual machine".to_string(),
        n => format!("{n} virtual machines"),
    };
    let word = |due: &'static str| move |v: &&Vm| stand(v, runs, machines).word == due;
    for (n, what) in [
        (all.iter().filter(word("running")).count(), "running"),
        (
            all.iter().filter(|v| v.refused().is_some()).count(),
            "with a problem",
        ),
        (all.iter().filter(word("crashed")).count(), "crashed"),
        (
            all.iter().filter(word("machine down")).count(),
            "on a machine that is down",
        ),
        (
            all.iter().filter(word("not readable")).count(),
            "not readable",
        ),
    ] {
        if n > 0 {
            out.push_str(&format!(", {n} {what}"));
        }
    }
    out.push('.');
    out
}

/// Memory as people write it.
fn memory(mib: u64) -> String {
    mib.checked_mul(1 << 20)
        .map_or_else(|| format!("{} MiB", thousands(mib)), size)
}

fn wants(vm: &Vm) -> Option<&Wants> {
    vm.run.as_ref()?.wants()
}

#[component]
fn State(stand: Stand, stale: bool) -> Element {
    rsx! {
        span { class: if stale { "t-dot dim" } else { "t-dot {stand.dot}" } }
        span { class: if stand.dot == "bad" { "bad" } else { "" }, " {stand.word}" }
    }
}

/// What the pages say below the rest: what is not known, and why.
#[component]
fn Notes(left_out: Vec<String>, machines_read: bool) -> Element {
    rsx! {
        for note in left_out {
            p { key: "{note}", class: "note", "{note}" }
        }
        if !machines_read {
            p { class: "note", "Whether the machine under a virtual machine is up is not known, as the machines are not read." }
        }
    }
}

/// Callout for the latest VM operation result.
#[component]
fn ActionResult(place: Place, vm_filter: Option<String>) -> Element {
    let actor = use_context::<VmActor>();
    let last = actor.last.read().clone();
    let Some(last) = last else {
        return rsx! {};
    };
    if last.place != place {
        return rsx! {};
    }
    if let Some(target) = &vm_filter
        && last.vm != *target
    {
        return rsx! {};
    }
    match &last.outcome {
        VmOutcome::Asking => rsx! {
            div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "Applying change to {last.vm}…" }
                " Waiting for admission and vm-placement."
            }
        },
        VmOutcome::Done {
            title,
            detail,
            decision,
        } => rsx! {
            div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "{title} " }
                "{detail}"
                if let Some(dec) = decision {
                    " "
                    Link { class: "mono", to: Route::Why { from: dec.clone() }, "{dec}" }
                }
            }
        },
        VmOutcome::Refused {
            title,
            detail,
            decision,
        } => rsx! {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "{title} " }
                "{detail}"
                if let Some(dec) = decision {
                    " "
                    Link { class: "mono", to: Route::Why { from: dec.clone() }, "{dec}" }
                }
            }
        },
        VmOutcome::Error { title, detail } => rsx! {
            div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                span { class: "strong", "{title} " }
                "{detail}"
            }
        },
    }
}

#[component]
pub(super) fn Vms() -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();

    let look = look(&feed);
    let (machines, runs, stale) = (&look.machines, look.runs, look.stale);
    let mut all = look.vms.clone().unwrap_or_default();
    sort(&mut all, runs, machines);
    let lede = if all.is_empty() {
        "Every virtual machine of the cluster.".to_string()
    } else {
        summary(&all, runs, machines)
    };
    let problems = all.iter().any(|v| problem(v).is_some());
    let nothing_read = look.vms.is_some() && all.is_empty() && !look.left_out.is_empty();

    let running_count = all
        .iter()
        .filter(|v| stand(v, runs, machines).word == "running")
        .count();
    let attention_count = all
        .iter()
        .filter(|v| stand(v, runs, machines).dot == "bad" || v.refused().is_some())
        .count();
    let total_vcpus: u64 = all
        .iter()
        .filter_map(wants)
        .map(|w| w.vcpus)
        .fold(0u64, u64::saturating_add);
    let total_mem_mib: u64 = all
        .iter()
        .filter_map(wants)
        .map(|w| w.memory_mib)
        .fold(0u64, u64::saturating_add);

    rsx! {
        PageHead {
            title: "Virtual machines".to_string(),
            lede,
            actions: rsx! {
                Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ New VM" }
            },
        }
        ActionResult { place: place.clone(), vm_filter: None }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if !all.is_empty() {
            div { class: "kpis", style: "margin-bottom:var(--space-3)",
                Kpi { label: "Running".to_string(), value: format!("{running_count} / {}", all.len()) }
                Kpi {
                    label: "Attention".to_string(),
                    value: attention_count.to_string(),
                    if attention_count > 0 { "Needs attention" } else { "All healthy" }
                }
                Kpi { label: "Allocated vCPUs".to_string(), value: total_vcpus.to_string() }
                Kpi { label: "Allocated memory".to_string(), value: memory(total_mem_mib) }
            }
        }
        if nothing_read {
            p { "No virtual machine was found in what was read." }
        }
        if all.is_empty() && !nothing_read && look.vms.is_some() {
            Panel { title: "No virtual machines yet".to_string(),
                p { class: "muted", style: "margin:0 0 var(--space-3) 0",
                    "Boot a KVM guest with replicated storage and automatic failover, or launch a container app from the Library."
                }
                div { class: "actions",
                    Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ New VM" }
                    Link { class: "btn", to: Route::Library { find: Default::default() }, "Browse Library" }
                }
            }
        }
        if !all.is_empty() {
            section { class: "panel flush",
                Scroll { label: "Virtual machines",
                    table { class: "table fitted sticky",
                        thead {
                            tr {
                                th { "State" }
                                th { "Name" }
                                th { "Machine" }
                                th { "vCPUs" }
                                th { "Memory" }
                                th { class: "opt", "Owner" }
                                if problems {
                                    th { class: "rest", "Problem" }
                                }
                                if can_act {
                                    th { "Actions" }
                                }
                            }
                        }
                        tbody {
                            for v in all.iter() {
                                {
                                    let st = stand(v, runs, machines);
                                    let is_on = wants(v).is_some_and(|w| w.on) || st.word == "running";
                                    let vname_start = v.name.clone();
                                    let vname_stop = v.name.clone();
                                    rsx! {
                                        tr { key: "{v.name}",
                                            td {
                                                State { stand: st, stale }
                                            }
                                            td {
                                                Link { class: "mono strong", to: link("vm", &v.name), "{v.name}" }
                                            }
                                            td {
                                                if let Some(host) = v.host() {
                                                    OnMachine { host: Some(host.to_string()), unlisted: machines.unlisted(Some(host)) }
                                                } else {
                                                    "–"
                                                }
                                            }
                                            td { class: "mono",
                                                {wants(v).map_or_else(|| "–".to_string(), |w| w.vcpus.to_string())}
                                            }
                                            td { class: "mono",
                                                {wants(v).map_or_else(|| "–".to_string(), |w| memory(w.memory_mib))}
                                            }
                                            td { class: "opt",
                                                {v.record().map_or("–", |r| r.owner.as_str()).to_string()}
                                            }
                                            if problems {
                                                td { class: "rest", {problem(v).unwrap_or_default()} }
                                            }
                                            if can_act {
                                                td {
                                                    div { class: "vm-row-actions",
                                                        if is_on {
                                                            button {
                                                                class: "btn",
                                                                disabled: asking,
                                                                onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                                    name: vname_stop.clone(),
                                                                    verb: VmVerb::Stop { forced: false },
                                                                }),
                                                                "Stop"
                                                            }
                                                        } else {
                                                            button {
                                                                class: "btn primary",
                                                                disabled: asking,
                                                                onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                                    name: vname_start.clone(),
                                                                    verb: VmVerb::Start,
                                                                }),
                                                                "Start"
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
        Notes { left_out: look.left_out.clone(), machines_read: all.is_empty() || machines.read }
    }
}

/// Active tab on the single-VM detail view.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VmTab {
    Overview,
    App,
    Metrics,
    Console,
    History,
}

#[component]
pub(super) fn One(name: String) -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let look = look(&feed);
    let mut tab = use_signal(|| VmTab::Overview);

    let back = rsx! {
        Link { class: "btn", to: Route::Resources { noun: "vm".to_string() }, "All virtual machines" }
    };
    let all = look.vms.clone().unwrap_or_default();
    let found = all.into_iter().find(|v| v.name == name);
    let peer_hosts: Vec<String> = feed
        .machines
        .read()
        .value()
        .map(|h| h.iter().map(|m| m.id.clone()).collect())
        .unwrap_or_default();

    rsx! {
        PageHead { title: name.clone(), lede: "Virtual machine lifecycle, live telemetry, console, and audit history.".to_string(), actions: back }
        ActionResult { place, vm_filter: Some(name.clone()) }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        match &found {
            None if look.vms.is_none() => rsx! {},
            None => rsx! {
                Panel { title: "No such virtual machine".to_string(),
                    p { style: "margin:0",
                        if look.stale {
                            "“{name}” was not in the list when it was last read."
                        } else if look.current && look.left_out.is_empty() {
                            "There is no virtual machine called “{name}”. One that was deleted leaves the list."
                        } else {
                            "“{name}” is not among the virtual machines that were read."
                        }
                    }
                }
            },
            Some(vm) => rsx! {
                VmActionBar {
                    vm: vm.clone(),
                    stand: stand(vm, look.runs, &look.machines),
                    hosts: peer_hosts,
                }
                nav { class: "tabbar", "aria-label": "Virtual machine views",
                    for (t, label) in [
                        (VmTab::Overview, "Summary & Hardware"),
                        (VmTab::App, "App & Containers"),
                        (VmTab::Metrics, "Metrics & Graphs"),
                        (VmTab::Console, "Serial Console"),
                        (VmTab::History, "History & Audit"),
                    ] {
                        a {
                            key: "{label}",
                            href: "#",
                            class: if tab() == t { "on" } else { "" },
                            onclick: move |e| {
                                e.prevent_default();
                                tab.set(t);
                            },
                            "{label}"
                        }
                    }
                }
                match tab() {
                    VmTab::Overview => rsx! {
                        Found {
                            vm: vm.clone(),
                            stand: stand(vm, look.runs, &look.machines),
                            stale: look.stale,
                            unlisted: look.machines.unlisted(vm.host()),
                        }
                        Disks { vm: vm.clone() }
                        Cards { vm: vm.clone() }
                    },
                    VmTab::App => rsx! {
                        AppRuntimePanel { vm_name: vm.name.clone() }
                    },
                    VmTab::Metrics => rsx! {
                        MetricsPanel { vm: vm.clone() }
                    },
                    VmTab::Console => rsx! {
                        ConsolePanel { vm_name: vm.name.clone() }
                    },
                    VmTab::History => rsx! {
                        HistoryPanel { vm_name: vm.name.clone() }
                    },
                }
            },
        }
        Notes {
            left_out: look.left_out.clone(),
            machines_read: look.machines.read || found.as_ref().is_none_or(|v| v.host().is_none()),
        }
    }
}

/// Interactive confirmation dialog mode in [`VmActionBar`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConfirmMode {
    None,
    ForceStop,
    Migrate,
    Delete,
}

/// Start / Stop / Force Stop / Restart / Migrate / Delete controls for one VM.
#[component]
fn VmActionBar(vm: Vm, stand: Stand, hosts: Vec<String>) -> Element {
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();
    let mut confirm = use_signal(|| ConfirmMode::None);
    let mut migrate_to = use_signal(String::new);
    let mut delete_vols = use_signal(|| false);

    let is_on = wants(&vm).is_some_and(|w| w.on) || stand.word == "running";
    let current_host = vm.host().map(str::to_string);
    let name_start = vm.name.clone();
    let name_stop = vm.name.clone();
    let name_restart = vm.name.clone();
    let name_fstop = vm.name.clone();
    let name_mig = vm.name.clone();
    let name_del = vm.name.clone();

    if !can_act {
        return rsx! {};
    }

    rsx! {
        div { class: "vm-action-bar",
            if !is_on {
                button {
                    class: "btn primary",
                    disabled: asking,
                    onclick: move |_| {
                        confirm.set(ConfirmMode::None);
                        actor.send.call(VmAsk::Lifecycle {
                            name: name_start.clone(),
                            verb: VmVerb::Start,
                        });
                    },
                    "Start"
                }
            } else {
                button {
                    class: "btn",
                    disabled: asking,
                    onclick: move |_| {
                        confirm.set(ConfirmMode::None);
                        actor.send.call(VmAsk::Lifecycle {
                            name: name_stop.clone(),
                            verb: VmVerb::Stop { forced: false },
                        });
                    },
                    "Stop"
                }
                button {
                    class: "btn",
                    disabled: asking,
                    onclick: move |_| {
                        confirm.set(ConfirmMode::None);
                        actor.send.call(VmAsk::Lifecycle {
                            name: name_restart.clone(),
                            verb: VmVerb::Restart { forced: false },
                        });
                    },
                    "Restart"
                }
                button {
                    class: "btn",
                    disabled: asking,
                    onclick: move |_| confirm.set(ConfirmMode::ForceStop),
                    "Force stop"
                }
            }
            button {
                class: "btn",
                disabled: asking,
                onclick: move |_| confirm.set(ConfirmMode::Migrate),
                "Migrate…"
            }
            button {
                class: "btn",
                disabled: asking,
                onclick: move |_| confirm.set(ConfirmMode::Delete),
                "Delete…"
            }
        }
        match confirm() {
            ConfirmMode::None => rsx! {},
            ConfirmMode::ForceStop => rsx! {
                div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                    span { class: "strong", "Force-stop {vm.name}? " }
                    "Cuts power immediately without guest ACPI shutdown. "
                    div { class: "actions", style: "margin-top:var(--space-2)",
                        button {
                            class: "btn primary",
                            disabled: asking,
                            onclick: move |_| {
                                confirm.set(ConfirmMode::None);
                                actor.send.call(VmAsk::Lifecycle {
                                    name: name_fstop.clone(),
                                    verb: VmVerb::Stop { forced: true },
                                });
                            },
                            "Force stop now"
                        }
                        button { class: "btn", onclick: move |_| confirm.set(ConfirmMode::None), "Cancel" }
                    }
                }
            },
            ConfirmMode::Migrate => rsx! {
                div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                    span { class: "strong", "Migrate {vm.name} " }
                    "Choose a target compute machine or leave automatic for vm-placement to pick an eligible peer."
                    div { class: "actions", style: "margin-top:var(--space-2);align-items:center",
                        select {
                            class: "input mono",
                            style: "max-width:260px",
                            onchange: move |e| migrate_to.set(e.value()),
                            option { value: "", selected: migrate_to.read().is_empty(), "Automatic peer selection" }
                            for h in hosts.iter().filter(|h| current_host.as_deref() != Some(h.as_str())) {
                                option { key: "{h}", value: "{h}", selected: *migrate_to.read() == *h, "{h}" }
                            }
                        }
                        button {
                            class: "btn primary",
                            disabled: asking,
                            onclick: move |_| {
                                let to = (!migrate_to.read().trim().is_empty())
                                    .then(|| migrate_to.read().trim().to_string());
                                confirm.set(ConfirmMode::None);
                                actor.send.call(VmAsk::Lifecycle {
                                    name: name_mig.clone(),
                                    verb: VmVerb::Migrate { to },
                                });
                            },
                            "Start migration"
                        }
                        button { class: "btn", onclick: move |_| confirm.set(ConfirmMode::None), "Cancel" }
                    }
                }
            },
            ConfirmMode::Delete => rsx! {
                div { class: "callout", role: "status", style: "margin-bottom:var(--space-3)",
                    span { class: "strong", "Delete {vm.name}? " }
                    "Removes the virtual machine from the cluster."
                    div { class: "actions", style: "margin-top:var(--space-2);align-items:center",
                        label { style: "display:inline-flex;align-items:center;gap:6px;margin-right:12px",
                            input {
                                r#type: "checkbox",
                                checked: *delete_vols.read(),
                                onchange: move |e| delete_vols.set(e.checked()),
                            }
                            "Also delete attached volumes"
                        }
                        button {
                            class: "btn primary",
                            disabled: asking,
                            onclick: move |_| {
                                let dv = *delete_vols.read();
                                confirm.set(ConfirmMode::None);
                                actor.send.call(VmAsk::Lifecycle {
                                    name: name_del.clone(),
                                    verb: VmVerb::Delete { delete_volumes: dv },
                                });
                            },
                            "Confirm delete"
                        }
                        button { class: "btn", onclick: move |_| confirm.set(ConfirmMode::None), "Cancel" }
                    }
                }
            },
        }
    }
}

/// Live VM telemetry KPIs & gap-aware SVG time-series charts from `figures`.
#[component]
fn MetricsPanel(vm: Vm) -> Element {
    let first = use_context::<connect::First>();
    let mut range = use_signal(|| MetricRange::Hour);
    let mut tick = use_signal(|| 0u32);
    let mut metrics = use_signal(|| VmMetricsState::Loading);

    let owner = vm.record().map(|r| r.owner.clone());
    let made = vm.record().map(|r| r.made);
    let vm_name = vm.name.clone();

    use_effect(move || {
        let on = first.cluster.read().clone();
        let cur_range = range();
        let _refresh = tick();
        let owner = owner.clone();
        let vm_name = vm_name.clone();
        metrics.set(VmMetricsState::Loading);
        spawn(async move {
            let Some(on) = on else {
                metrics.set(VmMetricsState::Unavailable(
                    "Connect to a live cluster to read VM figures.".to_string(),
                ));
                return;
            };
            let (Some(owner), Some(made)) = (owner, made) else {
                metrics.set(VmMetricsState::Unavailable(
                    "Waiting for placement record (owner & decision offset) before reading figures."
                        .to_string(),
                ));
                return;
            };
            let state = vm_ops::vm_metrics(on, owner, vm_name, made, cur_range).await;
            metrics.set(state);
        });
    });

    rsx! {
        Panel {
            title: "Live resource telemetry".to_string(),
            meta: "figures/out · 10s sampling".to_string(),
            div { class: "actions", style: "margin-bottom:var(--space-3);justify-content:space-between;align-items:center",
                div { class: "seg", role: "group", "aria-label": "Time range",
                    for r in MetricRange::ALL {
                        button {
                            key: "{r.label()}",
                            class: if range() == r { "on" } else { "" },
                            onclick: move |_| range.set(r),
                            "{r.label()}"
                        }
                    }
                }
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh"
                }
            }
            match metrics() {
                VmMetricsState::Loading => rsx! {
                    p { class: "muted", style: "margin:0", "Reading figures from system views…" }
                },
                VmMetricsState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0", "{why}" }
                },
                VmMetricsState::Ready { now, series } => rsx! {
                    div { class: "kpis", style: "margin-bottom:var(--space-3)",
                        Kpi {
                            label: "CPU usage".to_string(),
                            value: now.map_or_else(|| "–".to_string(), |n| format!("{:.1}%", n.cpu_pct)),
                        }
                        Kpi {
                            label: "Memory".to_string(),
                            value: now.map_or_else(
                                || "–".to_string(),
                                |n| format!("{:.1}% ({})", n.mem_pct, size(n.mem_kib.saturating_mul(1024))),
                            ),
                        }
                        Kpi {
                            label: "Disk R / W".to_string(),
                            value: now.map_or_else(
                                || "–".to_string(),
                                |n| format!("{} / {}", fmt_rate(n.rd_bps), fmt_rate(n.wr_bps)),
                            ),
                        }
                        Kpi {
                            label: "Network RX / TX".to_string(),
                            value: now.map_or_else(
                                || "–".to_string(),
                                |n| format!("{} / {}", fmt_rate(n.rx_bps), fmt_rate(n.tx_bps)),
                            ),
                        }
                    }
                    if !series.has_data() {
                        p { class: "note", style: "margin:0",
                            "No rolled-up samples for this {range().label()} window yet. Ensure the cluster's figures workload and nl-figures collector are running."
                        }
                    } else {
                        div { class: "vm-chart-grid",
                            MetricChart {
                                title: "CPU %".to_string(),
                                unit: "%".to_string(),
                                values: series.cpu_pct.clone(),
                                fixed_max: Some(100.0),
                                stroke: "var(--accent)",
                            }
                            MetricChart {
                                title: "Memory %".to_string(),
                                unit: "%".to_string(),
                                values: series.mem_pct.clone(),
                                fixed_max: Some(100.0),
                                stroke: "var(--ok)",
                            }
                            MetricChart {
                                title: "Disk read (KiB/s)".to_string(),
                                unit: "KiB/s".to_string(),
                                values: series.rd_kibs.clone(),
                                fixed_max: None,
                                stroke: "var(--accent)",
                            }
                            MetricChart {
                                title: "Disk write (KiB/s)".to_string(),
                                unit: "KiB/s".to_string(),
                                values: series.wr_kibs.clone(),
                                fixed_max: None,
                                stroke: "var(--warn)",
                            }
                            MetricChart {
                                title: "Network RX (KiB/s)".to_string(),
                                unit: "KiB/s".to_string(),
                                values: series.rx_kibs.clone(),
                                fixed_max: None,
                                stroke: "var(--ok)",
                            }
                            MetricChart {
                                title: "Network TX (KiB/s)".to_string(),
                                unit: "KiB/s".to_string(),
                                values: series.tx_kibs.clone(),
                                fixed_max: None,
                                stroke: "var(--accent)",
                            }
                        }
                    }
                },
            }
        }
    }
}

#[component]
fn MetricChart(
    title: String,
    unit: String,
    values: Vec<Option<f64>>,
    fixed_max: Option<f64>,
    stroke: &'static str,
) -> Element {
    let max_seen = values.iter().flatten().copied().fold(0.0f64, f64::max);
    let hi = fixed_max.unwrap_or(if max_seen > 0.0 {
        max_seen * 1.15
    } else {
        10.0
    });
    let last_val = values.iter().rev().flatten().next().copied();
    let segs = chart::segments(&values, 420.0, 120.0, 0.0, hi);
    rsx! {
        div { class: "vm-chart",
            div { class: "vm-chart-head",
                span { class: "strong", "{title}" }
                span { class: "mono xs muted",
                    match last_val {
                        Some(v) => format!("{v:.1} {unit} · peak {max_seen:.1} {unit}"),
                        None => "no samples".to_string(),
                    }
                }
            }
            svg {
                class: "vm-chart-svg",
                view_box: "0 0 420 120",
                preserve_aspect_ratio: "none",
                line { x1: "0", y1: "10", x2: "420", y2: "10", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "60", x2: "420", y2: "60", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "110", x2: "420", y2: "110", stroke: "var(--line)", stroke_width: "1" }
                for (i, (line_d, area_d)) in segs.iter().enumerate() {
                    g { key: "{i}",
                        path { d: "{area_d}", fill: "{stroke}", fill_opacity: "0.14" }
                        path { d: "{line_d}", fill: "none", stroke: "{stroke}", stroke_width: "2", stroke_linecap: "round" }
                    }
                }
            }
        }
    }
}

/// Interactive VM serial console over `system-consoles/plg.vm.console.<vm>.{in,out}`.
#[component]
fn ConsolePanel(vm_name: String) -> Element {
    let first = use_context::<connect::First>();
    let state = use_signal(|| ConsoleState::Disconnected);
    let mut output = use_signal(String::new);
    let mut input = use_signal(String::new);
    let mut handle = use_signal(|| None::<ConsoleTx>);

    let cur_state = state();
    let connected = matches!(cur_state, ConsoleState::Open | ConsoleState::Connecting);
    let can_connect = first.cluster.read().is_some();

    let (badge_label, badge_cls) = match &cur_state {
        ConsoleState::Disconnected => ("disconnected", "chip"),
        ConsoleState::Connecting => ("connecting…", "chip"),
        ConsoleState::Open => ("connected", "chip ok"),
        ConsoleState::Closed(_) => ("closed", "chip"),
        ConsoleState::Error(_) => ("error", "chip danger"),
    };

    let connect_click = {
        let vm_name = vm_name.clone();
        move |_| {
            if let Some(old) = handle.write().take() {
                old.close();
            }
            let Some(on) = first.cluster.read().clone() else {
                return;
            };
            let tx = vm_ops::start_console(on, vm_name.clone(), state, output);
            handle.set(Some(tx));
        }
    };

    let disconnect_click = move |_| {
        if let Some(old) = handle.write().take() {
            old.close();
        }
    };

    let send_line = move |_| {
        if let Some(tx) = handle.read().as_ref() {
            let mut bytes = input.read().as_bytes().to_vec();
            bytes.push(b'\n');
            tx.send_bytes(bytes);
            input.set(String::new());
        }
    };

    let send_ctrl_c = move |_| {
        if let Some(tx) = handle.read().as_ref() {
            tx.send_bytes(vec![0x03]);
        }
    };

    rsx! {
        Panel {
            title: "Serial console".to_string(),
            meta: format!("plg.vm.console.{vm_name}"),
            div { class: "actions", style: "margin-bottom:var(--space-2);justify-content:space-between;align-items:center",
                div { class: "actions", style: "align-items:center",
                    span { class: "{badge_cls}", "{badge_label}" }
                    if let ConsoleState::Closed(why) | ConsoleState::Error(why) = &cur_state {
                        span { class: "xs muted", "{why}" }
                    }
                }
                div { class: "actions",
                    if connected {
                        button { class: "btn", onclick: send_ctrl_c, "Send Ctrl-C" }
                        button { class: "btn", onclick: move |_| output.set(String::new()), "Clear" }
                        button { class: "btn", onclick: disconnect_click, "Disconnect" }
                    } else {
                        button {
                            class: if can_connect { "btn primary" } else { "btn off" },
                            disabled: !can_connect,
                            onclick: connect_click,
                            "Connect serial console"
                        }
                    }
                }
            }
            pre { class: "vm-console",
                if output.read().is_empty() {
                    if connected {
                        "Connected to serial port. Press Enter or send a command below…"
                    } else {
                        "Serial console is disconnected. Click “Connect serial console” to attach via nl-vm-console."
                    }
                } else {
                    "{output}"
                }
            }
            div { class: "vm-console-input",
                input {
                    class: "input mono",
                    placeholder: "Type a command and press Send…",
                    disabled: !matches!(cur_state, ConsoleState::Open),
                    value: "{input}",
                    oninput: move |e| input.set(e.value()),
                    onkeydown: move |e| {
                        if e.key() == Key::Enter
                            && let Some(tx) = handle.read().as_ref()
                        {
                            let mut bytes = input.read().as_bytes().to_vec();
                            bytes.push(b'\n');
                            tx.send_bytes(bytes);
                            input.set(String::new());
                        }
                    },
                }
                button {
                    class: "btn primary",
                    disabled: !matches!(cur_state, ConsoleState::Open),
                    onclick: send_line,
                    "Send"
                }
            }
        }
    }
}

/// Chronological VM lifecycle & admission history panel.
#[component]
fn HistoryPanel(vm_name: String) -> Element {
    let first = use_context::<connect::First>();
    let mut tick = use_signal(|| 0u32);
    let mut hist = use_signal(|| VmHistoryState::Loading);

    use_effect(move || {
        let on = first.cluster.read().clone();
        let _refresh = tick();
        let vm_name = vm_name.clone();
        hist.set(VmHistoryState::Loading);
        spawn(async move {
            let Some(on) = on else {
                hist.set(VmHistoryState::Unavailable(
                    "Connect to a live cluster to read VM history.".to_string(),
                ));
                return;
            };
            let state = vm_ops::vm_history(on, vm_name).await;
            hist.set(state);
        });
    });

    rsx! {
        Panel {
            title: "Lifecycle & failover history".to_string(),
            meta: "obs.vm-qemu + wl.admission.out".to_string(),
            div { class: "actions", style: "margin-bottom:var(--space-2);justify-content:flex-end",
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh"
                }
            }
            match hist() {
                VmHistoryState::Loading => rsx! {
                    p { class: "muted", style: "margin:0", "Scanning obs.vm-qemu and admission records…" }
                },
                VmHistoryState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0", "{why}" }
                },
                VmHistoryState::Ready(rows) if rows.is_empty() => rsx! {
                    p { class: "note", style: "margin:0", "No recent lifecycle records were found for this VM." }
                },
                VmHistoryState::Ready(rows) => rsx! {
                    Scroll { label: "VM history",
                        table { class: "table dense",
                            thead {
                                tr {
                                    th { "Time" }
                                    th { "Event" }
                                    th { "Details" }
                                    th { "Record" }
                                }
                            }
                            tbody {
                                for r in rows {
                                    tr { key: "{r.source}-{r.timestamp_micros}",
                                        td { class: "mono xs muted", {fmt_time_utc(r.timestamp_micros)} }
                                        td {
                                            span { class: if r.tone.is_empty() { "chip" } else { "chip {r.tone}" }, "{r.badge}" }
                                        }
                                        td {
                                            span { class: "strong", "{r.summary}" }
                                            if !r.detail.is_empty() {
                                                span { class: "muted", " — {r.detail}" }
                                            }
                                        }
                                        td {
                                            if r.source.starts_with('/') {
                                                Link { class: "mono xs", to: Route::Why { from: r.source.clone() }, "{r.source}" }
                                            } else {
                                                span { class: "mono xs muted", "{r.source}" }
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
    }
}

/// Live `nl-runner` channel status, container health cards, in-guest volume
/// usage, and container log viewer (`plg.vm.app.<vm>.{state,log}`).
#[component]
fn AppRuntimePanel(vm_name: String) -> Element {
    let first = use_context::<connect::First>();
    let mut tick = use_signal(|| 0u32);
    let mut filter = use_signal(String::new);
    let mut runtime = use_signal(|| AppRuntimeState::Loading);

    let vm_for_effect = vm_name.clone();
    use_effect(move || {
        let on = first.cluster.read().clone();
        let _refresh = tick();
        let vm_name = vm_for_effect.clone();
        runtime.set(AppRuntimeState::Loading);
        spawn(async move {
            let Some(on) = on else {
                runtime.set(AppRuntimeState::Unavailable(
                    "Connect to a live cluster to inspect nl-runner containers and logs."
                        .to_string(),
                ));
                return;
            };
            let state = vm_ops::vm_app_runtime(on, vm_name).await;
            runtime.set(state);
        });
    });

    rsx! {
        Panel {
            title: "nl-runner App Runtime".to_string(),
            meta: format!("plg.vm.app.{vm_name}.{{state,log}}"),
            div { class: "actions", style: "margin-bottom:var(--space-3);justify-content:space-between;align-items:center",
                span { class: "xs muted", "Read-only EROFS container disks · virtio-serial channel · rate-limited guest logs (R6/R7)" }
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh"
                }
            }
            match runtime.read().clone() {
                AppRuntimeState::Loading => rsx! {
                    p { class: "muted", "Reading plg.vm.app.{vm_name}…" }
                },
                AppRuntimeState::Unavailable(why) => rsx! {
                    div { class: "callout", "{why}" }
                },
                AppRuntimeState::Ready(snap) => {
                    let mut names: Vec<String> = snap.containers.iter().map(|c| c.name.clone()).collect();
                    for line in &snap.logs {
                        if !names.contains(&line.container) {
                            names.push(line.container.clone());
                        }
                    }
                    let active_filter = filter.read().clone();
                    let filtered_logs: Vec<_> = snap
                        .logs
                        .iter()
                        .filter(|l| active_filter.is_empty() || l.container == active_filter)
                        .collect();
                    rsx! {
                        div { class: "callout calm", style: "margin-bottom:var(--space-3)",
                            match &snap.channel {
                                AppChannelView::Waiting => rsx! {
                                    span { class: "chip", "waiting" }
                                    " No nl-runner handshake on plg.vm.app.{vm_name}.state yet. Standard OS VMs do not run nl-runner."
                                },
                                AppChannelView::Up {
                                    protocol_version,
                                    runner_version,
                                    description_sha256,
                                } => rsx! {
                                    span { class: "chip ok", "channel up" }
                                    " nl-runner {runner_version} (v{protocol_version}) · description SHA-256 "
                                    span { class: "mono xs", "{description_sha256}" }
                                },
                                AppChannelView::Broken { reason } => rsx! {
                                    span { class: "chip danger", "channel broken" }
                                    " {reason}"
                                },
                            }
                        }
                        if !snap.containers.is_empty() {
                            div { class: "kpis", style: "margin-bottom:var(--space-3)",
                                for c in snap.containers.iter() {
                                    div { key: "{c.name}", class: "kpi",
                                        span { class: "k-l mono", "{c.name}" }
                                        span { class: "k-v",
                                            span {
                                                class: match c.status.as_str() {
                                                    "well" => "chip ok",
                                                    "ill" | "failed" | "ended" => "chip danger",
                                                    _ => "chip",
                                                },
                                                "{c.status}"
                                            }
                                        }
                                        span { class: "k-s mono xs muted",
                                            "@{c.offset} · {fmt_time_utc(c.updated_micros)}"
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(figs) = &snap.figures {
                            div { class: "kpis", style: "margin-bottom:var(--space-3)",
                                Kpi {
                                    label: "Guest RAM",
                                    value: size(figs.memory_bytes),
                                    "updated {fmt_time_utc(figs.updated_micros)}"
                                }
                                Kpi {
                                    label: "Guest CPU time",
                                    value: format!("{} ms", thousands(figs.cpu_ms)),
                                    "cumulative in-guest"
                                }
                                for v in figs.volumes.iter() {
                                    Kpi {
                                        key: "{v.name}",
                                        label: format!("Volume · {}", v.name),
                                        value: format!("{} / {}", size(v.used_bytes), size(v.total_bytes)),
                                        if v.total_bytes > 0 {
                                            {format!(
                                                "{:.1}% used",
                                                (v.used_bytes as f64 / v.total_bytes as f64) * 100.0
                                            )}
                                        } else {
                                            "mounted"
                                        }
                                    }
                                }
                            }
                        }
                        div { class: "actions", style: "margin-bottom:var(--space-2);align-items:center;justify-content:space-between",
                            div { class: "actions",
                                button {
                                    class: if active_filter.is_empty() { "btn primary" } else { "btn" },
                                    onclick: move |_| filter.set(String::new()),
                                    "All logs ({snap.logs.len()})"
                                }
                                for cname in names.iter() {
                                    {
                                        let target = cname.clone();
                                        let is_on = active_filter == *cname;
                                        rsx! {
                                            button {
                                                key: "{cname}",
                                                class: if is_on { "btn primary" } else { "btn" },
                                                onclick: move |_| filter.set(target.clone()),
                                                "{cname}"
                                            }
                                        }
                                    }
                                }
                            }
                            if snap.total_dropped > 0 {
                                span { class: "chip danger", "{snap.total_dropped} bytes rate-limited (R7)" }
                            }
                        }
                        if filtered_logs.is_empty() {
                            p { class: "note", "No container logs received yet." }
                        } else {
                            pre { class: "vm-console",
                                for line in filtered_logs {
                                    span { key: "{line.offset}",
                                        "[{fmt_time_utc(line.timestamp_micros)}] [{line.container}/{line.stream}] {line.text}"
                                        if !line.text.ends_with('\n') {
                                            "\n"
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
            }
        }
    }
}

/// The decision that made it, as fx writes it.
fn decision(record: &Record) -> String {
    format!("/proc/admission@{}", record.made)
}

/// What the VM is and how it stands.
#[component]
fn Found(vm: Vm, stand: Stand, stale: bool, unlisted: bool) -> Element {
    let host = vm.host().unwrap_or("Its machine").to_string();
    let changed = vm.run.as_ref().is_some_and(vms::Run::changed);
    rsx! {
        if let Some(why) = vm.refused() {
            div {
                class: "callout",
                role: "status",
                style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
                span { class: "strong", "{host} cannot do what was asked for this virtual machine." }
                " It says: {why}"
            }
        }
        if let Some(Err(why)) = &vm.record {
            div {
                class: "callout",
                role: "status",
                style: "margin-bottom:var(--space-3);overflow-wrap:anywhere",
                span { class: "strong", "This build cannot read where it is." }
                " {why}"
            }
        }
        Panel { title: "Summary".to_string(),
            dl { class: "kv",
                dt { "State" }
                dd {
                    State { stand: stand.clone(), stale }
                    if !stand.means.is_empty() {
                        p { style: "margin:0", "{stand.means}" }
                    }
                    if changed {
                        p { style: "margin:0", "It was changed after it started. It takes the change at its next start." }
                    }
                }
                dt { "Machine" }
                dd {
                    if vm.host().is_some() {
                        OnMachine { host: vm.host().map(str::to_string), unlisted }
                    } else {
                        "not known"
                    }
                }
                if let Some(w) = wants(&vm) {
                    dt { "vCPUs" }
                    dd { class: "mono", "{w.vcpus}" }
                    dt { "Memory" }
                    dd { class: "mono", {memory(w.memory_mib)} }
                }
                if let Some(r) = vm.record() {
                    dt { "Owner" }
                    dd { "{r.owner}" }
                    dt { "Decision" }
                    dd { Led { from: decision(r) } }
                }
            }
            if unlisted {
                p { class: "note", "{host} is not in the list of machines, so whether it is up is not known." }
            }
            if let Some(r) = vm.record() {
                WhyByFx { from: decision(r) }
            }
        }
    }
}

/// A disk of the VM, as the volumes and the VM's own entry say.
#[derive(Clone, PartialEq, Debug)]
struct Row {
    /// The volume's name, once its record is found.
    volume: Option<String>,
    /// Its file's id.
    id: String,
    size: Option<u64>,
    says: String,
}

/// The VM's disks: the volumes that `vm-placement` gave it, and those its
/// entry names. The entry follows once a volume was handed to its machine.
fn disks(vm: &Vm, volumes: Option<&Kept>) -> Vec<Row> {
    let listed = wants(vm).map_or(&[][..], |w| w.disks.as_slice());
    let says = |id: &str| match listed.iter().find(|d| d.id == id) {
        Some(d) => {
            let mut words: Vec<String> = Vec::new();
            words.extend(d.boot.then(|| "it boots from this".to_string()));
            words.extend(d.read_only.then(|| "read only".to_string()));
            words.extend(d.serial.as_ref().map(|s| format!("serial {s}")));
            words.join(", ")
        }
        None if wants(vm).is_none() => "being made ready".to_string(),
        None => "not handed over yet".to_string(),
    };
    let mut rows = Vec::new();
    for e in volumes.map_or(&[][..], |k| k.volumes.as_slice()) {
        let Ok(r) = &e.record else { continue };
        if r.vm.as_deref() == Some(vm.name.as_str()) {
            rows.push(Row {
                volume: Some(e.name.clone()),
                id: r.id.clone(),
                size: Some(r.length),
                says: says(&r.id),
            });
        }
    }
    for d in listed {
        if rows.iter().all(|r| r.id != d.id) {
            let known = volumes.into_iter().flat_map(|k| &k.volumes);
            let named = known
                .filter(|e| e.record.as_ref().is_ok_and(|r| r.id == d.id))
                .map(|e| e.name.clone())
                .next();
            let detached = named.is_some();
            rows.push(Row {
                volume: named,
                id: d.id.clone(),
                size: None,
                says: if detached {
                    "detached, and still in what it was last given".to_string()
                } else {
                    says(&d.id)
                },
            });
        }
    }
    // The one it boots from first, as it was described.
    rows.sort_by_key(|r| {
        listed
            .iter()
            .position(|d| d.id == r.id)
            .unwrap_or(usize::MAX)
    });
    rows
}

#[component]
fn Disks(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let read = feed.volumes.read();
    let notice = read.notice("volumes").filter(|_| !read.current());
    let rows = disks(&vm, read.value());
    let known = read.value().is_some() || wants(&vm).is_some();
    rsx! {
        Panel { title: "Disks".to_string(),
            if notice.is_some() && read.value().is_none() {
                p { class: "note", "The names and the sizes of its volumes are not read." }
            }
            if rows.is_empty() {
                p { class: "note",
                    if known { "No disk of it was found." } else { "Its disks are not known." }
                }
            } else {
                Scroll { label: "Disks",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Volume" }
                                th { "Size" }
                                th { "File" }
                                th { "For the virtual machine" }
                            }
                        }
                        tbody {
                            for r in rows {
                                tr { key: "{r.id}",
                                    td {
                                        if let Some(name) = &r.volume {
                                            Link { class: "mono strong", to: link("volume", name), "{name}" }
                                        } else {
                                            span { class: "muted", "not known" }
                                        }
                                    }
                                    td { class: "mono", {r.size.map_or_else(|| "–".to_string(), size)} }
                                    td { class: "mono", "{r.id}" }
                                    td { "{r.says}" }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// How many cards the VM has that no address record tells of.
fn unleased(vm: &Vm, leases: usize) -> usize {
    wants(vm).map_or(0, |w| w.cards.len().saturating_sub(leases))
}

#[component]
fn Cards(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let read = feed.networks.read();
    let notice = read.notice("networks").filter(|_| !read.current());
    let leases: Vec<Lease> = read
        .value()
        .map(|k| k.of(&vm.name).cloned().collect())
        .unwrap_or_default();
    let without = unleased(&vm, leases.len());
    rsx! {
        Panel { title: "Network cards".to_string(),
            ReadNotice { notice }
            if !leases.is_empty() {
                Scroll { label: "Network cards",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Card" }
                                th { "Network" }
                                th { "Address" }
                                th { "MAC" }
                            }
                        }
                        tbody {
                            for l in leases.iter() {
                                tr { key: "{l.card}",
                                    td { class: "mono", "{l.card}" }
                                    td {
                                        Link { class: "mono", to: link("network", &l.network), "{l.network}" }
                                    }
                                    td { class: if l.refused.is_some() { "bad" } else { "mono" }, "{l.address()}" }
                                    td { class: "mono",
                                        {l.leased.as_ref().map_or("–", |(mac, _)| mac.as_str()).to_string()}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if read.value().is_some() {
                match (leases.len(), without) {
                    (0, 0) if wants(&vm).is_some() => rsx! {
                        p { class: "note", "It has no network card." }
                    },
                    (0, 0) => rsx! {
                        p { class: "note", "No card of it was found." }
                    },
                    (_, 0) => rsx! {},
                    (_, 1) => rsx! {
                        p { class: "note", "1 card has no address record yet." }
                    },
                    (_, n) => rsx! {
                        p { class: "note", "{n} cards have no address record yet." }
                    },
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;
    use crate::feed::Read;
    use crate::volumes::kept;

    fn read() -> Machines {
        Machines::of(&Read::Ready {
            value: data::hosts(),
            at: 0,
        })
    }

    fn all() -> Vec<Vm> {
        let (placed, runs) = vms::sample();
        vms::joined(Some(&placed), Some(&runs))
    }

    fn named(name: &str) -> Vm {
        all().into_iter().find(|v| v.name == name).unwrap()
    }

    #[test]
    fn what_needs_someone_is_first() {
        let mut all = all();
        sort(&mut all, true, &read());
        let names: Vec<&str> = all.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, ["files", "ci", "legacy", "batch", "db", "web"]);
        assert_eq!(
            summary(&all, true, &read()),
            "6 virtual machines, 2 running, 1 with a problem, 1 on a machine that is down, 1 not readable."
        );
        assert_eq!(
            summary(&[named("batch")], true, &read()),
            "1 virtual machine."
        );
    }

    #[test]
    fn a_problem_says_who_has_it_and_a_state_is_none() {
        assert_eq!(
            problem(&named("files")).as_deref(),
            Some("worker-1 says: its disk photos: too little room: 120 GiB asked for, 64 GiB free")
        );
        assert!(problem(&named("legacy")).unwrap().contains("format 2"));
        for name in ["ci", "db", "batch"] {
            assert_eq!(problem(&named(name)), None, "{name}");
        }
    }

    #[test]
    fn a_vm_on_a_machine_that_is_not_listed_is_not_called_well() {
        assert_eq!(stand(&named("web"), true, &read()).dot, "ok");
        let unread = Machines::default();
        assert_eq!(stand(&named("web"), true, &unread).dot, "dim");
        assert_eq!(stand(&named("ci"), true, &unread).word, "running");
    }

    #[test]
    fn disks_are_the_volumes_it_has_and_those_its_entry_names() {
        let kept = kept::sample();
        let db = disks(&named("db"), Some(&kept));
        assert_eq!(db.len(), 1);
        assert_eq!(db[0].volume.as_deref(), Some("ledger"));
        assert_eq!(db[0].says, "it boots from this, serial disk0");
        let files = disks(&named("files"), Some(&kept));
        assert_eq!(files[0].volume.as_deref(), Some("photos"));
        assert_eq!(files[0].says, "being made ready");
        let mut two = named("db");
        two.run
            .as_mut()
            .unwrap()
            .wants
            .as_mut()
            .unwrap()
            .disks
            .clear();
        assert_eq!(disks(&two, Some(&kept))[0].says, "not handed over yet");
        let bare = disks(&named("db"), None);
        assert_eq!((bare[0].volume.clone(), bare[0].id.as_str()), (None, "ve6"));
    }

    #[test]
    fn a_volume_that_was_detached_is_said_to_be() {
        let mut kept = kept::sample();
        for e in &mut kept.volumes {
            if let Ok(r) = &mut e.record {
                r.vm = None;
            }
        }
        let db = disks(&named("db"), Some(&kept));
        assert_eq!(db[0].volume.as_deref(), Some("ledger"));
        assert!(db[0].says.starts_with("detached"));
    }

    #[test]
    fn a_card_with_no_address_record_is_counted() {
        assert_eq!(unleased(&named("db"), 2), 0);
        assert_eq!(unleased(&named("db"), 1), 1);
        assert_eq!(unleased(&named("files"), 0), 0);
    }

    #[test]
    fn memory_is_in_the_unit_people_use() {
        assert_eq!(memory(8192), "8 GiB");
        assert_eq!(memory(1536), "1,536 MiB");
        assert_eq!(memory(u64::MAX), format!("{} MiB", thousands(u64::MAX)));
    }
}
