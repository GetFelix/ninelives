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
use crate::copy::CodeBlock;
use crate::data::thousands;
use crate::feed::{Feed, Notice, Place, short_principal};
use crate::networks::Lease;
use crate::pages::PageHead;
use crate::ui::{Kpi, Panel, ReadNotice, Scroll};
use crate::vm_ops::{
    self, AppChannelView, AppRuntimeState, ConsoleState, ConsoleTx, MetricRange, ScreenCmd,
    ScreenState, ScreenTx, VmActor, VmAsk, VmHistoryState, VmMetricsState, VmOutcome, VmVerb,
    fmt_rate, fmt_time_utc,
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum VmFilter {
    All,
    Running,
    Stopped,
    Attention,
}

#[component]
pub(super) fn Vms() -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();

    let mut filter_text = use_signal(String::new);
    let mut filter_kind = use_signal(|| VmFilter::All);
    let mut info_open = use_signal(|| true);
    let mut selected_vm = use_signal(|| None::<String>);
    let mut checked = use_signal(std::collections::BTreeSet::<String>::new);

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

    let needle = filter_text().trim().to_ascii_lowercase();
    let fk = filter_kind();
    let shown: Vec<Vm> = all
        .iter()
        .filter(|v| {
            let st = stand(v, runs, machines);
            let kind_ok = match fk {
                VmFilter::All => true,
                VmFilter::Running => st.word == "running",
                VmFilter::Stopped => st.word != "running",
                VmFilter::Attention => st.dot == "bad" || v.refused().is_some(),
            };
            if !kind_ok {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            let host = v.host().unwrap_or_default().to_ascii_lowercase();
            v.name.to_ascii_lowercase().contains(&needle)
                || host.contains(&needle)
                || st.word.to_ascii_lowercase().contains(&needle)
        })
        .cloned()
        .collect();

    let active_vm: Option<Vm> = selected_vm()
        .and_then(|n| shown.iter().find(|v| v.name == n).cloned())
        .or_else(|| shown.first().cloned());

    let checked_names: Vec<String> = checked()
        .iter()
        .filter(|n| all.iter().any(|v| &v.name == *n))
        .cloned()
        .collect();
    let checked_count = checked_names.len();
    let all_shown_checked =
        !shown.is_empty() && shown.iter().all(|v| checked.read().contains(&v.name));

    rsx! {
        PageHead {
            title: "Virtual machines".to_string(),
            lede,
            actions: rsx! {
                Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ Create VM" }
                Link { class: "btn", to: Route::Library { find: Default::default() }, "App & OS Library" }
            },
        }
        ActionResult { place: place.clone(), vm_filter: None }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        if !all.is_empty() {
            div { class: "gcp-action-bar sticky-bar", role: "toolbar", "aria-label": "VM instance actions",
                Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ Create" }
                span { class: "gcp-action-sep", "aria-hidden": "true" }
                button {
                    r#type: "button",
                    class: "btn",
                    disabled: !can_act || asking || checked_count == 0,
                    title: if can_act { "Start selected VMs" } else { "Connect to a live cluster to start VMs" },
                    onclick: {
                        let names = checked_names.clone();
                        move |_| {
                            for n in &names {
                                actor.send.call(VmAsk::Lifecycle {
                                    name: n.clone(),
                                    verb: VmVerb::Start,
                                });
                            }
                            checked.write().clear();
                        }
                    },
                    "▶ Start"
                }
                button {
                    r#type: "button",
                    class: "btn",
                    disabled: !can_act || asking || checked_count == 0,
                    title: if can_act { "Stop selected VMs" } else { "Connect to a live cluster to stop VMs" },
                    onclick: {
                        let names = checked_names.clone();
                        move |_| {
                            for n in &names {
                                actor.send.call(VmAsk::Lifecycle {
                                    name: n.clone(),
                                    verb: VmVerb::Stop { forced: false },
                                });
                            }
                            checked.write().clear();
                        }
                    },
                    "■ Stop"
                }
                button {
                    r#type: "button",
                    class: "btn",
                    disabled: !can_act || asking || checked_count == 0,
                    title: if can_act { "Restart selected VMs" } else { "Connect to a live cluster to restart VMs" },
                    onclick: {
                        let names = checked_names.clone();
                        move |_| {
                            for n in &names {
                                actor.send.call(VmAsk::Lifecycle {
                                    name: n.clone(),
                                    verb: VmVerb::Restart { forced: false },
                                });
                            }
                            checked.write().clear();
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
            div { class: "kpis compact-kpis",
                Kpi {
                    label: "Running".to_string(),
                    value: format!("{running_count} / {}", all.len()),
                    hero: "primary",
                    tone: Some("ok"),
                }
                Kpi {
                    label: "Attention".to_string(),
                    value: attention_count.to_string(),
                    tone: if attention_count > 0 { Some("danger") } else { Some("ok") },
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
                    Link { class: "btn primary", to: Route::Create { noun: "vm".to_string() }, "+ Create VM" }
                    Link { class: "btn", to: Route::Library { find: Default::default() }, "Browse Library" }
                }
            }
        }
        if !all.is_empty() {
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
                            for (kind , label) in [
                                (VmFilter::All, "All"),
                                (VmFilter::Running, "Running"),
                                (VmFilter::Stopped, "Stopped"),
                                (VmFilter::Attention, "Attention"),
                            ] {
                                button {
                                    key: "{label}",
                                    r#type: "button",
                                    class: if fk == kind { "gcp-chip-btn on" } else { "gcp-chip-btn" },
                                    onclick: move |_| filter_kind.set(kind),
                                    "{label}"
                                }
                            }
                        }
                    }
                    Scroll { label: "Virtual machines",
                        table { class: "table fitted sticky",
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
                                    th { class: "opt", "Owner" }
                                    if problems {
                                        th { class: "rest", "Problem" }
                                    }
                                    th { "Actions" }
                                }
                            }
                            tbody {
                                if shown.is_empty() {
                                    tr {
                                        td { colspan: "9", class: "muted", "No virtual machines match this filter." }
                                    }
                                }
                                for v in shown.iter() {
                                    {
                                        let st = stand(v, runs, machines);
                                        let is_on = wants(v).is_some_and(|w| w.on) || st.word == "running";
                                        let is_selected = active_vm.as_ref().is_some_and(|a| a.name == v.name);
                                        let is_checked = checked.read().contains(&v.name);
                                        let vname_row = v.name.clone();
                                        let vname_chk = v.name.clone();
                                        let vname_inspect = v.name.clone();
                                        let vname_start = v.name.clone();
                                        let vname_stop = v.name.clone();
                                        rsx! {
                                            tr {
                                                key: "{v.name}",
                                                class: if is_selected { "gcp-row-selected" } else { "" },
                                                onclick: move |_| selected_vm.set(Some(vname_row.clone())),
                                                td { class: "check",
                                                    onclick: move |e| e.stop_propagation(),
                                                    input {
                                                        r#type: "checkbox",
                                                        "aria-label": "Select {v.name}",
                                                        checked: is_checked,
                                                        onchange: move |_| {
                                                            let mut set = checked.write();
                                                            if set.contains(&vname_chk) {
                                                                set.remove(&vname_chk);
                                                            } else {
                                                                set.insert(vname_chk.clone());
                                                            }
                                                        },
                                                    }
                                                }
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
                                                td {
                                                    class: "opt mono xs",
                                                    title: "{v.record().map_or(\"\", |r| r.owner.as_str())}",
                                                    {v.record().map_or_else(|| "–".to_string(), |r| short_principal(&r.owner))}
                                                }
                                                if problems {
                                                    td { class: "rest", {problem(v).unwrap_or_default()} }
                                                }
                                                td {
                                                    onclick: move |e| e.stop_propagation(),
                                                    div { class: "vm-row-actions",
                                                        if is_on {
                                                            button {
                                                                r#type: "button",
                                                                class: if can_act && !asking { "btn" } else { "btn off" },
                                                                disabled: !can_act || asking,
                                                                title: if can_act { "Stop this VM" } else { "Connect to a live cluster to stop VMs" },
                                                                onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                                    name: vname_stop.clone(),
                                                                    verb: VmVerb::Stop { forced: false },
                                                                }),
                                                                "Stop"
                                                            }
                                                        } else {
                                                            button {
                                                                r#type: "button",
                                                                class: if can_act && !asking { "btn primary" } else { "btn off" },
                                                                disabled: !can_act || asking,
                                                                title: if can_act { "Start this VM" } else { "Connect to a live cluster to start VMs" },
                                                                onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                                    name: vname_start.clone(),
                                                                    verb: VmVerb::Start,
                                                                }),
                                                                "Start"
                                                            }
                                                        }
                                                        button {
                                                            r#type: "button",
                                                            class: if is_selected && info_open() { "btn on" } else { "btn" },
                                                            "aria-label": "Inspect {v.name}",
                                                            onclick: move |_| {
                                                                selected_vm.set(Some(vname_inspect.clone()));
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
                            let sel_st = stand(&sel, runs, machines);
                            let sel_on = wants(&sel).is_some_and(|w| w.on) || sel_st.word == "running";
                            let sel_name = sel.name.clone();
                            let sel_name_act = sel.name.clone();
                            let sel_name_restart = sel.name.clone();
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
                                            dd { State { stand: sel_st, stale } }
                                            dt { "Machine" }
                                            dd { class: "mono",
                                                if let Some(host) = sel.host() {
                                                    OnMachine { host: Some(host.to_string()), unlisted: machines.unlisted(Some(host)) }
                                                } else {
                                                    "unplaced"
                                                }
                                            }
                                            dt { "Shape" }
                                            dd { class: "mono",
                                                {wants(&sel).map_or_else(|| "–".to_string(), |w| format!("{} vCPU · {}", w.vcpus, memory(w.memory_mib)))}
                                            }
                                            dt { "Owner" }
                                            dd { class: "mono",
                                                {sel.record().map_or_else(|| "–".to_string(), |r| short_principal(&r.owner))}
                                            }
                                        }
                                        if let Some(err) = problem(&sel) {
                                            p { class: "callout", style: "margin:0", "{err}" }
                                        }
                                        div { class: "acts",
                                            if sel_on {
                                                button {
                                                    r#type: "button",
                                                    class: if can_act && !asking { "btn" } else { "btn off" },
                                                    disabled: !can_act || asking,
                                                    onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                        name: sel_name_act.clone(),
                                                        verb: VmVerb::Stop { forced: false },
                                                    }),
                                                    "■ Stop"
                                                }
                                            } else {
                                                button {
                                                    r#type: "button",
                                                    class: if can_act && !asking { "btn primary" } else { "btn off" },
                                                    disabled: !can_act || asking,
                                                    onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                        name: sel_name_act.clone(),
                                                        verb: VmVerb::Start,
                                                    }),
                                                    "▶ Start"
                                                }
                                            }
                                            button {
                                                r#type: "button",
                                                class: if can_act && !asking { "btn" } else { "btn off" },
                                                disabled: !can_act || asking,
                                                onclick: move |_| actor.send.call(VmAsk::Lifecycle {
                                                    name: sel_name_restart.clone(),
                                                    verb: VmVerb::Restart { forced: false },
                                                }),
                                                "↻ Restart"
                                            }
                                        }
                                        div {
                                            div { class: "xs muted", style: "margin-bottom:4px", "Inspect full spec & ports via CLI" }
                                            CodeBlock { code: describe_cmd, aria_label: "Copy fx vm describe command".to_string() }
                                        }
                                        p { class: "note", style: "margin:0",
                                            "Open details for one-click Open in Browser, live Observability metrics, App containers, and Serial Console."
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
    Monitoring,
    ConsoleAccess,
    StorageNetwork,
    Spec,
    Why,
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
    let first_ip = feed.networks.read().value().and_then(|k| {
        k.of(&name)
            .find_map(|l| l.leased.as_ref().map(|(_, ip)| ip.to_string()))
    });

    rsx! {
        PageHead {
            title: name.clone(),
            path: Some(format!("/vm/{name}")),
            lede: "Virtual machine lifecycle, live monitoring, console access, storage & networking, and audit provenance.".to_string(),
            actions: back,
        }
        ActionResult { place, vm_filter: Some(name.clone()) }
        for notice in look.notices.iter() {
            ReadNotice { key: "{notice.title}", notice: Some(notice.clone()) }
        }
        match &found {
            None if look.vms.is_none() => rsx! {},
            None => rsx! {
                Panel { title: "No such virtual machine".to_string(),
                    p { style: "margin:0 0 var(--space-3)",
                        if look.stale {
                            "“{name}” was not in the list when it was last read."
                        } else if look.current && look.left_out.is_empty() {
                            "There is no virtual machine called “{name}”. If you just started it from the Library, vm-placement may still be scheduling it — or may have refused it (for example, insufficient free memory or disk on compute nodes). Deleted VMs also leave the list."
                        } else {
                            "“{name}” is not among the virtual machines that were read."
                        }
                    }
                    div { class: "actions",
                        Link { class: "btn", to: Route::Activity {}, "Check Activity & requests" }
                        Link { class: "btn", to: Route::Cluster {}, "Check compute capacity" }
                    }
                }
            },
            Some(vm) => {
                let vm_stand = stand(vm, look.runs, &look.machines);
                let state_tone = match vm_stand.dot {
                    "ok" => Some("ok"),
                    "bad" => Some("danger"),
                    "warn" => Some("warn"),
                    _ => None,
                };
                let host_sub = vm
                    .host()
                    .map_or_else(|| "unplaced".to_string(), str::to_string);
                let (cpu_val, mem_sub) = match wants(vm) {
                    Some(w) => (format!("{} vCPU", w.vcpus), memory(w.memory_mib)),
                    None => ("–".to_string(), "spec pending".to_string()),
                };
                let (io_val, io_sub) = match wants(vm) {
                    Some(w) => {
                        let d = w.disks.len();
                        let n = w.cards.len();
                        let val = format!(
                            "{d} {} · {n} {}",
                            if d == 1 { "disk" } else { "disks" },
                            if n == 1 { "NIC" } else { "NICs" }
                        );
                        let sub = first_ip
                            .clone()
                            .unwrap_or_else(|| "no IP lease".to_string());
                        (val, sub)
                    }
                    None => ("–".to_string(), "no devices".to_string()),
                };
                let (dec_val, owner_sub) = match vm.record() {
                    Some(r) => (
                        format!("@{}", r.made),
                        short_principal(&r.owner).to_string(),
                    ),
                    None => ("pending".to_string(), "admission record".to_string()),
                };
                let is_app = is_app_runner_vm(vm);
                rsx! {
                div { class: "kpis compact-kpis",
                    Kpi {
                        label: "State",
                        value: vm_stand.word.to_string(),
                        hero: "primary",
                        tone: state_tone,
                        "{host_sub}"
                    }
                    Kpi {
                        label: "Compute",
                        value: cpu_val,
                        "{mem_sub}"
                    }
                    Kpi {
                        label: "Storage & Network",
                        value: io_val,
                        "{io_sub}"
                    }
                    Kpi {
                        label: "Decision",
                        value: dec_val,
                        "{owner_sub}"
                    }
                }
                VmActionBar {
                    vm: vm.clone(),
                    stand: vm_stand,
                    hosts: peer_hosts,
                    tab,
                }
                nav { class: "tabbar", "aria-label": "Virtual machine views",
                    for (t, label) in [
                        (VmTab::Overview, "Overview"),
                        (VmTab::Monitoring, "Monitoring"),
                        (VmTab::ConsoleAccess, "Console & Access"),
                        (VmTab::StorageNetwork, "Storage & Network"),
                        (VmTab::Spec, "Spec"),
                        (VmTab::Why, "Why"),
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
                        if is_app {
                            AppRuntimePanel {
                                vm_name: vm.name.clone(),
                                is_app_runner: true,
                            }
                        }
                    },
                    VmTab::Monitoring => rsx! {
                        MetricsPanel { vm: vm.clone() }
                    },
                    VmTab::ConsoleAccess => rsx! {
                        ConsolePanel {
                            vm_name: vm.name.clone(),
                            is_app_runner: is_app,
                        }
                        if !is_app {
                            AppRuntimePanel {
                                vm_name: vm.name.clone(),
                                is_app_runner: false,
                            }
                        }
                    },
                    VmTab::StorageNetwork => rsx! {
                        Disks { vm: vm.clone() }
                        Cards { vm: vm.clone() }
                        FirewallPanel { vm: vm.clone() }
                        SnapshotsPanel { vm: vm.clone() }
                    },
                    VmTab::Spec => rsx! {
                        VmDeclaredSpecPanel { vm: vm.clone() }
                    },
                    VmTab::Why => rsx! {
                        HistoryPanel { vm_name: vm.name.clone() }
                        Panel { title: "Admission provenance".to_string(), meta: "fx why".to_string(),
                            if let Some(rec) = vm.record() {
                                {
                                    let decision_ref = format!("/proc/admission@{}", rec.made);
                                    rsx! {
                                        p { style: "margin:0 0 var(--space-3)",
                                            "Created by "
                                            span { class: "mono", "{rec.owner}" }
                                            " via admission decision "
                                            Link { class: "mono", to: Route::Why { from: decision_ref.clone() }, "{decision_ref}" }
                                            "."
                                        }
                                        WhyByFx { from: decision_ref }
                                    }
                                }
                            } else {
                                p { class: "note", style: "margin:0", "Admission decision record is not yet available." }
                            }
                        }
                    },
                }
                }
            }
        }
        Notes {
            left_out: look.left_out.clone(),
            machines_read: look.machines.read || found.as_ref().is_none_or(|v| v.host().is_none()),
        }
    }
}

/// Declared specification and equivalent `fx vm` CLI commands for one VM.
#[component]
fn VmDeclaredSpecPanel(vm: Vm) -> Element {
    let fx_cmds = format!(
        "fx vm describe {name}\nfx vm console {name}\nfx vm snapshot create {name}",
        name = vm.name
    );
    rsx! {
        Panel { title: "Declared specification".to_string(), meta: format!("/vm/{}", vm.name),
            if let Some(w) = wants(&vm) {
                dl { class: "kv",
                    dt { "vCPUs" }
                    dd { class: "mono", "{w.vcpus}" }
                    dt { "Memory" }
                    dd { class: "mono", "{memory(w.memory_mib)}" }
                    dt { "Desired power" }
                    dd { class: "mono", if w.on { "running" } else { "stopped" } }
                    dt { "Attached disks" }
                    dd { class: "mono", "{w.disks.len()}" }
                    dt { "Network cards" }
                    dd { class: "mono", "{w.cards.len()}" }
                    if let Some(rec) = vm.record() {
                        dt { "Owner" }
                        dd { class: "mono", "{rec.owner}" }
                        dt { "Admission offset" }
                        dd { class: "mono", "@{rec.made}" }
                    }
                }
            } else {
                p { class: "note", style: "margin:0", "Desired specification is not yet available for this virtual machine." }
            }
        }
        Panel { title: "Equivalent fx commands".to_string(), meta: "CLI".to_string(),
            CodeBlock {
                code: fx_cmds,
                aria_label: Some(format!("Copy fx vm commands for {}", vm.name)),
            }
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

/// Sticky GCP-style Start / Stop / Restart / Open UI / Console / Snapshot /
/// Migrate / Delete action toolbar for one VM.
#[component]
fn VmActionBar(vm: Vm, stand: Stand, hosts: Vec<String>, mut tab: Signal<VmTab>) -> Element {
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();
    let mut confirm = use_signal(|| ConfirmMode::None);
    let mut migrate_to = use_signal(String::new);
    let mut delete_vols = use_signal(|| false);

    let is_on = wants(&vm).is_some_and(|w| w.on) || stand.word == "running";
    let is_app = is_app_runner_vm(&vm);
    let current_host = vm.host().map(str::to_string);
    let name_start = vm.name.clone();
    let name_stop = vm.name.clone();
    let name_restart = vm.name.clone();
    let name_fstop = vm.name.clone();
    let name_mig = vm.name.clone();
    let name_del = vm.name.clone();

    rsx! {
        div { class: "gcp-action-bar sticky-bar", role: "toolbar", "aria-label": "Virtual machine actions",
            if !is_on {
                button {
                    r#type: "button",
                    class: if can_act && !asking { "btn primary" } else { "btn off" },
                    disabled: !can_act || asking,
                    title: if can_act { "Start this VM" } else { "Connect to a live cluster to start VMs" },
                    onclick: move |_| {
                        confirm.set(ConfirmMode::None);
                        actor.send.call(VmAsk::Lifecycle {
                            name: name_start.clone(),
                            verb: VmVerb::Start,
                        });
                    },
                    "▶ Start"
                }
            } else {
                button {
                    r#type: "button",
                    class: if can_act && !asking { "btn" } else { "btn off" },
                    disabled: !can_act || asking,
                    title: if can_act { "Gracefully stop this VM" } else { "Connect to a live cluster to stop VMs" },
                    onclick: move |_| {
                        confirm.set(ConfirmMode::None);
                        actor.send.call(VmAsk::Lifecycle {
                            name: name_stop.clone(),
                            verb: VmVerb::Stop { forced: false },
                        });
                    },
                    "■ Stop"
                }
            }
            button {
                r#type: "button",
                class: if can_act && !asking { "btn" } else { "btn off" },
                disabled: !can_act || asking,
                title: if can_act { "Restart this VM" } else { "Connect to a live cluster to restart VMs" },
                onclick: move |_| {
                    confirm.set(ConfirmMode::None);
                    actor.send.call(VmAsk::Lifecycle {
                        name: name_restart.clone(),
                        verb: VmVerb::Restart { forced: false },
                    });
                },
                "↻ Restart"
            }
            span { class: "gcp-action-sep", "aria-hidden": "true" }
            button {
                r#type: "button",
                class: "btn",
                title: "Open guest web UI or localhost port-forward",
                onclick: move |_| {
                    if is_app {
                        tab.set(VmTab::Overview);
                    } else {
                        tab.set(VmTab::ConsoleAccess);
                    }
                },
                "↗ Open UI"
            }
            button {
                r#type: "button",
                class: if tab() == VmTab::ConsoleAccess { "btn on" } else { "btn" },
                title: "Open serial console and SSH access",
                onclick: move |_| tab.set(VmTab::ConsoleAccess),
                ">_ Console"
            }
            button {
                r#type: "button",
                class: if tab() == VmTab::StorageNetwork { "btn on" } else { "btn" },
                title: "Manage snapshots, clones, disks, and networks",
                onclick: move |_| tab.set(VmTab::StorageNetwork),
                "◎ Snapshot"
            }
            if can_act {
                div { class: "gcp-action-end",
                    if is_on {
                        button {
                            r#type: "button",
                            class: "btn",
                            disabled: asking,
                            onclick: move |_| confirm.set(ConfirmMode::ForceStop),
                            "Force stop"
                        }
                    }
                    button {
                        r#type: "button",
                        class: "btn",
                        disabled: asking,
                        onclick: move |_| confirm.set(ConfirmMode::Migrate),
                        "Live migrate…"
                    }
                    button {
                        r#type: "button",
                        class: "btn",
                        disabled: asking,
                        onclick: move |_| confirm.set(ConfirmMode::Delete),
                        "Delete…"
                    }
                }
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
                    span { class: "strong", "Live-migrate {vm.name} " }
                    "Streams guest RAM to a peer compute machine over QMP with pause-before-switchover and claim-epoch fencing (zero guest reboot). Leave automatic for vm-placement to choose an eligible peer."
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
                            "Start live migration"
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
                            if now.is_some() {
                                "Live 10s snapshot received above; rolled-up {range().label()} time-series buckets appear after the first completed minute."
                            } else {
                                "No rolled-up samples for this {range().label()} window yet. Ensure the cluster's figures workload and nl-figures collector are running."
                            }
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
                    p { class: "note", style: "margin-top:var(--space-3)",
                        "Inspect cluster-wide machine & VM graphs, alert rules, and webhook/mail targets on "
                        Link { to: Route::Stats {}, "Stats" }
                        "."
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
    let mut hover: Signal<Option<usize>> = use_signal(|| None);
    let max_seen = values.iter().flatten().copied().fold(0.0f64, f64::max);
    let hi = fixed_max.unwrap_or(if max_seen > 0.0 {
        max_seen * 1.15
    } else {
        10.0
    });
    let last_idx = values.iter().rposition(Option::is_some);
    let last_val = last_idx.and_then(|i| values.get(i).copied().flatten());
    let segs = chart::segments(&values, 420.0, 120.0, 0.0, hi);
    let grad_id = format!(
        "vm-grad-{}",
        title
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    );
    let total = values.len();
    let hovered = hover().and_then(|idx| {
        let val = values.get(idx).copied().flatten()?;
        let (x, y) = chart::opt_point(&values, idx, 420.0, 120.0, 0.0, hi)?;
        Some((idx, val, x, y))
    });
    let last_pt = last_idx.and_then(|idx| chart::opt_point(&values, idx, 420.0, 120.0, 0.0, hi));
    let slice_w = if total > 0 {
        420.0 / total as f64
    } else {
        420.0
    };
    rsx! {
        div { class: "vm-chart",
            div { class: "vm-chart-head",
                span { class: "strong", "{title}" }
                if let Some((idx, val, _, _)) = hovered {
                    span { class: "chip", "sample {idx.saturating_add(1)}/{total} · {val:.1} {unit}" }
                } else {
                    span { class: "mono xs muted",
                        match last_val {
                            Some(v) => format!("{v:.1} {unit} · peak {max_seen:.1} {unit}"),
                            None => "no samples".to_string(),
                        }
                    }
                }
            }
            svg {
                class: "vm-chart-svg",
                view_box: "0 0 420 120",
                preserve_aspect_ratio: "none",
                onmouseleave: move |_| hover.set(None),
                defs {
                    linearGradient { id: "{grad_id}", x1: "0", y1: "0", x2: "0", y2: "1",
                        stop { offset: "0%", stop_color: "{stroke}", stop_opacity: "0.32" }
                        stop { offset: "100%", stop_color: "{stroke}", stop_opacity: "0" }
                    }
                }
                line { x1: "0", y1: "10", x2: "420", y2: "10", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "60", x2: "420", y2: "60", stroke: "var(--line)", stroke_width: "1", stroke_dasharray: "3 4" }
                line { x1: "0", y1: "110", x2: "420", y2: "110", stroke: "var(--line)", stroke_width: "1" }
                for (i, (line_d, area_d)) in segs.iter().enumerate() {
                    g { key: "{i}",
                        path { d: "{area_d}", fill: "url(#{grad_id})" }
                        path { d: "{line_d}", fill: "none", stroke: "{stroke}", stroke_width: "2", stroke_linecap: "round" }
                    }
                }
                if let Some((lx, ly)) = last_pt {
                    circle { cx: "{lx:.1}", cy: "{ly:.1}", r: "6", fill: "{stroke}", fill_opacity: "0.22" }
                    circle { cx: "{lx:.1}", cy: "{ly:.1}", r: "2.8", fill: "{stroke}" }
                }
                if let Some((_, _, hx, hy)) = hovered {
                    line {
                        x1: "{hx:.1}",
                        y1: "0",
                        x2: "{hx:.1}",
                        y2: "120",
                        stroke: "var(--accent-ink)",
                        stroke_width: "1",
                        stroke_dasharray: "3 3",
                    }
                    circle { cx: "{hx:.1}", cy: "{hy:.1}", r: "6.5", fill: "{stroke}", fill_opacity: "0.28" }
                    circle { cx: "{hx:.1}", cy: "{hy:.1}", r: "3.2", fill: "{stroke}", stroke: "var(--surface)", stroke_width: "1.5" }
                }
                for idx in 0..total {
                    rect {
                        key: "h-{idx}",
                        x: "{idx as f64 * slice_w:.2}",
                        y: "0",
                        width: "{slice_w:.2}",
                        height: "120",
                        fill: "transparent",
                        onmouseenter: move |_| hover.set(Some(idx)),
                    }
                }
            }
        }
    }
}

/// Active console / access mode on the VM Console tab.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConsoleMode {
    Serial,
    Screen,
    Ssh,
}

/// Interactive VM serial console, graphical VNC/RFB screen (`Which::Screen`),
/// and zero-static-key short-lived certificate SSH access panel.
#[component]
fn ConsolePanel(vm_name: String, is_app_runner: bool) -> Element {
    let mut mode = use_signal(|| ConsoleMode::Serial);
    rsx! {
        div { class: "actions", style: "margin-bottom:var(--space-3)",
            for (m, label) in [
                (ConsoleMode::Serial, "Serial Console (UART)"),
                (ConsoleMode::Screen, "Graphical Screen (VNC / RFB)"),
                (ConsoleMode::Ssh, "Short-Lived Cert SSH"),
            ] {
                button {
                    key: "{label}",
                    class: if mode() == m { "btn primary" } else { "btn" },
                    onclick: move |_| mode.set(m),
                    "{label}"
                }
            }
        }
        match mode() {
            ConsoleMode::Serial => rsx! { SerialConsoleView { vm_name } },
            ConsoleMode::Screen => rsx! { GraphicalScreenView { vm_name } },
            ConsoleMode::Ssh => rsx! { ShortLivedSshView { vm_name, is_app_runner } },
        }
    }
}

#[component]
fn SerialConsoleView(vm_name: String) -> Element {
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
            meta: format!("plg.vm.console.{vm_name} (Which::Serial)"),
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

/// Live graphical VNC/RFB display (`Which::Screen` over `plg.vm.console.<vm>`).
#[component]
fn GraphicalScreenView(vm_name: String) -> Element {
    let first = use_context::<connect::First>();
    let state = use_signal(|| ScreenState::Disconnected);
    let frame_uri = use_signal(|| None::<String>);
    let mut text_input = use_signal(String::new);
    let mut handle = use_signal(|| None::<ScreenTx>);

    let cur_state = state();
    let connected = matches!(
        cur_state,
        ScreenState::Open { .. } | ScreenState::Connecting
    );
    let can_connect = first.cluster.read().is_some();

    let (badge_label, badge_cls) = match &cur_state {
        ScreenState::Disconnected => ("disconnected".to_string(), "chip"),
        ScreenState::Connecting => ("connecting…".to_string(), "chip"),
        ScreenState::Open {
            width,
            height,
            frames,
            ..
        } if *width > 0 => (format!("{width}×{height} · {frames} frames"), "chip ok"),
        ScreenState::Open { .. } => ("handshaking…".to_string(), "chip ok"),
        ScreenState::Closed(_) => ("closed".to_string(), "chip"),
        ScreenState::Error(_) => ("error".to_string(), "chip danger"),
    };

    let connect_click = {
        let vm_name = vm_name.clone();
        move |_| {
            if let Some(old) = handle.write().take() {
                old.send(ScreenCmd::Close);
            }
            let Some(on) = first.cluster.read().clone() else {
                return;
            };
            let tx = vm_ops::start_screen(on, vm_name.clone(), state, frame_uri);
            handle.set(Some(tx));
        }
    };

    let disconnect_click = move |_| {
        if let Some(old) = handle.write().take() {
            old.send(ScreenCmd::Close);
        }
    };

    let send_keys = move |_| {
        if let Some(tx) = handle.read().as_ref() {
            let mut s = text_input.read().clone();
            s.push('\n');
            tx.send(ScreenCmd::TypeText(s));
            text_input.set(String::new());
        }
    };

    rsx! {
        Panel {
            title: "Graphical display (VNC / RFB 3.8)".to_string(),
            meta: format!("plg.vm.console.{vm_name} (Which::Screen · mTLS over Felix, no VNC TCP port)"),
            div { class: "actions", style: "margin-bottom:var(--space-2);justify-content:space-between;align-items:center",
                div { class: "actions", style: "align-items:center",
                    span { class: "{badge_cls}", "{badge_label}" }
                    if let ScreenState::Open { desktop, .. } = &cur_state
                        && !desktop.is_empty()
                    {
                        span { class: "xs muted mono", "{desktop}" }
                    }
                    if let ScreenState::Closed(why) | ScreenState::Error(why) = &cur_state {
                        span { class: "xs muted", "{why}" }
                    }
                }
                div { class: "actions",
                    if connected {
                        button {
                            class: "btn",
                            onclick: move |_| {
                                if let Some(tx) = handle.read().as_ref() {
                                    tx.send(ScreenCmd::Refresh);
                                }
                            },
                            "Refresh frame"
                        }
                        button {
                            class: "btn",
                            onclick: move |_| {
                                if let Some(tx) = handle.read().as_ref() {
                                    tx.send(ScreenCmd::CtrlAltDel);
                                }
                            },
                            "Send Ctrl-Alt-Del"
                        }
                        button { class: "btn", onclick: disconnect_click, "Disconnect" }
                    } else {
                        button {
                            class: if can_connect { "btn primary" } else { "btn off" },
                            disabled: !can_connect,
                            onclick: connect_click,
                            "Connect graphical screen"
                        }
                    }
                }
            }
            if let Some(uri) = frame_uri.read().as_ref() {
                div { style: "background:#090b0f;border:1px solid var(--border);border-radius:var(--radius-sm);padding:8px;text-align:center;margin-bottom:var(--space-2)",
                    img {
                        src: "{uri}",
                        alt: "Live VM framebuffer",
                        style: "max-width:100%;height:auto;image-rendering:pixelated;display:block;margin:0 auto",
                    }
                }
            } else {
                div { class: "callout calm", style: "margin-bottom:var(--space-2)",
                    if connected {
                        "Connected to QEMU VNC/RFB over encrypted Felix console streams. Waiting for initial framebuffer…"
                    } else {
                        "Click “Connect graphical screen” to stream the VM's VGA/bochs-display framebuffer directly over mTLS Felix streams (no open VNC TCP port on the hypervisor)."
                    }
                }
            }
            div { class: "vm-console-input",
                input {
                    class: "input mono",
                    placeholder: "Type keystrokes to send to the graphical display…",
                    disabled: !matches!(cur_state, ScreenState::Open { .. }),
                    value: "{text_input}",
                    oninput: move |e| text_input.set(e.value()),
                    onkeydown: move |e| {
                        if e.key() == Key::Enter
                            && let Some(tx) = handle.read().as_ref()
                        {
                            let mut s = text_input.read().clone();
                            s.push('\n');
                            tx.send(ScreenCmd::TypeText(s));
                            text_input.set(String::new());
                        }
                    },
                }
                button {
                    class: "btn primary",
                    disabled: !matches!(cur_state, ScreenState::Open { .. }),
                    onclick: send_keys,
                    "Send keys"
                }
            }
        }
    }
}

/// Whether a VM boots the `nl-runner` container runtime (`serial runner` boot disk).
fn is_app_runner_vm(vm: &Vm) -> bool {
    wants(vm).is_some_and(|w| {
        w.disks
            .iter()
            .any(|d| d.serial.as_deref() == Some("runner"))
    })
}

/// Known service endpoint hint for advertised Library container apps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct AppEndpointHint {
    label: &'static str,
    remote_port: u16,
    local_port: u16,
    url: &'static str,
}

fn app_endpoints(vm_name: &str) -> &'static [AppEndpointHint] {
    let low = vm_name.to_ascii_lowercase();
    if low.contains("openbao") || low.contains("vault") {
        &[AppEndpointHint {
            label: "OpenBao HTTP API & Web UI",
            remote_port: 8200,
            local_port: 8200,
            url: "http://127.0.0.1:8200/ui/",
        }]
    } else if low.contains("forgejo") {
        &[AppEndpointHint {
            label: "Forgejo Web UI & Git HTTP",
            remote_port: 3000,
            local_port: 3000,
            url: "http://127.0.0.1:3000/",
        }]
    } else if low.contains("postgres") {
        &[AppEndpointHint {
            label: "PostgreSQL SQL",
            remote_port: 5432,
            local_port: 5432,
            url: "postgresql://postgres@127.0.0.1:5432/",
        }]
    } else if low.contains("caddy") {
        &[
            AppEndpointHint {
                label: "Caddy HTTP",
                remote_port: 80,
                local_port: 8080,
                url: "http://127.0.0.1:8080/",
            },
            AppEndpointHint {
                label: "Caddy Admin API",
                remote_port: 2019,
                local_port: 2019,
                url: "http://127.0.0.1:2019/config/",
            },
        ]
    } else if low.contains("debian") {
        &[AppEndpointHint {
            label: "SSH (Debian)",
            remote_port: 22,
            local_port: 2222,
            url: "ssh debian@127.0.0.1 -p 2222",
        }]
    } else if low.contains("ubuntu") {
        &[AppEndpointHint {
            label: "SSH (Ubuntu)",
            remote_port: 22,
            local_port: 2222,
            url: "ssh ubuntu@127.0.0.1 -p 2222",
        }]
    } else if low.contains("fedora") {
        &[AppEndpointHint {
            label: "SSH (Fedora)",
            remote_port: 22,
            local_port: 2222,
            url: "ssh fedora@127.0.0.1 -p 2222",
        }]
    } else {
        &[]
    }
}

/// Connection details, one-click desktop Open in Browser, and CLI localhost
/// port-forwarder command for an app VM.
#[component]
fn AppConnectPanel(vm_name: String, spec: Option<vm_ops::VmSpecView>) -> Element {
    let feed = use_context::<Feed>();
    let mut fwd_msg = use_signal(|| None::<(bool, String)>);
    let mut fwd_tick = use_signal(|| 0u32);
    let _refresh_fwd = fwd_tick();

    type NetMeta = (String, u64, String, Option<String>);
    type LeaseChoice = (String, String, Option<String>, Option<NetMeta>);

    // Pick the best lease for host reachability: prefer a VLAN (1..=4094) or LAN
    // lease over an isolated private tunnel (vlan >= 4096) when a VM has multiple NICs.
    let lease_info = feed.networks.read().value().and_then(|nets| {
        let mut best: Option<LeaseChoice> = None;
        for lease in nets.of(&vm_name) {
            let net_name = lease.network.clone();
            let ip = lease.address();
            let mac = lease.leased.as_ref().map(|(m, _)| m.clone());
            let net_meta = nets.networks.iter().find_map(|e| {
                if e.name == net_name {
                    e.record.as_ref().ok().map(|n| {
                        (
                            n.kind.clone(),
                            n.vlan,
                            n.subnet.clone(),
                            n.gateway.map(|g| g.to_string()),
                        )
                    })
                } else {
                    None
                }
            });
            let is_tunnel = net_meta
                .as_ref()
                .is_some_and(|(k, v, _, _)| k == "private" && *v >= 4096);
            let candidate = (net_name, ip, mac, net_meta);
            let replace = match &best {
                None => true,
                Some((_, _, _, prev)) => {
                    let prev_tunnel = prev
                        .as_ref()
                        .is_some_and(|(k, v, _, _)| k == "private" && *v >= 4096);
                    prev_tunnel && !is_tunnel
                }
            };
            if replace {
                best = Some(candidate);
            }
        }
        best
    });
    let mut endpoints: Vec<(String, u16, u16, String)> = Vec::new();
    let known = app_endpoints(&vm_name);
    if let Some(sp) = &spec {
        for c in &sp.containers {
            if let Some(port) = c.check_port {
                let matched = known.iter().find(|h| h.remote_port == port);
                let local = matched.map_or(if port < 1024 { 8080 } else { port }, |h| h.local_port);
                let label = matched.map_or_else(
                    || {
                        format!(
                            "{} ({})",
                            c.name,
                            c.check_kind.as_deref().unwrap_or("tcp").to_uppercase()
                        )
                    },
                    |h| h.label.to_string(),
                );
                let url = matched.map_or_else(
                    || {
                        if c.check_kind.as_deref() == Some("http") {
                            format!("http://127.0.0.1:{local}/")
                        } else {
                            format!("127.0.0.1:{local}")
                        }
                    },
                    |h| h.url.to_string(),
                );
                if !endpoints.iter().any(|(_, r, _, _)| *r == port) {
                    endpoints.push((label, port, local, url));
                }
            }
        }
    }
    for h in known {
        if !endpoints.iter().any(|(_, r, _, _)| *r == h.remote_port) {
            endpoints.push((
                h.label.to_string(),
                h.remote_port,
                h.local_port,
                h.url.to_string(),
            ));
        }
    }
    let port_args = if endpoints.is_empty() {
        "<port>".to_string()
    } else {
        endpoints
            .iter()
            .map(|(_, remote, local, _)| {
                if remote == local {
                    remote.to_string()
                } else {
                    format!("{remote}:{local}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    };
    let forward_cmd = format!("tools/cluster.sh forward {vm_name} {port_args}");
    let is_tunnel_only = lease_info
        .as_ref()
        .and_then(|(_, _, _, m)| m.as_ref())
        .is_some_and(|(k, v, _, _)| k == "private" && *v >= 4096);
    let can_one_click = crate::forward::dev_switch_available()
        && !is_tunnel_only
        && lease_info
            .as_ref()
            .is_some_and(|(_, ip, _, _)| ip.parse::<std::net::Ipv4Addr>().is_ok())
        && !endpoints.is_empty();

    rsx! {
        Panel {
            title: "Connect to App".to_string(),
            meta: if can_one_click {
                "One-click localhost VLAN forwarder".to_string()
            } else {
                "Dev-cluster localhost VLAN forwarder".to_string()
            },
            div { class: "kpis", style: "margin-bottom:var(--space-3)",
                if let Some((net_name, ip, _, meta)) = &lease_info {
                    div { class: "kpi",
                        span { class: "k-l", "VM Address" }
                        span { class: "k-v mono", "{ip}" }
                        span { class: "k-s muted",
                            match meta {
                                Some((kind, v, _, _)) if kind == "private" && *v >= 4096 => format!("{net_name} · private tunnel (vlan {v})"),
                                Some((_, v, _, _)) if *v > 0 => format!("{net_name} · VLAN {v}"),
                                _ => net_name.clone(),
                            }
                        }
                    }
                } else {
                    div { class: "kpi",
                        span { class: "k-l", "VM Address" }
                        span { class: "k-v muted", "No NIC" }
                        span { class: "k-s muted", "Attach a VLAN network on Summary & Hardware" }
                    }
                }
                if endpoints.is_empty() {
                    div { class: "kpi",
                        span { class: "k-l", "Listening port" }
                        span { class: "k-v mono", "container port" }
                        span { class: "k-s muted", "Pass the container's TCP port to forward" }
                    }
                } else {
                    for (label, remote, _, url) in endpoints.iter() {
                        div { key: "{remote}", class: "kpi",
                            span { class: "k-l", "{label}" }
                            span { class: "k-v mono", ":{remote}" }
                            span { class: "k-s mono xs", "{url}" }
                        }
                    }
                }
            }
            if can_one_click {
                if let Some((_, ip, mac, meta)) = &lease_info {
                    div { class: "acts", style: "margin-bottom:var(--space-3)",
                        for (label, remote, local, url) in endpoints.iter() {
                            {
                                let active = crate::forward::active_url(&vm_name, *remote);
                                let vlan = meta.as_ref().and_then(|(k, v, _, _)| {
                                    if k == "lan" || *v == 0 {
                                        None
                                    } else {
                                        u16::try_from(*v).ok()
                                    }
                                });
                                let gw = meta
                                    .as_ref()
                                    .and_then(|(_, _, _, g)| g.clone())
                                    .unwrap_or_else(|| {
                                        // Default to .1 on the guest's /24 when gateway is unset.
                                        let mut parts: Vec<&str> = ip.split('.').collect();
                                        if let Some(last) = (parts.len() == 4)
                                            .then(|| parts.get_mut(3))
                                            .flatten()
                                        {
                                            *last = if *last == "1" { "2" } else { "1" };
                                            parts.join(".")
                                        } else {
                                            "10.20.0.1".to_string()
                                        }
                                    });
                                let target = crate::forward::ForwardTarget {
                                    vm: vm_name.clone(),
                                    target_ip: ip.clone(),
                                    gateway_ip: gw,
                                    vlan,
                                    target_mac: mac.clone(),
                                    remote_port: *remote,
                                    local_port: *local,
                                    url: url.clone(),
                                };
                                let vm_stop = vm_name.clone();
                                let rem = *remote;
                                let is_http = url.starts_with("http://") || url.starts_with("https://");
                                let btn_text = if active.is_some() {
                                    if is_http {
                                        format!("Open {label} again (:{local})")
                                    } else {
                                        format!("Forwarding {label} on 127.0.0.1:{local}")
                                    }
                                } else if is_http {
                                    format!("Open {label} in Browser")
                                } else {
                                    format!("Forward {label} to 127.0.0.1:{local}")
                                };
                                rsx! {
                                    button {
                                        key: "open-{remote}",
                                        class: "btn primary",
                                        onclick: move |_| {
                                            match crate::forward::start_and_open(&target) {
                                                Ok(opened) => {
                                                    fwd_msg.set(Some((true, format!("Forwarding active at {opened}"))));
                                                    fwd_tick.set(fwd_tick().wrapping_add(1));
                                                }
                                                Err(err) => {
                                                    fwd_msg.set(Some((false, err)));
                                                }
                                            }
                                        },
                                        "{btn_text}"
                                    }
                                    if active.is_some() {
                                        button {
                                            key: "stop-{remote}",
                                            class: "btn",
                                            onclick: move |_| {
                                                crate::forward::stop(&vm_stop, rem);
                                                fwd_msg.set(Some((true, format!("Stopped forwarding :{rem}"))));
                                                fwd_tick.set(fwd_tick().wrapping_add(1));
                                            },
                                            "Stop forward"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some((ok, msg)) = fwd_msg.read().clone() {
                div {
                    class: if ok { "callout calm" } else { "callout warn" },
                    style: "margin-bottom:var(--space-3)",
                    "{msg}"
                }
            }
            if let Some((net_name, _, _, Some((kind, v, _, _)))) = &lease_info
                && kind == "private"
                && *v >= 4096
            {
                div { class: "callout warn", style: "margin-bottom:var(--space-3)",
                    span { class: "strong", "Isolated private tunnel: " }
                    "Network “{net_name}” is a cluster-internal tunnel (VLAN {v}) that cannot be reached from your computer. "
                    Link { class: "mono", to: Route::Create { noun: "network".to_string() }, "Create a VLAN network" }
                    " (for example VLAN 120), attach it to {vm_name}, detach {net_name}, and restart the VM."
                }
            }
            p { class: "xs muted", style: "margin:0 0 var(--space-2)",
                "Or run this in a terminal on your computer:"
            }
            CodeBlock {
                code: forward_cmd,
                aria_label: Some(format!("Copy forward command for {vm_name}")),
            }
        }
    }
}

/// Zero-static-key short-lived OpenSSH certificate access guide for one VM.
#[component]
fn ShortLivedSshView(vm_name: String, is_app_runner: bool) -> Element {
    let feed = use_context::<Feed>();
    let mut principal = use_signal(|| "debian".to_string());
    let mut ttl_mins = use_signal(|| "60".to_string());
    let mut ca_name = use_signal(|| format!("ssh-ca-{vm_name}"));

    if is_app_runner {
        return rsx! {
            div { class: "callout calm", style: "margin-bottom:var(--space-3)",
                span { class: "chip", "nl-runner" }
                " “{vm_name}” is a container-app VM managed by nl-runner and does not run an SSH server (port 22). Connect to the app's service port below, or inspect container logs and granted specification under the App & Containers tab."
            }
            AppConnectPanel { vm_name, spec: None }
        };
    }

    let vm_ip = feed
        .networks
        .read()
        .value()
        .and_then(|nets| nets.of(&vm_name).next().map(|l| l.address().to_string()))
        .unwrap_or_else(|| format!("<{vm_name}-ip>"));

    let ca = ca_name.read().clone();
    let user = principal.read().clone();
    let ttl = ttl_mins.read().clone();
    let provision_cmd = format!(
        "# 1. Direct SSH using the public key provisioned via cloud-init when creating `{vm_name}`:\n\
         #    (Start the localhost forwarder in 'Connect to App' below, or run: tools/cluster.sh forward {vm_name} 22:2222)\n\
         ssh {user}@127.0.0.1 -p 2222\n\n\
         # 2. Optional: create a sealed 32-byte Ed25519 SSH CA seed scoped strictly to VM `{vm_name}`:\n\
         fx credential make {ca} --for ssh={vm_name} --bytes 32\n\
         #    After configuring TrustedUserCAKeys in the guest and signing a {ttl}m user cert:\n\
         ssh -o CertificateFile=~/.ssh/{vm_name}-cert.pub -i ~/.ssh/id_ed25519 {user}@127.0.0.1 -p 2222"
    );

    rsx! {
        Panel {
            title: "SSH access & short-lived certificates".to_string(),
            meta: "cloud-init authorized_keys · optional nl-credentials Ed25519 SSH CA".to_string(),
            p { class: "muted", style: "margin-top:0",
                "Connect directly with the SSH public key provisioned at VM creation (over the localhost forwarder below), or optionally seal an Ed25519 SSH CA seed scoped to "
                span { class: "mono", "ssh={vm_name}" }
                " for short-lived certificates."
            }
            div { class: "kpis", style: "margin-bottom:var(--space-3)",
                div { class: "kpi",
                    span { class: "label", "Target IP" }
                    span { class: "stat-value mono", "{vm_ip}" }
                    span { class: "kpi-sub", "from IPAM leases" }
                }
                div { class: "kpi",
                    span { class: "label", "Principal" }
                    input {
                        class: "input mono",
                        value: "{principal}",
                        oninput: move |e| principal.set(e.value()),
                    }
                }
                div { class: "kpi",
                    span { class: "label", "CA Credential" }
                    input {
                        class: "input mono",
                        value: "{ca_name}",
                        oninput: move |e| ca_name.set(e.value()),
                    }
                }
                div { class: "kpi",
                    span { class: "label", "Cert TTL (min)" }
                    input {
                        class: "input mono",
                        value: "{ttl_mins}",
                        oninput: move |e| ttl_mins.set(e.value()),
                    }
                }
            }
            CodeBlock {
                code: provision_cmd,
                aria_label: Some(format!("Copy SSH commands for {vm_name}")),
            }
        }
    }
}

/// Snapshots, instant rollback, copy-on-write staging clones (`vm/copy@1`),
/// and encrypted off-node backups (`backup/now@1`, `backup/schedule@1`).
#[component]
fn SnapshotsPanel(vm: Vm) -> Element {
    let feed = use_context::<Feed>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_act = first.cluster.read().is_some();
    let asking = actor.asking();

    let attached_vols: Vec<String> = {
        let vols = feed.volumes.read();
        disks(&vm, vols.value())
            .into_iter()
            .filter_map(|r| r.volume)
            .collect()
    };

    let mut selected_vol = use_signal(|| attached_vols.first().cloned().unwrap_or_default());
    let mut snap_name = use_signal(|| "pre-upgrade".to_string());
    let mut copy_name = use_signal(|| format!("{}-stage", vm.name));
    let mut clone_vm_name = use_signal(|| format!("{}-staging", vm.name));
    let mut ttl_hours = use_signal(|| "24".to_string());
    let mut every_hours = use_signal(|| "24".to_string());
    let mut keep_last = use_signal(|| "7".to_string());
    let mut keep_daily = use_signal(|| "7".to_string());
    let mut keep_weekly = use_signal(|| "4".to_string());

    let vm_for_snap = vm.name.clone();
    let vm_for_rb = vm.name.clone();
    let vm_for_del = vm.name.clone();
    let vm_for_copy = vm.name.clone();
    let vm_for_bnow = vm.name.clone();
    let vm_for_bsched = vm.name.clone();
    let vm_for_bdis = vm.name.clone();

    rsx! {
        Panel {
            title: "Volume snapshots & instant rollback".to_string(),
            meta: "ninelives:volume/{snapshot,rollback,delete-snapshot}@1".to_string(),
            p { class: "muted", style: "margin-top:0",
                "Takes a crash-consistent copy-on-write snapshot by briefly pausing QEMU via QMP, flushing guest disks, and resuming automatically."
            }
            if attached_vols.is_empty() {
                p { class: "note", "No attached volumes found for {vm.name}." }
            } else {
                div { class: "actions", style: "align-items:center;flex-wrap:wrap;gap:var(--space-2)",
                    select {
                        class: "input mono",
                        style: "max-width:240px",
                        onchange: move |e| selected_vol.set(e.value()),
                        for v in attached_vols.iter() {
                            option { key: "{v}", value: "{v}", selected: *selected_vol.read() == *v, "{v}" }
                        }
                    }
                    input {
                        class: "input mono",
                        style: "max-width:220px",
                        placeholder: "snapshot name (a-z, 0-9, -)",
                        value: "{snap_name}",
                        oninput: move |e| snap_name.set(e.value()),
                    }
                    button {
                        class: if can_act && !asking { "btn primary" } else { "btn off" },
                        disabled: !can_act || asking,
                        onclick: move |_| {
                            let vol = selected_vol.read().clone();
                            let name = snap_name.read().clone();
                            actor.send.call(VmAsk::VolumeSnapshot {
                                vm: vm_for_snap.clone(),
                                volume: vol,
                                name,
                            });
                        },
                        "Take snapshot"
                    }
                    button {
                        class: "btn",
                        disabled: !can_act || asking,
                        onclick: move |_| {
                            let vol = selected_vol.read().clone();
                            let name = snap_name.read().clone();
                            actor.send.call(VmAsk::VolumeRollback {
                                vm: vm_for_rb.clone(),
                                volume: vol,
                                name,
                            });
                        },
                        "Rollback to snapshot"
                    }
                    button {
                        class: "btn",
                        disabled: !can_act || asking,
                        onclick: move |_| {
                            let vol = selected_vol.read().clone();
                            let name = snap_name.read().clone();
                            actor.send.call(VmAsk::VolumeDeleteSnapshot {
                                vm: vm_for_del.clone(),
                                volume: vol,
                                name,
                            });
                        },
                        "Delete snapshot"
                    }
                }
            }
        }
        Panel {
            title: "Instant staging clone (copy-on-write with auto-expiry)".to_string(),
            meta: "ninelives:vm/copy@1".to_string(),
            p { class: "muted", style: "margin-top:0",
                "Clones {vm.name} and its volumes into an isolated staging copy that cleans itself up automatically after its TTL expires."
            }
            div { class: "actions", style: "align-items:center;flex-wrap:wrap;gap:var(--space-2)",
                input {
                    class: "input mono",
                    style: "max-width:200px",
                    placeholder: "copy id",
                    value: "{copy_name}",
                    oninput: move |e| copy_name.set(e.value()),
                }
                input {
                    class: "input mono",
                    style: "max-width:220px",
                    placeholder: "new VM name",
                    value: "{clone_vm_name}",
                    oninput: move |e| clone_vm_name.set(e.value()),
                }
                input {
                    class: "input mono",
                    style: "max-width:110px",
                    placeholder: "TTL hours",
                    value: "{ttl_hours}",
                    oninput: move |e| ttl_hours.set(e.value()),
                }
                button {
                    class: if can_act && !asking { "btn primary" } else { "btn off" },
                    disabled: !can_act || asking,
                    onclick: move |_| {
                        let hours = ttl_hours.read().trim().parse::<u32>().unwrap_or(24).max(1);
                        actor.send.call(VmAsk::VmCopy {
                            source_vm: vm_for_copy.clone(),
                            copy_name: copy_name.read().clone(),
                            new_vm_name: clone_vm_name.read().clone(),
                            ttl_hours: hours,
                            vcpus: None,
                            memory_mib: None,
                        });
                    },
                    "Create staging clone"
                }
            }
        }
        Panel {
            title: "Encrypted off-node backups".to_string(),
            meta: "ninelives:backup/{now,schedule}@1".to_string(),
            p { class: "muted", style: "margin-top:0",
                "Incremental, client-side encrypted block backups to object storage with verifiable restore points."
            }
            div { class: "actions", style: "align-items:center;flex-wrap:wrap;gap:var(--space-2);margin-bottom:var(--space-2)",
                button {
                    class: if can_act && !asking { "btn primary" } else { "btn off" },
                    disabled: !can_act || asking,
                    onclick: move |_| {
                        actor.send.call(VmAsk::BackupNow { vm: vm_for_bnow.clone() });
                    },
                    "Back up now"
                }
                span { class: "xs muted", "Schedule every (hours):" }
                input {
                    class: "input mono",
                    style: "max-width:80px",
                    value: "{every_hours}",
                    oninput: move |e| every_hours.set(e.value()),
                }
                span { class: "xs muted", "Keep last / daily / weekly:" }
                input {
                    class: "input mono",
                    style: "max-width:64px",
                    value: "{keep_last}",
                    oninput: move |e| keep_last.set(e.value()),
                }
                input {
                    class: "input mono",
                    style: "max-width:64px",
                    value: "{keep_daily}",
                    oninput: move |e| keep_daily.set(e.value()),
                }
                input {
                    class: "input mono",
                    style: "max-width:64px",
                    value: "{keep_weekly}",
                    oninput: move |e| keep_weekly.set(e.value()),
                }
                button {
                    class: "btn",
                    disabled: !can_act || asking,
                    onclick: move |_| {
                        let hrs = every_hours.read().trim().parse::<u64>().unwrap_or(24).max(1);
                        let last = keep_last.read().trim().parse::<u32>().unwrap_or(7);
                        let daily = keep_daily.read().trim().parse::<u32>().unwrap_or(7);
                        let weekly = keep_weekly.read().trim().parse::<u32>().unwrap_or(4);
                        actor.send.call(VmAsk::BackupSchedule {
                            vm: vm_for_bsched.clone(),
                            every_s: hrs.saturating_mul(3_600),
                            keep_last: last,
                            keep_daily: daily,
                            keep_weekly: weekly,
                            keep_monthly: 0,
                        });
                    },
                    "Save schedule"
                }
                button {
                    class: "btn",
                    disabled: !can_act || asking,
                    onclick: move |_| {
                        actor.send.call(VmAsk::BackupDisable { vm: vm_for_bdis.clone() });
                    },
                    "Disable schedule"
                }
            }
        }
        super::backup_restore::BackupRestorePanel { vm: vm.clone() }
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

/// Granted VM and container-app specification from `wl.admission.out`
/// (matching `fx vm describe <vm>`): containers, commands, health checks,
/// volume mounts, environment variables, disks, NICs, and raw JSON.
#[component]
fn VmSpecPanel(vm_name: String, spec: vm_ops::VmSpecView) -> Element {
    rsx! {
        Panel {
            title: "Granted Specification".to_string(),
            meta: format!("wl.admission.out:{} · seen @{}", spec.decision, spec.seen),
            if !spec.containers.is_empty() {
                for c in spec.containers.iter() {
                    div {
                        key: "{c.name}",
                        class: "callout calm",
                        style: "margin-bottom:var(--space-3)",
                        div {
                            class: "actions",
                            style: "justify-content:space-between;margin-bottom:var(--space-2)",
                            span {
                                span { class: "chip ok", "container" }
                                " "
                                strong { class: "mono", "{c.name}" }
                                if let Some(disk) = &c.disk {
                                    span { class: "xs muted mono", " · disk {disk}" }
                                }
                            }
                            if let Some(port) = c.check_port {
                                span { class: "chip mono",
                                    {format!(
                                        "{} :{port}{}{}",
                                        c.check_kind.as_deref().unwrap_or("tcp").to_uppercase(),
                                        c.check_path.as_deref().unwrap_or(""),
                                        c.check_every_s
                                            .map(|s| format!(" · every {s}s"))
                                            .unwrap_or_default()
                                    )}
                                }
                            }
                        }
                        dl { class: "facts",
                            if !c.args.is_empty() {
                                dt { "Command" }
                                dd { class: "mono xs", "{c.args.join(\" \")}" }
                            }
                            if let Some(dir) = &c.dir {
                                dt { "Working dir" }
                                dd { class: "mono xs", "{dir}" }
                            }
                            if let Some(user) = &c.user {
                                dt { "User" }
                                dd { class: "mono xs", "{user}" }
                            }
                            if !c.volumes.is_empty() {
                                dt { "Mounts" }
                                dd { class: "mono xs",
                                    {c.volumes
                                        .iter()
                                        .map(|(k, v)| format!("{k} -> {v}"))
                                        .collect::<Vec<_>>()
                                        .join(", ")}
                                }
                            }
                            if !c.env.is_empty() {
                                dt { "Environment" }
                                dd {
                                    ul { class: "plain mono xs", style: "margin:0",
                                        for (k, v) in c.env.iter() {
                                            li { key: "{k}", "{k}={v}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            dl { class: "facts", style: "margin-bottom:var(--space-3)",
                if let (Some(vcpus), Some(mem)) = (spec.vcpus, spec.memory_mib) {
                    dt { "Sizing" }
                    dd { class: "mono xs", "{vcpus} vCPU · {mem} MiB RAM" }
                }
                if !spec.nic_details.is_empty() {
                    dt { "Networks" }
                    dd {
                        ul { class: "plain mono xs", style: "margin:0",
                            for (i, n) in spec.nic_details.iter().enumerate() {
                                li { key: "{i}-{n.network}",
                                    {format!(
                                        "nic{i}: {}{}{}",
                                        n.network,
                                        if n.security_groups.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" · sg:[{}]", n.security_groups.join(", "))
                                        },
                                        if n.firewall.is_empty() {
                                            String::new()
                                        } else {
                                            format!(" · {} firewall rule(s)", n.firewall.len())
                                        }
                                    )}
                                }
                            }
                        }
                    }
                } else if !spec.nics.is_empty() {
                    dt { "Networks" }
                    dd { class: "mono xs", "{spec.nics.join(\", \")}" }
                }
                if !spec.disks.is_empty() {
                    dt { "Disks" }
                    dd {
                        ul { class: "plain mono xs", style: "margin:0",
                            for d in spec.disks.iter() {
                                li { key: "{d.source}",
                                    {format!(
                                        "{}: {} ({}{}{})",
                                        d.serial.as_deref().unwrap_or("disk"),
                                        d.source,
                                        if d.is_image { "image" } else { "volume" },
                                        if d.boot { ", boot" } else { "" },
                                        if d.read_only { ", read-only" } else { "" }
                                    )}
                                }
                            }
                        }
                    }
                }
            }
            details {
                summary { class: "xs muted", style: "cursor:pointer",
                    "Raw specification JSON (fx vm describe {vm_name})"
                }
                div { style: "margin-top:var(--space-2)",
                    CodeBlock {
                        code: spec.pretty_json.clone(),
                        aria_label: Some(format!("Copy specification JSON for {vm_name}")),
                    }
                }
            }
        }
    }
}

/// Live `nl-runner` channel status, container health cards, in-guest volume
/// usage, and container log viewer (`plg.vm.app.<vm>.{state,log}`).
#[component]
fn AppRuntimePanel(vm_name: String, is_app_runner: bool) -> Element {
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

    let loaded_spec = match &*runtime.read() {
        AppRuntimeState::Ready(snap) => snap.spec.as_deref().cloned(),
        _ => None,
    };

    rsx! {
        if is_app_runner
            || !app_endpoints(&vm_name).is_empty()
            || loaded_spec.as_ref().is_some_and(|s| !s.containers.is_empty())
        {
            AppConnectPanel {
                vm_name: vm_name.clone(),
                spec: loaded_spec.clone(),
            }
        }
        if let Some(spec) = loaded_spec {
            VmSpecPanel {
                vm_name: vm_name.clone(),
                spec,
            }
        }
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
                    dd { class: "mono xs", title: "{r.owner}", {short_principal(&r.owner)} }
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
    /// True when backed by a shared read-only library image rather than a volume.
    image: bool,
    /// Its file's id (or image SHA-256).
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
                image: false,
                id: r.id.clone(),
                size: Some(r.length),
                says: says(&r.id),
            });
        }
    }
    for d in listed {
        if rows.iter().all(|r| r.id != d.id) {
            if d.image {
                rows.push(Row {
                    volume: None,
                    image: true,
                    id: d.id.clone(),
                    size: None,
                    says: says(&d.id),
                });
                continue;
            }
            let known = volumes.into_iter().flat_map(|k| &k.volumes);
            let named = known
                .filter(|e| e.record.as_ref().is_ok_and(|r| r.id == d.id))
                .map(|e| e.name.clone())
                .next();
            let detached = named.is_some();
            rows.push(Row {
                volume: named,
                image: false,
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
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();

    let mut chosen_vol = use_signal(String::new);
    let mut serial = use_signal(String::new);
    let mut form_err = use_signal(|| None::<String>);

    let read = feed.volumes.read();
    let notice = read.notice("volumes").filter(|_| !read.current());
    let rows = disks(&vm, read.value());
    let known = read.value().is_some() || wants(&vm).is_some();
    let attached_names: Vec<String> = rows.iter().filter_map(|r| r.volume.clone()).collect();
    let attachable_volumes: Vec<String> = read
        .value()
        .map(|k| {
            k.volumes
                .iter()
                .filter(|e| {
                    e.record.as_ref().is_ok_and(|r| r.vm.is_none())
                        && !attached_names.iter().any(|n| n == &e.name)
                })
                .map(|e| e.name.clone())
                .collect()
        })
        .unwrap_or_default();
    let selected_vol = {
        let cur = chosen_vol.read().clone();
        if !cur.is_empty() && attachable_volumes.iter().any(|v| v == &cur) {
            cur
        } else {
            attachable_volumes.first().cloned().unwrap_or_default()
        }
    };
    let vm_name = vm.name.clone();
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
                                if can_send {
                                    th { "Actions" }
                                }
                            }
                        }
                        tbody {
                            for r in rows {
                                {
                                    let is_boot = r.says.to_lowercase().contains("boot");
                                    let detach_vol = r.volume.clone();
                                    let detach_vm = vm_name.clone();
                                    rsx! {
                                        tr { key: "{r.id}",
                                            td {
                                                if let Some(name) = &r.volume {
                                                    Link { class: "mono strong", to: link("volume", name), "{name}" }
                                                } else if r.image {
                                                    span { class: "chip", "shared image" }
                                                } else {
                                                    span { class: "muted", "not known" }
                                                }
                                            }
                                            td { class: "mono", {r.size.map_or_else(|| "–".to_string(), size)} }
                                            td { class: "mono", title: "{r.id}", {short_principal(&r.id)} }
                                            td { "{r.says}" }
                                            if can_send {
                                                td {
                                                    if let Some(vol) = detach_vol.filter(|_| !r.image && !is_boot) {
                                                        button {
                                                            class: if asking { "btn off" } else { "btn" },
                                                            disabled: asking,
                                                            onclick: move |_| {
                                                                actor.send.call(VmAsk::VmDetachVolume {
                                                                    vm: detach_vm.clone(),
                                                                    volume: vol.clone(),
                                                                });
                                                            },
                                                            "Detach"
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
            if can_send {
                div { style: "margin-top:var(--space-3);padding-top:var(--space-3);border-top:1px solid var(--line)",
                    if let Some(err) = form_err() {
                        p { class: "bad", style: "margin:0 0 var(--space-2) 0", "{err}" }
                    }
                    if attachable_volumes.is_empty() {
                        div { class: "actions",
                            span { class: "muted xs", "No unattached volumes available." }
                            Link { class: "btn", to: Route::Create { noun: "volume".to_string() }, "+ New volume" }
                        }
                    } else {
                        div { class: "vm-row-actions",
                            select {
                                class: "input mono",
                                "aria-label": "Volume to attach",
                                onchange: move |e| chosen_vol.set(e.value()),
                                for v in attachable_volumes.iter() {
                                    option { key: "{v}", value: "{v}", selected: selected_vol == *v, "{v}" }
                                }
                            }
                            input {
                                class: "input mono",
                                style: "max-width:180px",
                                placeholder: "Serial (optional)",
                                "aria-label": "Disk serial (optional)",
                                value: "{serial}",
                                oninput: move |e| serial.set(e.value()),
                            }
                            button {
                                class: if asking { "btn off" } else { "btn primary" },
                                disabled: asking,
                                onclick: {
                                    let target_vm = vm_name.clone();
                                    let vol = selected_vol.clone();
                                    move |_| {
                                        if vol.is_empty() {
                                            form_err.set(Some("Select a volume to attach.".to_string()));
                                            return;
                                        }
                                        form_err.set(None);
                                        let ser = serial.read().trim().to_string();
                                        actor.send.call(VmAsk::VmAttachVolume {
                                            vm: target_vm.clone(),
                                            volume: vol.clone(),
                                            serial: (!ser.is_empty()).then_some(ser),
                                        });
                                        serial.set(String::new());
                                    }
                                },
                                "Attach volume"
                            }
                            Link { class: "btn", to: Route::Create { noun: "volume".to_string() }, "+ New volume" }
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
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();

    let mut chosen_net = use_signal(String::new);
    let mut static_ip = use_signal(String::new);
    let mut form_err = use_signal(|| None::<String>);

    let read = feed.networks.read();
    let notice = read.notice("networks").filter(|_| !read.current());
    let leases: Vec<Lease> = read
        .value()
        .map(|k| k.of(&vm.name).cloned().collect())
        .unwrap_or_default();
    let without = unleased(&vm, leases.len());
    let attachable_networks: Vec<String> = read
        .value()
        .map(|k| {
            k.networks
                .iter()
                .filter(|n| !leases.iter().any(|l| l.network == n.name))
                .map(|n| n.name.clone())
                .collect()
        })
        .unwrap_or_default();
    let selected_net = {
        let cur = chosen_net.read().clone();
        if !cur.is_empty() && attachable_networks.iter().any(|n| n == &cur) {
            cur
        } else {
            attachable_networks.first().cloned().unwrap_or_default()
        }
    };
    let vm_name = vm.name.clone();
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
                                if can_send {
                                    th { "Actions" }
                                }
                            }
                        }
                        tbody {
                            for l in leases.iter() {
                                {
                                    let detach_net = l.network.clone();
                                    let detach_vm = vm_name.clone();
                                    rsx! {
                                        tr { key: "{l.card}",
                                            td { class: "mono", "{l.card}" }
                                            td {
                                                Link { class: "mono", to: link("network", &l.network), "{l.network}" }
                                            }
                                            td { class: if l.refused.is_some() { "bad" } else { "mono" }, "{l.address()}" }
                                            td { class: "mono",
                                                {l.leased.as_ref().map_or("–", |(mac, _)| mac.as_str()).to_string()}
                                            }
                                            if can_send {
                                                td {
                                                    button {
                                                        class: if asking { "btn off" } else { "btn" },
                                                        disabled: asking,
                                                        onclick: move |_| {
                                                            actor.send.call(VmAsk::VmDetachNetwork {
                                                                vm: detach_vm.clone(),
                                                                network: detach_net.clone(),
                                                            });
                                                        },
                                                        "Detach"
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
            if can_send {
                div { style: "margin-top:var(--space-3);padding-top:var(--space-3);border-top:1px solid var(--line)",
                    if let Some(err) = form_err() {
                        p { class: "bad", style: "margin:0 0 var(--space-2) 0", "{err}" }
                    }
                    if attachable_networks.is_empty() {
                        div { class: "actions",
                            span { class: "muted xs", "No other networks available to attach." }
                            Link { class: "btn", to: Route::Create { noun: "network".to_string() }, "+ New network" }
                        }
                    } else {
                        div { class: "vm-row-actions",
                            select {
                                class: "input mono",
                                "aria-label": "Network to attach",
                                onchange: move |e| chosen_net.set(e.value()),
                                for n in attachable_networks.iter() {
                                    option { key: "{n}", value: "{n}", selected: selected_net == *n, "{n}" }
                                }
                            }
                            input {
                                class: "input mono",
                                style: "max-width:180px",
                                placeholder: "Static IPv4 (optional)",
                                "aria-label": "Static IPv4 address (optional)",
                                value: "{static_ip}",
                                oninput: move |e| static_ip.set(e.value()),
                            }
                            button {
                                class: if asking { "btn off" } else { "btn primary" },
                                disabled: asking,
                                onclick: {
                                    let target_vm = vm_name.clone();
                                    let net = selected_net.clone();
                                    move |_| {
                                        if net.is_empty() {
                                            form_err.set(Some("Select a network to attach.".to_string()));
                                            return;
                                        }
                                        form_err.set(None);
                                        let addr = static_ip.read().trim().to_string();
                                        actor.send.call(VmAsk::VmAttachNetwork {
                                            vm: target_vm.clone(),
                                            network: net.clone(),
                                            address: (!addr.is_empty()).then_some(addr),
                                        });
                                        static_ip.set(String::new());
                                    }
                                },
                                "Attach network"
                            }
                            Link { class: "btn", to: Route::Create { noun: "network".to_string() }, "+ New network" }
                        }
                    }
                }
            }
        }
    }
}

/// Per-NIC firewall rules & named security groups (#340) on the VM's Storage &
/// Network tab, read from `wl.admission.out` and mutated via
/// `ninelives:vm/reconfigure@1` so every change traces back with `fx why`.
#[component]
fn FirewallPanel(vm: Vm) -> Element {
    let place = use_context::<Place>();
    let first = use_context::<connect::First>();
    let actor = use_context::<VmActor>();
    let can_send =
        !place.sample() && first.cluster.read().is_some() && cfg!(all(feature = "desktop", unix));
    let asking = actor.asking();

    let mut tick = use_signal(|| 0u32);
    let mut spec_state = use_signal(|| vm_ops::VmSpecState::Loading);
    let mut nic_idx = use_signal(|| 0usize);
    let mut direction = use_signal(|| "ingress".to_string());
    let mut action = use_signal(|| "drop".to_string());
    let mut protocol = use_signal(|| "tcp".to_string());
    let mut ports = use_signal(String::new);
    let mut cidr = use_signal(String::new);
    let mut comment = use_signal(String::new);
    let mut group_input = use_signal(|| "web".to_string());
    let mut form_err = use_signal(|| None::<String>);

    let vm_for_effect = vm.name.clone();
    use_effect(move || {
        let on = first.cluster.read().clone();
        let _refresh = tick();
        let _last = actor.last.read().clone();
        let vm_name = vm_for_effect.clone();
        spec_state.set(vm_ops::VmSpecState::Loading);
        spawn(async move {
            let Some(on) = on else {
                spec_state.set(vm_ops::VmSpecState::Unavailable(
                    "Connect to a live cluster to inspect and edit per-NIC firewall rules."
                        .to_string(),
                ));
                return;
            };
            let state = vm_ops::vm_spec(on, vm_name).await;
            spec_state.set(state);
        });
    });

    let vm_name = vm.name.clone();
    let fx_hint = format!(
        "fx vm firewall list {vm_name}\n\
         fx vm firewall deny {vm_name} --direction ingress --proto tcp --port 22 --cidr 0.0.0.0/0 --comment \"block ssh\"\n\
         fx vm firewall group {vm_name} --add web"
    );

    rsx! {
        Panel {
            title: "Firewall & Security Groups".to_string(),
            meta: "per-NIC · nl-net-bridge · admission".to_string(),
            div { class: "actions", style: "margin-bottom:var(--space-2);justify-content:flex-end",
                button {
                    class: "btn",
                    onclick: move |_| tick.set(tick().wrapping_add(1)),
                    "Refresh"
                }
            }
            match spec_state() {
                vm_ops::VmSpecState::Loading => rsx! {
                    p { class: "muted", style: "margin:0", "Reading per-NIC firewall rules from wl.admission.out…" }
                },
                vm_ops::VmSpecState::Unavailable(why) => rsx! {
                    p { class: "note", style: "margin:0 0 var(--space-2) 0", "{why}" }
                    CodeBlock {
                        code: fx_hint.clone(),
                        aria_label: Some(format!("Copy fx vm firewall commands for {vm_name}")),
                    }
                },
                vm_ops::VmSpecState::Ready(spec) => {
                    let nics = spec.nic_details.clone();
                    let decision_ref = format!("/proc/admission@{}", spec.decision);
                    let total_rules: usize = nics.iter().map(|n| n.firewall.len()).sum();
                    let total_groups: usize = nics.iter().map(|n| n.security_groups.len()).sum();
                    let selected_nic = nic_idx().min(nics.len().saturating_sub(1));
                    rsx! {
                        p { class: "xs muted", style: "margin:0 0 var(--space-3) 0",
                            "Enforced per tap alongside bridge anti-spoofing and host packet filter. Last spec decision: "
                            Link { class: "mono", to: Route::Why { from: decision_ref.clone() }, "{decision_ref}" }
                            " (seen @{spec.seen})."
                        }
                        if nics.is_empty() {
                            p { class: "note", style: "margin:0", "Attach a network card above to configure per-NIC firewall rules." }
                        } else {
                            for (i, nic) in nics.iter().enumerate() {
                                {
                                    let nic_net = nic.network.clone();
                                    let nic_groups = nic.security_groups.clone();
                                    let nic_rules = nic.firewall.clone();
                                    let vm_for_clear = vm_name.clone();
                                    rsx! {
                                        div {
                                            key: "{i}-{nic_net}",
                                            class: "callout calm",
                                            style: "margin-bottom:var(--space-3)",
                                            div {
                                                class: "actions",
                                                style: "justify-content:space-between;align-items:center;margin-bottom:var(--space-2)",
                                                span {
                                                    strong { class: "mono", "nic{i} ({nic_net})" }
                                                    " "
                                                    if nic_groups.is_empty() && nic_rules.is_empty() {
                                                        span { class: "chip", "host floor only" }
                                                    } else {
                                                        span { class: "chip ok",
                                                            {format!("{} group(s) · {} rule(s)", nic_groups.len(), nic_rules.len())}
                                                        }
                                                    }
                                                }
                                                if can_send && (!nic_groups.is_empty() || !nic_rules.is_empty()) {
                                                    button {
                                                        class: if asking { "btn off" } else { "btn" },
                                                        disabled: asking,
                                                        onclick: move |_| {
                                                            actor.send.call(VmAsk::VmFirewallClear {
                                                                vm: vm_for_clear.clone(),
                                                                nic_index: i,
                                                                all_nics: false,
                                                            });
                                                        },
                                                        "Clear NIC rules"
                                                    }
                                                }
                                            }
                                            div { class: "actions", style: "margin-bottom:var(--space-2);flex-wrap:wrap;align-items:center",
                                                span { class: "xs muted", "Security groups:" }
                                                if nic_groups.is_empty() {
                                                    span { class: "xs muted mono", "none" }
                                                } else {
                                                    for sg in nic_groups.iter() {
                                                        {
                                                            let sg_rm = sg.clone();
                                                            let vm_rm_sg = vm_name.clone();
                                                            rsx! {
                                                                span { key: "{sg}", class: "chip mono",
                                                                    "{sg}"
                                                                    if can_send {
                                                                        " "
                                                                        button {
                                                                            r#type: "button",
                                                                            class: "btn",
                                                                            style: "padding:0 4px;height:18px;font-size:11px",
                                                                            disabled: asking,
                                                                            title: "Remove security group",
                                                                            onclick: move |_| {
                                                                                actor.send.call(VmAsk::VmFirewallRemoveGroup {
                                                                                    vm: vm_rm_sg.clone(),
                                                                                    nic_index: i,
                                                                                    group: sg_rm.clone(),
                                                                                });
                                                                            },
                                                                            "×"
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            if !nic_rules.is_empty() {
                                                Scroll { label: "NIC firewall rules",
                                                    table { class: "table dense",
                                                        thead {
                                                            tr {
                                                                th { "#" }
                                                                th { "Direction" }
                                                                th { "Action" }
                                                                th { "Proto" }
                                                                th { "Ports" }
                                                                th { "CIDR" }
                                                                th { "Comment" }
                                                                if can_send {
                                                                    th { "Actions" }
                                                                }
                                                            }
                                                        }
                                                        tbody {
                                                            for (r_idx, r) in nic_rules.iter().enumerate() {
                                                                {
                                                                    let vm_rm_rule = vm_name.clone();
                                                                    let act_cls = if r.action == "allow" { "chip ok" } else { "chip bad" };
                                                                    rsx! {
                                                                        tr { key: "{r_idx}",
                                                                            td { class: "mono xs muted", "{r_idx}" }
                                                                            td { class: "mono xs", "{r.direction}" }
                                                                            td {
                                                                                span { class: "{act_cls}", "{r.action}" }
                                                                            }
                                                                            td { class: "mono xs", "{r.protocol}" }
                                                                            td { class: "mono xs",
                                                                                {r.ports.as_deref().unwrap_or("*").to_string()}
                                                                            }
                                                                            td { class: "mono xs",
                                                                                {r.cidr.as_deref().unwrap_or("0.0.0.0/0").to_string()}
                                                                            }
                                                                            td { class: "xs muted",
                                                                                {r.comment.as_deref().unwrap_or("–").to_string()}
                                                                            }
                                                                            if can_send {
                                                                                td {
                                                                                    button {
                                                                                        class: if asking { "btn off" } else { "btn" },
                                                                                        disabled: asking,
                                                                                        onclick: move |_| {
                                                                                            actor.send.call(VmAsk::VmFirewallRemove {
                                                                                                vm: vm_rm_rule.clone(),
                                                                                                nic_index: i,
                                                                                                rule_index: r_idx,
                                                                                            });
                                                                                        },
                                                                                        "Remove"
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
                            }
                            if can_send {
                                div { style: "margin-top:var(--space-3);padding-top:var(--space-3);border-top:1px solid var(--line)",
                                    if let Some(err) = form_err() {
                                        p { class: "bad", style: "margin:0 0 var(--space-2) 0", "{err}" }
                                    }
                                    div { class: "vm-row-actions", style: "margin-bottom:var(--space-2);flex-wrap:wrap",
                                        select {
                                            class: "input mono",
                                            "aria-label": "Target NIC",
                                            onchange: move |e| {
                                                if let Ok(idx) = e.value().parse::<usize>() {
                                                    nic_idx.set(idx);
                                                }
                                            },
                                            for (i, n) in nics.iter().enumerate() {
                                                option { key: "{i}", value: "{i}", selected: selected_nic == i, "nic{i} ({n.network})" }
                                            }
                                        }
                                        select {
                                            class: "input mono",
                                            "aria-label": "Direction",
                                            onchange: move |e| direction.set(e.value()),
                                            option { value: "ingress", selected: *direction.read() == "ingress", "ingress" }
                                            option { value: "egress", selected: *direction.read() == "egress", "egress" }
                                        }
                                        select {
                                            class: "input mono",
                                            "aria-label": "Action",
                                            onchange: move |e| action.set(e.value()),
                                            option { value: "drop", selected: *action.read() == "drop", "drop" }
                                            option { value: "allow", selected: *action.read() == "allow", "allow" }
                                        }
                                        select {
                                            class: "input mono",
                                            "aria-label": "Protocol",
                                            onchange: move |e| protocol.set(e.value()),
                                            option { value: "tcp", selected: *protocol.read() == "tcp", "tcp" }
                                            option { value: "udp", selected: *protocol.read() == "udp", "udp" }
                                            option { value: "icmp", selected: *protocol.read() == "icmp", "icmp" }
                                            option { value: "any", selected: *protocol.read() == "any", "any" }
                                        }
                                        input {
                                            class: "input mono",
                                            style: "max-width:120px",
                                            placeholder: "Ports (e.g. 22)",
                                            "aria-label": "Destination port or range",
                                            value: "{ports}",
                                            oninput: move |e| ports.set(e.value()),
                                        }
                                        input {
                                            class: "input mono",
                                            style: "max-width:160px",
                                            placeholder: "CIDR (0.0.0.0/0)",
                                            "aria-label": "Peer IPv4 CIDR",
                                            value: "{cidr}",
                                            oninput: move |e| cidr.set(e.value()),
                                        }
                                        input {
                                            class: "input",
                                            style: "max-width:180px",
                                            placeholder: "Comment (optional)",
                                            "aria-label": "Rule comment",
                                            value: "{comment}",
                                            oninput: move |e| comment.set(e.value()),
                                        }
                                        button {
                                            class: if asking { "btn off" } else { "btn primary" },
                                            disabled: asking,
                                            onclick: {
                                                let target_vm = vm_name.clone();
                                                move |_| {
                                                    let p = ports.read().trim().to_string();
                                                    let proto = protocol.read().clone();
                                                    if !p.is_empty() && proto != "tcp" && proto != "udp" {
                                                        form_err.set(Some("Ports require protocol tcp or udp.".to_string()));
                                                        return;
                                                    }
                                                    form_err.set(None);
                                                    let c = cidr.read().trim().to_string();
                                                    let cm = comment.read().trim().to_string();
                                                    actor.send.call(VmAsk::VmFirewallAdd {
                                                        vm: target_vm.clone(),
                                                        nic_index: selected_nic,
                                                        direction: direction.read().clone(),
                                                        action: action.read().clone(),
                                                        protocol: proto,
                                                        ports: (!p.is_empty()).then_some(p),
                                                        cidr: (!c.is_empty()).then_some(c),
                                                        comment: (!cm.is_empty()).then_some(cm),
                                                    });
                                                    ports.set(String::new());
                                                    cidr.set(String::new());
                                                    comment.set(String::new());
                                                }
                                            },
                                            "Add rule"
                                        }
                                    }
                                    div { class: "vm-row-actions", style: "flex-wrap:wrap",
                                        input {
                                            class: "input mono",
                                            style: "max-width:200px",
                                            placeholder: "Security group (web, ssh, isolated…)",
                                            "aria-label": "Security group name",
                                            value: "{group_input}",
                                            oninput: move |e| group_input.set(e.value()),
                                        }
                                        button {
                                            class: if asking { "btn off" } else { "btn" },
                                            disabled: asking,
                                            onclick: {
                                                let target_vm = vm_name.clone();
                                                move |_| {
                                                    let g = group_input.read().trim().to_string();
                                                    if g.is_empty() {
                                                        form_err.set(Some("Enter a security group name.".to_string()));
                                                        return;
                                                    }
                                                    form_err.set(None);
                                                    actor.send.call(VmAsk::VmFirewallAddGroup {
                                                        vm: target_vm.clone(),
                                                        nic_index: selected_nic,
                                                        group: g,
                                                    });
                                                }
                                            },
                                            "Attach group"
                                        }
                                        if total_rules > 0 || total_groups > 0 {
                                            button {
                                                class: if asking { "btn off" } else { "btn" },
                                                disabled: asking,
                                                onclick: {
                                                    let target_vm = vm_name.clone();
                                                    move |_| {
                                                        actor.send.call(VmAsk::VmFirewallClear {
                                                            vm: target_vm.clone(),
                                                            nic_index: 0,
                                                            all_nics: true,
                                                        });
                                                    }
                                                },
                                                "Clear all NICs"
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
