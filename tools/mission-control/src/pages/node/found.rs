//! One machine of a cluster: what it says of itself, what it holds, and live
//! machine operations (drain, drain with return, undrain, reboot, power off,
//! forget) with exact request and quorum impact preview before sending (#335).

use dioxus::prelude::*;

use crate::audit::json_str;
use crate::connect;
use crate::data::Workload;
use crate::feed::{Feed, Host, Place, Report, Says};
use crate::names::Thing;
use crate::pages::PageHead;
use crate::pages::machines::found::{last_seen, state};
use crate::rows::{self, ShowMore};
use crate::ui::{Kpi, Panel, ReadNotice, Scroll};
use crate::view::View;
use crate::vm_ops::{VmActor, VmAsk, VmOutcome};
use crate::{Moment, Route};

/// `values` in a line, or that there are none.
fn listed(values: &[String]) -> String {
    if values.is_empty() {
        "none".to_string()
    } else {
        values.join(", ")
    }
}

/// Extracts a label value matching any of `keys` (case-insensitive key).
fn label_value<'a>(labels: &'a [String], keys: &[&str]) -> Option<&'a str> {
    for raw in labels {
        if let Some((k, v)) = raw.split_once('=') {
            let k = k.trim();
            let v = v.trim();
            if !v.is_empty() && keys.iter().any(|want| k.eq_ignore_ascii_case(want)) {
                return Some(v);
            }
        }
    }
    None
}

/// Extracts a reported OS/image version from node labels when present.
fn image_version(says: &Says) -> Option<String> {
    label_value(
        &says.labels,
        &[
            "image",
            "image_version",
            "image-version",
            "nl.image",
            "os_image",
        ],
    )
    .map(str::to_string)
}

/// Infers a human-readable role and whether the machine is a core (Raft
/// control-plane) node from its labels, claims, group, services, or id.
pub(crate) fn infer_role(host: &Host) -> (&'static str, bool) {
    if let Report::Read(says) = &host.report {
        if let Some(role) = label_value(&says.labels, &["role", "node.role", "nl.role"]) {
            match role.to_ascii_lowercase().as_str() {
                "core" | "control" | "control-plane" => return ("Core (control plane)", true),
                "storage" => return ("Storage", false),
                "executor" | "gpu" => return ("Effect executor", false),
                "worker" | "compute" => return ("Worker", false),
                _ => {}
            }
        }
        if says.claims == "system" {
            return ("Core (system workloads)", true);
        }
    }
    match host.group.as_str() {
        "Core" => return ("Core (control plane)", true),
        "Storage" => return ("Storage", false),
        "Effect executors" => return ("Effect executor", false),
        "Workers" => return ("Worker", false),
        _ => {}
    }
    if host.id == "core" || host.id.starts_with("core-") {
        return ("Core (control plane)", true);
    }
    if host.id == "storage" || host.id.starts_with("storage-") {
        return ("Storage", false);
    }
    if let Report::Read(says) = &host.report {
        if says.serves.iter().any(|s| s.contains("vm/driver")) {
            return ("Worker (VM host)", false);
        }
        if says.serves.iter().any(|s| s.contains("volume/provider")) {
            return ("Storage", false);
        }
        if says.max == 0 && !says.serves.is_empty() {
            return ("Effect executor", false);
        }
    }
    ("Worker", false)
}

/// What the machine says of itself, named, in the order to show it.
fn facts(says: &Says) -> Vec<(&'static str, String)> {
    let mut facts = vec![("Version", says.version.clone())];
    if let Some(img) = image_version(says) {
        facts.push(("Image version", img));
    }
    facts.extend([
        ("Takes at most", format!("{} programs", says.max)),
        ("Holds, by its count", says.held.to_string()),
        ("Claims", says.claims.to_string()),
        ("Labels", listed(&says.labels)),
        ("Effects it performs", listed(&says.serves)),
        ("Record level", says.reads.to_string()),
    ]);
    if let Some(abi) = &says.abi {
        facts.push(("Determinism ABI", abi.clone()));
    }
    if let Some(cores) = says.cores {
        facts.push(("Cores", cores.to_string()));
    }
    if let Some(bytes) = says.memory_bytes {
        let gib = bytes as f64 / 1_073_741_824.0;
        facts.push(("Memory", format!("{gib:.1} GiB")));
    }
    if let Some(boot) = &says.boot {
        facts.push(("Boot", boot.clone()));
    }
    facts
}

/// The virtual machines last seen on `id`.
fn vms_on(id: &str, vms: &[Thing]) -> Vec<Thing> {
    vms.iter()
        .filter(|vm| !vm.id.is_empty() && vm.host.as_deref() == Some(id))
        .cloned()
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NodeAction {
    Drain,
    DrainReturn,
    Undrain,
    Reboot,
    Poweroff,
    Forget,
    Replace,
}

impl NodeAction {
    fn label(self) -> &'static str {
        match self {
            NodeAction::Drain => "Drain",
            NodeAction::DrainReturn => "Drain with return",
            NodeAction::Undrain => "Undrain",
            NodeAction::Reboot => "Reboot",
            NodeAction::Poweroff => "Power off",
            NodeAction::Forget => "Forget",
            NodeAction::Replace => "Replace node (compromised / failed)",
        }
    }

    fn confirm_label(self) -> &'static str {
        match self {
            NodeAction::Drain => "Confirm drain",
            NodeAction::DrainReturn => "Confirm drain with return",
            NodeAction::Undrain => "Confirm undrain",
            NodeAction::Reboot => "Confirm reboot",
            NodeAction::Poweroff => "Confirm power off",
            NodeAction::Forget => "Confirm forget",
            NodeAction::Replace => "Confirm replace node",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
enum QuorumTone {
    Ok,
    Warn,
    Danger,
}

impl QuorumTone {
    fn chip_class(&self) -> &'static str {
        match self {
            QuorumTone::Ok => "chip ok",
            QuorumTone::Warn => "chip warn",
            QuorumTone::Danger => "chip danger",
        }
    }

    fn chip_word(&self) -> &'static str {
        match self {
            QuorumTone::Ok => "quorum safe",
            QuorumTone::Warn => "check impact",
            QuorumTone::Danger => "quorum risk",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct LivePreview {
    action: NodeAction,
    command: String,
    target: String,
    request_body: String,
    carrier: String,
    quorum_tone: QuorumTone,
    quorum_detail: String,
    note: String,
    blocked: Option<String>,
}

/// Builds the exact request, CLI command, and Raft quorum impact preview for a
/// live machine operation before sending (#335).
fn live_preview(
    act: NodeAction,
    host: &Host,
    all_hosts: &[Host],
    held_programs: usize,
    held_vms: usize,
) -> LivePreview {
    let id = &host.id;
    let boot = match &host.report {
        Report::Read(says) => says.boot.as_deref(),
        _ => None,
    };
    let (_, is_core) = infer_role(host);
    let total_cores = all_hosts.iter().filter(|h| infer_role(h).1).count();
    let majority = (total_cores / 2).saturating_add(1);
    let cores_active_after = all_hosts
        .iter()
        .filter(|h| infer_role(h).1 && !h.lost && !h.draining && h.id != host.id)
        .count();
    let other_healthy = all_hosts
        .iter()
        .filter(|h| !h.lost && !h.draining && h.id != host.id)
        .count();

    let (quorum_tone, quorum_detail) = match act {
        NodeAction::Undrain => (
            QuorumTone::Ok,
            "Lifting the drain mark restores capacity and takes nothing out of quorum.".to_string(),
        ),
        NodeAction::Forget => {
            if host.lost {
                (
                    QuorumTone::Ok,
                    "Machine has stopped reporting; forgetting it removes stale vm-placement records."
                        .to_string(),
                )
            } else {
                (
                    QuorumTone::Danger,
                    "Machine is still reporting; only forget a machine that is permanently gone."
                        .to_string(),
                )
            }
        }
        NodeAction::Drain
        | NodeAction::DrainReturn
        | NodeAction::Reboot
        | NodeAction::Poweroff
        | NodeAction::Replace => {
            if is_core && total_cores > 0 && cores_active_after < majority {
                (
                    QuorumTone::Danger,
                    format!(
                        "Raft quorum warning: taking {id} out leaves {cores_active_after} of {total_cores} core machines active (quorum needs {majority}). Admission refuses reboot/poweroff that drops quorum."
                    ),
                )
            } else if is_core && total_cores > 0 {
                (
                    QuorumTone::Ok,
                    format!(
                        "Quorum preserved: {cores_active_after} of {total_cores} core machines remain active (quorum needs {majority})."
                    ),
                )
            } else if (held_programs > 0 || held_vms > 0) && other_healthy == 0 {
                (
                    QuorumTone::Warn,
                    format!(
                        "No other active, non-draining peers are reporting to take the {held_programs} program(s) and {held_vms} VM(s) on {id}."
                    ),
                )
            } else {
                (
                    QuorumTone::Ok,
                    format!(
                        "No core quorum impact; {other_healthy} active peer{} remain available.",
                        if other_healthy == 1 { "" } else { "s" }
                    ),
                )
            }
        }
    };

    let mut blocked = None;
    let (command, target, request_body, carrier, note) = match act {
        NodeAction::Drain => {
            let body = format!(
                "{{\n  \"cache\": \"drains\",\n  \"key\": {},\n  \"value\": {{\n    \"nonce\": \"<generated>\",\n    \"returning\": false\n  }},\n  \"ttl\": null\n}}",
                json_str(id)
            );
            let vm_hint = if held_vms > 0 {
                format!(
                    " This node currently has {held_vms} VM(s); run `fx node drain {id}` to live-migrate migratable VMs off the host as well."
                )
            } else {
                String::new()
            };
            (
                format!("fx node drain {id}"),
                format!("put drains/{id}"),
                body,
                format!("felixd agent on {id} (polls drains every second)"),
                format!(
                    "Stops {id} from claiming new work and releases its {held_programs} workload lease(s). Nothing moves back automatically after undrain.{vm_hint}"
                ),
            )
        }
        NodeAction::DrainReturn => {
            let body = format!(
                "{{\n  \"cache\": \"drains\",\n  \"key\": {},\n  \"value\": {{\n    \"nonce\": \"<generated>\",\n    \"returning\": true\n  }},\n  \"ttl\": null\n}}",
                json_str(id)
            );
            let vm_hint = if held_vms > 0 {
                format!(
                    " This node currently has {held_vms} VM(s); `fx node drain {id}` live-migrates eligible VMs."
                )
            } else {
                String::new()
            };
            (
                format!("fx node drain --return {id}"),
                format!("put drains/{id}"),
                body,
                format!("felixd agent on {id} and the scheduler (felixd #82)"),
                format!(
                    "Marks {id} as draining for planned maintenance with return intent: its {held_programs} workload lease(s) move elsewhere now and return when {id} is undrained.{vm_hint}"
                ),
            )
        }
        NodeAction::Undrain => {
            if !host.draining {
                blocked = Some(format!("{id} has no drain mark to lift."));
            }
            let body = format!(
                "{{\n  \"cache\": \"drains\",\n  \"delete\": {}\n}}",
                json_str(id)
            );
            (
                format!("fx node undrain {id}"),
                format!("delete drains/{id}"),
                body,
                format!("felixd agent on {id}"),
                format!("Deletes the drain mark so {id} can claim workloads again."),
            )
        }
        NodeAction::Reboot => {
            if host.lost {
                blocked = Some(format!(
                    "{id} is not reporting, so nl-ops on it cannot act."
                ));
            } else if boot.is_none() {
                blocked = Some(format!("{id} has not reported a boot id yet."));
            }
            let boot_str = boot.unwrap_or("<missing>");
            let body = format!(
                "{{\n  \"type\": \"ninelives:node/reboot@1\",\n  \"key\": {},\n  \"body\": {{\n    \"boot\": {},\n    \"deadline\": \"<now + 120s>\"\n  }}\n}}",
                json_str(id),
                json_str(boot_str)
            );
            (
                format!("fx node reboot {id}"),
                "publish sys.intake (ninelives:node/reboot@1)".to_string(),
                body,
                format!("nl-ops on {id} once admission grants the request"),
                "Scoped to this boot id with a 120 s deadline: ignored if the machine already restarted. Traces back with fx why.".to_string(),
            )
        }
        NodeAction::Poweroff => {
            if host.lost {
                blocked = Some(format!(
                    "{id} is not reporting, so nl-ops on it cannot act."
                ));
            } else if boot.is_none() {
                blocked = Some(format!("{id} has not reported a boot id yet."));
            }
            let boot_str = boot.unwrap_or("<missing>");
            let body = format!(
                "{{\n  \"type\": \"ninelives:node/poweroff@1\",\n  \"key\": {},\n  \"body\": {{\n    \"boot\": {},\n    \"deadline\": \"<now + 120s>\"\n  }}\n}}",
                json_str(id),
                json_str(boot_str)
            );
            (
                format!("fx node poweroff {id}"),
                "publish sys.intake (ninelives:node/poweroff@1)".to_string(),
                body,
                format!("nl-ops on {id} once admission grants the request"),
                "Powers the host off cleanly. Workloads and HA VMs move to healthy peers. Powering back on requires BMC or hypervisor access.".to_string(),
            )
        }
        NodeAction::Forget => {
            if !host.lost {
                blocked = Some(format!("{id} is still reporting."));
            }
            let body = format!(
                "{{\n  \"type\": \"ninelives:node/forget@1\",\n  \"key\": {},\n  \"body\": {{}}\n}}",
                json_str(id)
            );
            (
                format!("fx node forget {id}"),
                "publish sys.intake (ninelives:node/forget@1)".to_string(),
                body,
                "vm-placement once admission grants the request".to_string(),
                "Removes a permanently gone machine from vm-placement so its resources can be reclaimed.".to_string(),
            )
        }
        NodeAction::Replace => {
            let p = super::replace::preview(
                host,
                all_hosts,
                &[],
                &super::replace::ReplaceForm::default(),
            );
            blocked = p.blocked;
            (
                p.command,
                p.target,
                p.request_body,
                p.carrier,
                p.wipe_instructions,
            )
        }
    };

    LivePreview {
        action: act,
        command,
        target,
        request_body,
        carrier,
        quorum_tone,
        quorum_detail,
        note,
        blocked,
    }
}

#[component]
pub(crate) fn Node(id: String) -> Element {
    let feed = use_context::<Feed>();
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let mut moment = use_context::<Moment>();
    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();
    let last = actor.last.read().clone();
    let mut confirm = use_signal(|| None::<(String, NodeAction)>);
    let mut replace_form = use_signal(|| (String::new(), super::replace::ReplaceForm::default()));

    // The rows asked for, and for which machine: the page is reused for the next.
    let mut more = use_signal(|| (String::new(), rows::PAGE));
    let read = feed.machines.read();
    let notice = read.notice("machines");
    let known = read.value().is_some();
    let stale = read.stale();
    let all_hosts: Vec<Host> = read.value().cloned().unwrap_or_default();
    let host = all_hosts.iter().find(|m| m.id == id).cloned();
    drop(read);

    let back = rsx! {
        Link { class: "btn", to: Route::Machines { view: View::default() }, "All machines" }
    };
    let Some(m) = host else {
        return rsx! {
            PageHead { title: id.clone(), lede: "One machine.".to_string(), actions: back }
            ReadNotice { notice }
            if known {
                Panel { title: "No such machine".to_string(),
                    p {
                        if stale {
                            "“{id}” was not in the list when it was last read."
                        } else {
                            "No machine called “{id}” is reporting. A drained machine leaves the list when it stops, and another that stopped stays for an hour while this app is open."
                        }
                    }
                }
            }
        };
    };

    let read = feed.workloads.read();
    let programs_notice = read.notice("programs");
    let programs_known = read.value().is_some();
    let programs_stale = read.stale();
    let held: Vec<Workload> = read
        .value()
        .into_iter()
        .flatten()
        .filter(|w| w.holder == m.id)
        .cloned()
        .collect();
    drop(read);
    let read = feed.vms.read();
    let vms_notice = read.notice("virtual machines").filter(|_| !read.current());
    let vms = read.value().map(|all| vms_on(&m.id, all));
    drop(read);
    let read = feed.volumes.read();
    let volume_entries: Vec<crate::volumes::kept::Entry> =
        read.value().map(|k| k.volumes.clone()).unwrap_or_default();
    drop(read);
    let asked = match &*more.read() {
        (of, asked) if *of == m.id => *asked,
        _ => rows::PAGE,
    };
    let (all_held, drawn) = (held.len(), rows::drawn(held.len(), asked));
    let (_, dot, word) = state(&m);
    let (role_label, _) = infer_role(&m);
    let acked = matches!(&m.report, Report::Read(says) if says.acked_drain);
    let boot_id = match &m.report {
        Report::Read(says) => says.boot.clone(),
        _ => None,
    };
    let (cores_label, mem_label, slots_label) = match &m.report {
        Report::Read(says) => (
            says.cores
                .map(|c| format!("{c} cores"))
                .unwrap_or_else(|| "—".to_string()),
            says.memory_bytes
                .map(|b| format!("{:.1} GiB", b as f64 / 1_073_741_824.0))
                .unwrap_or_else(|| "—".to_string()),
            format!("{} / {}", m.holds, says.max),
        ),
        _ => ("—".to_string(), "—".to_string(), format!("{}", m.holds)),
    };
    let vm_count = vms.as_ref().map_or(0, Vec::len);

    let active_action = confirm()
        .filter(|(target_id, _)| *target_id == m.id)
        .map(|(_, act)| act);
    let current_replace_form = {
        let (of, form) = replace_form.read().clone();
        if of == m.id {
            form
        } else {
            super::replace::ReplaceForm::default()
        }
    };
    let replace_preview = if active_action == Some(NodeAction::Replace) {
        Some(super::replace::preview(
            &m,
            &all_hosts,
            &volume_entries,
            &current_replace_form,
        ))
    } else {
        None
    };
    let preview = active_action
        .filter(|act| *act != NodeAction::Replace)
        .map(|act| live_preview(act, &m, &all_hosts, all_held, vm_count));

    let available_actions: Vec<NodeAction> = {
        let mut acts = Vec::new();
        if m.draining {
            acts.push(NodeAction::Undrain);
        } else {
            acts.push(NodeAction::Drain);
            if !m.lost {
                acts.push(NodeAction::DrainReturn);
            }
        }
        if !m.lost && boot_id.is_some() {
            acts.push(NodeAction::Reboot);
            acts.push(NodeAction::Poweroff);
        }
        if m.lost {
            acts.push(NodeAction::Forget);
        }
        acts.push(NodeAction::Replace);
        acts
    };

    rsx! {
        PageHead {
            title: m.id.clone(),
            path: Some(format!("/node/{}", m.id)),
            lede: format!("{role_label}. Each operation shows the exact request and quorum impact before sending."),
            actions: back,
        }
        if let Some(last) = &last {
            if last.is_of(&place, &m.id) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting machine request for {m.id}…" }
                            " Waiting for the cluster's answer."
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
        ReadNotice { notice }
        div { class: "kpis",
            Kpi {
                label: "State",
                value: word.to_string(),
                hero: "primary",
                "{last_seen(&m, stale)}"
            }
            Kpi {
                label: "Hardware",
                value: cores_label,
                "{mem_label}"
            }
            Kpi {
                label: "Lease slots",
                value: slots_label,
                "{all_held} programs hosted"
            }
            Kpi {
                label: "Virtual machines",
                value: format!("{vm_count}"),
                "seen on this machine"
            }
        }
        Panel {
            title: "Operations".to_string(),
            meta: if can_send { "preview before sending".to_string() } else { "read-only preview".to_string() },
            div { class: "actions",
                for act in available_actions {
                    button {
                        key: "{act.label()}",
                        class: if active_action == Some(act) { "btn on" } else if asking { "btn off" } else { "btn" },
                        disabled: asking,
                        onclick: {
                            let node_id = m.id.clone();
                            move |_| confirm.set(Some((node_id.clone(), act)))
                        },
                        "{act.label()}…"
                    }
                }
            }
            if let Some(rp) = replace_preview {
                div {
                    class: "tile",
                    role: "region",
                    "aria-label": format!("Replace node {} safety preview", m.id),
                    style: "margin-top:var(--space-3)",
                    div { class: "actions", style: "margin-bottom:var(--space-3);align-items:center",
                        for mode in [super::replace::ReplaceMode::Compromised, super::replace::ReplaceMode::Failed] {
                            button {
                                key: "{mode.as_str()}",
                                class: if current_replace_form.mode == mode { "btn on" } else { "btn" },
                                onclick: {
                                    let node_id = m.id.clone();
                                    let mut next = current_replace_form.clone();
                                    move |_| {
                                        next.mode = mode;
                                        if mode == super::replace::ReplaceMode::Failed {
                                            next.force_compromised = false;
                                        }
                                        replace_form.set((node_id.clone(), next.clone()));
                                    }
                                },
                                "{mode.label()}"
                            }
                        }
                    }
                    div { style: "margin-bottom:var(--space-3)",
                        label { class: "xs strong", "Reason (recorded in admission provenance)" }
                        input {
                            r#type: "text",
                            class: "input",
                            style: "width:100%;margin-top:var(--space-1)",
                            placeholder: "e.g. Suspected host compromise (S25) or failed NVMe",
                            value: "{current_replace_form.reason}",
                            oninput: {
                                let node_id = m.id.clone();
                                let base = current_replace_form.clone();
                                move |ev| {
                                    let mut next = base.clone();
                                    next.reason = ev.value();
                                    replace_form.set((node_id.clone(), next));
                                }
                            },
                        }
                    }
                    div { class: "actions", style: "margin-bottom:var(--space-3);flex-wrap:wrap;gap:var(--space-3)",
                        label { class: "xs",
                            input {
                                r#type: "checkbox",
                                checked: current_replace_form.keep_evidence,
                                onchange: {
                                    let node_id = m.id.clone();
                                    let base = current_replace_form.clone();
                                    move |ev| {
                                        let mut next = base.clone();
                                        next.keep_evidence = ev.checked();
                                        replace_form.set((node_id.clone(), next));
                                    }
                                },
                            }
                            " Keep forensic disk snapshot (--keep-evidence)"
                        }
                        label { class: "xs",
                            input {
                                r#type: "checkbox",
                                checked: current_replace_form.retire,
                                onchange: {
                                    let node_id = m.id.clone();
                                    let base = current_replace_form.clone();
                                    move |ev| {
                                        let mut next = base.clone();
                                        next.retire = ev.checked();
                                        replace_form.set((node_id.clone(), next));
                                    }
                                },
                            }
                            " Retire permanently (--retire, no rejoin token)"
                        }
                        if current_replace_form.mode == super::replace::ReplaceMode::Compromised && rp.needs_force_compromised {
                            label { class: "xs",
                                input {
                                    r#type: "checkbox",
                                    checked: current_replace_form.force_compromised,
                                    onchange: {
                                        let node_id = m.id.clone();
                                        let base = current_replace_form.clone();
                                        move |ev| {
                                            let mut next = base.clone();
                                            next.force_compromised = ev.checked();
                                            replace_form.set((node_id.clone(), next));
                                        }
                                    },
                                }
                                " Acknowledge degraded quorum (--force-compromised)"
                            }
                        }
                    }
                    dl { class: "kv",
                        dt { "Quorum safety" }
                        dd {
                            span { class: "{rp.quorum_tone.chip_class()}", "{rp.quorum_tone.quorum_word()}" }
                            span { class: "xs muted", " {rp.quorum_detail}" }
                        }
                        dt { "Storage replicas" }
                        dd {
                            span { class: "{rp.storage_tone.chip_class()}", "{rp.storage_tone.storage_word()}" }
                            span { class: "xs muted", " {rp.storage_detail}" }
                        }
                        dt { "Same as" }
                        dd { class: "mono xs", style: "overflow-wrap:anywhere", "{rp.command}" }
                        dt { "Target" }
                        dd { class: "mono xs", "{rp.target}" }
                        dt { "Request" }
                        dd {
                            pre { class: "code", "{rp.request_body}" }
                        }
                        dt { "S25 steps" }
                        dd {
                            ul { style: "margin:0;padding-left:var(--space-4)",
                                for (step_label, step_desc) in &rp.steps {
                                    li { key: "{step_label}-{step_desc}", class: "xs",
                                        span { class: "mono strong", "[{step_label}] " }
                                        "{step_desc}"
                                    }
                                }
                            }
                        }
                        dt { "Wipe & rejoin" }
                        dd { class: "xs", "{rp.wipe_instructions}" }
                        dt { "Carried out by" }
                        dd { class: "xs", "{rp.carrier}" }
                    }
                    if let Some(why) = &rp.blocked {
                        p { class: "xs bad", style: "margin:var(--space-2) 0 0", "{why}" }
                    }
                    div { class: "actions", style: "margin-top:var(--space-3)",
                        {
                            let send_ok = can_send && !asking && rp.blocked.is_none();
                            let node_id = m.id.clone();
                            let role_str = rp.role.to_string();
                            let reason_str = current_replace_form.reason.trim().to_string();
                            let mode_str = current_replace_form.mode.as_str().to_string();
                            let force_compromised = current_replace_form.force_compromised
                                && current_replace_form.mode == super::replace::ReplaceMode::Compromised;
                            let keep_evidence = current_replace_form.keep_evidence;
                            let retire = current_replace_form.retire;
                            let total_cores = (rp.role == "core").then(|| u32::try_from(rp.total_cores).unwrap_or(u32::MAX));
                            let healthy_cores = (rp.role == "core").then(|| u32::try_from(rp.healthy_cores_after).unwrap_or(u32::MAX));
                            let sole_replica_volumes = rp.sole_replica_volumes.clone();
                            let healthy_storage_peers = (rp.role == "storage" || !sole_replica_volumes.is_empty())
                                .then(|| u32::try_from(rp.healthy_storage_peers).unwrap_or(u32::MAX));
                            rsx! {
                                button {
                                    class: if send_ok { "btn primary" } else { "btn off" },
                                    disabled: !send_ok,
                                    onclick: move |_| {
                                        actor.send.call(VmAsk::NodeReplace {
                                            id: node_id.clone(),
                                            role: role_str.clone(),
                                            reason: reason_str.clone(),
                                            mode: mode_str.clone(),
                                            force_compromised,
                                            keep_evidence,
                                            retire,
                                            total_cores,
                                            healthy_cores,
                                            sole_replica_volumes: sole_replica_volumes.clone(),
                                            healthy_storage_peers,
                                        });
                                        confirm.set(None);
                                    },
                                    "{NodeAction::Replace.confirm_label()}"
                                }
                            }
                        }
                        button { class: "btn", onclick: move |_| confirm.set(None), "Cancel" }
                        if !can_send {
                            span { class: "xs muted", "Connect to a cluster in the desktop app to send." }
                        }
                    }
                }
            }
            if let Some(p) = preview {
                div {
                    class: "tile",
                    role: "region",
                    "aria-label": format!("{} {} preview", p.action.label(), m.id),
                    style: "margin-top:var(--space-3)",
                    dl { class: "kv",
                        dt { "Quorum check" }
                        dd {
                            span { class: "{p.quorum_tone.chip_class()}", "{p.quorum_tone.chip_word()}" }
                            span { class: "xs muted", " {p.quorum_detail}" }
                        }
                        dt { "Same as" }
                        dd { class: "mono xs", style: "overflow-wrap:anywhere", "{p.command}" }
                        dt { "Target" }
                        dd { class: "mono xs", "{p.target}" }
                        dt { "Request" }
                        dd {
                            pre { class: "code", "{p.request_body}" }
                        }
                        dt { "Carried out by" }
                        dd { class: "xs", "{p.carrier}" }
                    }
                    p { class: "note", "{p.note}" }
                    if let Some(why) = &p.blocked {
                        p { class: "xs bad", style: "margin:var(--space-2) 0 0", "{why}" }
                    }
                    div { class: "actions", style: "margin-top:var(--space-3)",
                        {
                            let send_ok = can_send && !asking && p.blocked.is_none();
                            let node_id = m.id.clone();
                            let boot = boot_id.clone().unwrap_or_default();
                            let act = p.action;
                            rsx! {
                                button {
                                    class: if send_ok { "btn primary" } else { "btn off" },
                                    disabled: !send_ok,
                                    onclick: move |_| {
                                        match act {
                                            NodeAction::Drain => actor.send.call(VmAsk::NodeDrain {
                                                id: node_id.clone(),
                                                returning: false,
                                            }),
                                            NodeAction::DrainReturn => actor.send.call(VmAsk::NodeDrain {
                                                id: node_id.clone(),
                                                returning: true,
                                            }),
                                            NodeAction::Undrain => actor.send.call(VmAsk::NodeUndrain {
                                                id: node_id.clone(),
                                            }),
                                            NodeAction::Reboot => actor.send.call(VmAsk::NodeReboot {
                                                id: node_id.clone(),
                                                boot: boot.clone(),
                                            }),
                                            NodeAction::Poweroff => actor.send.call(VmAsk::NodePoweroff {
                                                id: node_id.clone(),
                                                boot: boot.clone(),
                                            }),
                                            NodeAction::Forget => actor.send.call(VmAsk::NodeForget {
                                                id: node_id.clone(),
                                            }),
                                            NodeAction::Replace => {}
                                        }
                                        confirm.set(None);
                                    },
                                    "{p.action.confirm_label()}"
                                }
                            }
                        }
                        button { class: "btn", onclick: move |_| confirm.set(None), "Cancel" }
                        if !can_send {
                            span { class: "xs muted", "Connect to a cluster in the desktop app to send." }
                        }
                    }
                }
            }
        }
        Panel { title: "Summary".to_string(),
            dl { class: "kv",
                dt { "State" }
                dd {
                    span { class: if stale { "t-dot dim" } else { "t-dot {dot}" } }
                    " {word}"
                }
                dt { "Role" }
                dd { "{role_label}" }
                dt { "Last seen" }
                dd { "{last_seen(&m, stale)}" }
                dt { "Leases naming it" }
                dd { class: "mono", "{m.holds}" }
                if m.draining {
                    dt { "Drain" }
                    dd {
                        if acked {
                            "Marked to drain. It has read a drain mark and claims nothing more."
                        } else {
                            "Marked to drain. It has not said that it read the mark."
                        }
                    }
                }
                if let Report::Read(says) = &m.report {
                    for (name , value) in facts(says) {
                        dt { "{name}" }
                        dd { class: "mono", "{value}" }
                    }
                }
            }
            match &m.report {
                Report::Unreadable(why) => rsx! {
                    p { class: "note", "This build cannot read what it says of itself: {why}" }
                },
                Report::Gone { .. } => rsx! {
                    p { class: "note",
                        "It stopped reporting, so what it said of itself is gone. What it held moves to another machine when its leases end."
                    }
                },
                Report::Read(says) if says.blocked => rsx! {
                    p { class: "note", "It takes no work: it cannot read its drain mark." }
                },
                Report::Read(_) => rsx! {},
            }
        }
        super::telemetry::NodeTelemetry { id: m.id.clone() }
        Panel { title: "Programs".to_string(),
            ReadNotice { notice: programs_notice }
            if programs_known && held.is_empty() {
                p { class: "note",
                    if programs_stale {
                        "None when the programs were last read."
                    } else {
                        "It holds no program."
                    }
                }
            } else if programs_known {
                Scroll { label: "Programs on this machine",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Program" }
                                th { "Epoch" }
                                th { "State" }
                                th { "Input lag" }
                            }
                        }
                        tbody {
                            for w in held.into_iter().take(drawn) {
                                tr { key: "{w.name}",
                                    td {
                                        Link {
                                            class: "mono strong",
                                            to: Route::Program { name: w.name.clone() },
                                            onclick: {
                                                let name = w.name.clone();
                                                move |_| moment.workload.set(Some(name.clone()))
                                            },
                                            "{w.name}"
                                        }
                                    }
                                    td { class: "mono", "{w.epoch}" }
                                    td { "{w.state}" }
                                    td { class: "mono", "{w.lag}" }
                                }
                            }
                        }
                    }
                }
                ShowMore {
                    shown: drawn,
                    all: all_held,
                    onmore: {
                        let id = m.id.clone();
                        move |_| more.set((id.clone(), rows::after(drawn)))
                    },
                }
            }
        }
        Panel { title: "Virtual machines".to_string(),
            ReadNotice { notice: vms_notice }
            if let Some(vms) = vms {
                if vms.is_empty() {
                    p { class: "note", "None was last seen on it." }
                } else {
                    ul {
                        for vm in vms {
                            li { key: "{vm.id}",
                                Link { class: "mono", to: crate::pages::resource::link("vm", &vm.id), "{vm.id}" }
                                " {vm.says}"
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

    fn mk_says(
        labels: Vec<&str>,
        serves: Vec<&str>,
        claims: &'static str,
        boot: Option<&str>,
    ) -> Says {
        Says {
            version: "0.2.0".to_string(),
            max: 8,
            held: 0,
            blocked: false,
            acked_drain: false,
            claims,
            labels: labels.into_iter().map(str::to_string).collect(),
            serves: serves.into_iter().map(str::to_string).collect(),
            abi: None,
            reads: 0,
            cores: Some(8),
            memory_bytes: Some(1_610_612_736),
            boot: boot.map(str::to_string),
        }
    }

    fn mk_host(id: &str, labels: Vec<&str>, lost: bool, draining: bool) -> Host {
        Host {
            id: id.to_string(),
            group: "Machines".to_string(),
            lost,
            word: if lost { "lost" } else { "0 of 8" }.to_string(),
            draining,
            holds: 0,
            report: if lost {
                Report::Gone { seen: None }
            } else {
                Report::Read(Box::new(mk_says(labels, Vec::new(), "all", Some("boot-1"))))
            },
        }
    }

    #[test]
    fn a_machine_lists_only_the_vms_seen_on_it() {
        let vm = |id: &str, host: Option<&str>| Thing {
            id: id.to_string(),
            says: "running on worker-1".to_string(),
            dot: "ok",
            host: host.map(str::to_string),
        };
        let all = [
            vm("a", Some("worker-1")),
            vm("b", Some("worker-11")),
            vm("c", None),
            vm("", None),
        ];
        let on: Vec<String> = vms_on("worker-1", &all).into_iter().map(|v| v.id).collect();
        assert_eq!(on, ["a"]);
    }

    #[test]
    fn what_a_machine_did_not_say_is_not_a_fact() {
        let says = Says {
            version: "0.2.0".to_string(),
            max: 8,
            held: 0,
            blocked: false,
            acked_drain: false,
            claims: "all",
            labels: Vec::new(),
            serves: Vec::new(),
            abi: None,
            reads: 0,
            cores: None,
            memory_bytes: Some(1_610_612_736),
            boot: None,
        };
        let facts = facts(&says);
        let of = |name: &str| facts.iter().find(|f| f.0 == name).map(|f| f.1.as_str());
        assert_eq!(of("Memory"), Some("1.5 GiB"));
        assert_eq!(of("Labels"), Some("none"));
        assert_eq!(
            (of("Cores"), of("Boot"), of("Image version")),
            (None, None, None)
        );
    }

    #[test]
    fn image_version_and_role_are_extracted_from_live_facts() {
        let says = mk_says(
            vec!["arch=x86_64", "role=core", "image_version=0.3.0-81d4f2b"],
            Vec::new(),
            "system",
            Some("boot-a"),
        );
        let fs = facts(&says);
        let img = fs
            .iter()
            .find(|f| f.0 == "Image version")
            .map(|f| f.1.as_str());
        assert_eq!(img, Some("0.3.0-81d4f2b"));

        let core = mk_host("n-1", vec!["role=core"], false, false);
        assert_eq!(infer_role(&core), ("Core (control plane)", true));

        let mut vm_host = mk_host("n-2", vec!["arch=x86_64"], false, false);
        vm_host.report = Report::Read(Box::new(mk_says(
            vec!["arch=x86_64"],
            vec!["ninelives:vm/driver@1"],
            "all",
            Some("boot-b"),
        )));
        assert_eq!(infer_role(&vm_host), ("Worker (VM host)", false));
    }

    #[test]
    fn live_preview_flags_raft_quorum_loss_and_formats_drain_requests() {
        let c1 = mk_host("core-1", vec!["role=core"], false, false);
        let c2 = mk_host("core-2", vec!["role=core"], false, false);
        let c3_down = mk_host("core-3", vec!["role=core"], true, false);
        let w1 = mk_host("worker-1", vec!["role=worker"], false, false);
        let cluster = vec![c1.clone(), c2.clone(), c3_down, w1.clone()];

        // Taking core-1 out when core-3 is already down leaves 1 of 3 cores (< 2).
        let reboot_core = live_preview(NodeAction::Reboot, &c1, &cluster, 1, 0);
        assert_eq!(reboot_core.quorum_tone, QuorumTone::Danger);
        assert!(reboot_core.quorum_detail.contains("leaves 1 of 3 core"));
        assert_eq!(reboot_core.command, "fx node reboot core-1");
        assert!(reboot_core.request_body.contains("ninelives:node/reboot@1"));

        // Draining a worker preserves core quorum and renders returning flag.
        let drain_ret = live_preview(NodeAction::DrainReturn, &w1, &cluster, 2, 1);
        assert_eq!(drain_ret.quorum_tone, QuorumTone::Ok);
        assert_eq!(drain_ret.command, "fx node drain --return worker-1");
        assert!(drain_ret.request_body.contains("\"returning\": true"));
        assert!(drain_ret.note.contains("1 VM(s)"));

        // Undraining a non-drained host is blocked in preview.
        let bad_undrain = live_preview(NodeAction::Undrain, &w1, &cluster, 0, 0);
        assert!(bad_undrain.blocked.is_some());
    }
}
