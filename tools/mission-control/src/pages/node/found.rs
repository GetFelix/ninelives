//! One machine of a cluster: what it says of itself and what it holds. It
//! reads only.

use dioxus::prelude::*;

use crate::connect;
use crate::data::Workload;
use crate::feed::{Feed, Place, Report, Says};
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

/// What the machine says of itself, named, in the order to show it.
fn facts(says: &Says) -> Vec<(&'static str, String)> {
    let mut facts = vec![
        ("Version", says.version.clone()),
        ("Takes at most", format!("{} programs", says.max)),
        ("Holds, by its count", says.held.to_string()),
        ("Claims", says.claims.to_string()),
        ("Labels", listed(&says.labels)),
        ("Effects it performs", listed(&says.serves)),
        ("Record level", says.reads.to_string()),
    ];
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeAction {
    Reboot,
    Poweroff,
    Forget,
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
    let mut confirm = use_signal(|| None::<NodeAction>);

    // The rows asked for, and for which machine: the page is reused for the next.
    let mut more = use_signal(|| (String::new(), rows::PAGE));
    let read = feed.machines.read();
    let notice = read.notice("machines");
    let known = read.value().is_some();
    let stale = read.stale();
    let host = read
        .value()
        .and_then(|all| all.iter().find(|m| m.id == id))
        .cloned();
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
    let asked = match &*more.read() {
        (of, asked) if *of == m.id => *asked,
        _ => rows::PAGE,
    };
    let (all_held, drawn) = (held.len(), rows::drawn(held.len(), asked));
    let (_, dot, word) = state(&m);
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

    let header_actions = rsx! {
        if can_send && boot_id.is_some() && !m.lost {
            button {
                class: if asking { "btn off" } else { "btn" },
                disabled: asking,
                onclick: move |_| confirm.set(Some(NodeAction::Reboot)),
                "Reboot"
            }
            button {
                class: if asking { "btn off" } else { "btn" },
                disabled: asking,
                onclick: move |_| confirm.set(Some(NodeAction::Poweroff)),
                "Power off"
            }
        }
        if can_send && m.lost {
            button {
                class: if asking { "btn off" } else { "btn" },
                disabled: asking,
                onclick: move |_| confirm.set(Some(NodeAction::Forget)),
                "Forget"
            }
        }
        Link { class: "btn", to: Route::Machines { view: View::default() }, "All machines" }
    };

    rsx! {
        PageHead { title: m.id.clone(), lede: "One machine.".to_string(), actions: header_actions }
        if let Some(last) = &last {
            if last.is_of(&place, &m.id) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting machine request for {m.id}…" }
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
        if let Some(act) = confirm() {
            div {
                class: "callout",
                role: "group",
                "aria-label": match act {
                    NodeAction::Reboot => format!("Reboot {}", m.id),
                    NodeAction::Poweroff => format!("Power off {}", m.id),
                    NodeAction::Forget => format!("Forget {}", m.id),
                },
                style: "margin-bottom:var(--space-3)",
                p { style: "margin:0 0 var(--space-2) 0",
                    match act {
                        NodeAction::Reboot => format!(
                            "Reboot {}? Admission allows one machine away at a time so the cluster keeps quorum.",
                            m.id
                        ),
                        NodeAction::Poweroff => format!(
                            "Power off {}? Workloads and VMs held by this machine will move to healthy peers.",
                            m.id
                        ),
                        NodeAction::Forget => format!(
                            "Forget {}? Removes this gone machine from vm-placement so its resources can be reclaimed.",
                            m.id
                        ),
                    }
                }
                div { class: "actions",
                    button {
                        class: if asking { "btn off" } else { "btn primary" },
                        disabled: asking,
                        onclick: {
                            let node_id = m.id.clone();
                            let boot = boot_id.clone().unwrap_or_default();
                            move |_| {
                                match act {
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
                                }
                                confirm.set(None);
                            }
                        },
                        match act {
                            NodeAction::Reboot => "Confirm reboot",
                            NodeAction::Poweroff => "Confirm power off",
                            NodeAction::Forget => "Confirm forget",
                        }
                    }
                    button { class: "btn", onclick: move |_| confirm.set(None), "Cancel" }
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
        Panel { title: "Summary".to_string(),
            dl { class: "kv",
                dt { "State" }
                dd {
                    span { class: if stale { "t-dot dim" } else { "t-dot {dot}" } }
                    " {word}"
                }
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
        assert_eq!((of("Cores"), of("Boot")), (None, None));
    }
}
