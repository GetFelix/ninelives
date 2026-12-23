//! Node: one machine (#335, decision 0014). What it is and runs, the
//! leases it holds, and each operation on it previewed as the exact request,
//! who carries it out, the grants it needs and admission's answer, quorum
//! check included. Issuer actions are offered in the desktop and mobile
//! builds only. Nothing is sent in this build.

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::data::{self, Machine, Workload};
use crate::nodeops::{self, Action, Ask, Issuer};
use crate::plan::Verdict;
use crate::teams::Session;
use crate::ui::Panel;
use crate::view::View;

/// The sample's clock when the page plans: 14:05:00.
const NOW_S: u32 = 1500;

/// The workloads whose lease `id` holds.
fn held(id: &str, workloads: &[Workload]) -> Vec<Workload> {
    workloads
        .iter()
        .filter(|w| w.holder == id)
        .cloned()
        .collect()
}

/// A request id for an action, fixed for the page so the preview and a send
/// would agree.
fn request_id(id: &str, action: Action) -> String {
    let n = Action::ALL.iter().position(|a| *a == action).unwrap_or(0);
    format!("{id}-{}", n.saturating_add(41))
}

#[component]
pub(crate) fn Node(id: String) -> Element {
    let session = use_context::<Signal<Session>>();
    let mut picked = use_signal(|| None::<Action>);
    let s = session.read().clone();
    let machines = data::machines();

    let back = rsx! {
        Link { class: "btn", to: Route::Machines { view: View::default() }, "All machines" }
    };
    if let Err(missing) = s.may(&crate::access::Act::Datacenter) {
        return rsx! {
            PageHead { title: id.clone(), lede: "One machine.".to_string(), actions: back }
            Panel { title: "Machines are cluster scope".to_string(),
                p { "Your role in {s.tenant} does not reach the cluster. {missing}, which only the operator tenant can grant." }
            }
        };
    }
    let Some(m) = machines.iter().find(|m| m.id == id).cloned() else {
        return rsx! {
            PageHead { title: id.clone(), lede: "One machine.".to_string(), actions: back }
            Panel { title: "No such machine".to_string(),
                p { "lab-west has no machine called “{id}”." }
            }
        };
    };
    let facts = data::facts(m.id);
    let leases = held(m.id, &data::workloads());
    let (dot, word) = if m.lost() {
        ("bad", "not reporting")
    } else if facts.drained {
        ("warn", "drained")
    } else {
        ("ok", "up")
    };
    let rid = picked().map(|a| request_id(m.id, a)).unwrap_or_default();
    let preview = picked().map(|a| {
        let ask = Ask {
            by: s.who,
            request_id: &rid,
            now_s: NOW_S,
        };
        nodeops::preview(a, &m, &facts, &machines, &ask)
    });
    let gate = preview.as_ref().map(|p| s.may(&p.action.act(m.id)));

    rsx! {
        PageHead {
            title: m.id.to_string(),
            lede: format!("{}, {} cores, {} GiB. Every operation here is a request made with your own credentials and decided by admission, as `fx node` would make it.", m.role_text, m.cores, m.mem_gib),
            actions: back,
        }
        div { class: "cols-even",
            Panel { title: "Machine".to_string(), meta: format!("last report {}", m.last_report),
                dl { class: "kv",
                    dt { "State" }
                    dd {
                        span { class: "t-dot {dot}" }
                        " {word}"
                    }
                    dt { "Role" }
                    dd { "{m.role_text}" }
                    dt { "Image" }
                    dd { class: "mono", "{facts.image}" }
                    dt { "Kernel" }
                    dd { class: "mono", "{facts.kernel}" }
                    dt { "Boot" }
                    dd {
                        span { class: "mono", "{facts.boot_id}" }
                        span { class: "muted", " since {facts.booted}" }
                    }
                    dt { "CPU" }
                    dd { "{facts.cpu}" }
                    dt { "Memory" }
                    dd { "{m.mem_text}" }
                    dt { "Disk" }
                    dd { "{facts.disk}" }
                    dt { "Certificate" }
                    dd { class: "mono", "serial {facts.serial}" }
                }
            }
            Panel {
                title: "Leases".to_string(),
                meta: match m.slots {
                    Some(n) => format!("{} of {n} slots", m.slots_used),
                    None => "effect executor: no slots".to_string(),
                },
                if leases.is_empty() {
                    p { class: "note",
                        if facts.drained {
                            "None: it is drained, so it claims nothing."
                        } else if m.slots.is_none() {
                            "None: it runs effects for workloads on other machines."
                        } else {
                            "None right now."
                        }
                    }
                } else {
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Workload" }
                                th { "Epoch" }
                                th { "State" }
                                th { "Lag" }
                            }
                        }
                        tbody {
                            for w in leases.iter().cloned() {
                                tr { key: "{w.name}",
                                    td { class: "mono strong", "{w.name}" }
                                    td { class: "mono", "{w.epoch}" }
                                    td { "{w.state}" }
                                    td { class: "mono", "{w.lag}" }
                                }
                            }
                        }
                    }
                }
            }
        }
        Panel { title: "Operations".to_string(), meta: "0014".to_string(),
            div { class: "bulk", role: "toolbar", "aria-label": "Operations on {m.id}",
                for a in Action::ALL {
                    button {
                        key: "{a.name()}",
                        class: if picked() == Some(a) { "btn on" } else { "btn" },
                        onclick: move |_| picked.set(Some(a)),
                        {a.name()}
                        "…"
                    }
                }
            }
            if let Some(p) = preview.clone() {
                Plan { p, m: m.clone(), gate: gate.clone().unwrap_or(Ok(())), on_close: move |_| picked.set(None) }
            } else {
                p { class: "note",
                    "Pick an operation to see the request it writes, who carries it out and admission's answer before anything is sent."
                }
            }
        }
        IssuerPanel { m: m.clone() }
    }
}

#[component]
fn Plan(
    p: nodeops::Preview,
    m: Machine,
    gate: Result<(), String>,
    on_close: EventHandler<()>,
) -> Element {
    let ok = p.sendable() && gate.is_ok();
    rsx! {
        dl { class: "kv", style: "margin-top:var(--space-3)",
            dt { "Request" }
            dd {
                pre { class: "code", {p.text()} }
            }
            dt { "Same as" }
            dd { class: "mono", {p.action.command(m.id)} }
            dt { "Carried out by" }
            dd { {p.action.carrier(m.id)} }
            dt { "Admission" }
            dd {
                match (&p.verdict, &p.quorum) {
                    (Verdict::Refused(why), _) => rsx! {
                        span { class: "chip danger", "refused" }
                        span { class: "xs muted", " {m.id} {why}" }
                    },
                    (Verdict::Ok, Some(why)) => rsx! {
                        span { class: "chip danger", "refused" }
                        span { class: "xs muted", " {why}" }
                    },
                    (Verdict::Ok, None) => rsx! {
                        span { class: "chip ok", "would be admitted" }
                        span { class: "xs muted", " the control plane keeps a majority and the cluster stays within the machines it can lose" }
                    },
                }
            }
            dt { "You" }
            dd {
                match &gate {
                    Ok(()) => rsx! { span { "your role may send it" } },
                    Err(missing) => rsx! { span { class: "warn", "{missing}" } },
                }
            }
        }
        if let Some(note) = p.note {
            p { class: "note", {note} }
        }
        div { class: "actions", style: "margin-top:var(--space-3)",
            button {
                class: "btn off",
                disabled: true,
                title: if ok { "Sending is off in this build: it reads no cluster yet" } else { "Admission or your role would refuse it" },
                "Send"
            }
            button { class: "btn", onclick: move |_| on_close.call(()), "Close" }
        }
    }
}

/// Join tokens and revocation are the issuer's Admin commands, sent with the
/// person's operator certificate. A web page cannot keep that key apart
/// from the page, so the web build shows where to find them instead.
#[component]
fn IssuerPanel(m: Machine) -> Element {
    let desktop = cfg!(any(feature = "desktop", feature = "mobile"));
    rsx! {
        Panel { title: "Issuer".to_string(), meta: "operator certificate".to_string(),
            if desktop {
                for i in Issuer::ALL {
                    div { key: "{i.name()}", style: "margin-bottom:var(--space-3)",
                        pre { class: "code", {i.command(&m)} }
                        button {
                            class: "btn off",
                            disabled: true,
                            title: "Sending is off in this build",
                            {i.name()}
                        }
                    }
                }
                p { class: "note",
                    "Sent straight to the issuer with your operator certificate, from the platform's key store or a hardware key. The issuer takes them only from a key on the list its offline root signed."
                }
            } else {
                p { class: "note",
                    "Join tokens and revoking {m.id} are issuer commands signed with your operator certificate. A web page cannot keep that key apart from the page, so they are in the desktop and mobile apps only (0014)."
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_machine_holds_the_workloads_that_name_it() {
        let ws = data::workloads();
        let names: Vec<_> = held("worker-3", &ws).iter().map(|w| w.name).collect();
        assert!(names.contains(&"temp-alerts"), "{names:?}");
        assert!(held("worker-2", &ws).is_empty());
    }

    #[test]
    fn request_ids_differ_by_action_and_machine() {
        assert_ne!(
            request_id("core-1", Action::Reboot),
            request_id("core-1", Action::PowerOff)
        );
        assert_ne!(
            request_id("core-1", Action::Reboot),
            request_id("core-2", Action::Reboot)
        );
    }
}
