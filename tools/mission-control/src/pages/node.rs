//! Node: one machine (#335, decision 0014). What it is and runs, the
//! leases it holds, and each operation on it previewed as the exact request,
//! who carries it out, the grants it needs and admission's answer, quorum
//! check included. Issuer actions are offered in the desktop and mobile
//! builds only. Nothing is sent in this build. That is the sample's page; a
//! cluster's is in `found`, and has no operations.

mod found;
mod replace;
mod telemetry;

use dioxus::prelude::*;

use super::PageHead;
use crate::Route;
use crate::data::{self, Machine, Workload};
use crate::feed::Feed;
use crate::nodeops::{self, Action, Ask, Issuer};
use crate::plan::Verdict;
use crate::teams::Session;
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::view::View;

/// The object pane's tabs for a machine (design, "Layout").
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Summary,
    Programs,
    Drains,
    Hardware,
    Requests,
}

const TABS: [(Tab, &str); 5] = [
    (Tab::Summary, "Summary"),
    (Tab::Programs, "Programs"),
    (Tab::Drains, "Drains"),
    (Tab::Hardware, "Hardware"),
    (Tab::Requests, "Requests"),
];

/// The sample's clock when the page plans: 14:05:00.
const NOW_S: u32 = 1500;

/// The programs whose lease `id` holds.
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
    if use_context::<Feed>().whole {
        rsx! { Sample { id } }
    } else {
        rsx! { found::Node { id } }
    }
}

#[component]
fn Sample(id: String) -> Element {
    let session = use_context::<Signal<Session>>();
    // The router reuses this page between machines, so a pick is kept with
    // the machine it was made on.
    let mut picked_on = use_signal(|| None::<(String, Action)>);
    let mut tab = use_signal(|| Tab::Summary);
    let feed = use_context::<Feed>();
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
    let read = feed.workloads.read();
    let notice = read.notice("programs");
    let known = read.value().is_some();
    let stale = read.stale();
    let leases = held(m.id, read.value().map_or(&[], Vec::as_slice));
    drop(read);
    let (dot, word) = if m.lost() {
        ("bad", "not reporting")
    } else if facts.drained {
        ("warn", "drained")
    } else {
        ("ok", "up")
    };
    let picked = || picked_on().filter(|(on, _)| *on == m.id).map(|(_, a)| a);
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
    let slots = match m.slots {
        Some(n) => format!("{} of {n} slots", m.slots_used),
        None => "effect executor: no slots".to_string(),
    };

    let ops = rsx! {
        for a in Action::ALL {
            button {
                key: "{a.name()}",
                class: if picked() == Some(a) { "btn on" } else { "btn" },
                onclick: {
                    let here = m.id.to_string();
                    move |_| picked_on.set(Some((here.clone(), a)))
                },
                {a.name()}
                "…"
            }
        }
        Link { class: "btn", to: Route::Machines { view: View::default() }, "All machines" }
    };
    let requests = data::node_requests(m.id);

    rsx! {
        PageHead {
            title: m.id.to_string(),
            path: Some(format!("/node/{}", m.id)),
            lede: format!("{}. Each operation is a request made with your own credentials and decided by admission, the same request fx node makes.", m.role_text),
            actions: ops,
        }
        if let Some(p) = preview.clone() {
            Panel {
                title: format!("{} {}: preview", p.action.name(), m.id),
                meta: "0014".to_string(),
                Plan { p, m: m.clone(), gate: gate.clone().unwrap_or(Ok(())), on_close: move |_| picked_on.set(None) }
            }
        }
        nav { class: "tabbar", "aria-label": "Machine views",
            for (t , label) in TABS {
                a {
                    key: "{label}",
                    href: "#",
                    class: if t == tab() { "on" } else { "" },
                    onclick: move |e| {
                        e.prevent_default();
                        tab.set(t);
                    },
                    {label}
                }
            }
        }
        match tab() {
            Tab::Summary => rsx! {
                Panel { title: "Summary".to_string(), meta: format!("last report {}", m.last_report),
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
                        dt { "Boot" }
                        dd {
                            span { class: "mono", "{facts.boot_id}" }
                            span { class: "muted", " since {facts.booted}" }
                        }
                        dt { "Leases" }
                        dd { class: "mono", "{slots}" }
                        dt { "Certificate" }
                        dd { class: "mono", "serial {facts.serial}" }
                    }
                }
            },
            Tab::Programs => rsx! {
                Panel { title: "Programs".to_string(), meta: slots.clone(),
                    ReadNotice { notice }
                    if known && leases.is_empty() {
                        p { class: "note",
                            if stale {
                                "None when the programs were last read."
                            } else if facts.drained {
                                "None: it is drained, so it claims nothing."
                            } else if m.slots.is_none() {
                                "None: it runs effects for programs on other machines."
                            } else {
                                "None right now."
                            }
                        }
                    } else if known {
                        Scroll { label: "Programs",
                            table { class: "table dense",
                                thead {
                                    tr {
                                        th { "Program" }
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
            },
            Tab::Drains => rsx! {
                Panel { title: "Drains".to_string(), meta: format!("drains/{}", m.id),
                    if facts.drained {
                        p {
                            span { class: "chip new", "marked" }
                            " {m.id} has a mark in felixd's drains cache: it claims nothing until an undrain deletes it."
                        }
                        if m.lost() {
                            p { class: "note",
                                "It stopped reporting after the mark was written, so whether it acknowledged this mark is unknown. Its leases have expired, so nothing waits on it."
                            }
                        }
                    } else {
                        p { "No mark: {m.id} claims work. A drain writes one; its agent reads it within a second." }
                    }
                }
            },
            Tab::Hardware => rsx! {
                Panel { title: "Hardware".to_string(),
                    dl { class: "kv",
                        dt { "CPU" }
                        dd { "{facts.cpu}" }
                        dt { "Memory" }
                        dd { "{m.mem_gib} GiB, {m.mem_text} in use" }
                        dt { "Disk" }
                        dd { "{facts.disk}" }
                        dt { "Kernel" }
                        dd { class: "mono", "{facts.kernel}" }
                    }
                }
            },
            Tab::Requests => rsx! {
                Panel { title: "Requests".to_string(), meta: "sys.nodeops and drains".to_string(),
                    if requests.is_empty() {
                        p { class: "note", "No machine requests for {m.id} in the sample's day." }
                    } else {
                        Scroll { label: "Requests",
                            table { class: "table dense",
                                thead {
                                    tr {
                                        th { "Time" }
                                        th { "Who" }
                                        th { "Request" }
                                        th { "Answer" }
                                    }
                                }
                                tbody {
                                    for r in requests.iter().cloned() {
                                        tr { key: "{r.at}",
                                            td { class: "mono", "{r.at}" }
                                            td { "{r.who}" }
                                            td { class: "mono xs", "{r.what}" }
                                            td { "{r.answer}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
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
        let names: Vec<_> = held("worker-3", &ws)
            .iter()
            .map(|w| w.name.clone())
            .collect();
        assert!(names.iter().any(|n| n == "temp-alerts"), "{names:?}");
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
