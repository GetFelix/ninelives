//! A cluster's networks and the addresses on them, from the records of them.
//! It reads only.

use dioxus::prelude::*;

use super::link;
use super::shared::{Led, WhyByFx};
use crate::Route;
use crate::connect;
use crate::feed::{Feed, Place};
use crate::networks::kept::{Entry, Kept};
use crate::networks::{Lease, Network};
use crate::pages::PageHead;
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::vm_ops::{VmActor, VmAsk, VmOutcome};

/// The networks, with what to say of the read.
struct Look {
    networks: Option<Kept>,
    stale: bool,
    notice: Option<crate::feed::Notice>,
}

fn look(feed: &Feed) -> Look {
    let read = feed.networks.read();
    Look {
        networks: read.value().cloned(),
        stale: read.stale(),
        notice: read.notice("networks"),
    }
}

/// The cards on network `name` that have no address.
fn without(kept: &Kept, name: &str) -> usize {
    kept.on(name).filter(|l| l.refused.is_some()).count()
}

/// What is wrong with it.
fn problem(e: &Entry, kept: &Kept) -> Option<String> {
    if let Err(why) = &e.record {
        return Some(format!("This build cannot read its record: {why}"));
    }
    match without(kept, &e.name) {
        0 => None,
        1 => Some("1 card has no address".to_string()),
        n => Some(format!("{n} cards have no address")),
    }
}

/// Those with a problem first, then by name.
fn sorted(kept: &Kept) -> Vec<Entry> {
    let mut rows = kept.networks.clone();
    rows.sort_by_key(|e| (problem(e, kept).is_none(), e.name.clone()));
    rows
}

/// How many there are, and how many have what needs a look.
fn summary(kept: &Kept) -> String {
    let mut out = match kept.networks.len() {
        1 => "1 network".to_string(),
        n => format!("{n} networks"),
    };
    let short = |e: &&Entry| without(kept, &e.name) > 0;
    for (n, what) in [
        (
            kept.networks.iter().filter(short).count(),
            "with a card that has no address",
        ),
        (
            kept.networks.iter().filter(|e| e.record.is_err()).count(),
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

fn kind(n: &Network) -> String {
    match n.is_lan() {
        true => "LAN".to_string(),
        false => format!("{}, {}", n.kind, n.carried()),
    }
}

/// What the pages say below the rest: what is not known, and why.
#[component]
fn Notes(left_out: Vec<String>) -> Element {
    rsx! {
        for note in left_out {
            p { key: "{note}", class: "note", "{note}" }
        }
    }
}

#[component]
pub(super) fn Networks() -> Element {
    let look = look(&use_context::<Feed>());
    let kept = look.networks.clone().unwrap_or_default();
    let all = sorted(&kept);
    let lede = if all.is_empty() {
        "Every network of the cluster.".to_string()
    } else {
        summary(&kept)
    };
    let problems = all.iter().any(|e| problem(e, &kept).is_some());
    let nothing_read = look.networks.is_some() && all.is_empty() && !kept.left_out().is_empty();
    rsx! {
        PageHead {
            title: "Networks".to_string(),
            lede,
            actions: rsx! {
                Link { class: "btn primary", to: Route::Create { noun: "network".to_string() }, "+ New network" }
            },
        }
        ReadNotice { notice: look.notice.clone() }
        if nothing_read {
            p { "No network was found in what was read." }
        }
        if all.is_empty() && !nothing_read && look.networks.is_some() {
            Panel { title: "No networks yet".to_string(),
                p { class: "muted", style: "margin:0 0 var(--space-3) 0",
                    "Create a private isolated network or a host LAN to give virtual machines DHCP leases and stable addresses."
                }
                div { class: "actions",
                    Link { class: "btn primary", to: Route::Create { noun: "network".to_string() }, "+ New network" }
                }
            }
        }
        if !all.is_empty() {
            section { class: "panel flush",
                Scroll { label: "Networks",
                    table { class: "table fitted sticky",
                        thead {
                            tr {
                                th { "Network" }
                                th { "Kind" }
                                th { "Range" }
                                th { "In use" }
                                th { class: "opt", "Gateway" }
                                if problems {
                                    th { class: "rest", "Problem" }
                                }
                            }
                        }
                        tbody {
                            for e in all.iter() {
                                tr { key: "{e.name}",
                                    td {
                                        Link { class: "mono strong", to: link("network", &e.name), "{e.name}" }
                                    }
                                    if let Ok(n) = &e.record {
                                        td { {kind(n)} }
                                        td { class: "mono", "{n.subnet}" }
                                        td { {n.in_use(&kept.leases)} }
                                        td { class: "mono opt",
                                            {n.gateway.map_or_else(|| "none".to_string(), |at| at.to_string())}
                                        }
                                    } else {
                                        td { "–" }
                                        td { "–" }
                                        td { "–" }
                                        td { class: "opt", "–" }
                                    }
                                    if problems {
                                        td { class: "rest", {problem(e, &kept).unwrap_or_default()} }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Notes { left_out: kept.left_out() }
    }
}

#[component]
pub(super) fn One(name: String) -> Element {
    let look = look(&use_context::<Feed>());
    let place = use_context::<Place>();
    let actor = use_context::<VmActor>();
    let first = use_context::<connect::First>();
    let can_send = !place.sample() && first.cluster.read().is_some();
    let asking = actor.asking();
    let last = actor.last.read().clone();
    let mut confirm_delete = use_signal(|| false);

    let kept = look.networks.clone().unwrap_or_default();
    let found = kept.networks.iter().find(|e| e.name == name).cloned();
    let on: Vec<Lease> = kept.on(&name).cloned().collect();
    let back = rsx! {
        if found.is_some() && can_send {
            button {
                class: if asking { "btn off" } else { "btn" },
                disabled: asking,
                onclick: move |_| confirm_delete.set(!confirm_delete()),
                "Delete"
            }
        }
        Link { class: "btn", to: Route::Resources { noun: "network".to_string() }, "All networks" }
    };
    rsx! {
        PageHead {
            title: name.clone(),
            path: Some(format!("/net/{name}")),
            lede: "One network.".to_string(),
            actions: back,
        }
        if let Some(last) = &last {
            if last.is_of(&place, &name) {
                match &last.outcome {
                    VmOutcome::Asking => rsx! {
                        div { class: "callout calm", role: "status", style: "margin-bottom:var(--space-3)",
                            span { class: "strong", "Submitting network request for {name}…" }
                            " Waiting for admission and ipam."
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
        if confirm_delete() {
            div { class: "callout", role: "group", "aria-label": "Delete network {name}", style: "margin-bottom:var(--space-3)",
                p { style: "margin:0 0 var(--space-2) 0",
                    span { class: "strong", "Delete network {name}? " }
                    "Networks with active VM cards are refused until those cards are detached."
                }
                pre { class: "code", style: "margin:0 0 var(--space-2) 0", "fx network delete {name}" }
                div { class: "actions",
                    button {
                        class: if asking { "btn off" } else { "btn primary" },
                        disabled: asking,
                        onclick: {
                            let net = name.clone();
                            move |_| {
                                actor.send.call(VmAsk::NetworkDelete { name: net.clone() });
                                confirm_delete.set(false);
                            }
                        },
                        "Confirm delete"
                    }
                    button { class: "btn", onclick: move |_| confirm_delete.set(false), "Cancel" }
                }
            }
        }
        ReadNotice { notice: look.notice.clone() }
        match &found {
            None if look.networks.is_none() => rsx! {},
            None => rsx! {
                Panel { title: "No such network".to_string(),
                    p { style: "margin:0",
                        if look.stale {
                            "“{name}” was not in the list when it was last read."
                        } else if kept.left_out().is_empty() {
                            "There is no network called “{name}”. One that was deleted leaves the list."
                        } else {
                            "“{name}” is not among the networks that were read."
                        }
                    }
                }
            },
            Some(Entry { record: Err(why), .. }) => rsx! {
                Panel { title: "Not readable".to_string(),
                    p { "This build cannot read what the cluster keeps of it: {why}" }
                    p { style: "margin-bottom:0",
                        "In a terminal, this shows the record: "
                        code { class: "mono", "fx cat /net/{name}" }
                    }
                }
            },
            Some(Entry { record: Ok(n), .. }) => rsx! {
                Summary { network: n.clone(), leases: on.clone() }
            },
        }
        // A card can wait on a network that is gone, so these show without one.
        if !on.is_empty() || matches!(&found, Some(Entry { record: Ok(_), .. })) {
            Leases { leases: on }
        }
        Notes { left_out: kept.left_out() }
    }
}

#[component]
fn Summary(network: Network, leases: Vec<Lease>) -> Element {
    let (first, last) = network.pool;
    let dns: Vec<String> = network.dns.iter().map(|at| at.to_string()).collect();
    rsx! {
        Panel { title: "Summary".to_string(),
            dl { class: "kv",
                dt { "Kind" }
                dd { {kind(&network)} }
                dt { "Range" }
                dd { class: "mono", "{network.subnet}" }
                dt { "Hands out" }
                dd { class: "mono", "{first} to {last}" }
                dt { "In use" }
                dd { {network.in_use(&leases)} }
                dt { "Gateway" }
                dd { class: "mono",
                    {network.gateway.map_or_else(|| "none".to_string(), |at| at.to_string())}
                }
                dt { "DNS" }
                dd { class: "mono",
                    if dns.is_empty() { "none" } else { {dns.join(", ")} }
                }
                dt { "Decision" }
                dd { Led { from: network.cause.path() } }
            }
            for note in network.notes() {
                p { key: "{note}", class: "note", "{note}" }
            }
            WhyByFx { from: network.cause.path() }
        }
    }
}

#[component]
fn Leases(leases: Vec<Lease>) -> Element {
    rsx! {
        Panel { title: "Leases".to_string(),
            if leases.is_empty() {
                p { class: "note", "No virtual machine has a card on it." }
            } else {
                Scroll { label: "Leases",
                    table { class: "table dense",
                        thead {
                            tr {
                                th { "Address" }
                                th { "Virtual machine" }
                                th { "Card" }
                                th { "MAC" }
                                th { "Decision" }
                            }
                        }
                        tbody {
                            for l in leases.iter() {
                                tr { key: "{l.vm}/{l.card}",
                                    td { class: if l.refused.is_some() { "bad" } else { "mono" }, "{l.address()}" }
                                    td {
                                        Link { class: "mono", to: link("vm", &l.vm), "{l.vm}" }
                                    }
                                    td { class: "mono", "{l.card}" }
                                    td { class: "mono",
                                        {l.leased.as_ref().map_or("–", |(mac, _)| mac.as_str()).to_string()}
                                    }
                                    td { Led { from: l.cause.path() } }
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
    use crate::networks::kept;

    #[test]
    fn what_needs_someone_is_first() {
        let kept = kept::sample();
        let names: Vec<String> = sorted(&kept).into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["backend", "older", "house", "vault"]);
        assert_eq!(
            summary(&kept),
            "4 networks, 1 with a card that has no address, 1 not readable."
        );
    }

    #[test]
    fn a_problem_is_a_card_without_an_address_or_a_record_that_is_not_read() {
        let kept = kept::sample();
        let said: Vec<Option<String>> = kept.networks.iter().map(|e| problem(e, &kept)).collect();
        assert_eq!(said[0].as_deref(), Some("1 card has no address"));
        assert_eq!(said[1], None);
        assert!(said[2].as_ref().unwrap().contains("format 2"));
        assert_eq!(said[3], None);
    }

    #[test]
    fn a_network_says_what_carries_it() {
        let kept = kept::sample();
        let of = |n: usize| kind(kept.networks[n].record.as_ref().unwrap());
        assert_eq!(of(0), "private, VLAN 40");
        assert_eq!(of(1), "LAN");
        assert_eq!(of(3), "private, tunnel 4096");
    }
}
