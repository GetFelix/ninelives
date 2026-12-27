//! One machine of a cluster: what it says of itself and what it holds. It
//! reads only.

use dioxus::prelude::*;

use crate::data::Workload;
use crate::feed::{Feed, Report, Says};
use crate::names::Thing;
use crate::pages::PageHead;
use crate::pages::machines::found::{MISSING, last_seen, state};
use crate::rows::{self, ShowMore};
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::view::View;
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

#[component]
pub(crate) fn Node(id: String) -> Element {
    let feed = use_context::<Feed>();
    let mut moment = use_context::<Moment>();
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
            p { class: "note", {MISSING} }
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

    rsx! {
        PageHead { title: m.id.clone(), lede: "One machine.".to_string(), actions: back }
        ReadNotice { notice }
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
                                            to: Route::Programs {},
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
        p { class: "note", {MISSING} }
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
