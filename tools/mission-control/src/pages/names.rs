//! One path of the tree of names: the directory at it, or what it is bound
//! to. `fx ls` and `fx cat` on the same path show the same.

use dioxus::prelude::*;

use super::PageHead;
use crate::access::Act;
use crate::feed::{Feed, Place, Read};
use crate::names::{self, Bound, Known, Line, Name, Nothing, Shown, To};
use crate::shell::{lost_machines, things_of_machines, things_of_workloads};
use crate::teams::Session;
use crate::ui::{Panel, ReadNotice, Scroll};
use crate::{Moment, Route};

#[component]
pub(crate) fn Names(path: Vec<String>) -> Element {
    let feed = use_context::<Feed>();
    let parts = path;
    let (machines, workloads) = (feed.machines.read(), feed.workloads.read());
    let (vms, bound) = (feed.vms.read(), feed.names.read());
    // As the tree does: machines are not every role's to see.
    let session = use_context::<Signal<Session>>();
    let sample = use_context::<Place>().sample();
    let datacenter = !sample || session.read().may(&Act::Datacenter).is_ok();
    let hosts = machines
        .value()
        .filter(|_| datacenter)
        .map(|m| things_of_machines(m, machines.stale()));
    let lost = machines
        .value()
        .filter(|_| datacenter)
        .map_or(Vec::new(), |m| lost_machines(m));
    let programs = workloads
        .value()
        .map(|w| things_of_workloads(w, workloads.stale()));
    let known = Known {
        machines: hosts.as_deref(),
        lost: &lost,
        vms: vms.value().map(Vec::as_slice),
        workloads: programs.as_deref(),
        bound: bound.value(),
    };
    // What this path is made of, so only its own notice shows.
    let notice = match parts.first().map(String::as_str) {
        Some("node") => machines.notice("machines"),
        Some("vm") => vms.notice("virtual machines"),
        Some("proc") => workloads.notice("workloads"),
        Some("app" | "lib" | "net" | "stream" | "sys" | "vol") => None,
        _ => names_notice(&bound),
    };
    let found = names::show(&parts, &known);
    let title = match &found {
        Ok(shown) => shown.path.clone(),
        Err(Nothing::Absent(_) | Nothing::Lost(_)) => format!("Nothing at /{}", parts.join("/")),
        Err(Nothing::Unread(_)) => format!("/{}, not read", parts.join("/")),
    };
    rsx! {
        PageHead {
            title: if parts.is_empty() { "Names".to_string() } else { title },
            lede: "The tree of names, as you see it.",
        }
        Where { parts: parts.clone() }
        ReadNotice { notice }
        match found {
            Ok(shown) => rsx! { Found { shown } },
            Err(Nothing::Absent(why)) => rsx! {
                Panel { title: "Nothing here",
                    p { "{why}" }
                    p { style: "margin-bottom:0",
                        Link { to: Route::names("/"), "See the whole tree" }
                    }
                }
            },
            Err(Nothing::Lost(id)) => rsx! {
                Panel { title: "Machine lost",
                    p { "{id} stopped reporting. A machine has no path until it reports again." }
                    p { style: "margin-bottom:0",
                        Link { to: Route::names("/node"), "See the machines that report" }
                    }
                }
            },
            // The notice above says why.
            Err(Nothing::Unread(what)) => rsx! {
                Panel { title: "Not known",
                    p { style: "margin:0", "What is here comes from the {what}, which are not read." }
                }
            },
        }
    }
}

/// No line for a name service that holds nothing: the page says that itself.
fn names_notice(bound: &Read<Bound>) -> Option<crate::feed::Notice> {
    bound.notice("names").filter(|_| !bound.current())
}

/// The path, each part a link to its directory.
#[component]
fn Where(parts: Vec<String>) -> Element {
    let mut path = String::new();
    let steps: Vec<(String, String)> = parts
        .iter()
        .map(|p| {
            path.push('/');
            path.push_str(p);
            (p.clone(), path.clone())
        })
        .collect();
    let last = steps.len();
    rsx! {
        nav { class: "path", "aria-label": "Path",
            if last == 0 {
                span { "aria-current": "page", "/" }
            } else {
                Link { to: Route::names("/"), "aria-label": "The whole tree", "/" }
            }
            for (n , (part , path)) in steps.into_iter().enumerate() {
                span { key: "{path}",
                    if n > 0 {
                        span { class: "muted", "/ " }
                    }
                    if n.saturating_add(1) == last {
                        span { "aria-current": "page", "{part}" }
                    } else {
                        Link { to: Route::names(&path), "{part}" }
                    }
                }
            }
        }
    }
}

#[component]
fn Found(shown: Shown) -> Element {
    let any_bound = shown.lines.iter().any(|l| l.bound.is_some());
    let count = match shown.lines.len() {
        1 => "1 entry".to_string(),
        n => format!("{n} entries"),
    };
    rsx! {
        if let Some(name) = shown.bound.clone() {
            BoundTo { name }
        }
        if !shown.lines.is_empty() {
            Panel { title: "Directory", meta: count,
                Scroll { label: "Directory",
                    table { class: "table",
                        thead {
                            tr {
                                th { "Name" }
                                th { "What it is" }
                                if any_bound {
                                    th { "View" }
                                    th { "Bound by" }
                                }
                            }
                        }
                        tbody {
                            for l in shown.lines.iter() {
                                tr { key: "{l.name}",
                                    td { class: "mono",
                                        Leads { line: l.clone() }
                                    }
                                    td { "{l.says}" }
                                    if any_bound {
                                        td {
                                            if let Some(n) = &l.bound {
                                                {view(n)}
                                            }
                                        }
                                        td { class: "mono",
                                            if let Some(n) = &l.bound {
                                                "{n.by}"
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
        if let Some(note) = &shown.note {
            p { class: "note", "{note}" }
        }
        if let Some(fx) = &shown.fx {
            p { class: "note",
                "In a terminal: "
                code { class: "mono", "{fx}" }
            }
        }
    }
}

fn view(name: &Name) -> &'static str {
    match (name.own, name.hides_root) {
        (true, true) => "yours, over everyone's",
        (true, false) => "yours",
        (false, _) => "everyone's",
    }
}

/// A line's name, and where it leads if it leads anywhere.
#[component]
fn Leads(line: Line) -> Element {
    let mut moment = use_context::<Moment>();
    match line.to {
        Some(To::Path(path)) => rsx! {
            Link { to: Route::names(&path), "{line.name}" }
        },
        Some(To::Workload(id)) => rsx! {
            Link {
                to: Route::Workloads {},
                onclick: move |_| moment.workload.set(Some(id.clone())),
                "{line.name}"
            }
        },
        None => rsx! { "{line.name}" },
    }
}

/// What a name is bound to, and who did it.
#[component]
fn BoundTo(name: Name) -> Element {
    let mut moment = use_context::<Moment>();
    let feed = use_context::<Feed>();
    let workload = match &name.target {
        names::Target::Workload(id) => {
            let all = feed.workloads.read();
            let known = all.value().is_some_and(|w| w.iter().any(|w| w.name == *id));
            known.then(|| id.clone())
        }
        _ => None,
    };
    let request = format!("/sys/names.in@{}", name.request);
    rsx! {
        Panel { title: "Bound to",
            dl { class: "kv",
                dt { "Target" }
                dd { class: "mono",
                    if let Some(id) = workload {
                        Link {
                            to: Route::Workloads {},
                            onclick: move |_| moment.workload.set(Some(id.clone())),
                            "{name.target}"
                        }
                    } else {
                        "{name.target}"
                    }
                }
                dt { "View" }
                dd { {view(&name)} }
                dt { "Bound by" }
                dd { class: "mono", "{name.by}" }
                dt { "Request" }
                dd { class: "mono",
                    // The sample has no such record to follow.
                    if feed.whole {
                        "{request}"
                    } else {
                        Link { to: Route::Why { from: request.clone() }, "{request}" }
                    }
                }
            }
            p { class: "note",
                "A name grants nothing. Whether you can read what it is bound to is decided when you do."
            }
        }
    }
}
