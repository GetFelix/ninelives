//! One path of the tree of names: the directory at it, or what it is bound
//! to. `fx ls` and `fx cat` on the same path show the same.

use dioxus::prelude::*;

use super::PageHead;
use crate::access::Act;
use crate::copy::CodeBlock;
use crate::feed::{Feed, Place, Read};
use crate::names::{
    self, Bound, Known, Line, Name, Nothing, ReadValueView, Shown, To, ValueTarget,
};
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
        Some("proc") => workloads.notice("programs"),
        Some("app" | "lib" | "net" | "stream" | "sys" | "vol" | "web") => None,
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
            Ok(shown) => rsx! { Found { parts: parts.clone(), shown } },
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
fn Found(parts: Vec<String>, shown: Shown) -> Element {
    let any_bound = shown.lines.iter().any(|l| l.bound.is_some());
    let count = match shown.lines.len() {
        1 => "1 entry".to_string(),
        n => format!("{n} entries"),
    };
    let target = names::value_target(&parts, &shown);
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
        if let Some(val_target) = target {
            NameValuePanel {
                path: shown.path.clone(),
                target: val_target,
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

#[derive(Clone, PartialEq, Eq)]
enum ValueLoad {
    Loading,
    Ready(ReadValueView),
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    Error(String),
}

#[component]
fn NameValuePanel(path: String, target: ValueTarget) -> Element {
    let place = use_context::<Place>();
    let mut refresh = use_signal(|| 0u32);
    let mut state = use_signal(|| ValueLoad::Loading);

    let path_key = path.clone();
    let target_for_fx = target.clone();
    let sample_mode = place.sample();

    #[cfg(feature = "desktop")]
    let first = use_context::<crate::connect::First>();

    use_effect(use_reactive((&path_key, &target_for_fx), move |(p, t)| {
        let _tick = refresh();
        if sample_mode {
            state.set(ValueLoad::Ready(sample_value(&p, &t)));
            return;
        }
        #[cfg(feature = "desktop")]
        {
            let form = first.cluster.read().clone();
            let Some(form) = form else {
                state.set(ValueLoad::Error(
                    "Connect to a cluster to read live values.".to_string(),
                ));
                return;
            };
            state.set(ValueLoad::Loading);
            spawn(async move {
                match crate::starting::read_name_value(form, t).await {
                    Ok(view) => state.set(ValueLoad::Ready(view)),
                    Err(e) => state.set(ValueLoad::Error(e)),
                }
            });
        }
        #[cfg(not(feature = "desktop"))]
        {
            state.set(ValueLoad::Ready(sample_value(&p, &t)));
        }
    }));

    let meta = match state.read().clone() {
        ValueLoad::Loading => "Reading…".to_string(),
        ValueLoad::Ready(ref v) if v.bytes > 0 => {
            format!("{} · {} B · {}", v.format, v.bytes, v.source)
        }
        ValueLoad::Ready(ref v) => format!("{} · {}", v.format, v.source),
        ValueLoad::Error(_) => "Read error".to_string(),
    };

    rsx! {
        Panel { title: "Value", meta,
            div { class: "acts", style: "margin-bottom:10px",
                button {
                    r#type: "button",
                    class: "btn btn-sm",
                    onclick: move |_| refresh.set(refresh().saturating_add(1)),
                    "Refresh"
                }
            }
            match state.read().clone() {
                ValueLoad::Loading => rsx! {
                    p { class: "note", style: "margin:0", "Reading live value from Felix…" }
                },
                ValueLoad::Error(msg) => rsx! {
                    p { class: "note", style: "margin:0;color:var(--bad)", "{msg}" }
                },
                ValueLoad::Ready(v) => rsx! {
                    CodeBlock {
                        code: v.body,
                        aria_label: Some(format!("Copy value of {path}")),
                    }
                },
            }
        }
    }
}

fn sample_value(path: &str, target: &ValueTarget) -> ReadValueView {
    match target {
        ValueTarget::Cache {
            namespace,
            cache,
            key,
        } => {
            let ns = namespace.as_deref().unwrap_or("default");
            let body = format!(
                "{{\n  \"path\": \"{path}\",\n  \"cache\": \"{cache}\",\n  \"key\": \"{key}\",\n  \"namespace\": \"{ns}\",\n  \"note\": \"Connect to a live cluster in Mission Control desktop to inspect the real bytes stored here.\"\n}}"
            );
            let bytes = body.len();
            ReadValueView {
                source: format!("cache {cache} key {key} in {ns} (sample)"),
                format: "JSON".to_string(),
                body,
                bytes,
            }
        }
        ValueTarget::Stream {
            namespace,
            stream,
            filter,
        } => {
            let ns = namespace.as_deref().unwrap_or("default");
            let body = match filter.as_deref() {
                Some(f) => format!(
                    "@0\n{{\n  \"stream\": \"{stream}\",\n  \"namespace\": \"{ns}\",\n  \"filter\": \"{f}\",\n  \"note\": \"Connect to a live cluster in Mission Control desktop to read live records.\"\n}}"
                ),
                None => format!(
                    "@0\n{{\n  \"stream\": \"{stream}\",\n  \"namespace\": \"{ns}\",\n  \"note\": \"Connect to a live cluster in Mission Control desktop to read live records.\"\n}}"
                ),
            };
            let bytes = body.len();
            ReadValueView {
                source: format!("stream {stream} in {ns} (sample)"),
                format: "Stream".to_string(),
                body,
                bytes,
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
                to: Route::Programs {},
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
                            to: Route::Programs {},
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
