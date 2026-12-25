//! The pages, in the sidebar's order.

mod access;
mod audit;
mod capacity;
mod cluster;
mod create;
mod library;
mod machines;
mod names;
mod node;
mod overview;
mod records;
mod resource;
mod run;
mod stats;
mod usage;
mod why;
mod workloads;

pub(crate) use access::Access;
pub(crate) use audit::Audit;
pub(crate) use capacity::Capacity;
pub(crate) use cluster::Cluster;
pub(crate) use create::Create;
pub(crate) use library::{Entry, Library};
pub(crate) use machines::Machines;
pub(crate) use names::Names;
pub(crate) use node::Node;
pub(crate) use overview::{Overview, needs};
pub(crate) use resource::{Resource, Resources};
pub(crate) use run::Run;
pub(crate) use stats::Stats;
pub(crate) use why::Why;
pub(crate) use workloads::Workloads;

use dioxus::prelude::*;

use crate::Route;
use crate::feed::Place;
use crate::teams::Session;
use crate::ui::Panel;

/// What a page waits for before it can show a cluster: its title, and why.
/// `None` is a page the feed fills.
pub(crate) fn waits(route: &Route) -> Option<(&'static str, &'static str)> {
    Some(match route {
        Route::Overview {}
        | Route::Workloads {}
        | Route::Why { .. }
        | Route::Run {}
        | Route::Names { .. } => {
            return None;
        }
        Route::Cluster {} => (
            "Cluster",
            "It replays what each machine held, and nothing reads a cluster's lease history yet.",
        ),
        Route::Capacity {} => (
            "Capacity",
            "It adds up what machines report over time, and no collector keeps that yet.",
        ),
        Route::Stats {} => (
            "Stats",
            "It shows the last day, and no collector keeps that yet.",
        ),
        Route::Create { .. } | Route::Resources { .. } | Route::Resource { .. } => (
            "Resources",
            "Virtual machines, volumes and networks are not managed by a cluster yet.",
        ),
        Route::Library { .. } | Route::Entry { .. } => (
            "Library",
            "It lists what the cluster offers, and the program that keeps that list is not built yet.",
        ),
        Route::Machines { .. } | Route::Node { .. } => (
            "Machines",
            "It drains and reboots machines, and the service that does that is not deployed yet.",
        ),
        Route::Access {} => (
            "Access",
            "It needs Felix's access API, which mission control does not call yet.",
        ),
        Route::Audit {} => (
            "Audit",
            "It needs Felix's audit API, which mission control does not call yet.",
        ),
    })
}

/// Stands in for a page that has nothing real to show.
#[component]
pub(crate) fn NotYet(title: String, why: String) -> Element {
    rsx! {
        PageHead { title, lede: "Not available yet." }
        Panel { title: "Nothing to show from this cluster".to_string(),
            p { {why} }
            p { style: "margin-bottom:0",
                Link { to: Route::Overview {}, "Open Overview" }
                " or "
                Link { to: Route::Workloads {}, "Workloads" }
                "."
            }
        }
    }
}

/// The heading every page opens with: where it sits, its title, one line on
/// what it answers, and the page's own actions. The cluster and tenant are in
/// the top bar, so the heading repeats them only on a phone, where the bar
/// has no room for them.
#[component]
fn PageHead(
    title: String,
    lede: String,
    #[props(default = VNode::empty())] actions: Element,
) -> Element {
    let is_overview = title == "Mission control";
    let session = use_context::<Signal<Session>>();
    let place = use_context::<Place>();
    let tenant = place.tenant(&session.read()).to_string();
    use_effect(use_reactive((&title,), move |(title,)| {
        crate::page::name(if is_overview { "" } else { &title });
    }));
    rsx! {
        div { class: "page-head",
            div {
                div { class: "crumbs",
                    if is_overview {
                        {place.name()}
                    } else {
                        Link { to: Route::Overview {}, "Overview" }
                        " / {title}"
                    }
                    // A phone's top bar has no room for these.
                    span { class: "crumbs-ctx",
                        " · {tenant} "
                        if place.sample() {
                            span { class: "chip new", "Sample data" }
                        }
                    }
                }
                h1 { class: "page-title", {title.clone()} }
                p { class: "page-lede", {lede} }
            }
            div { class: "actions", {actions} }
        }
    }
}
