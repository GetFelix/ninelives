//! The pages. Where each one is, in the sidebar and among the tabs, is in
//! `nav.rs`.

mod access;
mod activity;
mod apps;
mod audit;
mod capacity;
pub(crate) mod cluster;
mod connections;
mod create;
mod inputs;
mod library;
mod machines;
mod names;
mod node;
mod overview;
mod programs;
mod records;
mod resource;
mod run;
mod source;
mod start;
mod stats;
mod usage;
mod why;

pub(crate) use access::Access;
pub(crate) use activity::Activity;
pub(crate) use apps::{AppDetail, Apps};
pub(crate) use audit::Audit;
pub(crate) use capacity::Capacity;
pub(crate) use cluster::Cluster;
pub(crate) use connections::Connections;
pub(crate) use create::{Create, CreateVmTemplate, OS_VM_TEMPLATES, OsVmTemplate};
pub(crate) use library::{Entry, Library};
pub(crate) use machines::Machines;
pub(crate) use names::Names;
pub(crate) use node::Node;
pub(crate) use overview::{Overview, needs};
pub(crate) use programs::{Program, Programs};
pub(crate) use resource::{Resource, Resources};
pub(crate) use run::Run;
pub(crate) use start::Start;
pub(crate) use stats::Stats;
pub(crate) use why::Why;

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
        | Route::Cluster {}
        | Route::Capacity {}
        | Route::Stats {}
        | Route::Programs {}
        | Route::Program { .. }
        | Route::Apps {}
        | Route::AppDetail { .. }
        | Route::Connections { .. }
        | Route::Why { .. }
        | Route::Activity {}
        | Route::Run {}
        | Route::Library { .. }
        | Route::Entry { .. }
        | Route::Start { .. }
        | Route::Names { .. }
        | Route::Machines { .. }
        | Route::Node { .. }
        | Route::Audit {} => {
            return None;
        }
        Route::Resources { noun } | Route::Resource { noun, .. } if resource::live(noun) => {
            return None;
        }
        Route::Create { noun } if matches!(noun.as_str(), "vm" | "volume" | "network") => {
            return None;
        }
        Route::CreateVmTemplate { .. } => return None,
        Route::Create { .. } => (
            "Resources",
            "Only virtual machines, volumes and networks can be created from here.",
        ),
        Route::Resources { .. } | Route::Resource { .. } => (
            "Resources",
            "A cluster keeps virtual machines, volumes and networks, and nothing by this name.",
        ),
        Route::Access {} => (
            "Access",
            "It needs Felix's access API, which mission control does not call yet.",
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
                Link { to: Route::Programs {}, "Programs" }
                "."
            }
        }
    }
}

/// The heading every page opens with: where it sits, its title, optional
/// copyable canonical path pill (`#507`), one line on what it answers, and the
/// page's own actions. The cluster and tenant are in the top bar, so the
/// heading repeats them only on a phone, where the bar has no room for them.
#[component]
fn PageHead(
    title: String,
    lede: String,
    #[props(default)] path: Option<String>,
    #[props(default = VNode::empty())] icon: Element,
    #[props(default = VNode::empty())] actions: Element,
) -> Element {
    let is_overview = title == "Mission control";
    let session = use_context::<Signal<Session>>();
    let place = use_context::<Place>();
    let tenant = place.tenant(&session.read()).to_string();
    let crate::shell::Opened(mut opened) = use_context();
    use_effect(use_reactive((&title,), move |(title,)| {
        crate::page::name(if is_overview { "" } else { &title });
        opened.set(title);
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
                div { class: "page-title-row",
                    {icon}
                    div {
                        div { class: "page-title-head",
                            h1 { class: "page-title", {title.clone()} }
                            if let Some(canonical) = path {
                                crate::copy::PathPill { path: canonical }
                            }
                        }
                        p { class: "page-lede", {lede} }
                    }
                }
            }
            div { class: "actions", {actions} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pages_of(noun: &str) -> [Route; 2] {
        let noun = noun.to_string();
        let one = Route::Resource {
            noun: noun.clone(),
            name: "pgdata".to_string(),
        };
        [Route::Resources { noun }, one]
    }

    #[test]
    fn a_cluster_has_no_page_for_a_noun_it_does_not_keep() {
        for route in pages_of("record") {
            let (title, why) = waits(&route).unwrap();
            assert_eq!(title, "Resources", "{route:?}");
            assert!(why.contains("nothing by this name"));
        }
    }

    #[test]
    fn a_clusters_resources_have_pages_and_create_pages() {
        for noun in ["vm", "volume", "network"] {
            for route in pages_of(noun) {
                assert_eq!(waits(&route), None, "{route:?}");
            }
            let create = Route::Create {
                noun: noun.to_string(),
            };
            assert_eq!(waits(&create), None, "{create:?}");
        }
        let unknown = Route::Create {
            noun: "record".to_string(),
        };
        assert!(waits(&unknown).unwrap().1.contains("Only virtual machines"));
    }
}
