//! The pages, in the sidebar's order.

mod access;
mod audit;
mod capacity;
mod cluster;
mod machines;
mod overview;
mod run;
mod stats;
mod why;
mod workloads;

pub(crate) use access::Access;
pub(crate) use audit::Audit;
pub(crate) use capacity::Capacity;
pub(crate) use cluster::Cluster;
pub(crate) use machines::Machines;
pub(crate) use overview::Overview;
pub(crate) use run::Run;
pub(crate) use stats::Stats;
pub(crate) use why::Why;
pub(crate) use workloads::Workloads;

use dioxus::prelude::*;

use crate::Route;

/// The heading every page opens with: where it sits, its title, one line on
/// what it answers, and the page's own actions. The cluster and tenant are in
/// the top bar, so the heading does not repeat them.
#[component]
fn PageHead(
    title: String,
    lede: String,
    #[props(default = VNode::empty())] actions: Element,
) -> Element {
    let is_overview = title == "Mission control";
    rsx! {
        div { class: "page-head",
            div {
                div { class: "crumbs",
                    if is_overview {
                        "lab-west"
                    } else {
                        Link { to: Route::Overview {}, "Overview" }
                        " / {title}"
                    }
                }
                h1 { class: "page-title", {title.clone()} }
                p { class: "page-lede", {lede} }
            }
            div { class: "actions", {actions} }
        }
    }
}
