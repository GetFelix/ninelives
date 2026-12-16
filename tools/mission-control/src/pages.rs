//! The seven pages, in the sidebar's order.

mod capacity;
mod cluster;
mod overview;
mod run;
mod stats;
mod why;
mod workloads;

pub(crate) use capacity::Capacity;
pub(crate) use cluster::Cluster;
pub(crate) use overview::Overview;
pub(crate) use run::Run;
pub(crate) use stats::Stats;
pub(crate) use why::Why;
pub(crate) use workloads::Workloads;

use dioxus::prelude::*;

use crate::Route;

/// The heading every page opens with: where it sits, its title, one line on
/// what it answers, and the scope chips.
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
                        "lab-west "
                        span { class: "dim", "·" }
                        " getfelix / default"
                    } else {
                        Link { to: Route::Overview {}, "Overview" }
                        " / {title}"
                    }
                }
                h1 { class: "page-title", {title.clone()} }
                p { class: "page-lede", {lede} }
            }
            div { class: "actions",
                Link { class: "chip", to: Route::Overview {}, title: "Cluster", "lab-west ▾" }
                Link {
                    class: "chip",
                    to: Route::Workloads {},
                    title: "Tenant and namespace",
                    "getfelix / default ▾"
                }
                {actions}
            }
        }
    }
}
