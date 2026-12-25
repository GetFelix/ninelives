//! The pages, in the sidebar's order.

mod access;
mod audit;
mod capacity;
mod cluster;
mod create;
mod machines;
mod node;
mod overview;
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
pub(crate) use machines::Machines;
pub(crate) use node::Node;
pub(crate) use overview::{Overview, needs};
pub(crate) use resource::{Resource, Resources};
pub(crate) use run::Run;
pub(crate) use stats::Stats;
pub(crate) use why::Why;
pub(crate) use workloads::Workloads;

use dioxus::prelude::*;

use crate::Route;
use crate::teams::Session;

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
    let tenant = use_context::<Signal<Session>>().read().tenant.clone();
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
                    // A phone's top bar has no room for these.
                    span { class: "crumbs-ctx",
                        " · {tenant} "
                        span { class: "chip new", "Sample data" }
                    }
                }
                h1 { class: "page-title", {title.clone()} }
                p { class: "page-lede", {lede} }
            }
            div { class: "actions", {actions} }
        }
    }
}
