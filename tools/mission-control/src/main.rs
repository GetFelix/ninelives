//! NineLives mission control: one Dioxus app for the browser, the desktop and
//! phones. See docs/components/mission-control.md for what it shows and
//! decision 0012 for why it is built this way.

#![deny(unsafe_code)]

mod chart;
mod data;
mod pages;
mod shell;
mod ui;

use dioxus::prelude::*;

use pages::{Capacity, Cluster, Overview, Run, Stats, Why, Workloads};
use shell::Shell;

const TOKENS: Asset = asset!("/assets/tokens.css");
const APP_CSS: Asset = asset!("/assets/app.css");
const INTER: Asset = asset!("/assets/inter-latin.woff2");
pub(crate) const MARK: Asset = asset!("/assets/mark.svg");

/// The seven pages, all inside the shell (sidebar and top bar).
#[derive(Routable, Clone, PartialEq, Debug)]
#[rustfmt::skip]
pub(crate) enum Route {
    #[layout(Shell)]
        #[route("/")]
        Overview {},
        #[route("/cluster")]
        Cluster {},
        #[route("/capacity")]
        Capacity {},
        #[route("/workloads")]
        Workloads {},
        #[route("/why")]
        Why {},
        #[route("/run")]
        Run {},
        #[route("/stats")]
        Stats {},
}

/// What every page reads: the moment on the timeline, and the workload picked
/// last, so Cluster, Workloads and Why agree on it.
#[derive(Clone, Copy)]
pub(crate) struct Moment {
    /// Seconds from 13:40:00; `data::SPAN_S` is live.
    pub(crate) at: Signal<u32>,
    pub(crate) workload: Signal<Option<String>>,
}

impl Moment {
    pub(crate) fn live(&self) -> bool {
        *self.at.read() >= data::SPAN_S
    }
}

#[cfg(not(feature = "desktop"))]
fn main() {
    dioxus::launch(App);
}

/// The desktop window opens at a size where the sidebar and two columns fit,
/// with no menu bar: the app has nothing to put in one.
#[cfg(feature = "desktop")]
fn main() {
    use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
    let window = WindowBuilder::new()
        .with_title("NineLives mission control")
        .with_inner_size(LogicalSize::new(1440.0, 900.0))
        .with_min_inner_size(LogicalSize::new(390.0, 600.0));
    dioxus::LaunchBuilder::desktop()
        .with_cfg(Config::new().with_menu(None).with_window(window))
        .launch(App);
}

#[component]
fn App() -> Element {
    let at = use_signal(|| data::SPAN_S);
    let workload = use_signal(|| Some("temp-alerts".to_string()));
    use_context_provider(|| Moment { at, workload });
    let font = format!(
        "@font-face{{font-family:'Inter';font-style:normal;font-weight:100 900;font-display:swap;src:url('{INTER}') format('woff2')}}"
    );
    rsx! {
        document::Title { "NineLives mission control" }
        document::Stylesheet { href: TOKENS }
        document::Stylesheet { href: APP_CSS }
        document::Style { {font} }
        Router::<Route> {}
    }
}
