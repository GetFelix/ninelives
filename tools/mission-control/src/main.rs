//! NineLives mission control: one Dioxus app for the browser, the desktop and
//! phones. See docs/components/mission-control.md for what it shows and
//! decision 0012 for why it is built this way.

#![deny(unsafe_code)]

mod access;
#[cfg(all(feature = "desktop", unix))]
mod accessing;
mod alerts;
mod approvals;
mod audit;
#[cfg(all(feature = "desktop", unix))]
mod auditing;
mod chart;
mod connect;
mod copy;
mod data;
mod feed;
#[cfg(all(feature = "desktop", unix))]
mod follow;
mod forward;
mod ha_sim;
mod inputs;
mod library;
mod links;
#[cfg(all(feature = "desktop", unix))]
mod live;
mod names;
mod nav;
mod networks;
mod nodeops;
mod page;
mod pages;
mod peek;
#[cfg(all(feature = "desktop", unix))]
mod peeking;
mod plan;
mod plugins;
mod replay;
mod rfb;
mod rows;
mod run;
#[cfg(all(feature = "desktop", unix))]
mod running;
mod shell;
#[cfg(all(feature = "desktop", unix))]
mod spec;
mod start;
#[cfg(all(feature = "desktop", unix))]
mod starting;
mod teams;
mod telemetry;
mod trail;
#[cfg(all(feature = "desktop", unix))]
mod trouble;
mod ui;
mod view;
mod vm_ops;
mod vms;
mod volumes;
#[cfg(all(feature = "desktop", unix))]
mod walk;
mod wizard;

use dioxus::prelude::*;

use library::find::Find;
use pages::{
    Access, Activity, AppDetail, Apps, Audit, Capacity, Cluster, Connections, Create,
    CreateVmTemplate, Entry, Library, Machines, Names, Node, Overview, Program, Programs, Resource,
    Resources, Run, Start, Stats, Waiting, Why,
};
use shell::Shell;
use view::View;

const TOKENS: Asset = asset!("/assets/tokens.css");
const APP_CSS: Asset = asset!("/assets/app.css");
const INTER: Asset = asset!("/assets/inter-latin.woff2");
const JETBRAINS_MONO: Asset = asset!("/assets/jetbrains-mono-regular.woff2");
/// The brand's horizontal lockup, the 9 mark and the "ninelives" wordmark,
/// copied from docs/brand: one for dark themes, one for light.
pub(crate) const LOGO_DARK: Asset = asset!("/assets/logo-dark.svg");
pub(crate) const LOGO_LIGHT: Asset = asset!("/assets/logo-light.svg");

// dioxus::Routable expands an infallible error branch for multi-query `String`
// routes (`?:from&:like`), which triggers `unreachable_code` on Rust 1.99.
#[allow(unreachable_code)]
mod route {
    use super::*;

    /// Every page, inside the console (top bar, resource tree, request strip).
    #[derive(Routable, Clone, PartialEq, Debug)]
    #[rustfmt::skip]
    pub(crate) enum Route {
        #[layout(Shell)]
            #[route("/")]
            Overview {},
            #[route("/waiting")]
            Waiting {},
            #[route("/cluster")]
            Cluster {},
            #[route("/capacity")]
            Capacity {},
            // Links that use felixd's word open it too.
            #[redirect("/workloads", || Route::Programs {})]
            #[route("/programs")]
            Programs {},
            #[route("/programs/:name")]
            Program { name: String },
            #[route("/apps")]
            Apps {},
            #[route("/apps/:name")]
            AppDetail { name: String },
            // The program whose output to send on, if a person asked for that.
            #[route("/connections?:from")]
            Connections { from: String },
            // The search and category, so what was found is a link (I11).
            #[route("/library?:find")]
            Library { find: Find },
            #[route("/library/:publisher/:name")]
            Entry { publisher: String, name: String },
            // Another program's output to read, as `--in` takes it, and the program
            // whose settings to start with.
            #[route("/library/:publisher/:name/start?:from&:like")]
            Start { publisher: String, name: String, from: String, like: String },
            // The record to follow, as `fx why` takes it.
            #[route("/why?:from")]
            Why { from: String },
            #[route("/run")]
            Run {},
            // A plugin's create wizard, on Run (#334).
            #[route("/run/:noun")]
            Create { noun: String },
            // Pre-filled OS VM template launched from the Library.
            #[route("/run/vm/template/:template")]
            CreateVmTemplate { template: String },
            #[route("/activity")]
            Activity {},
            #[route("/stats")]
            Stats {},
            // The view is the table's filter, sort, columns and grouping, so a
            // view is a link (I11).
            #[route("/machines?:view")]
            Machines { view: View },
            #[route("/machines/:id")]
            Node { id: String },
            // A plugin's resources, by the noun it declares (#334).
            #[route("/r/:noun")]
            Resources { noun: String },
            #[route("/r/:noun/:name")]
            Resource { noun: String, name: String },
            // A path of the tree of names, one segment a part.
            #[route("/names/:..path")]
            Names { path: Vec<String> },
            #[route("/access")]
            Access {},
            #[route("/audit")]
            Audit {},
    }
}

pub(crate) use route::Route;

impl Route {
    /// The page of `path`, as [`names::parts`] reads it.
    pub(crate) fn names(path: &str) -> Route {
        Route::Names {
            path: names::parts(path).unwrap_or_default(),
        }
    }

    /// Why, with no record picked.
    pub(crate) fn why() -> Route {
        Route::Why {
            from: String::new(),
        }
    }
}

/// What every page reads: the moment on the timeline, and the program picked
/// last, so Cluster, Programs and Why agree on it.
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

/// What the page in the desktop window may load and reach: Dioxus's two
/// addresses, the socket it draws over, and the app's styles, images and font.
/// Dioxus answers `dioxus:` with any file the person can open, so what is not
/// named here is what keeps a script in the page from their token. No script is
/// loaded from there either: the error of one that is no script quotes it.
/// Dioxus starts from an inline script and evaluates strings, so those two stay
/// allowed, as they are not in the web build (`csp.txt`). It joins its addresses
/// with a second slash. The policy leaves ways out: docs/threat-model.md, T111.
///
/// `scripts/mission_control_policy.py` tries it in WebKit. On Windows the page is
/// at another address, and this policy would leave it blank.
#[cfg(feature = "desktop")]
const DESKTOP_POLICY: &str = concat!(
    "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval'; ",
    "style-src dioxus://index.html/assets/ 'unsafe-inline'; ",
    "img-src dioxus://index.html/assets/ data:; ",
    "font-src dioxus://index.html/assets/; ",
    "connect-src dioxus://index.html//__events dioxus://index.html//__file_dialog ws://127.0.0.1:*; ",
    "base-uri 'none'; form-action 'none'",
);

/// The web build's page, so the desktop one also says its language. dx fills
/// in the title there; here nothing does.
#[cfg(feature = "desktop")]
fn desktop_page(title: &str) -> String {
    let policy = format!(
        "<head>\n        <meta http-equiv=\"Content-Security-Policy\" content=\"{DESKTOP_POLICY}\">"
    );
    include_str!("../index.html")
        .replace("{app_title}", title)
        .replace("<head>", &policy)
}

/// Minimal macOS menu bar with an Edit submenu so native clipboard shortcuts
/// (`Cmd+C`, `Cmd+V`, `Cmd+X`, `Cmd+A`, `Cmd+Z`) reach WKWebView.
#[cfg(all(feature = "desktop", target_os = "macos"))]
fn desktop_menu() -> Option<dioxus::desktop::muda::Menu> {
    use dioxus::desktop::muda::{Menu, PredefinedMenuItem, Submenu};
    let menu = Menu::new();
    let app = Submenu::new("NineLives", true);
    let _ = app.append_items(&[
        &PredefinedMenuItem::about(None, None),
        &PredefinedMenuItem::separator(),
        &PredefinedMenuItem::hide(None),
        &PredefinedMenuItem::hide_others(None),
        &PredefinedMenuItem::show_all(None),
        &PredefinedMenuItem::separator(),
        &PredefinedMenuItem::quit(None),
    ]);
    let edit = Submenu::new("Edit", true);
    let _ = edit.append_items(&[
        &PredefinedMenuItem::undo(None),
        &PredefinedMenuItem::redo(None),
        &PredefinedMenuItem::separator(),
        &PredefinedMenuItem::cut(None),
        &PredefinedMenuItem::copy(None),
        &PredefinedMenuItem::paste(None),
        &PredefinedMenuItem::select_all(None),
    ]);
    let _ = menu.append(&app);
    let _ = menu.append(&edit);
    Some(menu)
}

#[cfg(all(feature = "desktop", not(target_os = "macos")))]
fn desktop_menu() -> Option<dioxus::desktop::muda::Menu> {
    None
}

/// The desktop window opens at a size where the sidebar and two columns fit.
#[cfg(feature = "desktop")]
fn main() {
    use dioxus::desktop::{Config, LogicalSize, WindowBuilder};
    const TITLE: &str = "NineLives mission control";
    let window = WindowBuilder::new()
        .with_title(TITLE)
        .with_inner_size(LogicalSize::new(1440.0, 900.0))
        .with_min_inner_size(LogicalSize::new(390.0, 600.0));
    let config = Config::new()
        .with_menu(desktop_menu())
        .with_window(window)
        .with_custom_index(desktop_page(TITLE))
        // Asked about addresses that are neither the app's nor the web's, such
        // as `file:`. The app has no link to one.
        .with_navigation_handler(|_| false);
    dioxus::LaunchBuilder::desktop()
        .with_cfg(config)
        .launch(App);
}

#[component]
fn App() -> Element {
    // The first screen, until the person goes on to the console.
    let first = use_signal(connect::first);
    let last = use_signal(|| None);
    let cluster = use_signal(|| None);
    let oidc_session = use_signal(|| None);
    use_context_provider(|| connect::First {
        open: first,
        last,
        cluster,
        oidc_session,
    });
    // Here and not in the console, which goes when the person goes back to the
    // first screen: a request that was sent still gets its answer.
    let starter = start::use_starter(cluster);
    use_context_provider(|| starter);
    let stopper = start::use_stopper(cluster);
    use_context_provider(|| stopper);
    let changer = inputs::use_changer(cluster);
    use_context_provider(|| changer);
    let runner = run::use_runner(cluster);
    use_context_provider(|| runner);
    let vm_actor = vm_ops::use_vm_actor(cluster);
    use_context_provider(|| vm_actor);
    let font = format!(
        "@font-face{{font-family:'Inter';font-style:normal;font-weight:100 900;font-display:swap;src:url('{INTER}') format('woff2')}}\
         @font-face{{font-family:'JetBrains Mono';font-style:normal;font-weight:400 700;font-display:swap;src:url('{JETBRAINS_MONO}') format('woff2')}}"
    );
    rsx! {
        document::Stylesheet { href: TOKENS }
        document::Stylesheet { href: APP_CSS }
        document::Style { {font} }
        if let Some(form) = first() {
            connect::Connect { form }
        } else {
            Console { on: cluster() }
        }
    }
}

/// The console on the cluster `on` names, or on the sample. Going back to the
/// first screen drops it, and with it the connection.
#[component]
fn Console(#[props(!optional)] on: Option<connect::Form>) -> Element {
    let place = use_context_provider(|| {
        on.as_ref()
            .map_or(feed::Place::Sample, connect::Form::place)
    });
    let at = use_signal(|| data::SPAN_S);
    let workload = use_signal(|| place.sample().then(|| "temp-alerts".to_string()));
    use_context_provider(|| Moment { at, workload });
    let initial_session = {
        #[cfg(all(feature = "desktop", unix))]
        {
            if let Some(ref form) = on {
                let oidc = use_context::<connect::First>().oidc_session.peek().clone();
                let live = accessing::initial_live_session(form, oidc);
                let tenant = form.get("FX_TENANT").unwrap_or_default();
                teams::Session::from_live(tenant, live)
            } else {
                teams::Session::new()
            }
        }
        #[cfg(not(all(feature = "desktop", unix)))]
        {
            teams::Session::new()
        }
    };
    use_context_provider(|| match on {
        Some(form) => connect::follow(form),
        None => feed::Feed::sample(page::asked_state().and_then(|s| feed::State::named(&s))),
    });
    let session = use_signal(|| initial_session);
    use_context_provider(|| session);
    let approvals_desk = use_signal(approvals::ApprovalDesk::sample);
    use_context_provider(|| approvals_desk);
    rsx! {
        Router::<Route> {}
    }
}

#[cfg(all(test, feature = "desktop"))]
mod tests {
    use super::*;

    #[test]
    fn the_desktop_policy_names_no_other_computer() {
        let page = desktop_page("a title");
        assert!(page.contains("<title>a title</title>"));
        assert!(page.contains(&format!(
            r#"<meta http-equiv="Content-Security-Policy" content="{DESKTOP_POLICY}">"#
        )));
        let known = [
            "'none'",
            "'unsafe-inline'",
            "'unsafe-eval'",
            "data:",
            "dioxus://index.html/assets/",
            "dioxus://index.html//__events",
            "dioxus://index.html//__file_dialog",
            "ws://127.0.0.1:*",
        ];
        for directive in DESKTOP_POLICY.split(';') {
            for source in directive.split_whitespace().skip(1) {
                assert!(known.contains(&source), "{source}");
            }
        }
        assert!(DESKTOP_POLICY.starts_with("default-src 'none';"));
    }
}
