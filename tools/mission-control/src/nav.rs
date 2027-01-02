//! Where the pages are: the sidebar's entries, the row of tabs above a page,
//! and the names the search box knows a page by
//! (docs/components/mission-control.md, "Layout").

use crate::Route;
use crate::library::find::Find;
use crate::plugins::{self, Plugin};
use crate::view::View;

/// The page `route` opens: its address without what follows `?`, which a filter
/// changes while the person types.
pub(crate) fn path(route: &Route) -> String {
    let address = route.to_string();
    match address.split_once('?') {
        Some((path, _)) => path.to_string(),
        None => address,
    }
}

/// An entry of the sidebar. The resource types that plugins declare are in
/// groups of their own after Machines, and are not here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Item {
    Overview,
    Waiting,
    Programs,
    Apps,
    Connections,
    Library,
    Run,
    Machines,
    Activity,
    Stats,
    Access,
}

/// The sidebar's groups: a section header name and its entries.
pub(crate) const GROUPS: [(&str, &[Item]); 5] = [
    ("Overview", &[Item::Overview, Item::Waiting]),
    (
        "Workloads & Apps",
        &[
            Item::Programs,
            Item::Apps,
            Item::Connections,
            Item::Library,
            Item::Run,
        ],
    ),
    ("Infrastructure", &[Item::Machines]),
    ("Observability", &[Item::Activity, Item::Stats]),
    ("Security", &[Item::Access]),
];

impl Item {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Item::Overview => "Overview",
            Item::Waiting => "Waiting for you",
            Item::Programs => "Programs",
            Item::Apps => "Apps",
            Item::Connections => "Connections",
            Item::Library => "Library",
            Item::Run => "Run",
            Item::Machines => "Machines",
            Item::Activity => "Activity",
            Item::Stats => "Stats",
            Item::Access => "Access",
        }
    }

    /// Where a press on it goes. For an entry with tabs that is the first.
    pub(crate) fn route(self) -> Route {
        match self {
            Item::Overview => Route::Overview {},
            Item::Waiting => Route::Waiting {},
            Item::Programs => Route::Programs {},
            Item::Apps => Route::Apps {},
            Item::Connections => Route::Connections {
                from: String::new(),
            },
            Item::Library => Route::Library {
                find: Find::default(),
            },
            Item::Run => Route::Run {},
            Item::Machines => Tab::Machines.route(),
            Item::Activity => Tab::Requests.route(),
            Item::Stats => Route::Stats {},
            Item::Access => Route::Access {},
        }
    }

    /// Whether `route` is this entry's page, one of its tabs, or a page opened
    /// from one.
    pub(crate) fn holds(self, route: &Route) -> bool {
        Item::of(route) == Some(self)
    }

    /// The entry `route` is under. A path of the tree of names is under none:
    /// the tree above the entries marks it. Nor is a plugin's resource, which
    /// [`lists`] knows.
    fn of(route: &Route) -> Option<Item> {
        Some(match route {
            Route::Overview {} => Item::Overview,
            Route::Waiting {} => Item::Waiting,
            Route::Programs {} | Route::Program { .. } => Item::Programs,
            Route::Apps {} | Route::AppDetail { .. } => Item::Apps,
            Route::Connections { .. } => Item::Connections,
            Route::Library { .. } | Route::Entry { .. } | Route::Start { .. } => Item::Library,
            Route::Run {} | Route::Create { .. } | Route::CreateVmTemplate { .. } => Item::Run,
            Route::Machines { .. }
            | Route::Node { .. }
            | Route::Cluster {}
            | Route::Capacity {} => Item::Machines,
            Route::Activity {} | Route::Why { .. } | Route::Audit {} => Item::Activity,
            Route::Stats {} => Item::Stats,
            Route::Access {} => Item::Access,
            Route::Resources { .. } | Route::Resource { .. } | Route::Names { .. } => return None,
        })
    }
}

/// Whether `route` is the list of a plugin's resources of this `noun`, or one
/// of them.
pub(crate) fn lists(route: &Route, noun: &str) -> bool {
    matches!(
        route,
        Route::Resources { noun: shown } | Route::Resource { noun: shown, .. } if shown == noun
    )
}

/// Whether `route` lists the requests itself, so the strip at the bottom would
/// only repeat its rows.
pub(crate) fn lists_requests(route: &Route) -> bool {
    matches!(route, Route::Activity {})
}

/// A page that shares its sidebar entry with others.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tab {
    Machines,
    Cluster,
    Capacity,
    Requests,
    Why,
    Audit,
}

const MACHINES: [Tab; 3] = [Tab::Machines, Tab::Cluster, Tab::Capacity];
const ACTIVITY: [Tab; 3] = [Tab::Requests, Tab::Why, Tab::Audit];

impl Tab {
    fn name(self) -> &'static str {
        match self {
            Tab::Machines => "Machines",
            Tab::Cluster => "Cluster",
            Tab::Capacity => "Capacity",
            Tab::Requests => "Requests",
            Tab::Why => "Why",
            Tab::Audit => "Audit",
        }
    }

    fn route(self) -> Route {
        match self {
            Tab::Machines => Route::Machines {
                view: View::default(),
            },
            Tab::Cluster => Route::Cluster {},
            Tab::Capacity => Route::Capacity {},
            Tab::Requests => Route::Activity {},
            Tab::Why => Route::why(),
            Tab::Audit => Route::Audit {},
        }
    }

    /// One machine's page has tabs of its own, and there is only ever one row.
    fn of(route: &Route) -> Option<Tab> {
        match route {
            Route::Machines { .. } => Some(Tab::Machines),
            Route::Cluster {} => Some(Tab::Cluster),
            Route::Capacity {} => Some(Tab::Capacity),
            Route::Activity {} => Some(Tab::Requests),
            Route::Why { .. } => Some(Tab::Why),
            Route::Audit {} => Some(Tab::Audit),
            _ => None,
        }
    }
}

/// The row of tabs above a page.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Row {
    /// What a screen reader calls it.
    pub(crate) label: &'static str,
    pub(crate) tabs: Vec<Link>,
}

/// One tab, as a link.
#[derive(Clone, PartialEq, Debug)]
pub(crate) struct Link {
    pub(crate) name: &'static str,
    pub(crate) to: Route,
    /// It is the page shown.
    pub(crate) on: bool,
}

/// The row of tabs `route` is in, if it is in one.
///
/// The tab that is shown links to the address as it is, with the record or the
/// view in it. The router marks a link as the current page only when the
/// addresses are the same.
pub(crate) fn tabs(route: &Route) -> Option<Row> {
    let shown = Tab::of(route)?;
    let (label, row) = if MACHINES.contains(&shown) {
        ("Pages on machines", MACHINES)
    } else {
        ("Pages on activity", ACTIVITY)
    };
    let link = |tab: Tab| Link {
        name: tab.name(),
        on: tab == shown,
        to: if tab == shown {
            route.clone()
        } else {
            tab.route()
        },
    };
    Some(Row {
        label,
        tabs: row.into_iter().map(link).collect(),
    })
}

/// The page called `name`, in lower case: a name in the sidebar or on a tab, or
/// felixd's word for the programs.
pub(crate) fn named(name: &str, all: &[Plugin]) -> Option<Route> {
    let same = |known: &str| known.eq_ignore_ascii_case(name);
    let items = GROUPS.iter().flat_map(|(_, items)| items.iter());
    if let Some(item) = items.copied().find(|i| same(i.name())) {
        return Some(item.route());
    }
    let mut tabs = MACHINES.into_iter().chain(ACTIVITY);
    if let Some(tab) = tabs.find(|t| same(t.name())) {
        return Some(tab.route());
    }
    if let Some((_, kind)) = plugins::kinds(all).iter().find(|(_, k)| same(k.plural)) {
        return Some(Route::Resources {
            noun: kind.noun.to_string(),
        });
    }
    match name {
        "workloads" => Some(Route::Programs {}),
        "names" => Some(Route::names("/")),
        "waiting" | "approvals" => Some(Route::Waiting {}),
        _ => None,
    }
}

/// What a search finds first.
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum Found {
    /// A program, by its id.
    Program(String),
    Page(Route),
}

/// The program or the page that `q`, in lower case, asks for. A program's
/// whole id goes before a page's name, so one called `audit` can be found, and
/// a page's name before a part of an id, so `run` opens Run although there is a
/// `prune-logs`.
pub(crate) fn search(q: &str, programs: &[&str], all: &[Plugin]) -> Option<Found> {
    let id = q.strip_prefix("/proc/").unwrap_or(q);
    let program = |id: &&str| Found::Program(id.to_string());
    if let Some(whole) = programs.iter().find(|p| p.eq_ignore_ascii_case(id)) {
        return Some(program(whole));
    }
    if let Some(page) = named(q, all) {
        return Some(Found::Page(page));
    }
    programs.iter().find(|p| p.contains(q)).map(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn why(from: &str) -> Route {
        Route::Why {
            from: from.to_string(),
        }
    }

    fn node() -> Route {
        Route::Node {
            id: "worker-1".to_string(),
        }
    }

    /// The tabs of `route` as `name`, or `[name]` for the one shown.
    fn drawn(route: &Route) -> Vec<String> {
        let row = tabs(route).map_or_else(Vec::new, |r| r.tabs);
        row.iter()
            .map(|t| match t.on {
                true => format!("[{}]", t.name),
                false => t.name.to_string(),
            })
            .collect()
    }

    #[test]
    fn the_sidebar_is_in_order_and_each_entry_opens_a_page_it_holds() {
        let names: Vec<&str> = GROUPS
            .iter()
            .flat_map(|(_, items)| items.iter().map(|i| i.name()))
            .collect();
        assert_eq!(
            names,
            [
                "Overview",
                "Waiting for you",
                "Programs",
                "Apps",
                "Connections",
                "Library",
                "Run",
                "Machines",
                "Activity",
                "Stats",
                "Access"
            ]
        );
        for (_, items) in GROUPS {
            for item in items {
                assert!(item.holds(&item.route()), "{item:?}");
            }
        }
    }

    #[test]
    fn an_entry_stays_marked_on_its_tabs_and_on_what_they_open() {
        for route in [
            Route::Cluster {},
            Route::Capacity {},
            node(),
            Route::Machines {
                view: View::decode("q-6c6f7374"),
            },
        ] {
            assert!(Item::Machines.holds(&route), "{route:?}");
            assert!(!Item::Activity.holds(&route), "{route:?}");
        }
        for route in [why(""), why("/sys/intake@4"), Route::Audit {}] {
            assert!(Item::Activity.holds(&route), "{route:?}");
        }
        assert!(Item::Run.holds(&Route::Create {
            noun: "vm".to_string()
        }));
        assert!(Item::Apps.holds(&Route::AppDetail {
            name: "vault".to_string()
        }));
    }

    #[test]
    fn a_plugins_entry_is_marked_on_its_list_and_on_each_resource() {
        let list = Route::Resources {
            noun: "vm".to_string(),
        };
        let one = Route::Resource {
            noun: "vm".to_string(),
            name: "volume".to_string(),
        };
        for route in [list, one] {
            assert!(lists(&route, "vm"));
            assert!(!lists(&route, "volume"));
            assert_eq!(Item::of(&route), None);
        }
    }

    #[test]
    fn only_the_page_of_requests_goes_without_the_strip() {
        assert!(lists_requests(&Route::Activity {}));
        for route in [Item::Overview.route(), why(""), Route::Audit {}] {
            assert!(!lists_requests(&route), "{route:?}");
        }
    }

    #[test]
    fn a_row_has_the_same_tabs_on_each_of_its_pages() {
        assert_eq!(
            drawn(&Item::Machines.route()),
            ["[Machines]", "Cluster", "Capacity"]
        );
        assert_eq!(
            drawn(&Route::Cluster {}),
            ["Machines", "[Cluster]", "Capacity"]
        );
        assert_eq!(
            drawn(&Route::Capacity {}),
            ["Machines", "Cluster", "[Capacity]"]
        );
        assert_eq!(drawn(&Route::Activity {}), ["[Requests]", "Why", "Audit"]);
        assert_eq!(drawn(&why("")), ["Requests", "[Why]", "Audit"]);
        assert_eq!(drawn(&Route::Audit {}), ["Requests", "Why", "[Audit]"]);
    }

    #[test]
    fn a_page_with_tabs_of_its_own_and_one_that_is_alone_have_no_row() {
        for route in [node(), Route::Programs {}, Route::Run {}, Route::Access {}] {
            assert_eq!(tabs(&route), None, "{route:?}");
        }
    }

    #[test]
    fn the_shown_tab_links_to_the_address_as_it_is() {
        for route in [
            why("/proc/stats@41"),
            Route::Machines {
                view: View::decode("q-6c6f7374"),
            },
        ] {
            let row = tabs(&route).unwrap();
            for tab in &row.tabs {
                assert_eq!(tab.on, tab.to == route, "{}", tab.name);
            }
        }
    }

    /// What stands in for a page is under its tab too, by the tab's name.
    #[test]
    fn a_tab_that_waits_for_something_says_so_by_its_own_name() {
        for route in [Route::Cluster {}, Route::Audit {}] {
            for tab in tabs(&route).unwrap().tabs {
                if let Some((title, _)) = crate::pages::waits(&tab.to) {
                    assert_eq!(title, tab.name);
                }
            }
        }
        assert_eq!(crate::pages::waits(&Route::Cluster {}), None);
        assert_eq!(crate::pages::waits(&Route::Capacity {}), None);
        assert_eq!(crate::pages::waits(&Route::Stats {}), None);
        assert_eq!(crate::pages::waits(&node()), None);
        assert_eq!(crate::pages::waits(&Route::Access {}), None);
    }

    #[test]
    fn a_filter_is_not_another_page() {
        for (address, page) in [
            ("/machines?filter=worker", "/machines"),
            ("/library?find=alert", "/library"),
            ("/names/plant", "/names/plant"),
        ] {
            let route = address.parse::<Route>().ok();
            assert_eq!(route.as_ref().map(path).as_deref(), Some(page), "{address}");
        }
    }

    #[test]
    fn the_address_with_felixds_word_opens_programs() {
        for address in ["/workloads", "/workloads?state=ready", "/programs"] {
            let opens = address.parse::<Route>().ok();
            assert_eq!(opens, Some(Route::Programs {}), "{address}");
        }
    }

    #[test]
    fn a_page_is_found_by_the_name_it_shows_and_programs_by_felixds_word() {
        let sample = plugins::sample();
        for (_, items) in GROUPS {
            for item in items {
                let name = item.name().to_lowercase();
                assert_eq!(named(&name, &sample), Some(item.route()), "{name}");
            }
        }
        for (name, route) in [
            ("cluster", Route::Cluster {}),
            ("capacity", Route::Capacity {}),
            ("requests", Route::Activity {}),
            ("why", why("")),
            ("audit", Route::Audit {}),
            ("workloads", Route::Programs {}),
            ("names", Route::names("/")),
            (
                "virtual machines",
                Route::Resources {
                    noun: "vm".to_string(),
                },
            ),
        ] {
            assert_eq!(named(name, &sample), Some(route), "{name}");
        }
        assert_eq!(named("apps", &sample), Some(Route::Apps {}));
        assert_eq!(named("unknown", &sample), None);
        // Nothing of a plugin is found where none is enabled.
        assert_eq!(named("volumes", &[]), None);
        let volumes = Route::Resources {
            noun: "volume".to_string(),
        };
        assert_eq!(named("volumes", &plugins::live()), Some(volumes));
        let networks = Route::Resources {
            noun: "network".to_string(),
        };
        assert_eq!(named("networks", &plugins::live()), Some(networks));
        assert_eq!(named("records", &plugins::live()), None);
    }

    #[test]
    fn a_whole_id_goes_before_a_page_and_a_page_before_a_part_of_an_id() {
        let ids = ["prune-logs", "names", "temp-alerts"];
        let program = |id: &str| Some(Found::Program(id.to_string()));
        assert_eq!(search("names", &ids, &[]), program("names"));
        assert_eq!(search("run", &ids, &[]), Some(Found::Page(Route::Run {})));
        assert_eq!(search("prun", &ids, &[]), program("prune-logs"));
        assert_eq!(
            search("/proc/temp-alerts", &ids, &[]),
            program("temp-alerts")
        );
        // A path names one thing, never a part of its id.
        assert_eq!(search("/proc/temp", &ids, &[]), None);
        assert_eq!(search("/plant", &ids, &[]), None);
        assert_eq!(search("nothing", &ids, &[]), None);
    }
}
