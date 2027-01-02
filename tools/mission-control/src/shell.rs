//! The console around every page (design: "Layout"): the top bar with the
//! cluster and tenant, search, the replay position and the signed-in person;
//! the resource tree and the pages on the left; the page, under its row of
//! tabs; and the request strip at the bottom.

use std::collections::BTreeMap;

use dioxus::prelude::*;

use crate::access::{self, Act};
use crate::audit::Outcome;
use crate::connect;
use crate::data::{self, Stand};
use crate::feed::{Feed, Host, Place, Report};
use crate::library;
use crate::names::{self, Known, Nothing, Row, Thing};
use crate::nav::{self, Found, Item};
use crate::teams::{self, Session};
use crate::ui::Scroll;
use crate::view::View;
use crate::{LOGO_DARK, LOGO_LIGHT, Moment, Route};

/// Whether the sidebar Explorer resource tree is expanded. `Auto` shows it on
/// desktop (> 900 px) and keeps it collapsed by default on narrow viewports so
/// the product navigation rail stays uncluttered.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Explorer {
    Auto,
    Open,
    Closed,
}

/// The phone's resource drawer, so a pick in the tree can close it.
#[derive(Clone, Copy)]
struct TreeOpen(Signal<bool>);

/// The title of the page on screen. A link changes the page and leaves the
/// focus where it was, so a screen reader is told the title.
#[derive(Clone, Copy)]
pub(crate) struct Opened(pub(crate) Signal<String>);

#[component]
fn Said() -> Element {
    let Opened(title) = use_context();
    rsx! {
        p { class: "sr", role: "status", "{title}" }
    }
}

fn resource_icon(noun: &str) -> Element {
    let inner = match noun {
        "vm" => rsx! {
            rect { x: "3", y: "4", width: "18", height: "12", rx: "2" }
            path { d: "M8 20h8M12 16v4" }
        },
        "volume" => rsx! {
            ellipse { cx: "12", cy: "6", rx: "7", ry: "3" }
            path { d: "M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6" }
            path { d: "M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3" }
        },
        "network" => rsx! {
            circle { cx: "12", cy: "12", r: "8" }
            path { d: "M4 12h16M12 4a12 12 0 0 1 0 16M12 4a12 12 0 0 0 0 16" }
        },
        _ => rsx! {
            rect { x: "4", y: "3", width: "16", height: "18", rx: "2" }
            path { d: "M8 7h8M8 11h8M8 17h.01" }
        },
    };
    rsx! {
        svg {
            view_box: "0 0 24 24",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.8",
            "aria-hidden": "true",
            {inner}
        }
    }
}

fn icon(which: Item) -> Element {
    let attrs = |inner: Element| {
        rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.8",
                "aria-hidden": "true",
                {inner}
            }
        }
    };
    attrs(match which {
        Item::Overview => rsx! {
            rect { x: "3", y: "3", width: "7", height: "7", rx: "2" }
            rect { x: "14", y: "3", width: "7", height: "7", rx: "2" }
            rect { x: "3", y: "14", width: "7", height: "7", rx: "2" }
            rect { x: "14", y: "14", width: "7", height: "7", rx: "2" }
        },
        Item::Waiting => rsx! {
            circle { cx: "12", cy: "12", r: "9" }
            path { d: "M9 12l2 2 4-4" }
        },
        Item::Programs => rsx! {
            path { d: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01" }
        },
        Item::Apps => rsx! {
            path { d: "M12 3l8 4.5v9L12 21l-8-4.5v-9L12 3z" }
            path { d: "M12 12l8-4.5M12 12v9M12 12L4 7.5" }
        },
        Item::Connections => rsx! {
            rect { x: "3", y: "4", width: "7", height: "6", rx: "2" }
            rect { x: "14", y: "14", width: "7", height: "6", rx: "2" }
            path { d: "M10 7h3.5a2 2 0 0 1 2 2v5" }
        },
        Item::Library => rsx! {
            path { d: "M5 4v16M10 4v16M14.5 4.5l4.5 15" }
        },
        Item::Run => rsx! {
            path { d: "M7 5l12 7-12 7z" }
        },
        Item::Stats => rsx! {
            path { d: "M5 20V11M10 20V5M15 20v-7M20 20V9" }
        },
        Item::Machines => rsx! {
            rect { x: "4", y: "3", width: "16", height: "18", rx: "2" }
            path { d: "M8 7h8M8 11h8M8 17h.01" }
        },
        Item::Access => rsx! {
            circle { cx: "9", cy: "8", r: "3" }
            path { d: "M3 20c0-3.3 2.7-6 6-6s6 2.7 6 6M16 11l2 2 4-4" }
        },
        Item::Activity => rsx! {
            path { d: "M3 12h4l3-7 4 14 3-7h4" }
        },
    })
}

/// One machine's node page.
fn machine_link(id: &str) -> Route {
    Route::Node { id: id.to_string() }
}

/// What picking an item in the Command Palette (`Ctrl+K` / `/`) does.
#[derive(Clone, PartialEq, Debug)]
enum PaletteTarget {
    Go(Route),
    Program(String),
    ToggleTheme,
}

/// One row shown inside the frosted-glass Command Palette.
#[derive(Clone, PartialEq)]
struct PaletteItem {
    group: &'static str,
    kind: &'static str,
    label: String,
    sub: String,
    target: PaletteTarget,
}

/// Builds the filtered Command Palette items for query `raw_query`.
/// When empty, shows Quick Actions; when non-empty, ranks matching cluster
/// resources ahead of matching Quick Actions so pressing Enter on a resource
/// name jumps straight to it.
fn build_palette(
    raw_query: &str,
    workloads: &[data::Workload],
    machines: &[Host],
    vms: &[Thing],
    volumes: &[String],
    networks: &[String],
    light_theme: bool,
) -> Vec<PaletteItem> {
    let q = raw_query.trim().to_lowercase();
    let actions = vec![
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Waiting for you (Approvals)".to_string(),
            sub: "Review and answer pending human-in-the-loop questions".to_string(),
            target: PaletteTarget::Go(Route::Waiting {}),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Create VM".to_string(),
            sub: "Launch a new virtual machine".to_string(),
            target: PaletteTarget::Go(Route::Create {
                noun: "vm".to_string(),
            }),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Start an app from Library".to_string(),
            sub: "Browse ready-to-run apps and programs".to_string(),
            target: PaletteTarget::Go(Route::Library {
                find: Default::default(),
            }),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Run a Wasm program".to_string(),
            sub: "Submit a custom deterministic module".to_string(),
            target: PaletteTarget::Go(Route::Run {}),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Cluster & Telemetry Stats".to_string(),
            sub: "Metrics, input lag, and admission stats".to_string(),
            target: PaletteTarget::Go(Route::Stats {}),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Action",
            label: "Activity & Audit".to_string(),
            sub: "Request log and admission history".to_string(),
            target: PaletteTarget::Go(Route::Audit {}),
        },
        PaletteItem {
            group: "Quick actions",
            kind: "Theme",
            label: if light_theme {
                "Switch to Midnight Sky dark theme".to_string()
            } else {
                "Switch to Solarized Light theme".to_string()
            },
            sub: "Toggle Midnight Sky dark / Solarized Light appearance".to_string(),
            target: PaletteTarget::ToggleTheme,
        },
    ];
    if q.is_empty() {
        return actions;
    }

    let mut out = Vec::new();
    const MAX_RESOURCES: usize = 10;
    for w in workloads {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if w.name.to_lowercase().contains(&q) {
            out.push(PaletteItem {
                group: "Resources",
                kind: "Program",
                label: w.name.clone(),
                sub: format!("{} · {}", w.state, w.holder),
                target: PaletteTarget::Program(w.name.clone()),
            });
        }
    }
    for m in machines {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if m.id.to_lowercase().contains(&q) {
            out.push(PaletteItem {
                group: "Resources",
                kind: "Machine",
                label: m.id.clone(),
                sub: if m.lost {
                    "stopped reporting".to_string()
                } else {
                    m.word.clone()
                },
                target: PaletteTarget::Go(machine_link(&m.id)),
            });
        }
    }
    for vm in vms {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if !vm.id.is_empty() && vm.id.to_lowercase().contains(&q) {
            out.push(PaletteItem {
                group: "Resources",
                kind: "VM",
                label: vm.id.clone(),
                sub: vm.says.clone(),
                target: PaletteTarget::Go(Route::Resource {
                    noun: "vm".to_string(),
                    name: vm.id.clone(),
                }),
            });
        }
    }
    for vol in volumes {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if vol.to_lowercase().contains(&q) {
            out.push(PaletteItem {
                group: "Resources",
                kind: "Volume",
                label: vol.clone(),
                sub: "block volume".to_string(),
                target: PaletteTarget::Go(Route::Resource {
                    noun: "volume".to_string(),
                    name: vol.clone(),
                }),
            });
        }
    }
    for net in networks {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if net.to_lowercase().contains(&q) {
            out.push(PaletteItem {
                group: "Resources",
                kind: "Network",
                label: net.clone(),
                sub: "virtual network".to_string(),
                target: PaletteTarget::Go(Route::Resource {
                    noun: "network".to_string(),
                    name: net.clone(),
                }),
            });
        }
    }
    for entry in library::sample() {
        if out.len() >= MAX_RESOURCES {
            break;
        }
        if entry.name.to_lowercase().contains(&q)
            || entry.id.name.to_lowercase().contains(&q)
            || entry.summary.to_lowercase().contains(&q)
        {
            out.push(PaletteItem {
                group: "Library",
                kind: "Library",
                label: entry.name.clone(),
                sub: entry.summary.clone(),
                target: PaletteTarget::Go(library::page(&entry)),
            });
        }
    }
    for a in actions {
        if a.label.to_lowercase().contains(&q) || a.sub.to_lowercase().contains(&q) {
            out.push(a);
        }
    }
    out
}

/// How the resource tree groups what it shows.
#[derive(Clone, Copy, PartialEq)]
enum TreeBy {
    /// The tree of names, as `fx ls` lists it.
    Name,
    Machine,
    State,
    Pool,
    Tag,
    Tenant,
}

/// The machines that report, as the tree of names lists them.
pub(crate) fn things_of_machines(hosts: &[Host], stale: bool) -> Vec<Thing> {
    let reporting = hosts.iter().filter(|h| !h.lost);
    reporting
        .map(|h| Thing {
            id: h.id.clone(),
            says: h.word.clone(),
            dot: if stale { "dim" } else { "ok" },
            host: None,
        })
        .collect()
}

/// The machines that stopped reporting.
pub(crate) fn lost_machines(hosts: &[Host]) -> Vec<String> {
    let lost = hosts.iter().filter(|h| h.lost);
    lost.map(|h| h.id.clone()).collect()
}

/// The workloads, as the tree of names lists them: by id.
pub(crate) fn things_of_workloads(all: &[data::Workload], stale: bool) -> Vec<Thing> {
    let mut all: Vec<Thing> = all
        .iter()
        .map(|w| {
            let (dot, says) = seen_as(w, stale);
            Thing {
                id: w.name.clone(),
                says: says.to_string(),
                dot,
                host: None,
            }
        })
        .collect();
    all.sort_by(|a, b| a.id.cmp(&b.id));
    all
}

/// Where a workload stands. An old list does not say one is well now.
fn seen_as(w: &data::Workload, stale: bool) -> (&'static str, &'static str) {
    match workload_state(w) {
        ("ok", _) if stale => ("dim", "not current"),
        state => state,
    }
}

/// What machine `id` held at second `at`, of the workloads the person may see.
fn held(id: &str, at: u32, seen: &[data::Workload]) -> Vec<String> {
    let held = data::held(id, at).unwrap_or_default();
    held.into_iter()
        .filter(|(name, _)| seen.iter().any(|w| w.name == *name))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// What each machine holds now, from one pass over the list.
fn holdings(workloads: &[data::Workload]) -> BTreeMap<&str, Vec<&data::Workload>> {
    let mut by: BTreeMap<&str, Vec<&data::Workload>> = BTreeMap::new();
    for w in workloads {
        by.entry(w.holder.as_str()).or_default().push(w);
    }
    by
}

/// At most `most` of the rows under a heading, and how many are left out. When
/// some are, those that need attention are kept first.
fn drawn_under<T>(
    rows: impl IntoIterator<Item = T>,
    most: usize,
    needs: impl Fn(&T) -> bool,
) -> (Vec<T>, usize) {
    let mut rows: Vec<T> = rows.into_iter().collect();
    let left = rows.len().saturating_sub(most);
    if left > 0 {
        rows.sort_by_key(|row| !needs(row));
        rows.truncate(most);
    }
    (rows, left)
}

fn attention(w: &data::Workload) -> bool {
    matches!(workload_state(w).0, "bad" | "warn")
}

/// The headings `hosts` are listed under, in the order they first appear.
fn groups(hosts: &[Host]) -> Vec<String> {
    let mut all: Vec<String> = Vec::new();
    for h in hosts {
        if !all.contains(&h.group) {
            all.push(h.group.clone());
        }
    }
    all
}

/// The pool a machine belongs to: its explicit `pool=` label if reported, else
/// its role/group heading, else inferred from what it claims or serves.
fn pool_of_host(host: &Host) -> String {
    if let Report::Read(says) = &host.report {
        for label in &says.labels {
            if let Some(pool) = label.strip_prefix("pool=").map(str::trim)
                && !pool.is_empty()
            {
                return pool.to_string();
            }
        }
        if !host.group.is_empty() && host.group != "Machines" {
            return host.group.clone();
        }
        for label in &says.labels {
            if let Some(role) = label.strip_prefix("role=").map(str::trim)
                && !role.is_empty()
            {
                return role.to_string();
            }
        }
        if says.claims == "system" {
            return "core".to_string();
        }
        if says.serves.iter().any(|s| s.contains("vm/driver")) {
            return "compute".to_string();
        }
        if says.serves.iter().any(|s| s.contains("volume/provider")) {
            return "storage".to_string();
        }
    } else if !host.group.is_empty() && host.group != "Machines" {
        return host.group.clone();
    }
    "default".to_string()
}

/// Items grouped under one pool heading in the resource tree.
struct PoolGroup<'a> {
    name: String,
    hosts: Vec<&'a Host>,
    vms: Vec<&'a Thing>,
    workloads: Vec<&'a data::Workload>,
}

fn pool_entry<'a, 'b>(
    groups: &'b mut BTreeMap<String, PoolGroup<'a>>,
    pool: String,
) -> &'b mut PoolGroup<'a> {
    groups.entry(pool.clone()).or_insert_with(|| PoolGroup {
        name: pool,
        hosts: Vec::new(),
        vms: Vec::new(),
        workloads: Vec::new(),
    })
}

/// Groups machines, VMs, and programs by pool, with unplaced items last.
fn pools_of<'a>(
    hosts: &'a [Host],
    vms: &'a [Thing],
    workloads: &'a [data::Workload],
    datacenter: bool,
) -> Vec<PoolGroup<'a>> {
    let mut host_pool: BTreeMap<&str, String> = BTreeMap::new();
    let mut groups: BTreeMap<String, PoolGroup<'a>> = BTreeMap::new();
    for h in hosts {
        let pool = pool_of_host(h);
        host_pool.insert(h.id.as_str(), pool.clone());
        if datacenter {
            pool_entry(&mut groups, pool).hosts.push(h);
        }
    }
    for vm in vms.iter().filter(|v| !v.id.is_empty()) {
        let pool = vm
            .host
            .as_deref()
            .and_then(|id| host_pool.get(id))
            .cloned()
            .unwrap_or_else(|| "Unplaced".to_string());
        pool_entry(&mut groups, pool).vms.push(vm);
    }
    for w in workloads {
        let pool = host_pool
            .get(w.holder.as_str())
            .cloned()
            .unwrap_or_else(|| "Unplaced".to_string());
        pool_entry(&mut groups, pool).workloads.push(w);
    }
    let unplaced = groups.remove("Unplaced");
    let mut out: Vec<PoolGroup<'a>> = groups.into_values().collect();
    if let Some(u) = unplaced {
        out.push(u);
    }
    out
}

/// Tags carried by a machine (its reported `key=value` labels, sorted and unique).
fn tags_of_host(host: &Host) -> Vec<String> {
    let Report::Read(says) = &host.report else {
        return Vec::new();
    };
    let mut tags: Vec<String> = says
        .labels
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    tags.sort();
    tags.dedup();
    tags
}

/// Tags carried by a program (`system` for system workloads, `app=<entry>` for
/// library-started programs).
fn tags_of_workload(w: &data::Workload) -> Vec<String> {
    let mut tags = Vec::new();
    if w.system {
        tags.push("system".to_string());
    }
    if let Some(entry) = &w.ties.entry {
        tags.push(format!("app={entry}"));
    }
    tags
}

/// Items grouped under one tag heading in the resource tree.
struct TagGroup<'a> {
    tag: String,
    hosts: Vec<&'a Host>,
    vms: Vec<&'a Thing>,
    workloads: Vec<&'a data::Workload>,
}

fn tag_entry<'a, 'b>(
    groups: &'b mut BTreeMap<String, TagGroup<'a>>,
    tag: String,
) -> &'b mut TagGroup<'a> {
    groups.entry(tag.clone()).or_insert_with(|| TagGroup {
        tag,
        hosts: Vec::new(),
        vms: Vec::new(),
        workloads: Vec::new(),
    })
}

/// Groups machines, VMs, and programs by tag, with `"Untagged"` last.
fn by_tag<'a>(
    hosts: &'a [Host],
    vms: &'a [Thing],
    workloads: &'a [data::Workload],
    datacenter: bool,
) -> Vec<TagGroup<'a>> {
    let mut host_tags: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut groups: BTreeMap<String, TagGroup<'a>> = BTreeMap::new();
    for h in hosts {
        let tags = tags_of_host(h);
        host_tags.insert(h.id.as_str(), tags.clone());
        if datacenter {
            if tags.is_empty() {
                tag_entry(&mut groups, "Untagged".to_string()).hosts.push(h);
            } else {
                for tag in tags {
                    tag_entry(&mut groups, tag).hosts.push(h);
                }
            }
        }
    }
    for vm in vms.iter().filter(|v| !v.id.is_empty()) {
        let tags = vm
            .host
            .as_deref()
            .and_then(|id| host_tags.get(id))
            .cloned()
            .unwrap_or_default();
        if tags.is_empty() {
            tag_entry(&mut groups, "Untagged".to_string()).vms.push(vm);
        } else {
            for tag in tags {
                tag_entry(&mut groups, tag).vms.push(vm);
            }
        }
    }
    for w in workloads {
        let tags = tags_of_workload(w);
        if tags.is_empty() {
            tag_entry(&mut groups, "Untagged".to_string())
                .workloads
                .push(w);
        } else {
            for tag in tags {
                tag_entry(&mut groups, tag).workloads.push(w);
            }
        }
    }
    let untagged = groups.remove("Untagged");
    let mut out: Vec<TagGroup<'a>> = groups.into_values().collect();
    if let Some(u) = untagged {
        out.push(u);
    }
    out
}

/// What the button in the top bar says of the moment on screen.
struct Position {
    mode: &'static str,
    time: String,
    title: String,
    live: bool,
}

/// Only the whole sample has a timeline to look back along. A cluster is
/// shown as it is now, or not live when something is old or missing.
fn position(whole: bool, current: bool, at: u32) -> Position {
    let (mode, time, title, live) = match (whole, current) {
        (false, false) => (
            "NOT LIVE",
            String::new(),
            "Something here is old, missing or still being read. Press for Overview, which says what"
                .to_string(),
            false,
        ),
        (false, true) => (
            "LIVE",
            String::new(),
            "Following the cluster as it changes. Press for Overview".to_string(),
            true,
        ),
        (true, _) if at >= data::SPAN_S => (
            "LIVE",
            "14:05:00".to_string(),
            "Following the log as it is written".to_string(),
            true,
        ),
        (true, _) => (
            "REPLAY",
            data::clock(at),
            format!(
                "Showing the cluster as the log stood at {}; press to return to live",
                data::clock(at)
            ),
            false,
        ),
    };
    Position {
        mode,
        time,
        title,
        live,
    }
}

/// Where a workload stands, for the tree's dots and its state grouping.
fn workload_state(w: &data::Workload) -> (&'static str, &'static str) {
    match w.stand {
        Stand::NeedsYou => ("bad", "needs you"),
        Stand::Runs | Stand::Waits if w.misses_data() => ("warn", "no data"),
        Stand::Runs if w.falls_behind() => ("warn", "behind"),
        // Whether it keeps up is not known.
        Stand::Runs if w.may_be_behind() => ("ok", "running"),
        Stand::Runs => ("ok", "ok"),
        Stand::Waits => ("dim", "waiting"),
        Stand::Stopped => ("dim", "stopped"),
        Stand::Unknown => ("dim", "not known"),
    }
}

/// Plain-language tooltip explaining a sidebar status label.
fn status_tip(word: &str) -> &str {
    match word {
        "ok" => "Running and caught up on its inputs",
        "running" => "Running (input lag not yet measured on all inputs)",
        "behind" => "Running, but falling behind its inputs",
        "no data" => "An expected input stream has stopped arriving",
        "needs you" => "Needs operator attention",
        "waiting" => "Waiting to be placed on a machine",
        "stopped" => "Stopped",
        _ => word,
    }
}

const DEFAULT_SIDEBAR_W: i32 = 224;
const MIN_SIDEBAR_W: i32 = 180;
const MAX_SIDEBAR_W: i32 = 520;

#[component]
pub(crate) fn Shell() -> Element {
    let mut moment = use_context::<Moment>();
    let mut session = use_context::<Signal<Session>>();
    let go = use_navigator();
    let route = use_route::<Route>();
    // The search field keeps its own text (no `value`): the desktop webview gets
    // a render a moment after a key, and would put back what was there before
    // the next one. A new field, by its number, is how it is emptied.
    let mut query = use_signal(String::new);
    let mut searches = use_signal(|| 0u32);
    let mut miss = use_signal(|| false);
    let mut tree_by = use_signal(|| TreeBy::Name);
    let turned = use_signal(BTreeMap::<String, bool>::new);
    let mut tree_open = use_signal(|| false);
    let mut sidebar_w = use_signal(|| DEFAULT_SIDEBAR_W);
    let mut resizing = use_signal(|| false);
    let mut strip_open = use_signal(|| false);
    let mut explorer = use_signal(|| Explorer::Auto);
    let mut search_open = use_signal(|| false);
    let mut palette_open = use_signal(|| false);
    let mut palette_idx = use_signal(|| 0usize);
    let mut suppress_palette = use_signal(|| false);
    let mut light_theme = use_signal(|| false);
    let mut products_open = use_signal(|| false);
    let mut bell_open = use_signal(|| false);
    use_context_provider(|| TreeOpen(tree_open));
    let opened = use_signal(String::new);
    use_context_provider(|| Opened(opened));
    let mut page = use_signal(|| None::<std::rc::Rc<MountedData>>);
    let mut console = use_signal(|| None::<std::rc::Rc<MountedData>>);
    // Another page opens at its top, not as far down as the last one was. Wide
    // windows scroll the page, and a phone scrolls the whole console.
    use_effect(use_reactive((&nav::path(&route),), move |_| {
        spawn(async move {
            let (page, console) = (page.peek().clone(), console.peek().clone());
            // Failing to scroll leaves the page where it was.
            if let Some(page) = page {
                let top = dioxus::html::geometry::PixelsVector2D::zero();
                let _ = page.scroll(top, ScrollBehavior::Instant).await;
            }
            if let Some(console) = console {
                let _ = console.scroll_to(ScrollBehavior::Instant).await;
            }
        });
    }));

    // Keys: [ and ] step the timeline, L goes back to live, Ctrl K jumps to
    // the search box. They work wherever focus is, except while typing.
    let whole = use_context::<Feed>().whole;
    use_hook(move || {
        crate::page::on_key(move |key| {
            if !whole {
                return;
            }
            let now = *moment.at.peek();
            let next = match key {
                "[" => now.saturating_sub(30),
                "]" => now.saturating_add(30).min(data::SPAN_S),
                _ => data::SPAN_S,
            };
            moment.at.set(next);
        });
    });

    let feed = use_context::<Feed>();
    let pending_approvals = use_context::<Signal<crate::approvals::ApprovalDesk>>()
        .read()
        .pending_count();
    let read = feed.machines.read();
    let machines = read.value().cloned().unwrap_or_default();
    let machines_known = read.value().is_some();
    let machines_stale = read.stale();
    let machines_notice = read.notice("machines");
    drop(read);
    let healthy = if machines_known && !machines_stale {
        "ok"
    } else {
        "dim"
    };
    let any_lost = machines.iter().any(|m| m.lost);
    let known_machines = machines.clone();
    let read = feed.workloads.read();
    let workloads = read.value().cloned().unwrap_or_default();
    let workloads_known = read.value().is_some();
    let workloads_stale = read.stale();
    let workloads_notice = read.notice("programs");
    drop(read);
    let known = workloads.clone();
    let (plugins, resources) = if feed.whole {
        (crate::plugins::sample(), crate::plugins::objects())
    } else {
        (crate::plugins::live(), Vec::new())
    };
    let kinds = plugins.clone();
    let reporting = things_of_machines(&machines, machines_stale);
    let programs = things_of_workloads(&workloads, workloads_stale);
    let lost = lost_machines(&machines);

    let (reporting_now, programs_now) = (reporting.clone(), programs.clone());
    let lost_now = lost.clone();
    let jump = use_callback(move |()| {
        let q = query.read().trim().to_lowercase();
        if q.is_empty() {
            return;
        }
        let ids: Vec<&str> = known.iter().map(|w| w.name.as_str()).collect();
        if let Some(found) = nav::search(&q, &ids, &kinds) {
            let page = match found {
                Found::Program(id) => {
                    moment.workload.set(Some(id.clone()));
                    Route::Program { name: id }
                }
                Found::Page(page) => page,
            };
            go.push(page);
        } else if q.starts_with('/') && !q.contains('@') {
            let vms = feed.vms.peek();
            let bound = feed.names.peek();
            let all = Known {
                machines: machines_known.then_some(reporting_now.as_slice()),
                lost: &lost_now,
                vms: vms.value().map(Vec::as_slice),
                workloads: workloads_known.then_some(programs_now.as_slice()),
                bound: bound.value(),
            };
            match names::parts(&q).map(|p| names::show(&p, &all)) {
                // The page of a lost machine says that it is.
                Some(Ok(_) | Err(Nothing::Lost(_))) => {
                    go.push(Route::names(&q));
                }
                _ => {
                    miss.set(true);
                    return;
                }
            }
        } else if let Some(m) = known_machines.iter().find(|m| m.id.contains(q.as_str())) {
            go.push(machine_link(&m.id));
        } else if q.contains('@') {
            // Elsewhere than at a record, Why says how to write one.
            let from = crate::trail::place(&query.peek()).unwrap_or_default();
            go.push(Route::Why { from });
        } else if let Some(entry) = library::named(&q) {
            go.push(entry);
        } else {
            miss.set(true);
            return;
        }
        query.set(String::new());
        let n = *searches.peek();
        searches.set(n.wrapping_add(1));
        miss.set(false);
    });

    let at = *moment.at.read();
    let live = !feed.whole || moment.live();
    let Position {
        mode: pos_mode,
        time: pos_time,
        title: pos_title,
        live: live_dot,
    } = position(feed.whole, feed.current(), at);
    // A phone shows the position to the minute; the seconds stay on wider screens.
    let (pos_hm, pos_sec) = match pos_time.rsplit_once(':') {
        Some((hm, sec)) => (hm.to_string(), format!(":{sec}")),
        None => (pos_time.clone(), String::new()),
    };
    // With no time to show, a phone shows the word instead.
    let pos_class = if pos_hm.is_empty() { "pos bare" } else { "pos" };
    let replays_here = matches!(route, Route::Cluster {} | Route::Why { .. });

    let s = session.read().clone();
    let tenants = teams::tenants();
    let roles = access::templates(&s.scope());
    let place = use_context::<Place>();
    let tenant = place.tenant(&s).to_string();
    // On a cluster the token decides, and a refused read says so.
    let datacenter = !place.sample() || s.may(&Act::Datacenter).is_ok();
    let role_name = roles
        .iter()
        .find(|t| t.id == s.role)
        .map(|t| t.name)
        .unwrap_or("no role");
    let initial = s.who.chars().next().unwrap_or('?').to_ascii_uppercase();
    let needs = crate::pages::needs(&feed);
    let needs_you = needs.items.len();
    let needs_verb = if needs_you == 1 { "needs" } else { "need" };
    let (needs_title, needs_label) = if needs.sure {
        (
            format!("Operations & alerts · {needs_you} {needs_verb} you"),
            format!("Operations and alerts, {needs_you} {needs_verb} you"),
        )
    } else {
        (
            "Operations & alerts · count may be incomplete while reading".to_string(),
            format!("Operations and alerts, {needs_you} {needs_verb} you, count may be incomplete"),
        )
    };
    let needs_count = match (needs_you, needs.sure) {
        (n, true) => n.to_string(),
        (0, false) => "?".to_string(),
        (n, false) => format!("{n}?"),
    };
    let seen_as = |w: &data::Workload| seen_as(w, workloads_stale);
    let by_holder = if !feed.whole && tree_by() == TreeBy::Machine {
        holdings(&workloads)
    } else {
        BTreeMap::new()
    };
    let held_by = |id: &str| -> (Vec<String>, usize) {
        if feed.whole {
            // The sample's machines hold a few each.
            return (held(id, at, &workloads), 0);
        }
        let all = by_holder.get(id).into_iter().flatten().copied();
        let (shown, left) = drawn_under(all, names::MOST, |w| attention(w));
        (shown.into_iter().map(|w| w.name.clone()).collect(), left)
    };

    // A token is for one tenant, so a cluster has none to group by.
    let tree_groupings = [
        (TreeBy::Name, "Name"),
        (TreeBy::Machine, "Machine"),
        (TreeBy::State, "State"),
        (TreeBy::Pool, "Pool"),
        (TreeBy::Tag, "Tag"),
        (TreeBy::Tenant, "Tenant"),
    ]
    .into_iter()
    .filter(|(by, _)| place.sample() || *by != TreeBy::Tenant);
    let vm_things: Vec<Thing> = feed.vms.read().value().cloned().unwrap_or_default();
    let named = {
        let (vms, bound) = (feed.vms.read(), feed.names.read());
        let known = Known {
            machines: (machines_known && datacenter).then_some(reporting.as_slice()),
            lost: &lost,
            vms: vms.value().map(Vec::as_slice),
            workloads: workloads_known.then_some(programs.as_slice()),
            bound: bound.value(),
        };
        names::rows(&known, &turned.read())
    };
    let tree_notices = feed.tree_notices();
    let any_dim = workloads.iter().any(|w| workload_state(w).0 == "dim");
    let tree_states = [
        ("bad", "Needs you"),
        ("warn", "Behind"),
        ("ok", "Healthy"),
        ("dim", "Not running or not known"),
    ]
    .into_iter()
    .filter(move |(cls, _)| *cls != "dim" || any_dim);

    // The request strip: requests made in this tenant, newest first.
    let read = feed.requests.read();
    let requests = read.value().cloned().unwrap_or_default();
    let requests_known = read.value().is_some();
    let requests_stale = read.stale();
    let requests_notice = read.notice("requests");
    drop(read);
    let refused = requests
        .iter()
        .filter(|e| e.outcome == Outcome::Refused)
        .count();

    let vol_names: Vec<String> = feed
        .volumes
        .read()
        .value()
        .map(|k| k.volumes.iter().map(|v| v.name.clone()).collect())
        .unwrap_or_default();
    let net_names: Vec<String> = feed
        .networks
        .read()
        .value()
        .map(|k| k.networks.iter().map(|n| n.name.clone()).collect())
        .unwrap_or_default();
    let palette_items = build_palette(
        &query.read(),
        &workloads,
        &machines,
        &vm_things,
        &vol_names,
        &net_names,
        light_theme(),
    );
    let palette_len = palette_items.len();
    let active_palette_idx = if palette_len == 0 {
        0
    } else {
        palette_idx().min(palette_len.saturating_sub(1))
    };
    let mut apply_palette = move |target: PaletteTarget| {
        match target {
            PaletteTarget::Go(dest) => {
                go.push(dest);
            }
            PaletteTarget::Program(id) => {
                moment.workload.set(Some(id.clone()));
                go.push(Route::Program { name: id });
            }
            PaletteTarget::ToggleTheme => {
                let next = !*light_theme.peek();
                light_theme.set(next);
                crate::page::set_theme(next);
            }
        }
        palette_open.set(false);
        palette_idx.set(0);
        suppress_palette.set(true);
        query.set(String::new());
        let n = *searches.peek();
        searches.set(n.wrapping_add(1));
        miss.set(false);
    };

    let jumps_to = "Jump to anything by name: a program, machine, page, path or library entry";
    let tabs = nav::tabs(&route);
    let waits = if feed.whole {
        None
    } else {
        crate::pages::waits(&route)
    };
    rsx! {
        div {
            class: "console",
            "data-theme": if light_theme() { Some("light") } else { None },
            "data-resizing": if resizing() { "1" } else { "0" },
            style: format!("--sidebar-width:{}px;", sidebar_w()),
            onmounted: move |e| console.set(Some(e.data())),
            onpointermove: move |e| {
                if resizing() {
                    if e.held_buttons().is_empty() {
                        resizing.set(false);
                        return;
                    }
                    let x = e.client_coordinates().x.round() as i32;
                    sidebar_w.set(x.clamp(MIN_SIDEBAR_W, MAX_SIDEBAR_W));
                }
            },
            onmousemove: move |e| {
                if resizing() && e.held_buttons().is_empty() {
                    resizing.set(false);
                }
            },
            onpointerup: move |_| {
                if resizing() {
                    resizing.set(false);
                }
            },
            onmouseup: move |_| {
                if resizing() {
                    resizing.set(false);
                }
            },
            onpointercancel: move |_| {
                if resizing() {
                    resizing.set(false);
                }
            },
            onpointerleave: move |e| {
                if resizing() && e.held_buttons().is_empty() {
                    resizing.set(false);
                }
            },
            "data-tree": if tree_open() { "open" } else { "closed" },
            "data-strip": if strip_open() { "open" } else { "closed" },
            "data-explorer": match explorer() {
                Explorer::Auto => "auto",
                Explorer::Open => "open",
                Explorer::Closed => "closed",
            },
            "data-search": if search_open() { "open" } else { "closed" },
            if resizing() {
                div {
                    class: "resize-shield",
                    "aria-hidden": "true",
                    onpointermove: move |e| {
                        if e.held_buttons().is_empty() {
                            resizing.set(false);
                            return;
                        }
                        let x = e.client_coordinates().x.round() as i32;
                        sidebar_w.set(x.clamp(MIN_SIDEBAR_W, MAX_SIDEBAR_W));
                    },
                    onmousemove: move |e| {
                        if e.held_buttons().is_empty() {
                            resizing.set(false);
                            return;
                        }
                        let x = e.client_coordinates().x.round() as i32;
                        sidebar_w.set(x.clamp(MIN_SIDEBAR_W, MAX_SIDEBAR_W));
                    },
                    onpointerup: move |_| resizing.set(false),
                    onmouseup: move |_| resizing.set(false),
                    onpointercancel: move |_| resizing.set(false),
                    onclick: move |_| resizing.set(false),
                }
            }
            header { class: "top",
                // The first stop of the Tab key, seen only then: past the top
                // bar, the entries and the tree.
                button {
                    class: "btn skip",
                    onclick: move |_| async move {
                        let main = page.peek().clone();
                        if let Some(main) = main {
                            // Failing to focus leaves the focus where it was.
                            let _ = main.set_focus(true).await;
                        }
                    },
                    "Skip to the page"
                }
                Said {}
                Link { class: "brand", to: Route::Overview {},
                    img {
                        class: "logo logo-dark",
                        src: LOGO_DARK,
                        alt: "NineLives",
                        height: "30",
                    }
                    img {
                        class: "logo logo-light",
                        src: LOGO_LIGHT,
                        alt: "NineLives",
                        height: "30",
                    }
                }
                button {
                    r#type: "button",
                    class: "gcp-products-btn",
                    title: "All NineLives products & services",
                    "aria-label": "Products menu",
                    "aria-expanded": products_open(),
                    onclick: move |_| {
                        bell_open.set(false);
                        products_open.toggle();
                    },
                    svg {
                        view_box: "0 0 24 24",
                        width: "15",
                        height: "15",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "2",
                        "aria-hidden": "true",
                        path { d: "M4 6h16M4 12h16M4 18h16" }
                    }
                    span { "Products" }
                }
                div { class: "scope",
                    div { class: "scope-pill",
                        span { class: "scope-cluster", title: "Cluster", {place.name()} }
                        span { class: "scope-sep", "aria-hidden": "true", "/" }
                        if let Place::Cluster { tenant, namespace, .. } = &place {
                            span { class: "scope-tenant mono", title: "Tenant and namespace", "{tenant} / {namespace}" }
                        } else {
                            label { class: "scope-select-wrap", title: "Tenant: switching signs in to that tenant",
                                select {
                                    class: "scope-select",
                                    "aria-label": "Tenant",
                                    onchange: move |e| {
                                        session.write().switch_tenant(&e.value());
                                        moment.workload.set(None);
                                    },
                                    for t in tenants.iter() {
                                        option {
                                            key: "{t.id}",
                                            value: t.id,
                                            selected: t.id == s.tenant,
                                            "{t.id}"
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                label { class: "search",
                    svg {
                        view_box: "0 0 24 24",
                        width: "16",
                        height: "16",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "2",
                        "aria-hidden": "true",
                        circle { cx: "11", cy: "11", r: "6" }
                        path { d: "M20 20l-4-4" }
                    }
                    for n in [searches()] {
                        input {
                            key: "{n}",
                            id: "jump",
                            r#type: "search",
                            // Focus stays in the field after a jump.
                            onmounted: move |e| async move {
                                if n > 0 {
                                    let _ = e.set_focus(true).await;
                                }
                            },
                            placeholder: "Jump or run a command…",
                            "aria-label": jumps_to,
                            onfocus: move |_| {
                                if *suppress_palette.peek() {
                                    suppress_palette.set(false);
                                } else {
                                    palette_open.set(true);
                                    palette_idx.set(0);
                                }
                            },
                            onclick: move |_| {
                                suppress_palette.set(false);
                                palette_open.set(true);
                            },
                            onblur: move |_| {
                                palette_open.set(false);
                            },
                            oninput: move |e| {
                                query.set(e.value());
                                miss.set(false);
                                suppress_palette.set(false);
                                palette_open.set(true);
                                palette_idx.set(0);
                            },
                            onkeydown: {
                                let palette_items = palette_items.clone();
                                move |e| match e.key() {
                                    Key::ArrowDown if !palette_items.is_empty() => {
                                        e.prevent_default();
                                        palette_open.set(true);
                                        let next = active_palette_idx
                                            .saturating_add(1)
                                            .checked_rem(palette_items.len())
                                            .unwrap_or(0);
                                        palette_idx.set(next);
                                    }
                                    Key::ArrowUp if !palette_items.is_empty() => {
                                        e.prevent_default();
                                        palette_open.set(true);
                                        let next = active_palette_idx
                                            .checked_sub(1)
                                            .unwrap_or(palette_items.len().saturating_sub(1));
                                        palette_idx.set(next);
                                    }
                                    Key::Escape => {
                                        palette_open.set(false);
                                    }
                                    Key::Enter => {
                                        let empty_q = query.peek().trim().is_empty();
                                        let explicit_pick = *palette_open.peek()
                                            && (active_palette_idx > 0 || empty_q);
                                        if explicit_pick
                                            && let Some(item) = palette_items.get(active_palette_idx)
                                        {
                                            e.prevent_default();
                                            apply_palette(item.target.clone());
                                            return;
                                        }
                                        if !empty_q {
                                            suppress_palette.set(true);
                                            palette_open.set(false);
                                            jump(());
                                            if *miss.peek()
                                                && let Some(first_item) = palette_items.first()
                                            {
                                                apply_palette(first_item.target.clone());
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            },
                        }
                    }
                    if miss() {
                        span { class: "xs muted",
                            if !workloads_known {
                                "no match; programs not read"
                            } else if !machines_known {
                                "no match; machines not read"
                            } else if workloads_stale || machines_stale {
                                "no match when last read"
                            } else {
                                "no match"
                            }
                        }
                    } else {
                        kbd { "Ctrl K" }
                    }
                }
                div { class: "top-end",
                    button {
                        r#type: "button",
                        class: "icon-btn quiet",
                        title: if light_theme() {
                            "Switch to Midnight Sky dark theme"
                        } else {
                            "Switch to Solarized Light theme"
                        },
                        "aria-label": if light_theme() {
                            "Switch to Midnight Sky dark theme"
                        } else {
                            "Switch to Solarized Light theme"
                        },
                        onclick: move |_| {
                            let next = !*light_theme.peek();
                            light_theme.set(next);
                            crate::page::set_theme(next);
                        },
                        if light_theme() {
                            svg {
                                view_box: "0 0 24 24",
                                width: "16",
                                height: "16",
                                fill: "none",
                                stroke: "currentColor",
                                stroke_width: "2",
                                "aria-hidden": "true",
                                path { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }
                            }
                        } else {
                            svg {
                                view_box: "0 0 24 24",
                                width: "16",
                                height: "16",
                                fill: "none",
                                stroke: "currentColor",
                                stroke_width: "2",
                                "aria-hidden": "true",
                                circle { cx: "12", cy: "12", r: "4" }
                                path { d: "M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41" }
                            }
                        }
                    }
                    div { class: "gcp-bell-wrap",
                        button {
                            r#type: "button",
                            class: "icon-btn quiet",
                            title: "{needs_title}",
                            "aria-label": "{needs_label}",
                            "aria-expanded": bell_open(),
                            onclick: move |_| {
                                products_open.set(false);
                                bell_open.toggle();
                            },
                            svg {
                                view_box: "0 0 24 24",
                                width: "16",
                                height: "16",
                                fill: "none",
                                stroke: "currentColor",
                                stroke_width: "2",
                                "aria-hidden": "true",
                                path { d: "M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9" }
                                path { d: "M13.73 21a2 2 0 0 1-3.46 0" }
                            }
                            if needs_you > 0 || !needs.sure {
                                span {
                                    class: if needs_you > 0 { "gcp-bell-badge danger" } else { "gcp-bell-badge" },
                                    "aria-hidden": "true",
                                    "{needs_count}"
                                }
                            } else if !requests.is_empty() {
                                span { class: "gcp-bell-dot", "aria-hidden": "true" }
                            }
                        }
                    }
                    if place.sample() {
                        if connect::CONNECTS {
                            button {
                                r#type: "button",
                                class: "chip new quiet-chip",
                                title: "Every figure is a fixed sample. Go to the connection settings",
                                onclick: move |_| connect::again(),
                                "Sample data"
                            }
                        } else {
                            span {
                                class: "chip new quiet-chip",
                                title: "Every figure in this build is a fixed sample",
                                "Sample data"
                            }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "{pos_class}",
                        title: pos_title,
                        // A cluster has no other moment to come back from.
                        onclick: move |_| {
                            if feed.whole {
                                moment.at.set(data::SPAN_S);
                            } else {
                                go.push(Route::Overview {});
                            }
                        },
                        span { class: if live_dot { "live-dot" } else { "replay-dot" } }
                        span { class: "pos-mode", {pos_mode} }
                        if !pos_hm.is_empty() {
                            span { class: "pos-sep", " · " }
                        }
                        span { class: "pos-time",
                            {pos_hm}
                            span { class: "pos-sec", {pos_sec} }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "icon-btn quiet search-toggle",
                        "aria-label": "Search",
                        "aria-expanded": search_open(),
                        onclick: move |_| search_open.toggle(),
                        svg {
                            view_box: "0 0 24 24",
                            width: "18",
                            height: "18",
                            fill: "none",
                            stroke: "currentColor",
                            stroke_width: "2",
                            "aria-hidden": "true",
                            circle { cx: "11", cy: "11", r: "6" }
                            path { d: "M20 20l-4-4" }
                        }
                    }
                    // On a cluster it knows the token works, not whose it is.
                    if place.sample() {
                        div { class: "who",
                            span { class: "avatar", "{initial}" }
                            span { class: "who-text",
                                span { class: "who-name", "{s.who}" }
                                select {
                                    class: "who-role",
                                    "aria-label": "Preview as role",
                                    title: "Preview what each role sees. A real build reads your token.",
                                    onchange: move |e| session.write().role = e.value(),
                                    for t in roles.iter() {
                                        option {
                                            key: "{t.id}",
                                            value: t.id,
                                            selected: t.id == s.role,
                                            "{t.name}"
                                        }
                                    }
                                }
                            }
                        }
                    } else {
                        {
                            let live_label = s
                                .live
                                .as_ref()
                                .filter(|l| {
                                    l.email.is_some()
                                        || l.display_name.is_some()
                                        || l.principal_id.is_some()
                                })
                                .map(|_| s.display_who())
                                .unwrap_or_else(|| "Connection".to_string());
                            let live_initial = live_label
                                .chars()
                                .next()
                                .unwrap_or('C')
                                .to_ascii_uppercase();
                            rsx! {
                                button {
                                    r#type: "button",
                                    class: "gcp-user-btn",
                                    title: "Cluster connection & OIDC sign-in",
                                    onclick: move |_| connect::again(),
                                    span { class: "avatar", "{live_initial}" }
                                    span { class: "who-text",
                                        span { class: "who-name", "{live_label}" }
                                    }
                                }
                            }
                        }
                    }
                }
                // Last in the bar: the logo keeps the top left.
                button {
                    r#type: "button",
                    class: "btn tree-toggle",
                    "aria-expanded": tree_open(),
                    "aria-label": "Menu",
                    onclick: move |_| tree_open.toggle(),
                    svg {
                        view_box: "0 0 24 24",
                        width: "18",
                        height: "18",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "2",
                        "aria-hidden": "true",
                        path { d: "M4 7h16M4 12h16M4 17h16" }
                    }
                    span { class: "tree-toggle-text", "Menu" }
                }
            }
            if products_open() {
                div {
                    class: "gcp-drawer-scrim",
                    "aria-hidden": "true",
                    onclick: move |_| products_open.set(false),
                }
                nav {
                    class: "gcp-drawer",
                    "aria-label": "All products",
                    div { class: "gcp-drawer-head",
                        span { class: "strong", "Products & Services" }
                        button {
                            r#type: "button",
                            class: "icon-btn",
                            "aria-label": "Close products menu",
                            onclick: move |_| products_open.set(false),
                            "✕"
                        }
                    }
                    div { class: "gcp-drawer-body",
                        div { class: "gcp-drawer-group", "Compute" }
                        Link {
                            class: if nav::lists(&route, "vm") { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Resources { noun: "vm".to_string() },
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "VM instances" }
                            span { class: "xs", "Virtual machines, container apps & consoles" }
                        }
                        Link {
                            class: if Item::Machines.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Machines.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Machines & Cluster" }
                            span { class: "xs", "Core & compute nodes, quorum & capacity" }
                        }
                        div { class: "gcp-drawer-group", "Apps & Workloads" }
                        Link {
                            class: if Item::Library.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Library.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "App & OS Library" }
                            span { class: "xs", "One-click OpenBao, Forgejo, Debian, Ubuntu" }
                        }
                        Link {
                            class: if Item::Apps.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Apps.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Apps" }
                            span { class: "xs", "Deployed application groups" }
                        }
                        Link {
                            class: if Item::Programs.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Programs.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Wasm Programs" }
                            span { class: "xs", "Deterministic Felix workloads" }
                        }
                        Link {
                            class: if Item::Run.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Run.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Run Module" }
                            span { class: "xs", "Upload & launch a custom Wasm program" }
                        }
                        div { class: "gcp-drawer-group", "Storage & Networking" }
                        Link {
                            class: if nav::lists(&route, "network") { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Resources { noun: "network".to_string() },
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "VPC / VLAN Networks" }
                            span { class: "xs", "Host-reachable VLANs, tunnels & LANs" }
                        }
                        Link {
                            class: if nav::lists(&route, "volume") { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Resources { noun: "volume".to_string() },
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Volumes" }
                            span { class: "xs", "Replicated & local persistent storage" }
                        }
                        div { class: "gcp-drawer-group", "Observability & Security" }
                        Link {
                            class: if Item::Stats.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Stats.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Observability & Metrics" }
                            span { class: "xs", "Felix Broker, Raft, Host & VM telemetry" }
                        }
                        Link {
                            class: if matches!(route, Route::Audit {}) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Audit {},
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Audit & Verification" }
                            span { class: "xs", "Signed hash-chained security streams" }
                        }
                        Link {
                            class: if matches!(route, Route::Activity {} | Route::Why { .. }) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Activity {},
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Activity & Why Replay" }
                            span { class: "xs", "Live sys.intake stream & provenance" }
                        }
                        Link {
                            class: if Item::Access.holds(&route) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Item::Access.route(),
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Access & Identity" }
                            span { class: "xs", "Roles, grants & SSH CA credentials" }
                        }
                        Link {
                            class: if matches!(route, Route::Names { .. }) { "gcp-drawer-link on" } else { "gcp-drawer-link" },
                            to: Route::Names { path: Vec::new() },
                            onclick: move |_| products_open.set(false),
                            span { class: "strong", "Names Browser (/names)" }
                            span { class: "xs", "Inspect cluster caches & streams inline" }
                        }
                    }
                    div { class: "gcp-drawer-foot",
                        span { "NineLives Mission Control" }
                        span { class: "mono", {place.name()} }
                    }
                }
            }
            if bell_open() {
                div {
                    class: "gcp-drawer-scrim",
                    "aria-hidden": "true",
                    onclick: move |_| bell_open.set(false),
                }
                div {
                    class: "gcp-bell-pop",
                    role: "dialog",
                    "aria-label": "Operations and alerts",
                    if !needs.items.is_empty() {
                        div { class: "gcp-bell-head",
                            span { class: "bad", "Needs you ({needs_count})" }
                            Link {
                                to: Route::Overview {},
                                onclick: move |_| bell_open.set(false),
                                "Overview"
                            }
                        }
                        div { class: "gcp-bell-list",
                            for n in needs.items.iter().take(4) {
                                {
                                    let dest = n.page.clone();
                                    let prog = n.program.clone();
                                    rsx! {
                                        div { key: "need-{n.what}", class: "gcp-bell-item",
                                            div { style: "display:flex;justify-content:space-between;gap:8px;align-items:baseline",
                                                span { class: "strong", "{n.what}" }
                                                Link {
                                                    to: dest,
                                                    onclick: move |_| {
                                                        if let Some(p) = prog.clone() {
                                                            moment.workload.set(Some(p));
                                                        }
                                                        bell_open.set(false);
                                                    },
                                                    "{n.page_name}"
                                                }
                                            }
                                            span { class: "muted", "{n.detail}" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "gcp-bell-head",
                        span { "Recent Operations (sys.intake)" }
                        Link {
                            to: Route::Activity {},
                            onclick: move |_| bell_open.set(false),
                            "View all"
                        }
                    }
                    div { class: "gcp-bell-list",
                        if requests.is_empty() {
                            div { class: "gcp-bell-item muted", "No recent requests recorded in this namespace." }
                        } else {
                            for e in requests.iter().take(6) {
                                div { key: "bell-{e.seq}", class: "gcp-bell-item",
                                    div { style: "display:flex;justify-content:space-between;gap:8px",
                                        span { class: "strong", "{e.what} · {e.object}" }
                                        span {
                                            class: match e.outcome {
                                                Outcome::Refused => "bad",
                                                Outcome::Done => "good",
                                                Outcome::Waiting | Outcome::Unknown => "muted",
                                            },
                                            "{e.outcome.name()}"
                                        }
                                    }
                                    span { class: "muted", "{e.who} · {e.detail}" }
                                }
                            }
                        }
                    }
                }
            }
            if palette_open() {
                div {
                    class: "palette-backdrop",
                    "aria-hidden": "true",
                    onmousedown: move |e| {
                        e.prevent_default();
                        palette_open.set(false);
                    },
                }
                div {
                    class: "palette-panel",
                    role: "dialog",
                    "aria-label": "Command palette",
                    div { class: "palette-list", role: "listbox", "aria-label": "Jump targets and quick actions",
                        if palette_items.is_empty() {
                            div { class: "t-note", "No matching resource or command." }
                        } else {
                            for (idx , item) in palette_items.iter().enumerate() {
                                {
                                    let show_group = idx == 0
                                        || palette_items
                                            .get(idx.saturating_sub(1))
                                            .is_none_or(|prev| prev.group != item.group);
                                    let target = item.target.clone();
                                    let is_active = idx == active_palette_idx;
                                    rsx! {
                                        Fragment { key: "pal-{item.kind}-{item.label}-{idx}",
                                            if show_group {
                                                div { class: "palette-group", "{item.group}" }
                                            }
                                            button {
                                                r#type: "button",
                                                role: "option",
                                                "aria-selected": is_active,
                                                class: if is_active { "palette-item active" } else { "palette-item" },
                                                onmouseenter: move |_| palette_idx.set(idx),
                                                onmousedown: move |e| {
                                                    // Keep focus clean while handling mouse pick.
                                                    e.prevent_default();
                                                    apply_palette(target.clone());
                                                },
                                                span { class: "chip", "{item.kind}" }
                                                span { class: "palette-label mono", "{item.label}" }
                                                span { class: "palette-sub", "{item.sub}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "palette-foot",
                        span {
                            kbd { "↑" }
                            " "
                            kbd { "↓" }
                            " navigate · "
                            kbd { "↵" }
                            " open · "
                            kbd { "Esc" }
                            " close"
                        }
                        span { class: "mono xs", "/ or Ctrl K" }
                    }
                }
            }
            if tree_open() {
                div {
                    class: "scrim",
                    "aria-hidden": "true",
                    onclick: move |_| tree_open.set(false),
                }
            }
            aside {
                class: "tree",
                "aria-label": "Pages and names",
                "data-resizing": if resizing() { "1" } else { "0" },
                div { class: "drawer-head",
                    span { class: "strong", "Menu" }
                    button {
                        class: "icon-btn",
                        "aria-label": "Close menu",
                        onclick: move |_| tree_open.set(false),
                        svg {
                            view_box: "0 0 24 24",
                            width: "18",
                            height: "18",
                            fill: "none",
                            stroke: "currentColor",
                            stroke_width: "2",
                            "aria-hidden": "true",
                            path { d: "M6 6l12 12M18 6L6 18" }
                        }
                    }
                }
                // On a phone the top bar has no room for the tenant and the
                // role, so they sit at the head of the drawer.
                if let Place::Cluster { name, tenant, namespace } = &place {
                    div { class: "drawer-ctx",
                        p { class: "xs muted", "{name} · {tenant} / {namespace}" }
                    }
                } else {
                    div { class: "drawer-ctx",
                        label { class: "drawer-field",
                            span { class: "label", "Tenant" }
                            select {
                                class: "drawer-select",
                                "aria-label": "Tenant",
                                onchange: move |e| {
                                    session.write().switch_tenant(&e.value());
                                    moment.workload.set(None);
                                },
                                for t in tenants.iter() {
                                    option {
                                        key: "{t.id}",
                                        value: t.id,
                                        selected: t.id == s.tenant,
                                        "{t.id}"
                                    }
                                }
                            }
                        }
                        label { class: "drawer-field",
                            span { class: "label", "Preview as" }
                            select {
                                class: "drawer-select",
                                "aria-label": "Preview as role",
                                onchange: move |e| session.write().role = e.value(),
                                for t in roles.iter() {
                                    option {
                                        key: "{t.id}",
                                        value: t.id,
                                        selected: t.id == s.role,
                                        "{t.name}"
                                    }
                                }
                            }
                        }
                        p { class: "xs muted",
                            span { class: "chip new", "Sample data" }
                            " Every figure is a fixed sample."
                        }
                    }
                }
                for (group , items) in nav::GROUPS {
                    nav { class: "nav", "aria-label": group,
                        if group != "Overview" {
                            div { class: "nav-group-label", "aria-hidden": "true", "{group}" }
                        }
                        for item in items.iter().copied() {
                            Link {
                                key: "{item.name()}",
                                to: item.route(),
                                class: if item.holds(&route) { "on" },
                                onclick: move |_| tree_open.set(false),
                                {icon(item)}
                                span { "{item.name()}" }
                                if item == Item::Waiting && pending_approvals > 0 {
                                    span {
                                        class: "chip new nav-count",
                                        "data-count": "{pending_approvals}",
                                        "aria-hidden": "true",
                                    }
                                }
                            }
                        }
                        // The resource types the plugins declare sit under Infrastructure right after Machines.
                        if items.contains(&Item::Machines) {
                            for (_pgroup , kinds) in crate::plugins::nav_groups(&plugins) {
                                for k in kinds {
                                    Link {
                                        key: "{k.noun}",
                                        to: Route::Resources { noun: k.noun.to_string() },
                                        class: if nav::lists(&route, k.noun) { "on" },
                                        onclick: move |_| tree_open.set(false),
                                        {resource_icon(k.noun)}
                                        {crate::ui::capitalize(k.plural)}
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "explorer-head",
                    button {
                        r#type: "button",
                        class: "explorer-toggle explorer-wide",
                        "aria-expanded": explorer() != Explorer::Closed,
                        onclick: move |_| {
                            let next = if explorer() == Explorer::Closed {
                                Explorer::Open
                            } else {
                                Explorer::Closed
                            };
                            explorer.set(next);
                        },
                        span { class: "explorer-title", "Explorer" }
                        span { class: "explorer-chev", "aria-hidden": "true",
                            if explorer() == Explorer::Closed { "▸" } else { "▾" }
                        }
                    }
                    button {
                        r#type: "button",
                        class: "explorer-toggle explorer-narrow",
                        "aria-expanded": explorer() == Explorer::Open,
                        onclick: move |_| {
                            let next = if explorer() == Explorer::Open {
                                Explorer::Closed
                            } else {
                                Explorer::Open
                            };
                            explorer.set(next);
                        },
                        span { class: "explorer-title", "Explorer" }
                        span { class: "explorer-chev", "aria-hidden": "true",
                            if explorer() == Explorer::Open { "▾" } else { "▸" }
                        }
                    }
                }
                if explorer() != Explorer::Closed {
                div { class: "explorer-body",
                div {
                    class: "seg tree-by",
                    role: "group",
                    "aria-label": "Group the tree",
                    for (by , label) in tree_groupings {
                        button {
                            key: "{label}",
                            class: if tree_by() == by { "btn on" } else { "btn" },
                            "aria-pressed": tree_by() == by,
                            onclick: move |_| tree_by.set(by),
                            {label}
                        }
                    }
                }
                Scroll { label: "Tree",
                    ul { class: "tree-list",
                        if tree_by() == TreeBy::Name {
                            for n in tree_notices {
                                li { key: "{n.title}", class: "t-note", title: "{n.detail}", "{n.title}" }
                            }
                        } else {
                            if let Some(n) = workloads_notice {
                                li { class: "t-note", title: "{n.detail}", "{n.title}" }
                            }
                            if let (Some(n), true) = (machines_notice, datacenter) {
                                li { class: "t-note", title: "{n.detail}", "{n.title}" }
                            }
                        }
                        match tree_by() {
                            TreeBy::Name => rsx! {
                                li { class: "t0",
                                    Link {
                                        class: "t-row",
                                        active_class: "active",
                                        to: Route::names("/"),
                                        onclick: move |_| tree_open.set(false),
                                        span { class: "t-name mono strong", "/" }
                                        span { class: "t-word", {place.name()} }
                                    }
                                }
                                for row in named {
                                    NameRow { key: "{row.path}-{row.name}", row, whole, turned }
                                }
                            },
                            TreeBy::Machine if datacenter => rsx! {
                                li { class: "t0",
                                    Link {
                                        class: "t-row",
                                        to: Route::Machines { view: View::default() },
                                        onclick: move |_| tree_open.set(false),
                                        span { class: if any_lost { "t-dot warn" } else { "t-dot {healthy}" } }
                                        span { class: "t-name strong", {place.name()} }
                                        span { class: "t-word",
                                            if machines_known {
                                                "{machines.len()} machines"
                                            } else {
                                                "not known"
                                            }
                                        }
                                    }
                                }
                                for group in groups(&machines) {
                                    {
                                        let (shown, left) = drawn_under(
                                            machines.iter().filter(|m| m.group == group),
                                            names::MOST,
                                            |m| m.lost || m.draining,
                                        );
                                        rsx! {
                                            li { key: "{group}", class: "t-h", "{group}" }
                                            for m in shown {
                                                {
                                                    let (held, more) = held_by(&m.id);
                                                    rsx! {
                                                        li { key: "{m.id}", class: "t1",
                                                            Link {
                                                                class: "t-row",
                                                                to: machine_link(&m.id),
                                                                onclick: move |_| tree_open.set(false),
                                                                span { class: if m.lost { "t-dot bad" } else { "t-dot {healthy}" } }
                                                                span { class: "t-name", "{m.id}" }
                                                                span { class: if m.lost { "t-word bad" } else { "t-word" }, "{m.word}" }
                                                            }
                                                        }
                                                        for w in held {
                                                            WorkloadRow {
                                                                key: "{m.id}-{w}",
                                                                name: w.clone(),
                                                                state: ("dim", ""),
                                                                depth: 2,
                                                            }
                                                        }
                                                        MoreRow { left: more, depth: 2, to: machine_link(&m.id) }
                                                        for o in crate::plugins::on_machine(&plugins, &resources, &m.id) {
                                                            ResourceRow {
                                                                key: "{m.id}-{o.name}",
                                                                noun: crate::plugins::by_kind(&plugins, o.kind).map(|(_, k)| k.noun).unwrap_or_default().to_string(),
                                                                name: o.name.to_string(),
                                                                state: o.state.to_string(),
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                            MoreRow {
                                                left,
                                                depth: 1,
                                                to: Route::Machines { view: View::default() },
                                            }
                                        }
                                    }
                                }
                                if !crate::plugins::cluster(&plugins, &resources).is_empty() {
                                    li { class: "t-h", "Cluster" }
                                }
                                for o in crate::plugins::cluster(&plugins, &resources) {
                                    ResourceRow {
                                        key: "cluster-{o.name}",
                                        noun: crate::plugins::by_kind(&plugins, o.kind).map(|(_, k)| k.noun).unwrap_or_default().to_string(),
                                        name: o.name.to_string(),
                                        state: o.state.to_string(),
                                    }
                                }
                            },
                            TreeBy::Machine => {
                                let (shown, left) = drawn_under(
                                    workloads.iter().filter(|w| !w.system),
                                    names::MOST,
                                    |w| attention(w),
                                );
                                rsx! {
                                    li { class: "t-note",
                                        "Machines are cluster scope. Your role in {s.tenant} shows its programs only."
                                    }
                                    for w in shown {
                                        WorkloadRow {
                                            key: "{w.name}",
                                            name: w.name.to_string(),
                                            state: seen_as(w),
                                            depth: 1,
                                        }
                                    }
                                    MoreRow { left, depth: 1, to: Route::Programs {} }
                                }
                            }
                            TreeBy::State => rsx! {
                                for (cls , head) in tree_states {
                                    {
                                        let (gone, gone_left) = drawn_under(
                                            machines.iter().filter(|m| cls == "bad" && datacenter && m.lost),
                                            names::MOST,
                                            |_| true,
                                        );
                                        let (shown, left) = drawn_under(
                                            workloads.iter().filter(|w| workload_state(w).0 == cls),
                                            names::MOST.saturating_sub(gone.len()),
                                            |_| true,
                                        );
                                        rsx! {
                                            li { key: "{head}", class: "t-h", "{head}" }
                                            for m in gone {
                                                li { key: "{m.id}", class: "t1",
                                                    Link {
                                                        class: "t-row",
                                                        to: machine_link(&m.id),
                                                        onclick: move |_| tree_open.set(false),
                                                        span { class: "t-dot bad" }
                                                        span { class: "t-name", "{m.id}" }
                                                        span { class: "t-word bad", "lost" }
                                                    }
                                                }
                                            }
                                            for w in shown {
                                                WorkloadRow {
                                                    key: "{w.name}",
                                                    name: w.name.to_string(),
                                                    state: seen_as(w),
                                                    depth: 1,
                                                }
                                            }
                                            MoreRow {
                                                left: gone_left.saturating_add(left),
                                                depth: 1,
                                                to: Route::Programs {},
                                            }
                                        }
                                    }
                                }
                            },
                            TreeBy::Pool => {
                                let pools = pools_of(&machines, &vm_things, &workloads, datacenter);
                                rsx! {
                                    if pools.is_empty() {
                                        li { class: "t-note", "No pools to show yet." }
                                    }
                                    for pool in pools {
                                        {
                                            let (shown_hosts, left_hosts) = drawn_under(
                                                pool.hosts.into_iter(),
                                                names::MOST,
                                                |m| m.lost || m.draining,
                                            );
                                            let vm_budget = names::MOST.saturating_sub(shown_hosts.len());
                                            let (shown_vms, left_vms) = drawn_under(
                                                pool.vms.into_iter(),
                                                vm_budget,
                                                |v| v.dot == "bad" || v.dot == "warn",
                                            );
                                            let wl_budget = vm_budget.saturating_sub(shown_vms.len());
                                            let (shown_ws, left_ws) = drawn_under(
                                                pool.workloads.into_iter(),
                                                wl_budget,
                                                |w| attention(w),
                                            );
                                            let left = left_hosts
                                                .saturating_add(left_vms)
                                                .saturating_add(left_ws);
                                            rsx! {
                                                li { key: "pool-h-{pool.name}", class: "t-h", "{pool.name}" }
                                                for m in shown_hosts {
                                                    li { key: "pool-{pool.name}-m-{m.id}", class: "t1",
                                                        Link {
                                                            class: "t-row",
                                                            to: machine_link(&m.id),
                                                            onclick: move |_| tree_open.set(false),
                                                            span { class: if m.lost { "t-dot bad" } else { "t-dot {healthy}" } }
                                                            span { class: "t-name", "{m.id}" }
                                                            span { class: if m.lost { "t-word bad" } else { "t-word" }, "{m.word}" }
                                                        }
                                                    }
                                                }
                                                for vm in shown_vms {
                                                    li { key: "pool-{pool.name}-vm-{vm.id}", class: "t1",
                                                        Link {
                                                            class: "t-row",
                                                            to: Route::Resource { noun: "vm".to_string(), name: vm.id.clone() },
                                                            onclick: move |_| tree_open.set(false),
                                                            span { class: "t-dot {vm.dot}" }
                                                            span { class: "t-name", "{vm.id}" }
                                                            span { class: "t-word {vm.dot}", title: "vm, {vm.says}", "vm" }
                                                        }
                                                    }
                                                }
                                                for w in shown_ws {
                                                    WorkloadRow {
                                                        key: "pool-{pool.name}-w-{w.name}",
                                                        name: w.name.to_string(),
                                                        state: seen_as(w),
                                                        depth: 1,
                                                    }
                                                }
                                                MoreRow {
                                                    left,
                                                    depth: 1,
                                                    to: Route::Machines { view: View::default() },
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            TreeBy::Tag => {
                                let tagged = by_tag(&machines, &vm_things, &workloads, datacenter);
                                rsx! {
                                    if tagged.is_empty() {
                                        li { class: "t-note", "No tags to show yet." }
                                    }
                                    for group in tagged {
                                        {
                                            let (shown_hosts, left_hosts) = drawn_under(
                                                group.hosts.into_iter(),
                                                names::MOST,
                                                |m| m.lost || m.draining,
                                            );
                                            let vm_budget = names::MOST.saturating_sub(shown_hosts.len());
                                            let (shown_vms, left_vms) = drawn_under(
                                                group.vms.into_iter(),
                                                vm_budget,
                                                |v| v.dot == "bad" || v.dot == "warn",
                                            );
                                            let wl_budget = vm_budget.saturating_sub(shown_vms.len());
                                            let (shown_ws, left_ws) = drawn_under(
                                                group.workloads.into_iter(),
                                                wl_budget,
                                                |w| attention(w),
                                            );
                                            let left = left_hosts
                                                .saturating_add(left_vms)
                                                .saturating_add(left_ws);
                                            rsx! {
                                                li { key: "tag-h-{group.tag}", class: "t-h", "{group.tag}" }
                                                for m in shown_hosts {
                                                    li { key: "tag-{group.tag}-m-{m.id}", class: "t1",
                                                        Link {
                                                            class: "t-row",
                                                            to: machine_link(&m.id),
                                                            onclick: move |_| tree_open.set(false),
                                                            span { class: if m.lost { "t-dot bad" } else { "t-dot {healthy}" } }
                                                            span { class: "t-name", "{m.id}" }
                                                            span { class: if m.lost { "t-word bad" } else { "t-word" }, "{m.word}" }
                                                        }
                                                    }
                                                }
                                                for vm in shown_vms {
                                                    li { key: "tag-{group.tag}-vm-{vm.id}", class: "t1",
                                                        Link {
                                                            class: "t-row",
                                                            to: Route::Resource { noun: "vm".to_string(), name: vm.id.clone() },
                                                            onclick: move |_| tree_open.set(false),
                                                            span { class: "t-dot {vm.dot}" }
                                                            span { class: "t-name", "{vm.id}" }
                                                            span { class: "t-word {vm.dot}", title: "vm, {vm.says}", "vm" }
                                                        }
                                                    }
                                                }
                                                for w in shown_ws {
                                                    WorkloadRow {
                                                        key: "tag-{group.tag}-w-{w.name}",
                                                        name: w.name.to_string(),
                                                        state: seen_as(w),
                                                        depth: 1,
                                                    }
                                                }
                                                MoreRow {
                                                    left,
                                                    depth: 1,
                                                    to: Route::Programs {},
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            TreeBy::Tenant => rsx! {
                                // What other tenants have is the sample's alone.
                                for t in tenants.iter().filter(|t| whole || t.id == s.tenant) {
                                    li { key: "{t.id}", class: "t0",
                                        div { class: "t-row",
                                            span { class: if t.id == s.tenant { "t-dot ok" } else { "t-dot dim" } }
                                            span { class: "t-name strong", "{t.id}" }
                                            span { class: "t-word",
                                                if t.id != s.tenant {
                                                    "{t.workloads} programs"
                                                } else if workloads_known {
                                                    "{workloads.len()} programs"
                                                } else {
                                                    "not known"
                                                }
                                            }
                                        }
                                    }
                                    if t.id == s.tenant {
                                        {
                                            let (shown, left) = drawn_under(&workloads, names::MOST, |w| attention(w));
                                            rsx! {
                                                for w in shown {
                                                    WorkloadRow {
                                                        key: "{t.id}-{w.name}",
                                                        name: w.name.to_string(),
                                                        state: seen_as(w),
                                                        depth: 1,
                                                    }
                                                }
                                                MoreRow { left, depth: 1, to: Route::Programs {} }
                                            }
                                        }
                                    } else {
                                        li { key: "{t.id}-note", class: "t-note", "Switch tenant to see it: {t.about}." }
                                    }
                                }
                            },
                        }
                    }
                }
                }
                }
                div { class: "me",
                    if place.sample() {
                        "Signed in through {teams::ISSUER} as {role_name} in {tenant}."
                    } else {
                        "Reading {tenant} with your own token."
                    }
                }
                div {
                    class: "tree-resize",
                    role: "separator",
                    "aria-orientation": "vertical",
                    "aria-label": "Resize sidebar",
                    title: "Drag to resize sidebar (double-click to reset)",
                    onpointerdown: move |e| {
                        e.prevent_default();
                        resizing.set(true);
                    },
                    ondoubleclick: move |_| {
                        sidebar_w.set(DEFAULT_SIDEBAR_W);
                    },
                }
            }
            main {
                class: "page",
                // Not a stop of the Tab key: only the button in the top bar
                // brings the focus here.
                tabindex: "-1",
                onmounted: move |e| page.set(Some(e.data())),
                div { class: "page-inner",
                    if let Some(row) = tabs {
                        nav { class: "page-tabs", "aria-label": row.label,
                            div { class: "tabbar",
                                for tab in row.tabs {
                                    Link {
                                        key: "{tab.name}",
                                        to: tab.to,
                                        class: if tab.on { "on" },
                                        {tab.name}
                                    }
                                }
                            }
                        }
                    }
                    if feed.whole && !live && !replays_here {
                        p { class: "callout calm", style: "margin-top:var(--space-4)",
                            "This page shows live figures. In this sample only Cluster and Why look back to {data::clock(at)}."
                        }
                    }
                    if let Some((title, why)) = waits {
                        crate::pages::NotYet { title: "{title}", why: "{why}" }
                    } else {
                        Outlet::<Route> {}
                    }
                }
            }
            // A page that lists the requests itself has no strip under it.
            if !nav::lists_requests(&route) {
                footer { class: "reqs", "aria-label": "Requests",
                    div { class: "reqs-head",
                        span {
                            class: if refused > 0 {
                                "t-dot bad"
                            } else if requests_known && !requests_stale {
                                "t-dot ok"
                            } else {
                                "t-dot dim"
                            },
                            "aria-hidden": "true",
                        }
                        span { class: "strong reqs-title", "Requests" }
                        span { class: "muted xs reqs-sum",
                            if requests_known {
                                if place.sample() {
                                    "{requests.len()} in {tenant} · "
                                } else {
                                    "the last {requests.len()} in {tenant} · "
                                }
                                span { class: if refused > 0 { "bad" } else { "" }, "{refused} refused" }
                                if requests_stale {
                                    " · out of date"
                                }
                            } else {
                                "not known"
                            }
                        }
                        Link { class: "xs reqs-all", to: Route::Activity {}, "All in Activity" }
                        button {
                            r#type: "button",
                            class: "btn reqs-toggle",
                            "aria-expanded": strip_open(),
                            "aria-label": if strip_open() { "Hide requests tray" } else { "Show requests tray" },
                            onclick: move |_| strip_open.toggle(),
                            if strip_open() {
                                "Hide"
                            } else {
                                "Show"
                            }
                        }
                    }
                    if strip_open() {
                        if let Some(n) = requests_notice {
                            p { class: "xs muted", role: "status", style: "margin:0;padding:var(--space-1) var(--space-4) var(--space-2)", "{n.title} {n.detail}" }
                        }
                        div { class: "scroll reqs-body",
                            table { class: "table dense",
                                tbody {
                                    for e in requests.iter().take(5) {
                                        tr { key: "{e.source.name()}{e.seq}",
                                            td { class: "r-time mono xs muted", "{teams::hms(e.at_ms)}" }
                                            td { class: "r-who mono xs", title: "{e.who}", {crate::feed::short_principal(&e.who)} }
                                            td { class: "r-what xs strong", "{e.what}" }
                                            td { class: "r-obj mono xs", "{e.object}" }
                                            td { class: "r-out",
                                                span {
                                                    class: match e.outcome {
                                                        Outcome::Refused => "chip danger",
                                                        Outcome::Done => "chip ok",
                                                        Outcome::Waiting | Outcome::Unknown => "chip",
                                                    },
                                                    "{e.outcome.name()}"
                                                }
                                            }
                                            td { class: "r-detail xs muted ell", "{e.detail}" }
                                            td { class: "r-why",
                                                Link {
                                                    class: "xs",
                                                    to: Route::Why { from: e.why.clone().unwrap_or_default() },
                                                    "Why"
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
        }
    }
}

/// A row of the tree of names: a directory that opens in place, or a thing,
/// which leads to its own page where there is one.
#[component]
fn NameRow(row: Row, whole: bool, turned: Signal<BTreeMap<String, bool>>) -> Element {
    let mut moment = use_context::<Moment>();
    let mut turned = turned;
    let TreeOpen(mut tree_open) = use_context::<TreeOpen>();
    let under = |dir: &str| row.path.strip_prefix(dir).filter(|id| !id.contains('/'));
    let workload = under("/proc/").map(str::to_string);
    let to = match (&workload, under("/node/"), under("/vm/")) {
        (Some(name), ..) => Route::Program { name: name.clone() },
        (_, Some(id), _) if whole => machine_link(id),
        (.., Some(name)) if whole => Route::Resource {
            noun: "vm".to_string(),
            name: name.to_string(),
        },
        _ => Route::names(&row.path),
    };
    let dir = row.path.clone();
    rsx! {
        li { class: "tn", style: "--depth:{row.depth}",
            if let Some(open) = row.open {
                button {
                    class: "t-turn",
                    "aria-expanded": open,
                    "aria-label": "Show what is in {row.path}/",
                    onclick: move |_| {
                        turned.write().insert(dir.clone(), !open);
                    },
                    svg {
                        view_box: "0 0 24 24",
                        width: "12",
                        height: "12",
                        fill: "none",
                        stroke: "currentColor",
                        stroke_width: "2.5",
                        "aria-hidden": "true",
                        path { d: if open { "M5 9l7 7 7-7" } else { "M9 5l7 7-7 7" } }
                    }
                }
            }
            Link {
                class: "t-row",
                active_class: "active",
                to,
                onclick: move |_| {
                    if let Some(id) = &workload {
                        moment.workload.set(Some(id.clone()));
                    }
                    tree_open.set(false);
                },
                if !row.dot.is_empty() {
                    span { class: "t-dot {row.dot}" }
                }
                span { class: "t-name", title: "{row.path}", "{row.name}" }
                span { class: "t-word {row.dot}", title: "{status_tip(&row.word)}", "{row.word}" }
            }
        }
    }
}

/// The line for what a heading leaves out. It opens the page that has it all.
#[component]
fn MoreRow(left: usize, depth: u8, to: Route) -> Element {
    let TreeOpen(mut tree_open) = use_context::<TreeOpen>();
    let Some(more) = names::left_out(left) else {
        return rsx! {};
    };
    rsx! {
        li { class: "t{depth}",
            Link { class: "t-row", to, onclick: move |_| tree_open.set(false),
                span { class: "t-name", "{more}" }
            }
        }
    }
}

/// A workload in the tree, with its state as a dot and a word.
#[component]
fn WorkloadRow(name: String, state: (&'static str, &'static str), depth: u8) -> Element {
    let mut moment = use_context::<Moment>();
    let TreeOpen(mut tree_open) = use_context::<TreeOpen>();
    let (cls, word) = state;
    let pick = name.clone();
    rsx! {
        li { class: "t{depth}",
            Link {
                class: "t-row",
                active_class: "active",
                to: Route::Program { name: name.clone() },
                onclick: move |_| {
                    moment.workload.set(Some(pick.clone()));
                    tree_open.set(false);
                },
                span { class: "t-dot {cls}" }
                span { class: "t-name", title: "{name}", "{name}" }
                if !word.is_empty() {
                    span { class: "t-word {cls}", title: "{status_tip(word)}", "{word}" }
                }
            }
        }
    }
}

/// A plugin's resource in the tree, under the machine that hosts it or under
/// the cluster.
#[component]
fn ResourceRow(noun: String, name: String, state: String) -> Element {
    let TreeOpen(mut tree_open) = use_context::<TreeOpen>();
    let cls = crate::plugins::dot(&state);
    rsx! {
        li { class: "t2",
            Link {
                class: "t-row",
                to: Route::Resource { noun: noun.clone(), name: name.clone() },
                onclick: move |_| tree_open.set(false),
                span { class: "t-dot {cls}" }
                span { class: "t-name", "{name}" }
                span { class: "t-word {cls}", title: "{noun}, {state}", "{noun}, {state}" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cluster_never_shows_the_samples_clock_or_a_replay() {
        for at in [0, data::SPAN_S] {
            let now = position(false, true, at);
            assert_eq!((now.mode, now.time.as_str(), now.live), ("LIVE", "", true));
            let old = position(false, false, at);
            assert_eq!((old.mode, old.live), ("NOT LIVE", false));
        }
        assert_eq!(position(true, true, 0).mode, "REPLAY");
        assert_eq!(position(true, true, data::SPAN_S).time, "14:05:00");
    }

    #[test]
    fn the_tree_names_no_workload_the_list_did_not_give() {
        let all = data::workloads();
        for m in data::machines() {
            for at in [0, data::LOST_S, data::SPAN_S] {
                let sample: Vec<_> = data::held(m.id, at)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|(name, _)| name.to_string())
                    .collect();
                assert_eq!(held(m.id, at, &all), sample, "{} at {at}", m.id);
                assert!(held(m.id, at, &[]).is_empty());
            }
        }
    }

    #[test]
    fn a_machine_holds_what_the_list_says_and_every_machine_is_listed_once() {
        let all = data::workloads();
        let held = holdings(&all);
        let names: Vec<&str> = held["worker-3"].iter().map(|w| w.name.as_str()).collect();
        assert_eq!(names, ["temp-stats", "temp-alerts"]);
        assert!(!held.contains_key("worker-2"));
        let hosts = data::hosts();
        let listed = groups(&hosts)
            .iter()
            .map(|g| hosts.iter().filter(|h| h.group == *g).count())
            .sum::<usize>();
        assert_eq!(listed, hosts.len());
    }

    #[test]
    fn a_long_heading_is_cut_and_keeps_what_needs_attention() {
        let odd = |n: &u32| n % 40 == 39;
        let (shown, left) = drawn_under(0..120, names::MOST, odd);
        assert_eq!((shown.len(), left), (50, 70));
        assert_eq!(shown[..4], [39, 79, 119, 0]);
        // A short one keeps its order.
        assert_eq!(
            drawn_under(37..41, names::MOST, odd),
            (vec![37, 38, 39, 40], 0)
        );
        assert_eq!(names::left_out(70).as_deref(), Some("70 more"));
        assert_eq!(names::left_out(0), None);
    }

    #[test]
    fn pools_group_machines_vms_and_workloads_with_unplaced_last() {
        let hosts = data::hosts();
        let vms = crate::plugins::vms();
        let workloads = data::workloads();
        let pools = pools_of(&hosts, &vms, &workloads, true);
        let names: Vec<&str> = pools.iter().map(|p| p.name.as_str()).collect();
        assert!(names.contains(&"core"), "{names:?}");
        assert!(names.contains(&"workers"), "{names:?}");
        assert!(names.contains(&"gpu"), "{names:?}");
        // cam-dedupe has holder "none" so Unplaced appears last.
        assert_eq!(names.last().copied(), Some("Unplaced"));
        let workers = pools.iter().find(|p| p.name == "workers").unwrap();
        assert!(workers.vms.iter().any(|v| v.id == "build-runner"));
        assert!(workers.workloads.iter().any(|w| w.name == "temp-stats"));
    }

    #[test]
    fn tags_group_by_labels_and_put_untagged_last() {
        let hosts = data::hosts();
        let vms = crate::plugins::vms();
        let workloads = data::workloads();
        let tagged = by_tag(&hosts, &vms, &workloads, true);
        let tags: Vec<&str> = tagged.iter().map(|g| g.tag.as_str()).collect();
        assert!(tags.contains(&"arch=x86_64"), "{tags:?}");
        assert!(tags.contains(&"gpu=l40s"), "{tags:?}");
        assert!(tags.contains(&"system"), "{tags:?}");
        assert!(tags.contains(&"app=getfelix/rolling-summary"), "{tags:?}");
        assert_eq!(tags.last().copied(), Some("Untagged"));
        // Without datacenter access, machines are omitted while programs remain.
        let no_dc = by_tag(&hosts, &vms, &workloads, false);
        assert!(no_dc.iter().all(|g| g.hosts.is_empty()));
        assert!(no_dc.iter().any(|g| !g.workloads.is_empty()));
    }

    #[test]
    fn command_palette_lists_quick_actions_and_ranks_resources_first() {
        let hosts = data::hosts();
        let vms = crate::plugins::vms();
        let workloads = data::workloads();
        let vols = vec!["pgdata".to_string()];
        let nets = vec!["lab".to_string()];

        // Empty query shows all 7 Quick Actions including Approvals and Theme toggle.
        let empty = build_palette("", &workloads, &hosts, &vms, &vols, &nets, false);
        assert_eq!(empty.len(), 7);
        assert!(
            empty
                .iter()
                .any(|i| i.label == "Waiting for you (Approvals)")
        );
        assert!(empty.iter().any(|i| i.label == "Create VM"));
        assert!(empty.iter().any(|i| i.target == PaletteTarget::ToggleTheme));

        // Resource query ranks matching resources first.
        let matches = build_palette("worker-1", &workloads, &hosts, &vms, &vols, &nets, false);
        assert_eq!(
            matches.first().map(|i| (i.kind, i.label.as_str())),
            Some(("Machine", "worker-1"))
        );

        let vol_hit = build_palette("pgdata", &workloads, &hosts, &vms, &vols, &nets, false);
        assert_eq!(
            vol_hit.first().map(|i| (i.kind, i.label.as_str())),
            Some(("Volume", "pgdata"))
        );

        let theme_hit = build_palette("theme", &workloads, &hosts, &vms, &vols, &nets, true);
        assert_eq!(
            theme_hit.first().map(|i| &i.target),
            Some(&PaletteTarget::ToggleTheme)
        );
        assert!(theme_hit.first().is_some_and(|i| i.label.contains("dark")));
    }
}
