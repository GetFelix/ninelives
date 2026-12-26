//! Plugins' resource types, rendered from their declarations (docs/plugins.md,
//! "fx and mission control"; #334). Nothing here names a built-in page: a
//! plugin's `ui.toml` says where its resources sit in the tree, which columns
//! its list shows, which sections its page has and which widget draws each,
//! and which actions it offers with which request and grant. This build holds
//! the sample's declarations as values, in the shape `ui.toml` gives them.
//!
//! Rendering rules: a plugin that is not enabled shows nothing; an enabled
//! one with no machine up serving it keeps its pages, with a banner, and
//! leaves out the actions that need a driver.

use crate::data::{self, Machine};
use crate::{networks, volumes};

/// Where a resource type sits in the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tree {
    /// Under the cluster, in the plugin's own group.
    Cluster,
    /// Under the machine that hosts it.
    Machine,
    /// Under the resource of another kind it is attached to, by that kind's id.
    Under(&'static str),
}

/// Mission control's widget set: what lets a plugin have screens without
/// running code in the client.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Widget {
    /// Named fields from the desired or observed state.
    Fields,
    /// The resources of a kind that are attached to this one.
    Table,
    /// A short list of the resource's own, such as a volume's snapshots.
    Rows,
    /// What happened to it, newest first (first-party, every resource).
    History,
    /// The walk back from its state to the request (first-party).
    Why,
    /// A terminal stream through the proxy the plugin declares.
    Console,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Section {
    pub(crate) title: &'static str,
    pub(crate) widget: Widget,
    /// For `Fields`, which fields; for `Table`, the kind listed. `Rows` are
    /// found by the section's title.
    pub(crate) fields: &'static [&'static str],
}

/// An action a resource type offers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Verb {
    pub(crate) id: &'static str,
    /// The request type on intake.
    pub(crate) request: &'static str,
    /// The admission grant it needs.
    pub(crate) grant: &'static str,
    /// For a create: the wizard's steps, each a group of the request's fields.
    pub(crate) steps: &'static [&'static str],
    pub(crate) confirm: bool,
    /// Whether a driver acts on it, so it needs a machine up serving the
    /// plugin. A delete of the desired state does not.
    pub(crate) needs_driver: bool,
    /// The resource states it applies to; empty for any.
    pub(crate) when: &'static [&'static str],
}

/// One resource type's declaration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Kind {
    pub(crate) kind: &'static str,
    /// `fx <noun> …`, and the page's address.
    pub(crate) noun: &'static str,
    pub(crate) plural: &'static str,
    pub(crate) nav: &'static str,
    pub(crate) tree: Tree,
    pub(crate) columns: &'static [&'static str],
    pub(crate) sections: Vec<Section>,
    pub(crate) actions: Vec<Verb>,
}

impl Kind {
    pub(crate) fn action(&self, id: &str) -> Option<&Verb> {
        self.actions.iter().find(|a| a.id == id)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Plugin {
    pub(crate) id: &'static str,
    pub(crate) summary: &'static str,
    pub(crate) version: &'static str,
    pub(crate) enabled: bool,
    /// Machines whose facts say they serve it.
    pub(crate) serving: &'static [&'static str],
    pub(crate) kinds: Vec<Kind>,
}

/// Another resource, by its kind and name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Ref {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
}

impl Ref {
    pub(crate) fn new(kind: &'static str, name: &str) -> Ref {
        Ref {
            kind,
            name: name.to_string(),
        }
    }
}

/// One cell of [`Rows`], and the resource it leads to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Cell {
    pub(crate) text: String,
    pub(crate) to: Option<Ref>,
}

impl Cell {
    pub(crate) fn text(text: &str) -> Cell {
        Cell {
            text: text.to_string(),
            to: None,
        }
    }

    pub(crate) fn to(it: Ref) -> Cell {
        Cell {
            text: it.name.clone(),
            to: Some(it),
        }
    }
}

/// What the section with this title lists.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Rows {
    pub(crate) title: &'static str,
    pub(crate) columns: &'static [&'static str],
    pub(crate) rows: Vec<Vec<Cell>>,
    /// What to say when there are none.
    pub(crate) empty: &'static str,
}

/// One resource, as its desired and observed state show it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Object {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    /// The machine it is on, if it is on one.
    pub(crate) host: Option<String>,
    /// The resources it is attached to: a volume to its VM, a network to each
    /// VM with a card on it.
    pub(crate) attached: Vec<Ref>,
    pub(crate) state: &'static str,
    /// What the state means for the person, where the word is not enough.
    pub(crate) means: String,
    /// What else to know before using it.
    pub(crate) notes: Vec<String>,
    pub(crate) fields: Vec<(&'static str, String)>,
    pub(crate) rows: Vec<Rows>,
    /// Newest first.
    pub(crate) history: Vec<(String, String)>,
}

impl Object {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) const VM: &str = "ninelives:vm/driver@1";
pub(crate) const VOLUME: &str = "ninelives:volume/provider@1";
pub(crate) const NETWORK: &str = "ninelives:net/network@1";

/// The side bar's group for what the first-party plugins declare.
const INFRASTRUCTURE: &str = "Infrastructure";

fn s(title: &'static str, widget: Widget, fields: &'static [&'static str]) -> Section {
    Section {
        title,
        widget,
        fields,
    }
}

fn verb(
    id: &'static str,
    request: &'static str,
    grant: &'static str,
    needs_driver: bool,
    when: &'static [&'static str],
) -> Verb {
    Verb {
        id,
        request,
        grant,
        steps: &[],
        confirm: id == "stop" || id == "delete",
        needs_driver,
        when,
    }
}

/// The sample cluster's plugins: the worked examples' three, enabled, and a
/// made-up one that is installed but not enabled, so it must show nothing.
pub(crate) fn sample() -> Vec<Plugin> {
    vec![
        Plugin {
            id: "ninelives:vm-qemu",
            summary: "Virtual machines on QEMU and KVM",
            version: "0.1.0",
            enabled: true,
            serving: &["worker-1", "worker-2", "worker-3"],
            kinds: vec![Kind {
                kind: VM,
                noun: "vm",
                plural: "Virtual machines",
                nav: INFRASTRUCTURE,
                tree: Tree::Machine,
                columns: &["name", "state", "host", "vcpus", "memory", "disks"],
                sections: vec![
                    s(
                        "Hardware",
                        Widget::Fields,
                        &["vcpus", "cpu_type", "memory", "firmware", "image"],
                    ),
                    s("Disks", Widget::Table, &[VOLUME]),
                    s("Network cards", Widget::Rows, &[]),
                    s("Console", Widget::Console, &[]),
                    s("History", Widget::History, &[]),
                    s("Why", Widget::Why, &[]),
                ],
                actions: vec![
                    Verb {
                        steps: &["image", "size", "disks", "network", "cloud-init"],
                        ..verb("create", "ninelives:vm/create@1", "vm.create", true, &[])
                    },
                    verb(
                        "start",
                        "ninelives:vm/start@1",
                        "vm.start",
                        true,
                        &["stopped"],
                    ),
                    verb("stop", "ninelives:vm/stop@1", "vm.stop", true, &["running"]),
                    verb(
                        "delete",
                        "ninelives:vm/delete@1",
                        "vm.delete",
                        false,
                        &["stopped", "host lost"],
                    ),
                ],
            }],
        },
        Plugin {
            id: "ninelives:storage-local",
            summary: "Volumes as files on each machine's own XFS partition",
            version: "0.1.0",
            enabled: true,
            serving: &["worker-1", "worker-2", "worker-3"],
            kinds: vec![Kind {
                kind: VOLUME,
                noun: "volume",
                plural: "Volumes",
                nav: INFRASTRUCTURE,
                tree: Tree::Cluster,
                columns: &[
                    "name",
                    "state",
                    "size",
                    "set_aside",
                    "used",
                    "machine",
                    "attached",
                    "made_for",
                ],
                sections: vec![
                    s(
                        "Volume",
                        Widget::Fields,
                        &[
                            "path",
                            "size",
                            "set_aside",
                            "used",
                            "machine",
                            "made_for",
                            "owner",
                            "image",
                            "file",
                            "decision",
                        ],
                    ),
                    s("Snapshots", Widget::Rows, &[]),
                    s("History", Widget::History, &[]),
                ],
                actions: Vec::new(),
            }],
        },
        Plugin {
            id: "ninelives:net-bridge",
            summary: "Guest bridges and VLANs",
            version: "0.1.0",
            enabled: true,
            serving: &["worker-1", "worker-2", "worker-3"],
            kinds: vec![Kind {
                kind: NETWORK,
                noun: "network",
                plural: "Networks",
                nav: INFRASTRUCTURE,
                tree: Tree::Cluster,
                columns: &[
                    "name",
                    "state",
                    "kind",
                    "vlan_or_tunnel",
                    "range",
                    "in_use",
                    "attached",
                ],
                sections: vec![
                    s(
                        "Network",
                        Widget::Fields,
                        &[
                            "path",
                            "kind",
                            "vlan_or_tunnel",
                            "range",
                            "handed_out",
                            "in_use",
                            "gateway",
                            "dns",
                            "decision",
                        ],
                    ),
                    s("Leases", Widget::Rows, &[]),
                    s("Between machines", Widget::Rows, &[]),
                    s("History", Widget::History, &[]),
                ],
                actions: Vec::new(),
            }],
        },
        Plugin {
            id: "acme:dns-records",
            summary: "DNS records for VMs",
            version: "0.3.1",
            enabled: false,
            serving: &[],
            kinds: vec![Kind {
                kind: "acme:dns/record@1",
                noun: "record",
                plural: "DNS records",
                nav: "Network",
                tree: Tree::Under(VM),
                columns: &["name", "state"],
                sections: Vec::new(),
                actions: Vec::new(),
            }],
        },
    ]
}

/// The plugins whose resources a cluster's pages show. Only volumes are read
/// from one yet.
pub(crate) fn live() -> Vec<Plugin> {
    let mut all = sample();
    all.retain(|p| p.kinds.iter().any(|k| k.kind == VOLUME));
    all
}

/// The sample's resources. ci-cache was on worker-2, which stopped
/// reporting; its disk is local, so it waits for the machine or a restore.
pub(crate) fn objects() -> Vec<Object> {
    let machines = data::machines();
    let lost = machines.iter().filter(|m| m.lost());
    let down: Vec<String> = lost.map(|m| m.id.to_string()).collect();
    let leases = networks::leases();
    let volumes: Vec<Object> = volumes::sample().iter().map(|v| v.object(&down)).collect();
    let networks: Vec<Object> = networks::sample()
        .iter()
        .map(|n| n.object(&leases))
        .collect();
    let vm = |name: &str,
              host: &str,
              state: &'static str,
              vcpus: &str,
              memory: &str,
              image: &str,
              history: &[(&str, &str)]| {
        let this = Ref::new(VM, name);
        let disks = volumes.iter().filter(|v| v.attached.contains(&this));
        Object {
            kind: VM,
            name: name.to_string(),
            host: Some(host.to_string()),
            attached: Vec::new(),
            state,
            means: String::new(),
            notes: Vec::new(),
            fields: vec![
                ("vcpus", vcpus.to_string()),
                ("cpu_type", "host".to_string()),
                ("memory", memory.to_string()),
                ("firmware", "uefi".to_string()),
                ("image", image.to_string()),
                ("disks", disks.count().to_string()),
            ],
            rows: vec![networks::cards(name, &leases)],
            history: history
                .iter()
                .map(|(at, what)| (at.to_string(), what.to_string()))
                .collect(),
        }
    };
    let mut all = vec![
        vm(
            "build-runner",
            "worker-1",
            "running",
            "8",
            "16 GiB",
            "debian-13-cloud",
            &[
                (
                    "Dec 22, 18:40",
                    "started by nl-vm-driver on worker-1, epoch 3",
                ),
                ("Dec 20, 10:02", "created; placed on worker-1"),
            ],
        ),
        vm(
            "pg-replica",
            "worker-3",
            "running",
            "4",
            "32 GiB",
            "debian-13-cloud",
            &[("Dec 21, 09:15", "created; placed on worker-3")],
        ),
        vm(
            "win-test",
            "worker-1",
            "stopped",
            "4",
            "8 GiB",
            "win-server-2025.iso",
            &[
                ("Dec 22, 12:00", "stopped by sam@getfelix.dev"),
                ("Dec 22, 09:30", "created; placed on worker-1"),
            ],
        ),
        vm(
            "ci-cache",
            "worker-2",
            "host lost",
            "2",
            "4 GiB",
            "alpine-3.21-cloud",
            &[(
                "13:52:02",
                "worker-2 stopped reporting; its disk is local, so vm-ha waits for the machine or a restore",
            )],
        ),
    ];
    all.extend(volumes);
    all.extend(networks);
    all
}

/// The class of the dot beside a state's word.
pub(crate) fn dot(state: &str) -> &'static str {
    match state {
        "running" | "ready" | "attached" => "ok",
        "stopped" | "free" | "not placed" => "dim",
        "detaching" | "deleting" | "machines cut off" => "warn",
        _ => "bad",
    }
}

/// The sample's virtual machines, as the tree of names lists them.
pub(crate) fn vms() -> Vec<crate::names::Thing> {
    let mut all: Vec<_> = objects()
        .into_iter()
        .filter(|o| o.kind == VM)
        .map(|o| crate::names::Thing {
            id: o.name,
            says: match &o.host {
                Some(host) => format!("{} on {host}", o.state),
                None => o.state.to_string(),
            },
            dot: match o.state {
                "running" => "ok",
                "stopped" => "dim",
                _ => "bad",
            },
            host: o.host,
        })
        .collect();
    all.sort_by(|a, b| a.id.cmp(&b.id));
    all
}

/// The resource types of enabled plugins, with their plugin.
pub(crate) fn kinds(plugins: &[Plugin]) -> Vec<(&Plugin, &Kind)> {
    plugins
        .iter()
        .filter(|p| p.enabled)
        .flat_map(|p| p.kinds.iter().map(move |k| (p, k)))
        .collect()
}

/// The enabled resource type with this noun.
pub(crate) fn by_noun<'a>(plugins: &'a [Plugin], noun: &str) -> Option<(&'a Plugin, &'a Kind)> {
    kinds(plugins).into_iter().find(|(_, k)| k.noun == noun)
}

/// The enabled resource type with this kind id.
pub(crate) fn by_kind<'a>(plugins: &'a [Plugin], kind: &str) -> Option<(&'a Plugin, &'a Kind)> {
    kinds(plugins).into_iter().find(|(_, k)| k.kind == kind)
}

/// The resources an enabled plugin shows under machine `id`.
pub(crate) fn on_machine<'a>(
    plugins: &[Plugin],
    objects: &'a [Object],
    id: &str,
) -> Vec<&'a Object> {
    objects
        .iter()
        .filter(|o| o.host.as_deref() == Some(id))
        .filter(|o| by_kind(plugins, o.kind).is_some_and(|(_, k)| k.tree == Tree::Machine))
        .collect()
}

/// The resources of cluster scope: those of an enabled kind whose tree is
/// [`Tree::Cluster`], such as volumes and networks.
pub(crate) fn cluster<'a>(plugins: &[Plugin], objects: &'a [Object]) -> Vec<&'a Object> {
    objects
        .iter()
        .filter(|o| by_kind(plugins, o.kind).is_some_and(|(_, k)| k.tree == Tree::Cluster))
        .collect()
}

/// The enabled kinds by their `nav` group, in declaration order, so each
/// kind has a list page linked from the side bar.
pub(crate) fn nav_groups(plugins: &[Plugin]) -> Vec<(&'static str, Vec<&Kind>)> {
    let mut out: Vec<(&'static str, Vec<&Kind>)> = Vec::new();
    for (_, k) in kinds(plugins) {
        match out.iter_mut().find(|(g, _)| *g == k.nav) {
            Some((_, list)) => list.push(k),
            None => out.push((k.nav, vec![k])),
        }
    }
    out
}

/// The resources of `kind` that are attached to `to`.
pub(crate) fn attached<'a>(objects: &'a [Object], kind: &str, to: &Object) -> Vec<&'a Object> {
    let to = Ref::new(to.kind, &to.name);
    objects
        .iter()
        .filter(|o| o.kind == kind && o.attached.contains(&to))
        .collect()
}

/// Whether a machine that is up serves `plugin`.
pub(crate) fn served(plugin: &Plugin, machines: &[Machine]) -> bool {
    machines
        .iter()
        .any(|m| !m.lost() && plugin.serving.contains(&m.id))
}

/// The actions to offer on a resource in `state`: those that apply to the
/// state, less those that need a driver when no machine up serves the plugin.
pub(crate) fn offered<'a>(
    plugin: &Plugin,
    kind: &'a Kind,
    state: &str,
    machines: &[Machine],
) -> Vec<&'a Verb> {
    let up = served(plugin, machines);
    kind.actions
        .iter()
        .filter(|a| a.id != "create")
        .filter(|a| a.when.is_empty() || a.when.contains(&state))
        .filter(|a| up || !a.needs_driver)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data;

    #[test]
    fn every_enabled_kind_has_a_way_in() {
        let plugins = sample();
        let objects = objects();
        let groups = nav_groups(&plugins);
        for (_, k) in kinds(&plugins) {
            assert!(
                groups
                    .iter()
                    .any(|(_, ks)| ks.iter().any(|x| x.kind == k.kind)),
                "{} has no list in the side bar",
                k.noun
            );
        }
        // And every resource of an enabled kind is in the tree somewhere.
        let machines = data::machines();
        for o in objects
            .iter()
            .filter(|o| by_kind(&plugins, o.kind).is_some())
        {
            let in_tree = cluster(&plugins, &objects).contains(&o)
                || machines
                    .iter()
                    .any(|m| on_machine(&plugins, &objects, m.id).contains(&o));
            assert!(in_tree, "{} is in no tree", o.name);
        }
        assert!(cluster(&plugins, &objects).iter().any(|o| o.name == "lab"));
    }

    #[test]
    fn no_cluster_kind_enabled_means_nothing_of_cluster_scope() {
        let plugins: Vec<Plugin> = sample()
            .into_iter()
            .map(|mut p| {
                if p.kinds.iter().any(|k| k.tree == Tree::Cluster) {
                    p.enabled = false;
                }
                p
            })
            .collect();
        assert!(cluster(&plugins, &objects()).is_empty());
    }

    #[test]
    fn a_plugin_that_is_not_enabled_shows_nothing() {
        let plugins = sample();
        assert!(by_noun(&plugins, "record").is_none());
        assert!(kinds(&plugins).iter().all(|(p, _)| p.enabled));
        let mut off = sample();
        for p in &mut off {
            p.enabled = false;
        }
        let objects = objects();
        assert!(kinds(&off).is_empty());
        assert!(on_machine(&off, &objects, "worker-1").is_empty());
    }

    #[test]
    fn vms_sit_under_their_host_and_volumes_and_networks_stand_alone() {
        let plugins = sample();
        let objects = objects();
        let names: Vec<_> = on_machine(&plugins, &objects, "worker-1")
            .iter()
            .map(|o| o.name.as_str())
            .collect();
        assert_eq!(names, vec!["build-runner", "win-test"]);
        let alone = cluster(&plugins, &objects);
        for name in ["pgdata", "archive", "lab"] {
            assert!(alone.iter().any(|o| o.name == name), "{name}");
        }
    }

    #[test]
    fn a_vm_and_its_disks_lead_to_each_other() {
        let objects = objects();
        for vm in objects.iter().filter(|o| o.kind == VM) {
            let disks = attached(&objects, VOLUME, vm);
            assert!(!disks.is_empty(), "{}", vm.name);
            assert_eq!(vm.field("disks"), Some(disks.len().to_string().as_str()));
            for disk in disks {
                assert_eq!(disk.attached, [Ref::new(VM, &vm.name)]);
                assert_eq!(disk.host, vm.host, "{}", disk.name);
            }
        }
    }

    #[test]
    fn a_vm_and_the_networks_of_its_cards_lead_to_each_other() {
        let objects = objects();
        for vm in objects.iter().filter(|o| o.kind == VM) {
            let cards = &vm.rows[0].rows;
            assert!(!cards.is_empty(), "{}", vm.name);
            let mut on: Vec<Ref> = cards.iter().filter_map(|c| c[1].to.clone()).collect();
            on.sort_by(|a, b| a.name.cmp(&b.name));
            let back: Vec<Ref> = attached(&objects, NETWORK, vm)
                .iter()
                .map(|n| Ref::new(NETWORK, &n.name))
                .collect();
            assert_eq!(on, back, "{}", vm.name);
        }
    }

    #[test]
    fn what_a_resource_leads_to_is_there() {
        let objects = objects();
        let cells = |o: &Object| {
            let rows = o.rows.iter().flat_map(|r| r.rows.iter().flatten());
            rows.filter_map(|c| c.to.clone()).collect::<Vec<_>>()
        };
        for o in &objects {
            for to in cells(o).iter().chain(&o.attached) {
                let there = |t: &Object| t.kind == to.kind && t.name == to.name;
                assert!(objects.iter().any(there), "{} to {}", o.name, to.name);
            }
        }
    }

    #[test]
    fn every_field_column_and_list_a_kind_declares_is_filled() {
        let plugins = sample();
        for o in objects() {
            let (_, kind) = by_kind(&plugins, o.kind).unwrap();
            for c in kind.columns {
                let own = ["name", "state", "host", "attached"].contains(c);
                assert!(own || o.field(c).is_some(), "{} has no {c}", o.name);
            }
            for sec in &kind.sections {
                match sec.widget {
                    Widget::Fields => {
                        for f in sec.fields {
                            assert!(o.field(f).is_some(), "{} has no {f}", o.name);
                        }
                    }
                    Widget::Rows => {
                        let rows = o.rows.iter().find(|r| r.title == sec.title).unwrap();
                        assert!(rows.rows.iter().all(|r| r.len() == rows.columns.len()));
                    }
                    _ => {}
                }
            }
        }
    }

    #[test]
    fn the_side_bar_has_one_group_for_vms_volumes_and_networks() {
        let plugins = sample();
        let groups: Vec<(&str, Vec<&str>)> = nav_groups(&plugins)
            .into_iter()
            .map(|(g, ks)| (g, ks.iter().map(|k| k.plural).collect()))
            .collect();
        assert_eq!(
            groups,
            [(
                "Infrastructure",
                vec!["Virtual machines", "Volumes", "Networks"]
            )]
        );
        // A cluster's has the one kind that is read from it.
        let plugins = live();
        let groups = nav_groups(&plugins);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].0, "Infrastructure");
        let kinds: Vec<&str> = groups[0].1.iter().map(|k| k.noun).collect();
        assert_eq!(kinds, ["volume"]);
    }

    #[test]
    fn actions_follow_the_state_and_the_drivers() {
        let plugins = sample();
        let (p, vm) = by_noun(&plugins, "vm").unwrap();
        let machines = data::machines();
        let ids = |state| {
            offered(p, vm, state, &machines)
                .iter()
                .map(|a| a.id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids("running"), vec!["stop"]);
        assert_eq!(ids("stopped"), vec!["start", "delete"]);
        // With no machine up serving the plugin, only a delete of the
        // desired state is left.
        let mut lonely = p.clone();
        lonely.serving = &["worker-2"];
        assert!(!served(&lonely, &machines));
        let left: Vec<_> = offered(&lonely, vm, "stopped", &machines)
            .iter()
            .map(|a| a.id)
            .collect();
        assert_eq!(left, vec!["delete"]);
    }

    #[test]
    fn every_object_belongs_to_a_declared_kind() {
        let plugins = sample();
        for o in objects() {
            assert!(by_kind(&plugins, o.kind).is_some(), "{}", o.name);
        }
    }
}
