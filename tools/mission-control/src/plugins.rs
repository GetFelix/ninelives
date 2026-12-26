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

use crate::data::Machine;

/// Where a resource type sits in the tree.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Tree {
    /// Under the cluster, in the plugin's own group.
    Cluster,
    /// Under the machine that hosts it.
    Machine,
    /// Under a resource of another kind, by that kind's id.
    Under(&'static str),
}

/// Mission control's widget set: what lets a plugin have screens without
/// running code in the client.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Widget {
    /// Named fields from the desired or observed state.
    Fields,
    /// The resources of a kind that sit under this one.
    Table,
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
    /// For `Fields`, which fields; for `Table`, the kind listed.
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

/// One resource, as its desired and observed state show it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Object {
    pub(crate) kind: &'static str,
    pub(crate) name: &'static str,
    /// The machine that hosts it, for kinds in the machine tree.
    pub(crate) host: Option<&'static str>,
    /// The resource it sits under, for kinds under another kind.
    pub(crate) parent: Option<&'static str>,
    pub(crate) state: &'static str,
    pub(crate) fields: Vec<(&'static str, String)>,
    pub(crate) history: Vec<(&'static str, &'static str)>,
}

impl Object {
    pub(crate) fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

const VM: &str = "ninelives:vm/driver@1";
const VOLUME: &str = "ninelives:volume/provider@1";
const NETWORK: &str = "ninelives:net/network@1";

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
                nav: "Compute",
                tree: Tree::Machine,
                columns: &["name", "state", "host", "vcpus", "memory", "disks"],
                sections: vec![
                    s(
                        "Hardware",
                        Widget::Fields,
                        &["vcpus", "cpu_type", "memory", "firmware", "image"],
                    ),
                    s("Disks", Widget::Table, &[VOLUME]),
                    s("Network", Widget::Fields, &["network", "mac", "ip"]),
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
            summary: "Local volumes on an LVM thin pool",
            version: "0.1.0",
            enabled: true,
            serving: &["worker-1", "worker-2", "worker-3"],
            kinds: vec![Kind {
                kind: VOLUME,
                noun: "volume",
                plural: "Volumes",
                nav: "Storage",
                tree: Tree::Under(VM),
                columns: &["name", "state", "size", "pool"],
                sections: vec![
                    s("Volume", Widget::Fields, &["size", "pool", "used"]),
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
                nav: "Network",
                tree: Tree::Cluster,
                columns: &["name", "state", "vlan", "cidr"],
                sections: vec![
                    s("Network", Widget::Fields, &["vlan", "cidr", "gateway"]),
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

fn obj(
    kind: &'static str,
    name: &'static str,
    host: Option<&'static str>,
    parent: Option<&'static str>,
    state: &'static str,
    fields: &[(&'static str, &str)],
    history: Vec<(&'static str, &'static str)>,
) -> Object {
    Object {
        kind,
        name,
        host,
        parent,
        state,
        fields: fields.iter().map(|(k, v)| (*k, (*v).to_string())).collect(),
        history,
    }
}

/// The sample's resources. ci-cache was on worker-2, which stopped
/// reporting; its disk is local, so it waits for the machine or a restore.
pub(crate) fn objects() -> Vec<Object> {
    let vm = |name, host, state, vcpus, memory, image, ip, history| {
        obj(
            VM,
            name,
            Some(host),
            None,
            state,
            &[
                ("vcpus", vcpus),
                ("cpu_type", "host"),
                ("memory", memory),
                ("firmware", "uefi"),
                ("image", image),
                ("network", "lab"),
                ("mac", "52:54:00:4e:1a:07"),
                ("ip", ip),
                ("host", host),
            ],
            history,
        )
    };
    let volume = |name, parent, host, size| {
        obj(
            VOLUME,
            name,
            Some(host),
            Some(parent),
            "ready",
            &[("size", size), ("pool", "nl-thin"), ("used", "41%")],
            vec![("Dec 20, 10:02", "created on the thin pool")],
        )
    };
    vec![
        vm(
            "build-runner",
            "worker-1",
            "running",
            "8",
            "16 GiB",
            "debian-13-cloud",
            "10.20.0.11",
            vec![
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
            "10.20.0.12",
            vec![("Dec 21, 09:15", "created; placed on worker-3")],
        ),
        vm(
            "win-test",
            "worker-1",
            "stopped",
            "4",
            "8 GiB",
            "win-server-2025.iso",
            "none",
            vec![("Dec 22, 12:00", "stopped by gabriel@getfelix.dev")],
        ),
        vm(
            "ci-cache",
            "worker-2",
            "host lost",
            "2",
            "4 GiB",
            "alpine-3.21-cloud",
            "10.20.0.14",
            vec![(
                "13:52:02",
                "worker-2 stopped reporting; its disk is local, so vm-ha waits for the machine or a restore",
            )],
        ),
        volume("build-runner-root", "build-runner", "worker-1", "80 GiB"),
        volume("build-runner-cache", "build-runner", "worker-1", "200 GiB"),
        volume("pg-replica-root", "pg-replica", "worker-3", "40 GiB"),
        volume("pg-replica-data", "pg-replica", "worker-3", "500 GiB"),
        volume("win-test-root", "win-test", "worker-1", "120 GiB"),
        volume("ci-cache-root", "ci-cache", "worker-2", "20 GiB"),
        obj(
            NETWORK,
            "lab",
            None,
            None,
            "ready",
            &[
                ("vlan", "20"),
                ("cidr", "10.20.0.0/24"),
                ("gateway", "10.20.0.1"),
            ],
            vec![(
                "Dec 19, 21:30",
                "created with VLAN 20 on every machine serving net-bridge",
            )],
        ),
    ]
}

/// The sample's virtual machines, as the tree of names lists them.
pub(crate) fn vms() -> Vec<crate::names::Thing> {
    let mut all: Vec<_> = objects()
        .into_iter()
        .filter(|o| o.kind == VM)
        .map(|o| crate::names::Thing {
            id: o.name.to_string(),
            says: match o.host {
                Some(host) => format!("{} on {host}", o.state),
                None => o.state.to_string(),
            },
            dot: match o.state {
                "running" => "ok",
                "stopped" => "dim",
                _ => "bad",
            },
            host: o.host.map(str::to_string),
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
        .filter(|o| o.host == Some(id) && o.parent.is_none())
        .filter(|o| by_kind(plugins, o.kind).is_some_and(|(_, k)| k.tree == Tree::Machine))
        .collect()
}

/// The resources of cluster scope: those of an enabled kind whose tree is
/// [`Tree::Cluster`], such as networks.
pub(crate) fn cluster<'a>(plugins: &[Plugin], objects: &'a [Object]) -> Vec<&'a Object> {
    objects
        .iter()
        .filter(|o| o.parent.is_none())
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

/// The resources an enabled plugin shows under `parent`.
pub(crate) fn under<'a>(
    plugins: &[Plugin],
    objects: &'a [Object],
    parent: &Object,
) -> Vec<&'a Object> {
    objects
        .iter()
        .filter(|o| o.parent == Some(parent.name))
        .filter(|o| {
            by_kind(plugins, o.kind).is_some_and(|(_, k)| k.tree == Tree::Under(parent.kind))
        })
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
                    .any(|m| on_machine(&plugins, &objects, m.id).contains(&o))
                || objects
                    .iter()
                    .any(|p| under(&plugins, &objects, p).contains(&o));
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
    fn vms_sit_under_their_host_and_volumes_under_their_vm() {
        let plugins = sample();
        let objects = objects();
        let names: Vec<_> = on_machine(&plugins, &objects, "worker-1")
            .iter()
            .map(|o| o.name)
            .collect();
        assert_eq!(names, vec!["build-runner", "win-test"]);
        let vm = objects.iter().find(|o| o.name == "build-runner").unwrap();
        let disks: Vec<_> = under(&plugins, &objects, vm)
            .iter()
            .map(|o| o.name)
            .collect();
        assert_eq!(disks, vec!["build-runner-root", "build-runner-cache"]);
        // A network is cluster scope, under no machine.
        assert!(data::machines().iter().all(|m| {
            on_machine(&plugins, &objects, m.id)
                .iter()
                .all(|o| o.name != "lab")
        }));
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
