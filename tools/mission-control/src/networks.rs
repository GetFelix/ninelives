//! Networks and the addresses on them
//! (docs/components/volumes-and-networks.md). A network and a lease here have
//! the fields of the address controller's records (guest-leases.md), and what
//! the machines say of who hears whom. [`kept`] has a cluster's.

use std::cmp::Reverse;
use std::net::Ipv4Addr;

use crate::plugins::{Cell, NETWORK, Object, Ref, Rows, VM};

pub(crate) mod kept;
// The same from a cluster, through the reader.
#[cfg(all(feature = "desktop", unix))]
pub(crate) mod read;

/// From this number up a network is a tunnel's, below it a VLAN.
const TUNNEL: u64 = 4096;

/// The record a network or a lease came from.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Cause {
    pub(crate) stream: String,
    pub(crate) offset: u64,
}

impl Cause {
    /// As `fx why` takes it.
    pub(crate) fn path(&self) -> String {
        let id = self
            .stream
            .strip_prefix("wl.")
            .and_then(|s| s.strip_suffix(".out"));
        match id {
            Some(id) => format!("/proc/{id}@{}", self.offset),
            None => format!("/stream/{}@{}", self.stream, self.offset),
        }
    }
}

/// One network.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Network {
    pub(crate) name: String,
    /// `private` or `lan`.
    pub(crate) kind: String,
    /// 0 for the LAN, then a VLAN's, and from [`TUNNEL`] up a tunnel's.
    pub(crate) vlan: u64,
    /// Such as `10.20.0.0/24`.
    pub(crate) subnet: String,
    pub(crate) gateway: Option<Ipv4Addr>,
    pub(crate) dns: Vec<Ipv4Addr>,
    /// The first and last address it hands out.
    pub(crate) pool: (Ipv4Addr, Ipv4Addr),
    /// The app copy it is the network of, if it is one.
    pub(crate) copy: Option<String>,
    pub(crate) cause: Cause,

    // The rest is not in that record.
    /// What each machine that runs VMs hears on its VLAN.
    pub(crate) heard: Vec<Heard>,
    /// Newest first.
    pub(crate) history: Vec<(String, String)>,
}

/// Whom one machine hears on a VLAN.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Heard {
    pub(crate) machine: String,
    /// The machines it should hear and does not. `None` when it does not
    /// report itself.
    pub(crate) misses: Option<Vec<String>>,
}

/// A card's address, or why it has none.
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct Lease {
    pub(crate) vm: String,
    pub(crate) card: u8,
    pub(crate) network: String,
    /// Its MAC and address.
    pub(crate) leased: Option<(String, Ipv4Addr)>,
    /// The word and the reason.
    pub(crate) refused: Option<(String, String)>,
    pub(crate) cause: Cause,
}

impl Lease {
    pub(crate) fn address(&self) -> String {
        match (&self.leased, &self.refused) {
            (Some((_, at)), _) => at.to_string(),
            (None, Some((word, reason))) => format!("none, {word}: {reason}"),
            (None, None) => "none yet".to_string(),
        }
    }
}

/// `a`, `a and b`, `a, b and c`.
fn and(names: &[&str]) -> String {
    match names.split_last() {
        Some((last, [])) => (*last).to_string(),
        Some((last, rest)) => format!("{} and {last}", rest.join(", ")),
        None => String::new(),
    }
}

/// A sentence for each machine that does not hear others on `vlan`. The one
/// that misses the most comes first, and two machines that miss each other are
/// told once, so one switch port that drops the VLAN gives one sentence.
fn deaf(heard: &[Heard], vlan: u64) -> Vec<String> {
    let mut all: Vec<(&str, &[String])> = heard
        .iter()
        .filter_map(|h| Some((h.machine.as_str(), h.misses.as_deref()?)))
        .filter(|(_, misses)| !misses.is_empty())
        .collect();
    all.sort_by_key(|(_, misses)| Reverse(misses.len()));
    let mut told: Vec<(&str, &str)> = Vec::new();
    let mut out = Vec::new();
    for (machine, misses) in all {
        let new: Vec<&str> = misses
            .iter()
            .map(String::as_str)
            .filter(|m| !told.contains(&(*m, machine)))
            .collect();
        if new.is_empty() {
            continue;
        }
        told.extend(new.iter().map(|m| (machine, *m)));
        out.push(format!(
            "{machine} does not hear {} on VLAN {vlan}: allow it on their switch ports.",
            and(&new)
        ));
    }
    out
}

impl Network {
    pub(crate) fn is_lan(&self) -> bool {
        self.kind == "lan"
    }

    /// The VLAN its frames go in between machines, if they go in one.
    pub(crate) fn tagged(&self) -> Option<u64> {
        (1..TUNNEL).contains(&self.vlan).then_some(self.vlan)
    }

    /// Its state in words, and what that means for the person.
    fn state(&self) -> (&'static str, String) {
        if let Some(vlan) = self.tagged() {
            let deaf = deaf(&self.heard, vlan);
            return if deaf.is_empty() {
                (
                    "ready",
                    format!("The machines that report hear each other on VLAN {vlan}."),
                )
            } else {
                ("machines cut off", deaf.join(" "))
            };
        }
        let means = if self.is_lan() {
            "Its VMs are on the machines' own network, beside the laptops and printers there."
        } else {
            "Its VMs reach each other through an encrypted tunnel between the machines."
        };
        ("ready", means.to_string())
    }

    /// The VLAN or the tunnel that carries it between machines.
    pub(crate) fn carried(&self) -> String {
        match (self.vlan, self.tagged()) {
            (_, Some(vlan)) => format!("VLAN {vlan}"),
            (0, None) => "neither".to_string(),
            (number, None) => format!("tunnel {number}"),
        }
    }

    pub(crate) fn notes(&self) -> Vec<String> {
        let (first, last) = self.pool;
        let mut notes = Vec::new();
        if self.is_lan() {
            notes.push(format!(
                "The router there hands out addresses too, so {first} to {last} has to be set aside in it."
            ));
        }
        if self.tagged().is_some() {
            notes.push(
                "A VLAN is not encrypted: someone who can plug a computer into the switch can join it."
                    .to_string(),
            );
        }
        if let Some(copy) = &self.copy {
            notes.push(format!("It is the network of the copy {copy}."));
        }
        if !self.is_lan() && self.gateway.is_none() {
            notes.push("It has no gateway, so its VMs reach only each other.".to_string());
        }
        notes
    }

    /// How much of the range it hands out is taken. A fixed address can be
    /// outside that range, and takes nothing of it.
    pub(crate) fn in_use(&self, leases: &[Lease]) -> String {
        let (first, last) = self.pool;
        let all = u32::from(last)
            .saturating_sub(u32::from(first))
            .saturating_add(1);
        let (inside, outside): (Vec<Ipv4Addr>, Vec<Ipv4Addr>) = leases
            .iter()
            .filter(|l| l.network == self.name)
            .filter_map(|l| l.leased.as_ref().map(|(_, at)| *at))
            .partition(|at| (first..=last).contains(at));
        let mut says = format!("{} of {all} addresses", inside.len());
        if !outside.is_empty() {
            says.push_str(&format!(", and {} fixed outside them", outside.len()));
        }
        says
    }

    /// As its list and its page show it, with those of `leases` on it.
    pub(crate) fn object(&self, leases: &[Lease]) -> Object {
        let (state, means) = self.state();
        let (first, last) = self.pool;
        let on: Vec<&Lease> = leases.iter().filter(|l| l.network == self.name).collect();
        let mut attached: Vec<Ref> = on.iter().map(|l| Ref::new(VM, &l.vm)).collect();
        attached.dedup();
        let dns: Vec<String> = self.dns.iter().map(Ipv4Addr::to_string).collect();
        Object {
            kind: NETWORK,
            name: self.name.clone(),
            host: None,
            attached,
            state,
            means,
            notes: self.notes(),
            fields: vec![
                ("path", format!("/net/{}", self.name)),
                (
                    "kind",
                    if self.is_lan() {
                        "LAN".to_string()
                    } else {
                        self.kind.clone()
                    },
                ),
                ("vlan_or_tunnel", self.carried()),
                ("range", self.subnet.clone()),
                ("handed_out", format!("{first} to {last}")),
                ("in_use", self.in_use(leases)),
                (
                    "gateway",
                    self.gateway
                        .map_or_else(|| "none".to_string(), |at| at.to_string()),
                ),
                (
                    "dns",
                    if dns.is_empty() {
                        "none".to_string()
                    } else {
                        dns.join(", ")
                    },
                ),
                ("decision", self.cause.path()),
            ],
            rows: vec![
                Rows {
                    title: "Leases",
                    columns: &["Address", "VM", "Card", "Decision"],
                    rows: on
                        .iter()
                        .map(|l| {
                            vec![
                                Cell::text(&l.address()),
                                Cell::to(Ref::new(VM, &l.vm)),
                                Cell::text(&l.card.to_string()),
                                Cell::text(&l.cause.path()),
                            ]
                        })
                        .collect(),
                    empty: "No VM has a card on it.",
                },
                Rows {
                    title: "Between machines",
                    columns: &["Machine", "Hears"],
                    rows: self
                        .heard
                        .iter()
                        .map(|h| {
                            let hears = match h.misses.as_deref() {
                                None => "not known, it does not report".to_string(),
                                Some([]) => "every machine that reports".to_string(),
                                Some(misses) => {
                                    let misses: Vec<&str> =
                                        misses.iter().map(String::as_str).collect();
                                    format!("not {}", and(&misses))
                                }
                            };
                            vec![Cell::text(&h.machine), Cell::text(&hears)]
                        })
                        .collect(),
                    empty: "Only a VLAN is checked, since a switch on the way can drop one.",
                },
            ],
            history: self.history.clone(),
        }
    }
}

/// The network cards of VM `vm`, as its page lists them.
pub(crate) fn cards(vm: &str, leases: &[Lease]) -> Rows {
    Rows {
        title: "Network cards",
        columns: &["Card", "Network", "Address", "MAC"],
        rows: leases
            .iter()
            .filter(|l| l.vm == vm)
            .map(|l| {
                let mac = l.leased.as_ref().map_or("–", |(mac, _)| mac.as_str());
                vec![
                    Cell::text(&l.card.to_string()),
                    Cell::to(Ref::new(NETWORK, &l.network)),
                    Cell::text(&l.address()),
                    Cell::text(mac),
                ]
            })
            .collect(),
        empty: "It has no network card.",
    }
}

/// The sample's networks, by name: the LAN, two VLANs, one of them with a
/// switch port that drops it, and a tunnel no VM is on.
pub(crate) fn sample() -> Vec<Network> {
    let network = |name: &str, vlan: u64, net: [u8; 3], pool: (u8, u8), offset: u64| {
        let [a, b, c] = net;
        let at = |d: u8| Ipv4Addr::new(a, b, c, d);
        let (first, last) = pool;
        Network {
            name: name.to_string(),
            kind: if vlan == 0 { "lan" } else { "private" }.to_string(),
            vlan,
            subnet: format!("{a}.{b}.{c}.0/24"),
            gateway: Some(at(1)),
            dns: vec![at(1)],
            pool: (at(first), at(last)),
            copy: None,
            cause: Cause {
                stream: "wl.admission.out".to_string(),
                offset,
            },
            heard: Vec::new(),
            history: Vec::new(),
        }
    };
    // worker-2 stopped reporting.
    let heard = |misses: [Option<&[&str]>; 3]| {
        ["worker-1", "worker-2", "worker-3"]
            .into_iter()
            .zip(misses)
            .map(|(machine, misses)| Heard {
                machine: machine.to_string(),
                misses: misses.map(|m| m.iter().map(|m| m.to_string()).collect()),
            })
            .collect::<Vec<_>>()
    };
    let said = |at: &str, what: &str| (at.to_string(), what.to_string());
    vec![
        Network {
            dns: vec![Ipv4Addr::new(10, 20, 0, 2)],
            heard: heard([Some(&[]), None, Some(&[])]),
            history: vec![said(
                "Dec 19, 21:30",
                "made by sam@getfelix.dev with VLAN 20",
            )],
            ..network("lab", 20, [10, 20, 0], (10, 249), 171)
        },
        Network {
            history: vec![said(
                "Dec 20, 09:40",
                "made by sam@getfelix.dev as the cluster's LAN",
            )],
            ..network("office", 0, [192, 168, 1], (200, 238), 198)
        },
        Network {
            heard: heard([Some(&["worker-3"]), None, Some(&["worker-1"])]),
            history: vec![
                said(
                    "13:58:30",
                    "worker-3 and worker-1 stopped hearing each other",
                ),
                said("Dec 21, 08:50", "made by priya@getfelix.dev with VLAN 30"),
            ],
            ..network("plant", 30, [10, 30, 0], (10, 249), 226)
        },
        Network {
            gateway: None,
            dns: Vec::new(),
            history: vec![said(
                "Dec 23, 10:05",
                "made by lee@getfelix.dev, through the tunnel",
            )],
            ..network("shop", TUNNEL, [10, 40, 0], (10, 249), 388)
        },
    ]
}

/// The sample's leases, by VM and card. win-test asked for an address that
/// pg-replica has.
pub(crate) fn leases() -> Vec<Lease> {
    let lease = |vm: &str, card: u8, network: &str, mac: u8, at: [u8; 4], offset: u64| Lease {
        vm: vm.to_string(),
        card,
        network: network.to_string(),
        leased: Some((format!("02:4e:00:00:00:{mac:02x}"), Ipv4Addr::from(at))),
        refused: None,
        cause: Cause {
            stream: "wl.vm-placement.out".to_string(),
            offset,
        },
    };
    vec![
        lease("build-runner", 0, "lab", 1, [10, 20, 0, 10], 61),
        lease("build-runner", 1, "office", 2, [192, 168, 1, 200], 61),
        lease("ci-cache", 0, "lab", 5, [10, 20, 0, 12], 118),
        lease("pg-replica", 0, "lab", 3, [10, 20, 0, 11], 97),
        lease("pg-replica", 1, "plant", 4, [10, 30, 0, 5], 97),
        lease("win-test", 0, "lab", 6, [10, 20, 0, 13], 140),
        Lease {
            leased: None,
            refused: Some((
                "taken".to_string(),
                "card 1 of pg-replica has the address".to_string(),
            )),
            ..lease("win-test", 1, "plant", 7, [10, 30, 0, 5], 140)
        },
    ]
}

#[cfg(test)]
mod tests;
