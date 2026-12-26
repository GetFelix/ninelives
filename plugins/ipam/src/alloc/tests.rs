#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::Kind;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn prod() -> Network {
    Network {
        kind: Kind::Private,
        vlan: 120,
        subnet: ip("10.20.0.0"),
        prefix: 24,
        gateway: Some(ip("10.20.0.1")),
        dns: vec![ip("10.20.0.2")],
        pool: (ip("10.20.0.10"), ip("10.20.0.12")),
        responder: ip("10.20.0.13"),
        copy: None,
    }
}

/// What the machines' images set aside on their own network: ranges that its
/// router gives nobody.
const LAN: [&str; 3] = ["192.168.1.192/26", "192.168.2.192/26", "10.30.0.0/24"];

/// Another private network, on 10.30.0.0/24 and VLAN 121.
fn lab() -> Network {
    Network {
        vlan: 121,
        subnet: ip("10.30.0.0"),
        gateway: Some(ip("10.30.0.1")),
        dns: vec![ip("10.30.0.2")],
        pool: (ip("10.30.0.10"), ip("10.30.0.12")),
        responder: ip("10.30.0.13"),
        ..prod()
    }
}

/// The request that gives `n`, its VLAN named: the responder is the
/// pool's last address, so the pool asked for is one longer.
fn asked(n: &Network) -> NetworkAsk {
    NetworkAsk {
        subnet: n.subnet,
        prefix: n.prefix,
        pool: (n.pool.0, Ipv4Addr::from(u32::from(n.pool.1) + 1)),
        gateway: n.gateway,
        dns: n.dns.clone(),
        vlan: Some(n.vlan),
    }
}

fn mac(n: u8) -> [u8; 6] {
    [0x52, 0x54, 0, 0, 0, n]
}

fn ask(nic: u8, m: u8, address: Option<&str>) -> NicAsk {
    NicAsk {
        nic,
        mac: mac(m),
        network: "prod".into(),
        address: address.map(ip),
    }
}

struct Log {
    ipam: Ipam,
    offset: u64,
}

impl Log {
    fn new() -> Self {
        let mut l = Self {
            ipam: Ipam::new(7_200_000),
            offset: 0,
        };
        l.ipam.set_lan(&LAN.map(|r| Range::read(r).unwrap()));
        l.request(0, "prod", Some(prod()));
        l
    }

    fn at(&mut self, at_ms: u64, input: Input) -> Vec<Outcome> {
        self.offset += 1;
        self.ipam.step(&Record {
            at_ms,
            cause: Cause {
                stream: "in".into(),
                offset: self.offset,
            },
            input,
        })
    }

    /// Makes `name` as `n`, changes it if it is there, or deletes it.
    fn request(&mut self, at: u64, name: &str, n: Option<Network>) -> Vec<Outcome> {
        let there = self.ipam.networks.contains_key(name);
        let ask = match n {
            Some(n) if there => NetworkRequest::Change(asked(&n)),
            Some(n) => NetworkRequest::Create(n.kind, asked(&n)),
            None => NetworkRequest::Delete,
        };
        self.ask(at, name, ask)
    }

    fn ask(&mut self, at: u64, name: &str, ask: NetworkRequest) -> Vec<Outcome> {
        self.at(
            at,
            Input::Request {
                name: name.into(),
                ask,
            },
        )
    }

    fn vm(&mut self, at: u64, vm: &str, nics: Option<Vec<NicAsk>>) -> Vec<Outcome> {
        self.at(
            at,
            Input::Vm {
                vm: vm.into(),
                nics,
                copy: None,
            },
        )
    }
}

/// A VM of an app's copy.
fn of_copy(vm: &str, copy: &str, nics: Vec<NicAsk>) -> Input {
    Input::Vm {
        vm: vm.into(),
        nics: Some(nics),
        copy: Some(copy.into()),
    }
}

fn copy_of(of: &str, copy: &str) -> NetworkRequest {
    NetworkRequest::Copy {
        of: of.into(),
        copy: copy.into(),
    }
}

fn on(network: &str, m: u8, address: Option<&str>) -> NicAsk {
    NicAsk {
        network: network.into(),
        ..ask(0, m, address)
    }
}

/// The address of each lease in `out`, refusals as their reason's name.
fn summary(out: &[Outcome]) -> Vec<String> {
    out.iter()
        .map(|o| match o {
            Outcome::Leased {
                vm, nic, address, ..
            } => format!("{vm}/{nic} {address}"),
            Outcome::Refused {
                vm, nic, reason, ..
            } => format!("{vm}/{nic} refused {reason:?}"),
            Outcome::Released {
                vm, nic, address, ..
            } => format!("{vm}/{nic} released {address}"),
            Outcome::Vacant { vm, nic } => format!("{vm}/{nic} vacant"),
            Outcome::NetworkEntry { name, network, .. } => {
                format!(
                    "network {name} {}",
                    if network.is_some() {
                        "written"
                    } else {
                        "deleted"
                    }
                )
            }
            Outcome::NetworkRefused { name, reason, .. } => {
                format!("network {name} refused {reason:?}")
            }
        })
        .collect()
}

#[test]
fn the_lowest_free_pool_address_and_the_lease_names_its_cause() {
    let mut l = Log::new();
    let out = l.vm(1, "web-1", Some(vec![ask(0, 1, None), ask(1, 2, None)]));
    assert_eq!(summary(&out), ["web-1/0 10.20.0.10", "web-1/1 10.20.0.11"]);
    let Outcome::Leased { cause, mac: m, .. } = &out[0] else {
        panic!()
    };
    assert_eq!((*m, cause.offset), (mac(1), 2));
    // The same entry again changes nothing.
    assert!(
        l.vm(2, "web-1", Some(vec![ask(0, 1, None), ask(1, 2, None)]))
            .is_empty()
    );
}

#[test]
fn fixed_addresses() {
    let mut l = Log::new();
    let out = l.vm(1, "db-1", Some(vec![ask(0, 1, Some("10.20.0.40"))]));
    assert_eq!(summary(&out), ["db-1/0 10.20.0.40"]);
    let refused =
        |l: &mut Log, a: &str, m: u8| summary(&l.vm(2, "x", Some(vec![ask(0, m, Some(a))])));
    assert_eq!(
        refused(&mut l, "10.20.0.40", 2),
        ["x/0 refused Taken { vm: \"db-1\", nic: 0 }"]
    );
    assert_eq!(refused(&mut l, "10.20.1.5", 2), ["x/0 refused NotInSubnet"]);
    assert_eq!(
        refused(&mut l, "10.20.0.255", 2),
        ["x/0 refused NotInSubnet"]
    );
    assert_eq!(
        refused(&mut l, "10.20.0.1", 2),
        ["x/0 refused Infrastructure"]
    );
    assert_eq!(
        refused(&mut l, "10.20.0.13", 2),
        ["x/0 refused Infrastructure"]
    );
    // One MAC on one network, once.
    assert_eq!(
        summary(&l.vm(3, "y", Some(vec![ask(0, 1, None)]))),
        ["y/0 refused MacTaken { vm: \"db-1\", nic: 0 }"]
    );
    // A fixed address in the pool is skipped by the pool's picks.
    let out = l.vm(
        4,
        "z",
        Some(vec![ask(0, 5, Some("10.20.0.10")), ask(1, 6, None)]),
    );
    assert_eq!(summary(&out), ["z/0 10.20.0.10", "z/1 10.20.0.11"]);
}

#[test]
fn a_release_is_quarantined_then_reused() {
    let mut l = Log::new();
    l.vm(1, "a", Some(vec![ask(0, 1, None)]));
    l.vm(1, "b", Some(vec![ask(0, 2, None)]));
    l.vm(1, "c", Some(vec![ask(0, 3, None)]));
    assert_eq!(
        summary(&l.vm(2, "d", Some(vec![ask(0, 4, None)]))),
        ["d/0 refused PoolFull"]
    );
    // a is deleted: its address is held for the quarantine, and d waits.
    assert_eq!(
        summary(&l.vm(1_000, "a", None)),
        ["a/0 released 10.20.0.10"]
    );
    assert_eq!(
        summary(&l.vm(5_000, "e", Some(vec![ask(0, 5, Some("10.20.0.10"))]))),
        ["e/0 refused Quarantined"]
    );
    // Once the log's time passes the quarantine, the first record after it
    // gives the address to the NIC that waited first.
    let out = l.vm(1_000 + 7_200_000, "f", None);
    assert_eq!(
        summary(&out),
        ["d/0 10.20.0.10", "e/0 refused Taken { vm: \"d\", nic: 0 }"]
    );
}

#[test]
fn a_changed_or_removed_nic_gives_its_address_back() {
    let mut l = Log::new();
    l.vm(1, "web-1", Some(vec![ask(0, 1, None), ask(1, 2, None)]));
    // NIC 1 gone, NIC 0 with a new MAC: both released, NIC 0 leased anew.
    let out = l.vm(2, "web-1", Some(vec![ask(0, 9, None)]));
    assert_eq!(
        summary(&out),
        [
            "web-1/0 released 10.20.0.10",
            "web-1/1 released 10.20.0.11",
            "web-1/0 10.20.0.12"
        ]
    );
}

#[test]
fn a_nic_waits_for_its_network() {
    let mut l = Log::new();
    let out = l.vm(
        1,
        "web-1",
        Some(vec![NicAsk {
            network: "dev".into(),
            ..ask(0, 1, None)
        }]),
    );
    assert_eq!(summary(&out), ["web-1/0 refused NoNetwork"]);
    let dev = Network {
        vlan: 121,
        subnet: ip("10.21.0.0"),
        gateway: None,
        pool: (ip("10.21.0.10"), ip("10.21.0.20")),
        responder: ip("10.21.0.21"),
        ..prod()
    };
    // One that doesn't check is not written, and says nothing new to it.
    let mut bad = dev.clone();
    bad.pool = (ip("10.21.0.20"), ip("10.21.0.15"));
    assert_eq!(
        summary(&l.request(2, "dev", Some(bad))),
        ["network dev refused Check(Pool)"]
    );
    assert_eq!(
        summary(&l.request(3, "dev", Some(dev))),
        ["network dev written", "web-1/0 10.21.0.10"]
    );
}

#[test]
fn a_replay_gives_the_same_records() {
    let run = || {
        let mut l = Log::new();
        let mut all = Vec::new();
        for i in 0..12u8 {
            all.extend(l.vm(
                u64::from(i) * 100_000,
                &format!("vm-{}", i % 5),
                Some(vec![ask(0, i, None)]),
            ));
            if i % 4 == 3 {
                all.extend(l.vm(u64::from(i) * 100_000 + 1, &format!("vm-{}", i % 3), None));
            }
        }
        all.extend(l.vm(50_000_000, "late", None));
        all
    };
    assert_eq!(run(), run());
}

#[test]
fn networks_are_checked() {
    use crate::NetworkError;
    let bad = |f: fn(&mut Network)| {
        let mut n = prod();
        f(&mut n);
        n.check().unwrap_err()
    };
    assert_eq!(bad(|n| n.vlan = 0), NetworkError::Vlan);
    assert_eq!(bad(|n| n.prefix = 31), NetworkError::Subnet);
    assert_eq!(bad(|n| n.subnet = ip("10.20.0.1")), NetworkError::Subnet);
    assert_eq!(
        bad(|n| n.responder = ip("10.20.1.3")),
        NetworkError::Address
    );
    assert_eq!(
        bad(|n| n.gateway = Some(ip("10.20.0.13"))),
        NetworkError::Address
    );
    assert_eq!(
        bad(|n| n.pool = (ip("10.20.0.12"), ip("10.20.0.10"))),
        NetworkError::Pool
    );
    assert_eq!(
        bad(|n| n.pool = (ip("10.20.0.2"), ip("10.20.0.255"))),
        NetworkError::Pool
    );
    assert_eq!(bad(|n| n.dns = vec![ip("1.1.1.1"); 4]), NetworkError::Dns);
    assert_eq!(prod().check(), Ok(()));
}

#[test]
fn network_requests_write_the_entry_and_keep_vlans_and_shapes() {
    let mut l = Log::new();
    let lab = lab();
    assert_eq!(
        summary(&l.request(1, "lab", Some(lab.clone()))),
        ["network lab written"]
    );
    // A second network on lab's VLAN.
    let mut clash = lab.clone();
    clash.subnet = ip("10.31.0.0");
    clash.gateway = None;
    clash.dns = vec![];
    clash.pool = (ip("10.31.0.10"), ip("10.31.0.12"));
    clash.responder = ip("10.31.0.13");
    assert_eq!(
        summary(&l.request(2, "dev", Some(clash))),
        ["network dev refused VlanTaken { network: \"lab\" }"]
    );
    assert!(
        summary(&l.request(3, "Bad_Name", Some(prod())))
            .join("")
            .contains("Name")
    );
    let mut bad = prod();
    bad.vlan = 0;
    assert!(
        summary(&l.request(4, "zero", Some(bad)))
            .join("")
            .contains("Check(Vlan)")
    );
    // A NIC waiting for lab gets its lease when lab is written.
    let mut l = Log::new();
    assert!(
        summary(&l.vm(
            1,
            "web-1",
            Some(vec![NicAsk {
                network: "lab".into(),
                ..ask(0, 1, None)
            }])
        ))
        .join("")
        .contains("NoNetwork")
    );
    let out = summary(&l.request(2, "lab", Some(lab.clone())));
    assert_eq!(out[0], "network lab written");
    assert!(out[1].starts_with("web-1/0 "), "{out:?}");
    // In use: no delete, no new VLAN; more DNS is fine.
    assert!(
        summary(&l.request(3, "lab", None))
            .join("")
            .contains("InUse")
    );
    let mut moved = lab.clone();
    moved.vlan = 300;
    assert!(
        summary(&l.request(4, "lab", Some(moved)))
            .join("")
            .contains("InUse")
    );
    let mut more = lab.clone();
    more.dns = vec![ip("10.30.0.2"), ip("10.30.0.5")];
    // The lease doesn't say what the network's servers are, so it stands.
    let out = l.request(5, "lab", Some(more));
    assert_eq!(summary(&out), ["network lab written"]);
    // Once the VM is gone, it can be deleted; deleting it again is refused.
    l.vm(6, "web-1", None);
    assert_eq!(summary(&l.request(7, "lab", None)), ["network lab deleted"]);
    assert!(
        summary(&l.request(8, "lab", None))
            .join("")
            .contains("NoNetwork")
    );
}

#[test]
fn a_narrower_pool_may_not_leave_a_lease_outside_it() {
    let mut l = Log::new();
    l.request(1, "prod", Some(prod()));
    let first = summary(&l.vm(2, "web-1", Some(vec![ask(0, 1, None)])));
    assert_eq!(first.len(), 1);
    let mut narrow = prod();
    let leased: Ipv4Addr = first[0].split(' ').nth(1).unwrap().parse().unwrap();
    narrow.pool = (Ipv4Addr::from(u32::from(leased) + 1), narrow.pool.1);
    assert!(
        summary(&l.request(3, "prod", Some(narrow)))
            .join("")
            .contains("InUse")
    );
}

#[test]
fn a_quarantine_holds_on_the_vlan_whatever_the_network_is_called() {
    let mut l = Log::new();
    l.vm(1, "a", Some(vec![ask(0, 1, None)]));
    l.vm(2, "a", None);
    assert_eq!(
        summary(&l.request(3, "prod", None)),
        ["network prod deleted"]
    );
    l.request(4, "again", Some(prod()));
    let again = |l: &mut Log, vm: &str, m: u8, at: u64| {
        let nic = NicAsk {
            network: "again".into(),
            ..ask(0, m, None)
        };
        summary(&l.vm(at, vm, Some(vec![nic])))
    };
    assert_eq!(again(&mut l, "b", 2, 5), ["b/0 10.20.0.11"]);
    assert_eq!(again(&mut l, "c", 3, 7_200_002), ["c/0 10.20.0.10"]);
}

#[test]
fn a_wait_is_written_once() {
    let mut l = Log::new();
    for (vm, m) in [("a", 1), ("b", 2), ("c", 3)] {
        l.vm(1, vm, Some(vec![ask(0, m, None)]));
    }
    for (vm, m) in [("d", 4), ("e", 5)] {
        assert_eq!(
            summary(&l.vm(2, vm, Some(vec![ask(0, m, None)]))),
            [format!("{vm}/0 refused PoolFull")]
        );
    }
    l.vm(3, "a", None);
    // One address came free: d has it, and e waits as before.
    assert_eq!(summary(&l.vm(7_200_003, "f", None)), ["d/0 10.20.0.10"]);
}

#[test]
fn a_nic_that_is_twice_in_an_entry_has_one_lease() {
    let mut l = Log::new();
    l.vm(1, "db", Some(vec![ask(0, 1, Some("10.20.0.40"))]));
    let twice = vec![ask(0, 2, Some("10.20.0.40")), ask(0, 3, None)];
    assert_eq!(
        summary(&l.vm(2, "x", Some(twice))),
        ["x/0 refused Taken { vm: \"db\", nic: 0 }"]
    );
    l.vm(3, "db", None);
    assert_eq!(summary(&l.vm(7_200_003, "f", None)), ["x/0 10.20.0.40"]);
}

/// A request with no VLAN named, for `n`'s range.
fn unnamed(n: &Network) -> NetworkAsk {
    NetworkAsk {
        vlan: None,
        ..asked(n)
    }
}

#[test]
fn a_network_without_a_vlan_goes_through_the_tunnel() {
    let mut l = Log::new();
    let entry = |out: &[Outcome]| match &out[0] {
        Outcome::NetworkEntry {
            network: Some(n), ..
        } => n.clone(),
        other => panic!("{other:?}"),
    };
    let one = entry(&l.ask(
        1,
        "one",
        NetworkRequest::Create(Kind::Private, unnamed(&lab())),
    ));
    assert_eq!(one.vlan, 4096);
    // The responder is the pool's last address, out of what is handed out.
    assert_eq!(
        (one.pool.1, one.responder),
        (ip("10.30.0.12"), ip("10.30.0.13"))
    );
    let mut other = lab();
    other.subnet = ip("10.31.0.0");
    other.gateway = None;
    other.dns = vec![];
    other.pool = (ip("10.31.0.10"), ip("10.31.0.13"));
    let two = entry(&l.ask(
        2,
        "two",
        NetworkRequest::Create(Kind::Private, unnamed(&other)),
    ));
    assert_eq!(two.vlan, 4097);
    // A change that names none keeps it.
    let mut wider = unnamed(&lab());
    wider.pool.1 = ip("10.30.0.40");
    assert_eq!(
        entry(&l.ask(3, "one", NetworkRequest::Change(wider))).vlan,
        4096
    );
    // One can be named later, and a change that names none keeps that.
    let mut named = unnamed(&lab());
    named.vlan = Some(30);
    l.ask(4, "one", NetworkRequest::Change(named));
    let out = l.ask(5, "one", NetworkRequest::Change(unnamed(&lab())));
    assert_eq!(entry(&out).vlan, 30);
    // The number is free again for the next.
    let mut third = other.clone();
    third.subnet = ip("10.32.0.0");
    third.pool = (ip("10.32.0.10"), ip("10.32.0.13"));
    let out = l.ask(
        6,
        "three",
        NetworkRequest::Create(Kind::Private, unnamed(&third)),
    );
    assert_eq!(entry(&out).vlan, 4096);
    // Nobody names a number of the tunnel.
    let mut named = unnamed(&lab());
    named.vlan = Some(4099);
    let out = summary(&l.ask(7, "one", NetworkRequest::Change(named)));
    assert_eq!(out, ["network one refused Check(Vlan)"]);
}

#[test]
fn one_lan_without_a_vlan_and_no_overlapping_ranges() {
    let mut l = Log::new();
    let mut home = asked(&lab());
    home.subnet = ip("192.168.1.0");
    home.gateway = Some(ip("192.168.1.1"));
    home.dns = vec![ip("192.168.1.1")];
    home.pool = (ip("192.168.1.200"), ip("192.168.1.239"));
    home.vlan = None;
    let out = l.ask(1, "home", NetworkRequest::Create(Kind::Lan, home.clone()));
    let Outcome::NetworkEntry {
        network: Some(n), ..
    } = &out[0]
    else {
        panic!("{out:?}")
    };
    assert_eq!((n.kind, n.vlan), (Kind::Lan, 0));
    let mut second = home.clone();
    second.subnet = ip("192.168.2.0");
    second.gateway = Some(ip("192.168.2.1"));
    second.dns = vec![];
    second.pool = (ip("192.168.2.200"), ip("192.168.2.239"));
    let out = summary(&l.ask(2, "home2", NetworkRequest::Create(Kind::Lan, second)));
    assert_eq!(
        out,
        ["network home2 refused LanTaken { network: \"home\" }"]
    );
    // A private network inside prod's range.
    let mut inside = unnamed(&lab());
    inside.subnet = ip("10.20.0.128");
    inside.prefix = 25;
    inside.gateway = None;
    inside.dns = vec![];
    inside.pool = (ip("10.20.0.130"), ip("10.20.0.140"));
    let out = summary(&l.ask(3, "inner", NetworkRequest::Create(Kind::Private, inside)));
    assert_eq!(out, ["network inner refused Overlap { network: \"prod\" }"]);
    // A LAN has no VLAN to name, in a change either.
    let mut tagged = home.clone();
    tagged.vlan = Some(77);
    assert_eq!(
        summary(&l.ask(4, "home", NetworkRequest::Change(tagged.clone()))),
        ["network home refused LanVlan"]
    );
    l.ask(5, "home", NetworkRequest::Delete);
    assert_eq!(
        summary(&l.ask(6, "home", NetworkRequest::Create(Kind::Lan, tagged))),
        ["network home refused LanVlan"]
    );
}

/// A machine knows a guest on its own network by the range it is from, so
/// nobody gets an address there from outside it.
#[test]
fn a_guest_on_the_lan_has_an_address_of_the_range_set_aside() {
    let mut l = Log::new();
    let mut home = asked(&lab());
    home.subnet = ip("192.168.1.0");
    home.gateway = Some(ip("192.168.1.1"));
    home.dns = vec![];
    home.vlan = None;
    let create = |first, last| {
        let pool = (ip(first), ip(last));
        NetworkRequest::Create(
            Kind::Lan,
            NetworkAsk {
                pool,
                ..home.clone()
            },
        )
    };
    let outside = NetworkRefusal::LanRange {
        ranges: LAN.map(|r| Range::read(r).unwrap()).to_vec(),
    };
    for (first, last) in [
        ("192.168.1.191", "192.168.1.200"),
        ("192.168.1.100", "192.168.1.120"),
        ("192.168.1.10", "192.168.1.254"),
    ] {
        let out = l.ask(1, "home", create(first, last));
        let [Outcome::NetworkRefused { reason, .. }] = &out[..] else {
            panic!("{out:?}")
        };
        assert_eq!(reason, &outside);
    }
    l.ask(1, "home", create("192.168.1.192", "192.168.1.199"));
    let fixed = |n, a| vec![on("home", n, Some(a))];
    let vm = |l: &mut Log, vm: &str, n, a| summary(&l.vm(2, vm, Some(fixed(n, a))));
    // Outside the pool, though in the network and in the range.
    assert_eq!(vm(&mut l, "a", 1, "192.168.1.9"), ["a/0 refused NotInPool"]);
    assert_eq!(
        vm(&mut l, "b", 2, "192.168.1.200"),
        ["b/0 refused NotInPool"]
    );
    assert_eq!(
        vm(&mut l, "c", 3, "192.168.1.199"),
        ["c/0 refused Infrastructure"]
    );
    assert_eq!(vm(&mut l, "d", 4, "192.168.1.195"), ["d/0 192.168.1.195"]);
    // The pool grows, and who waited for that has an address.
    let wider = |first, last| {
        let pool = (ip(first), ip(last));
        NetworkRequest::Change(NetworkAsk {
            pool,
            ..home.clone()
        })
    };
    let out = summary(&l.ask(3, "home", wider("192.168.1.192", "192.168.1.209")));
    assert_eq!(out[0], "network home refused InUse { vm: \"d\", nic: 0 }");
    l.vm(4, "d", None);
    let out = summary(&l.ask(5, "home", wider("192.168.1.192", "192.168.1.209")));
    assert_eq!(
        out,
        [
            "network home written",
            "b/0 192.168.1.200",
            "c/0 192.168.1.199"
        ]
    );
    // A pool that leaves out a fixed address isn't taken, as one that leaves
    // out any other.
    let out = summary(&l.ask(6, "home", wider("192.168.1.201", "192.168.1.209")));
    assert_eq!(out, ["network home refused InUse { vm: \"b\", nic: 0 }"]);
}

/// Without a range no machine takes a guest there. What there is stays until
/// it is deleted.
#[test]
fn a_cluster_that_sets_no_range_aside_has_no_lan() {
    let mut l = Log::new();
    let mut home = asked(&lab());
    home.vlan = None;
    let create = NetworkRequest::Create(Kind::Lan, home.clone());
    l.ask(1, "home", create.clone());
    l.vm(2, "a", Some(vec![on("home", 1, None)]));
    l.ipam.set_lan(&[]);
    let out = summary(&l.ask(3, "home", NetworkRequest::Change(home)));
    assert_eq!(out, ["network home refused NoLan"]);
    assert!(l.ipam.network("home").is_some());
    assert_eq!(l.ipam.nics("a"), [0]);
    l.vm(4, "a", None);
    let out = summary(&l.ask(5, "home", NetworkRequest::Delete));
    assert_eq!(out, ["network home deleted"]);
    let out = summary(&l.ask(6, "home", create));
    assert_eq!(out, ["network home refused NoLan"]);
}

#[test]
fn a_range_has_one_spelling() {
    for ok in ["192.168.1.192/26", "10.0.0.0/8", "10.1.2.3/32"] {
        assert_eq!(Range::read(ok).unwrap().to_string(), ok);
    }
    for bad in [
        "",
        "10.0.0.0",
        "10.0.0.1/24",
        "0.0.0.0/0",
        "10.0.0.0/33",
        "10.0.0.0/+8",
        " 10.0.0.0/8",
        "::/64",
    ] {
        assert_eq!(Range::read(bad), None, "{bad}");
    }
}

/// Create and change have grants of their own (volumes-and-networks.md), so
/// neither does the other's work.
#[test]
fn a_create_never_changes_a_network_and_a_change_never_makes_one() {
    let mut l = Log::new();
    let mut wider = asked(&prod());
    wider.pool.1 = ip("10.20.0.40");
    let create = NetworkRequest::Create(Kind::Private, wider.clone());
    assert_eq!(
        summary(&l.ask(1, "prod", create)),
        ["network prod refused Exists"]
    );
    assert_eq!(l.ipam.networks["prod"], prod());
    assert_eq!(
        summary(&l.ask(2, "lab", NetworkRequest::Change(asked(&lab())))),
        ["network lab refused NoNetwork"]
    );
    assert_eq!(
        summary(&l.ask(3, "prod", NetworkRequest::Change(wider))),
        ["network prod written"]
    );
    assert_eq!(l.ipam.networks["prod"].kind, Kind::Private);
}

#[test]
fn a_copy_has_its_originals_range_and_addresses_and_no_way_out() {
    let mut l = Log::new();
    l.vm(1, "db", Some(vec![on("prod", 1, None)]));
    l.ask(2, "try-prod", copy_of("prod", "try"));
    let n = l.ipam.networks["try-prod"].clone();
    assert_eq!(
        n,
        Network {
            vlan: 4096,
            gateway: None,
            copy: Some("try".into()),
            ..prod()
        }
    );
    assert_eq!(n.check(), Ok(()));
    // The same address and the same MAC, each on its own network.
    let out = l.at(
        3,
        of_copy("try-db", "try", vec![on("try-prod", 1, Some("10.20.0.10"))]),
    );
    assert_eq!(summary(&out), ["try-db/0 10.20.0.10"]);
    // It is as it was made.
    let out = l.request(4, "try-prod", Some(prod()));
    assert_eq!(summary(&out), ["network try-prod refused IsCopy"]);
    // The original can still be changed, its range beside the copy's too.
    let mut moved = prod();
    moved.gateway = Some(ip("10.20.0.3"));
    let out = l.request(5, "prod", Some(moved));
    assert_eq!(summary(&out)[0], "network prod written");
    // Another copy of it is a network of its own again.
    l.ask(6, "two-prod", copy_of("prod", "two"));
    assert_eq!(l.ipam.networks["two-prod"].vlan, 4097);
}

/// Whoever is in a copy finds the others where they were, in whatever order
/// its VMs come, and a new one takes nobody's place.
#[test]
fn a_copys_cards_have_the_addresses_that_the_originals_had() {
    let mut l = Log::new();
    l.vm(1, "db", Some(vec![on("prod", 1, None)]));
    l.vm(1, "web", Some(vec![on("prod", 2, None)]));
    l.vm(1, "fixed", Some(vec![on("prod", 3, Some("10.20.0.200"))]));
    // One that came first may be asked for before its network is there.
    let web = || of_copy("try-web", "try", vec![on("try-prod", 2, None)]);
    l.at(2, web());
    let out = l.ask(3, "try-prod", copy_of("prod", "try"));
    assert_eq!(summary(&out)[1], "try-web/0 10.20.0.11");
    let new = of_copy("try-new", "try", vec![on("try-prod", 9, None)]);
    assert_eq!(summary(&l.at(4, new)), ["try-new/0 10.20.0.12"]);
    let db = of_copy("try-db", "try", vec![on("try-prod", 1, None)]);
    assert_eq!(summary(&l.at(5, db)), ["try-db/0 10.20.0.10"]);
    let fixed = of_copy(
        "try-fixed",
        "try",
        vec![on("try-prod", 3, Some("10.20.0.200"))],
    );
    assert_eq!(summary(&l.at(6, fixed)), ["try-fixed/0 10.20.0.200"]);
    // Gone and back, it has its own once the quarantine is over, and never
    // another's, though nobody has that one now.
    for vm in ["try-web", "try-db", "try-new", "try-fixed"] {
        l.at(7, of_copy(vm, "try", vec![]));
    }
    assert_eq!(l.ipam.on["try-prod"].kept.len(), 3);
    let new = of_copy("try-new", "try", vec![on("try-prod", 9, None)]);
    assert_eq!(summary(&l.at(8, new)), ["try-new/0 refused PoolFull"]);
    let over = 8 + 7_200_000;
    let out = l.at(over, web());
    assert!(
        summary(&out).contains(&"try-web/0 10.20.0.11".to_owned()),
        "{:?}",
        summary(&out)
    );
    // With the network it is forgotten.
    for vm in ["try-web", "try-new"] {
        l.at(over, of_copy(vm, "try", vec![]));
    }
    l.ask(over, "try-prod", NetworkRequest::Delete);
    assert!(!l.ipam.on.contains_key("try-prod"));
}

#[test]
fn nobody_gets_into_a_copy_and_nothing_of_it_gets_out() {
    let mut l = Log::new();
    l.ask(1, "try-prod", copy_of("prod", "try"));
    l.ask(1, "two-prod", copy_of("prod", "two"));
    let out = l.vm(2, "stranger", Some(vec![on("try-prod", 1, None)]));
    assert_eq!(summary(&out), ["stranger/0 refused OtherCopy"]);
    for network in ["prod", "two-prod"] {
        let out = l.at(3, of_copy("try-db", "try", vec![on(network, 2, None)]));
        assert_eq!(summary(&out), ["try-db/0 refused OtherCopy"]);
    }
    // One that waits stays out when something frees up, and comes in once the
    // copy's network is made.
    let out = l.at(4, of_copy("new-db", "new", vec![on("new-prod", 2, None)]));
    assert_eq!(summary(&out), ["new-db/0 refused NoNetwork"]);
    let out = l.ask(5, "new-prod", copy_of("prod", "new"));
    assert_eq!(
        summary(&out),
        ["network new-prod written", "new-db/0 10.20.0.10"]
    );
    // A VM that is no longer the copy's leaves its network.
    let out = l.vm(6, "new-db", Some(vec![on("new-prod", 2, None)]));
    assert_eq!(
        summary(&out),
        ["new-db/0 released 10.20.0.10", "new-db/0 refused OtherCopy"]
    );
}

#[test]
fn what_is_copied_and_what_is_not() {
    let mut l = Log::new();
    let home = Network {
        kind: Kind::Lan,
        vlan: 0,
        ..lab()
    };
    let mut body = asked(&home);
    body.vlan = None;
    l.ask(1, "home", NetworkRequest::Create(Kind::Lan, body));
    l.ask(1, "try-prod", copy_of("prod", "try"));
    for (name, of, why) in [
        ("x", "home", "NotCopied"),
        ("x", "try-prod", "NotCopied"),
        ("x", "none", "NoNetwork"),
        ("prod", "prod", "Exists"),
        ("X", "prod", "Name"),
        // Twice in one copy: the two would share a range and not a wire.
        ("x", "prod", "Overlap { network: \"try-prod\" }"),
    ] {
        let out = l.ask(2, name, copy_of(of, "try"));
        assert_eq!(summary(&out), [format!("network {name} refused {why}")]);
    }
    // A number of a tunnel can't be named, and nobody else's check takes one.
    let mut body = asked(&lab());
    body.vlan = Some(4096);
    let out = l.ask(3, "y", NetworkRequest::Create(Kind::Private, body));
    assert_eq!(summary(&out), ["network y refused Check(Vlan)"]);
    let copy = l.ipam.networks["try-prod"].clone();
    for bad in [
        Network {
            gateway: prod().gateway,
            ..copy.clone()
        },
        Network {
            kind: Kind::Lan,
            ..copy.clone()
        },
    ] {
        assert!(bad.check().is_err());
    }
    let vlan = Network { vlan: 120, ..copy };
    assert_eq!(vlan.check(), Err(NetworkError::Vlan));
}

#[test]
fn a_second_try_right_after_the_first_gets_the_same_addresses() {
    let mut l = Log::new();
    let nic = || vec![on("try-prod", 1, Some("10.20.0.10"))];
    for round in 0..3u16 {
        l.ask(1, "try-prod", copy_of("prod", "try"));
        // Not the number whose addresses are still in quarantine.
        assert_eq!(l.ipam.networks["try-prod"].vlan, 4096 + round);
        let out = l.at(2, of_copy("try-db", "try", nic()));
        assert_eq!(summary(&out), ["try-db/0 10.20.0.10"]);
        l.at(3, of_copy("try-db", "try", vec![]));
        let out = l.ask(4, "try-prod", NetworkRequest::Delete);
        assert_eq!(summary(&out), ["network try-prod deleted"]);
    }
    // Once the quarantine is over the first number is free again.
    l.ask(7_200_010, "try-prod", copy_of("prod", "try"));
    assert_eq!(l.ipam.networks["try-prod"].vlan, 4096);
}

/// Any history with copies in it: every card is on a network of its own copy
/// or on none, no copy has a way out, no two networks have a number in
/// common, and all that isn't a copy's gets the answers it gets without them.
#[test]
fn copies_change_nothing_for_the_others() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut roll = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % below as u64) as usize
    };
    let copies = ["try", "two"];
    let (mut in_copies, mut kept_out) = (0, 0);
    for _ in 0..400 {
        let mut with = Log::new();
        let mut without = Log::new();
        for at in 0..60u64 {
            let at = at * 1_000_000;
            let copy = copies[roll(2)];
            let network = |n: usize| ["prod", "lab", "try-prod", "try-lab", "two-prod"][n];
            let nics = vec![on(network(roll(5)), roll(3) as u8, None)];
            let vm = ["a", "b"][roll(2)];
            let of = ["prod", "lab"][roll(2)];
            let (input, of_a_copy) = match roll(8) {
                0 | 1 => {
                    let ask = copy_of(of, copy);
                    let name = format!("{copy}-{of}");
                    (Input::Request { name, ask }, true)
                }
                2 => {
                    let name = format!("{copy}-{of}");
                    let ask = NetworkRequest::Delete;
                    (Input::Request { name, ask }, true)
                }
                3 | 4 => (of_copy(&format!("{copy}-{vm}"), copy, nics), true),
                5 => {
                    let ask = match roll(3) {
                        0 => NetworkRequest::Delete,
                        1 => NetworkRequest::Change(asked(&lab())),
                        _ => NetworkRequest::Create(Kind::Private, unnamed(&lab())),
                    };
                    let name = "lab".to_owned();
                    (Input::Request { name, ask }, false)
                }
                _ => {
                    // An ordinary VM, on an ordinary network.
                    let nics = Some(vec![on(of, roll(3) as u8, None)]);
                    let (vm, copy) = (vm.to_owned(), None);
                    (Input::Vm { vm, nics, copy }, false)
                }
            };
            let out = with.at(at, input.clone());
            kept_out += out
                .iter()
                .filter(|o| {
                    matches!(
                        o,
                        Outcome::Refused {
                            reason: Refusal::OtherCopy,
                            ..
                        }
                    )
                })
                .count();
            let ordinary = |o: &Outcome| match o {
                Outcome::Leased { vm, .. }
                | Outcome::Refused { vm, .. }
                | Outcome::Released { vm, .. }
                | Outcome::Vacant { vm, .. } => !vm.contains('-'),
                Outcome::NetworkEntry { name, .. } | Outcome::NetworkRefused { name, .. } => {
                    !name.contains('-')
                }
            };
            let seen: Vec<String> = summary(&out.into_iter().filter(ordinary).collect::<Vec<_>>());
            // The same time for both, so that quarantines end together.
            let alone = if of_a_copy {
                let nobody = Input::Vm {
                    vm: "z".into(),
                    nics: None,
                    copy: None,
                };
                without.at(at, nobody)
            } else {
                without.at(at, input)
            };
            assert_eq!(seen, summary(&alone));

            let nets = &with.ipam.networks;
            let mut numbers: Vec<u16> = nets.values().map(|n| n.vlan).collect();
            numbers.sort_unstable();
            numbers.dedup();
            assert_eq!(numbers.len(), nets.len());
            for n in nets.values() {
                assert_eq!(n.check(), Ok(()));
                assert!(n.copy.is_none() || n.gateway.is_none());
            }
            for ((vm, _), h) in &with.ipam.leases {
                let copy = vm.split_once('-').map(|(c, _)| c);
                assert_eq!(nets[&h.network].copy.as_deref(), copy);
                in_copies += usize::from(copy.is_some());
            }
        }
    }
    assert!(in_copies > 1_000 && kept_out > 1_000);
}

/// 400 cards that wait for one network get their leases a hundred at a time, in
/// order, whatever the next records are about.
#[test]
fn many_that_wait_have_their_turn_at_the_next_records() {
    let mut l = Log::new();
    let vm = |n: usize| format!("vm{n:03}");
    let card = |n: usize| NicAsk {
        mac: [2, 0, 0, 0, (n >> 8) as u8, n as u8],
        ..on("big", 0, None)
    };
    for n in 0..400 {
        l.vm(1, &vm(n), Some(vec![card(n)]));
    }
    let big = Network {
        vlan: 122,
        subnet: ip("10.40.0.0"),
        prefix: 16,
        gateway: None,
        dns: vec![],
        pool: (ip("10.40.1.0"), ip("10.40.9.0")),
        responder: ip("10.40.9.1"),
        ..prod()
    };
    assert_eq!(l.request(2, "big", Some(big)).len(), 101);
    // One that is gone meanwhile has no turn.
    let out = summary(&l.vm(3, &vm(150), None));
    assert_eq!((out.len(), out[0].as_str()), (101, "vm150/0 vacant"));
    assert_eq!(l.vm(4, "other", None).len(), 100);
    let last = l.vm(5, "other", None);
    assert_eq!(last.len(), 99);
    assert_eq!(summary(&last)[98], "vm399/0 10.40.2.142");
    assert!(l.vm(6, "other", None).is_empty());
}

/// A network that is full, with many cards that wait on it, and is changed again
/// and again doesn't keep the cards of another from their turn.
#[test]
fn a_network_that_keeps_changing_holds_up_no_other() {
    let mut l = Log::new();
    let card = |network: &str, n: usize| NicAsk {
        mac: [2, 0, 0, 0, (n >> 8) as u8, n as u8],
        ..on(network, 0, None)
    };
    let small = |vlan, net: &str, last| Network {
        vlan,
        subnet: ip(&format!("{net}.0")),
        prefix: 24,
        gateway: None,
        dns: vec![],
        pool: (ip(&format!("{net}.10")), ip(&format!("{net}.{last}"))),
        responder: ip(&format!("{net}.2")),
        ..prod()
    };
    let mut a = small(130, "10.66.0", 10);
    l.request(1, "a", Some(a.clone()));
    for n in 0..300 {
        l.vm(1, &format!("vm{n:03}"), Some(vec![card("a", n)]));
    }
    l.vm(1, "late", Some(vec![card("b", 400)]));
    l.request(2, "a", Some(a.clone()));
    let mut seen = l.request(2, "b", Some(small(131, "10.77.0", 20)));
    for n in 0..3 {
        a.dns = vec![ip("10.66.0.3"); n % 2];
        let out = l.request(3, "a", Some(a.clone()));
        assert!(matches!(out[0], Outcome::NetworkEntry { .. }));
        seen.extend(out);
    }
    assert!(summary(&seen).contains(&"late/0 10.77.0.10".to_owned()));
}

/// Any history: a card with no address of its own gets the lowest of the pool
/// that is neither leased nor in quarantine, and one that waits for room does
/// so only while there is none.
#[test]
fn it_is_always_the_lowest_free_address() {
    let mut seed = 0x517c_c1b7_2722_0a95u64;
    let mut roll = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let (mut picked, mut full) = (0, 0);
    for _ in 0..300 {
        let mut l = Log::new();
        let mut at = 0;
        for _ in 0..120 {
            at += roll(1_500_000);
            let before = l.ipam.clone();
            let out = match roll(10) {
                0 => {
                    let mut n = prod();
                    n.pool = (
                        Ipv4Addr::new(10, 20, 0, 8 + roll(4) as u8),
                        Ipv4Addr::new(10, 20, 0, 14 + roll(4) as u8),
                    );
                    n.responder = ip("10.20.0.30");
                    let mut body = asked(&n);
                    body.pool.1 = Ipv4Addr::from(u32::from(n.pool.1) + 1);
                    l.ask(at, "prod", NetworkRequest::Change(body))
                }
                1..=3 => l.vm(at, &format!("v{}", roll(12)), None),
                _ => {
                    let m = roll(200) as u8;
                    let fixed = Ipv4Addr::new(10, 20, 0, 8 + roll(12) as u8).to_string();
                    let fixed = (roll(4) == 0).then_some(fixed.as_str());
                    let cards = vec![on("prod", m, fixed)];
                    l.vm(at, &format!("v{}", roll(12)), Some(cards))
                }
            };
            let n = l.ipam.networks["prod"].clone();
            let free = |i: &Ipam, a: Ipv4Addr| {
                !i.leases.values().any(|h| h.address == a)
                    && !i.quarantined.contains_key(&(n.vlan, a))
            };
            for o in &out {
                let Outcome::Leased { vm, address, .. } = o else {
                    continue;
                };
                if l.ipam.leases[&(vm.clone(), 0)].asked.is_some() {
                    continue;
                }
                picked += 1;
                let lower = (u32::from(n.pool.0)..u32::from(*address)).map(Ipv4Addr::from);
                for a in lower {
                    assert!(!free(&l.ipam, a), "{a} is free, not {address}: {before:?}");
                }
            }
            for w in l.ipam.waiting.values() {
                if w.reason == Refusal::PoolFull {
                    full += 1;
                    let pool = (u32::from(n.pool.0)..=u32::from(n.pool.1)).map(Ipv4Addr::from);
                    for a in pool {
                        assert!(!free(&l.ipam, a), "{a} is free and somebody waits");
                    }
                }
            }
        }
    }
    assert!(picked > 5_000 && full > 500, "{picked} {full}");
}

/// A card with no address yet is on its network all the same: its VM has the
/// number, which the next network could get.
#[test]
fn a_network_stays_while_a_card_waits_on_it() {
    let mut l = Log::new();
    l.vm(1, "a", Some(vec![ask(0, 1, Some("10.99.0.9"))]));
    let refused = |out: Vec<Outcome>| match &out[..] {
        [Outcome::NetworkRefused { reason, .. }] => reason.clone(),
        other => panic!("{other:?}"),
    };
    let a = || NetworkRefusal::InUse {
        vm: "a".into(),
        nic: 0,
    };
    assert_eq!(refused(l.request(2, "prod", None)), a());
    let other = Network {
        vlan: 130,
        ..prod()
    };
    assert_eq!(refused(l.request(3, "prod", Some(other.clone()))), a());
    // What it waits for can come by a change that leaves the number.
    let wide = Network {
        prefix: 8,
        subnet: ip("10.0.0.0"),
        ..prod()
    };
    let out = l.request(4, "prod", Some(wide));
    assert!(matches!(out[0], Outcome::NetworkEntry { .. }));
    assert!(matches!(&out[1], Outcome::Leased { address, .. } if *address == ip("10.99.0.9")));
    l.vm(5, "a", None);
    assert!(matches!(
        l.request(6, "prod", Some(other))[0],
        Outcome::NetworkEntry { .. }
    ));
}

/// The first of two cards is taken away: the other has another place, and the
/// address it had.
#[test]
fn a_card_keeps_its_address_when_its_place_changes() {
    let mut l = Log::new();
    l.vm(1, "a", Some(vec![ask(0, 1, None), ask(1, 2, None)]));
    let out = l.vm(2, "a", Some(vec![ask(0, 2, None)]));
    let [
        Outcome::Released { nic: 0, .. },
        Outcome::Leased {
            nic: 0,
            mac: m,
            address,
            ..
        },
        // What was written of its old place goes, or it would name the address
        // for good.
        Outcome::Vacant { nic: 1, .. },
    ] = &out[..]
    else {
        panic!("{out:?}");
    };
    assert_eq!((*m, *address), (mac(2), ip("10.20.0.11")));
    assert_eq!(l.ipam.nics("a"), [0]);
    // Both change places.
    let l0 = l.vm(3, "b", Some(vec![ask(0, 3, None), ask(1, 4, None)]));
    let l1 = l.vm(4, "b", Some(vec![ask(0, 4, None), ask(1, 3, None)]));
    let had = |out: &[Outcome]| {
        let mut had: Vec<_> = out
            .iter()
            .map(|o| match o {
                Outcome::Leased { mac, address, .. } => (*mac, Some(*address)),
                Outcome::Refused { .. } => ([0; 6], None),
                other => panic!("{other:?}"),
            })
            .collect();
        had.sort();
        had
    };
    assert_eq!(had(&l0), had(&l1));
    let on = &l.ipam.on["prod"];
    assert_eq!((on.addresses.len(), on.macs.len()), (2, 2));
    for (key, held) in &l.ipam.leases {
        assert_eq!(&on.addresses[&held.address], key);
        assert_eq!(&on.macs[&held.mac], key);
    }
    // Another card with that place is another card.
    l.vm(5, "a", Some(vec![ask(0, 9, None)]));
    let out = l.vm(6, "a", Some(vec![ask(0, 2, None)]));
    assert!(
        !out.iter().any(|o| {
            matches!(o, Outcome::Leased { address, .. } if *address == ip("10.20.0.11"))
        })
    );
}
