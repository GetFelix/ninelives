#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

fn prod() -> Network {
    Network {
        vlan: 120,
        subnet: ip("10.20.0.0"),
        prefix: 24,
        gateway: Some(ip("10.20.0.1")),
        dns: vec![ip("10.20.0.2")],
        pool: (ip("10.20.0.10"), ip("10.20.0.12")),
        responder: ip("10.20.0.3"),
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

    fn request(&mut self, at: u64, name: &str, n: Option<Network>) -> Vec<Outcome> {
        self.at(
            at,
            Input::Request {
                name: name.into(),
                network: n,
            },
        )
    }

    fn vm(&mut self, at: u64, vm: &str, nics: Option<Vec<NicAsk>>) -> Vec<Outcome> {
        self.at(
            at,
            Input::Vm {
                vm: vm.into(),
                nics,
            },
        )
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
    let Outcome::Leased {
        prefix,
        gateway,
        dns,
        cause,
        mac: m,
        ..
    } = &out[0]
    else {
        panic!()
    };
    assert_eq!(
        (*prefix, *gateway, dns.clone()),
        (24, Some(ip("10.20.0.1")), vec![ip("10.20.0.2")])
    );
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
        refused(&mut l, "10.20.0.3", 2),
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
        responder: ip("10.21.0.3"),
        ..prod()
    };
    // One that doesn't check is not written, and says nothing new to it.
    let mut bad = dev.clone();
    bad.pool = (ip("10.21.0.1"), ip("10.21.0.3"));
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
        bad(|n| n.gateway = Some(ip("10.20.0.3"))),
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
    let mut lab = prod();
    lab.vlan = 121;
    assert_eq!(
        summary(&l.request(1, "lab", Some(lab.clone()))),
        ["network lab written"]
    );
    // A second network on lab's VLAN.
    let mut clash = prod();
    clash.vlan = 121;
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
    more.dns = vec![ip("10.20.0.2"), ip("10.20.0.5")];
    // The NIC's lease says so too, with the same address.
    let out = l.request(5, "lab", Some(more.clone()));
    assert_eq!(summary(&out), ["network lab written", "web-1/0 10.20.0.10"]);
    let Outcome::Leased { dns, cause, .. } = &out[1] else {
        panic!()
    };
    assert_eq!((dns, cause.offset), (&more.dns, 6));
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
