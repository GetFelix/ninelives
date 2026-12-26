#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use super::*;
use crate::Range;
use crate::alloc::NicAsk;

fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

/// 10.<n>.0.0/24, with no VLAN named.
fn body(n: u8) -> NetworkAsk {
    NetworkAsk {
        subnet: Ipv4Addr::new(10, n, 0, 0),
        prefix: 24,
        pool: (Ipv4Addr::new(10, n, 0, 10), Ipv4Addr::new(10, n, 0, 20)),
        gateway: None,
        dns: vec![],
        vlan: None,
    }
}

struct Log(Ipam, u64);

impl Log {
    fn new() -> Self {
        let mut ipam = Ipam::new(1000);
        ipam.set_lan(&[Range::read("10.0.0.0/8").unwrap()]);
        Self(ipam, 0)
    }

    fn put(&mut self, input: Input) -> Vec<Outcome> {
        self.1 += 1;
        self.0.step(&Record {
            at_ms: self.1,
            cause: Cause {
                stream: "in".to_owned(),
                offset: self.1,
            },
            input,
        })
    }

    fn ask(&mut self, name: &str, ask: NetworkRequest) -> Result<(), NetworkRefusal> {
        match self
            .put(Input::Request {
                name: name.to_owned(),
                ask,
            })
            .remove(0)
        {
            Outcome::NetworkRefused { reason, .. } => Err(reason),
            _ => Ok(()),
        }
    }

    /// The VM has one card, on `network`, or is gone.
    fn vm(&mut self, vm: &str, network: Option<&str>) {
        self.put(Input::Vm {
            vm: vm.to_owned(),
            nics: network.map(|n| {
                vec![NicAsk {
                    nic: 0,
                    mac: [2, 0x4e, 0, 0, 0, vm.as_bytes()[0]],
                    network: n.to_owned(),
                    address: None,
                }]
            }),
            copy: None,
        });
    }
}

fn office() -> Log {
    let mut l = Log::new();
    l.ask("office", NetworkRequest::Create(Kind::Private, body(1)))
        .unwrap();
    l
}

#[test]
fn a_changed_network_goes_back() {
    let mut l = office();
    let then = l.0.clone();
    let mut b = body(1);
    b.gateway = Some(ip("10.1.0.1"));
    b.dns = vec![ip("9.9.9.9")];
    l.ask("office", NetworkRequest::Change(b)).unwrap();
    let u = undo(&then, &l.0, "office");
    assert_eq!(
        u,
        Undo::Ask {
            request: NetworkRequest::Change(body(1)),
            changes: vec![
                Change::Gateway {
                    now: Some(ip("10.1.0.1")),
                    then: None
                },
                Change::Dns {
                    now: vec![ip("9.9.9.9")],
                    then: vec![]
                }
            ],
            refused: None
        }
    );
    l.ask("office", NetworkRequest::Change(body(1))).unwrap();
    assert_eq!(undo(&then, &l.0, "office"), Undo::Same);
    assert_eq!(undo(&Log::new().0, &l.0, "office"), Undo::NotThere);
}

#[test]
fn a_deleted_network_goes_through_the_tunnel_again_or_names_its_vlan() {
    let mut l = office();
    let then = l.0.clone();
    l.ask("office", NetworkRequest::Delete).unwrap();
    let made = |vlan, refused| Undo::Ask {
        request: NetworkRequest::Create(Kind::Private, NetworkAsk { vlan, ..body(1) }),
        changes: vec![Change::Made],
        refused,
    };
    assert_eq!(undo(&then, &l.0, "office"), made(None, None));
    // Another network has its number by now, which nobody sees.
    l.ask("lab", NetworkRequest::Create(Kind::Private, body(2)))
        .unwrap();
    assert_eq!(l.0.networks["lab"].vlan, then.networks["office"].vlan);
    assert_eq!(undo(&then, &l.0, "office"), made(None, None));

    // A VLAN is named, and may be taken.
    let in_vlan = |n| NetworkAsk {
        vlan: Some(77),
        ..body(n)
    };
    let mut l = Log::new();
    l.ask("office", NetworkRequest::Create(Kind::Private, in_vlan(1)))
        .unwrap();
    let then = l.0.clone();
    l.ask("office", NetworkRequest::Delete).unwrap();
    assert_eq!(undo(&then, &l.0, "office"), made(Some(77), None));
    l.ask("lab", NetworkRequest::Create(Kind::Private, in_vlan(2)))
        .unwrap();
    let taken = NetworkRefusal::VlanTaken {
        network: "lab".to_owned(),
    };
    assert_eq!(undo(&then, &l.0, "office"), made(Some(77), Some(taken)));
}

/// Into a VLAN and back: the way back is not one a request has.
#[test]
fn a_network_that_was_given_a_vlan() {
    let mut l = office();
    let tunnel = l.0.clone();
    let named = NetworkAsk {
        vlan: Some(77),
        ..body(1)
    };
    l.ask("office", NetworkRequest::Change(named.clone()))
        .unwrap();
    let Undo::Ask {
        changes, refused, ..
    } = undo(&tunnel, &l.0, "office")
    else {
        panic!("no request");
    };
    assert_eq!(refused, Some(NetworkRefusal::HasVlan));
    assert_eq!(changes[0].to_string(), "VLAN 77 -> the tunnel");

    // Another VLAN, and one that stays while something else goes back.
    let then = l.0.clone();
    let other = NetworkAsk {
        vlan: Some(78),
        ..body(1)
    };
    l.ask("office", NetworkRequest::Change(other)).unwrap();
    let back = |vlan, l: &Log| match undo(&then, &l.0, "office") {
        Undo::Ask {
            request, refused, ..
        } => {
            let ask = NetworkAsk { vlan, ..body(1) };
            assert_eq!((request, refused), (NetworkRequest::Change(ask), None));
        }
        other => panic!("{other:?}"),
    };
    back(Some(77), &l);
    let gateway = NetworkAsk {
        gateway: Some(ip("10.1.0.1")),
        ..named
    };
    l.ask("office", NetworkRequest::Change(gateway)).unwrap();
    back(None, &l);
}

#[test]
fn a_network_in_use_or_of_another_kind_is_said() {
    let mut l = office();
    let then = l.0.clone();
    l.ask("office", NetworkRequest::Change(body(3))).unwrap();
    l.vm("a", Some("office"));
    let Undo::Ask {
        refused, changes, ..
    } = undo(&then, &l.0, "office")
    else {
        panic!("no request");
    };
    assert_eq!(changes.len(), 2);
    assert_eq!(
        refused,
        Some(NetworkRefusal::InUse {
            vm: "a".to_owned(),
            nic: 0
        })
    );
    l.vm("a", None);
    l.ask("office", NetworkRequest::Delete).unwrap();
    l.ask("office", NetworkRequest::Create(Kind::Lan, body(4)))
        .unwrap();
    assert_eq!(undo(&then, &l.0, "office"), Undo::OtherKind(Kind::Lan));
}

/// The same histories on every run.
struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % sides
    }

    fn one<T: Clone>(&mut self, of: &[T]) -> T {
        of[usize::try_from(self.roll(of.len() as u64)).unwrap()].clone()
    }

    fn body(&mut self, kind: Kind) -> NetworkAsk {
        let n = self.one(&[1, 2, 3]);
        let mut b = body(n);
        b.gateway = self.one(&[None, Some(Ipv4Addr::new(10, n, 0, 1))]);
        b.dns = self.one(&[vec![], vec![ip("9.9.9.9")]]);
        b.pool.1 = Ipv4Addr::new(10, n, 0, self.one(&[20, 30]));
        if kind == Kind::Private && self.roll(4) == 0 {
            b.vlan = self.one(&[Some(77), Some(78)]);
        }
        b
    }
}

#[test]
fn a_copys_network_is_not_put_back() {
    let mut l = office();
    let ask = NetworkRequest::Copy {
        of: "office".to_owned(),
        copy: "try".to_owned(),
    };
    l.ask("try-office", ask).unwrap();
    let then = l.0.clone();
    l.ask("try-office", NetworkRequest::Delete).unwrap();
    assert_eq!(undo(&then, &l.0, "try-office"), Undo::OfCopy);
    // Its name went to a copy: that isn't changed back into what had it.
    let mut before = Log::new();
    before
        .ask("try-office", NetworkRequest::Create(Kind::Private, body(9)))
        .unwrap();
    assert_eq!(undo(&before.0, &then, "try-office"), Undo::OfCopy);
}

/// The same to whoever uses it: the number of a tunnel shows nowhere.
fn alike(one: Option<&Network>, other: Option<&Network>) -> bool {
    let shown = |n: Option<&Network>| {
        n.map(|n| Network {
            vlan: n.vlan.min(4096),
            ..n.clone()
        })
    };
    shown(one) == shown(other)
}

/// Any history, any moment in it: an undo's request does what it says. The
/// network is as it was, or the refusal is the one that was foretold, and
/// no other network and no lease is touched.
#[test]
fn an_undo_puts_back_or_foretells_the_refusal() {
    let (mut sent, mut refused, mut kept) = (0, 0, 0);
    for seed in 1..=2000_u64 {
        let mut d = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut l = Log::new();
        let mut history = vec![l.0.clone()];
        for _ in 0..20 {
            let name = d.one(&["x", "y"]);
            match d.roll(8) {
                0..=2 => {
                    let kind = d.one(&[Kind::Private, Kind::Private, Kind::Lan]);
                    let b = d.body(kind);
                    let _ = l.ask(name, NetworkRequest::Create(kind, b));
                }
                3 | 4 => {
                    let b = d.body(Kind::Private);
                    let _ = l.ask(name, NetworkRequest::Change(b));
                }
                5 => {
                    let _ = l.ask(name, NetworkRequest::Delete);
                }
                _ => {
                    let on = d.one(&[None, Some("x"), Some("y")]);
                    l.vm("a", on);
                }
            }
            history.push(l.0.clone());
        }
        let then = d.one(&history);
        for name in ["x", "y"] {
            let was = then.networks.get(name);
            let is = l.0.networks.get(name);
            match undo(&then, &l.0, name) {
                Undo::NotThere => assert!(was.is_none()),
                Undo::OfCopy => panic!("no copies here"),
                Undo::Same => assert!(alike(is, was)),
                Undo::OtherKind(k) => assert!(is.unwrap().kind == k && was.unwrap().kind != k),
                Undo::Ask {
                    request,
                    refused: foretold,
                    changes,
                } => {
                    assert!(!changes.is_empty() && !alike(is, was));
                    let mut after = Log(l.0.clone(), l.1);
                    let answer = after.ask(name, request);
                    if foretold == Some(NetworkRefusal::HasVlan) {
                        assert!(is.unwrap().vlan < 4096 && was.unwrap().vlan >= 4096);
                        kept += 1;
                        continue;
                    }
                    assert_eq!(answer.err(), foretold, "seed {seed}");
                    if foretold.is_some() {
                        refused += 1;
                        continue;
                    }
                    assert!(alike(after.0.networks.get(name), was), "seed {seed}");
                    let other = if name == "x" { "y" } else { "x" };
                    assert_eq!(after.0.networks.get(other), l.0.networks.get(other));
                    for (k, h) in &l.0.leases {
                        assert_eq!(after.0.leases.get(k), Some(h), "seed {seed}");
                    }
                    sent += 1;
                }
            }
        }
    }
    assert!(
        sent > 300 && refused > 100 && kept > 20,
        "{sent} sent, {refused} refused, {kept} with a VLAN"
    );
}
