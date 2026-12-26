#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::os::fd::OwnedFd;
use std::process::Command;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use super::super::MAX_LEARNED;
use super::*;
use crate::names::Mac;
use crate::sys;
use rustix::io::Errno;

type Job = Box<dyn FnOnce(&mut Netlink) + Send>;

/// A machine: a thread in a network namespace of its own, with the helper's
/// socket in it.
struct Node {
    jobs: Sender<Job>,
    /// Its thread, by which `ip` finds the namespace.
    tid: i32,
    address: Ipv4Addr,
}

impl Node {
    /// None where the test may not make a namespace.
    fn new(address: [u8; 4]) -> Option<Self> {
        let (jobs, todo): (Sender<Job>, Receiver<Job>) = channel();
        let (ready, started) = channel();
        std::thread::spawn(move || {
            if let Err(e) = sys::enter_new_netns() {
                assert!(
                    std::env::var_os("NL_NETNS_REQUIRED").is_none(),
                    "no network namespace: {e}"
                );
                return;
            }
            let tid = rustix::thread::gettid().as_raw_nonzero().get();
            let mut nl = Netlink::standalone(MAX_LEARNED).unwrap();
            ready.send(tid).unwrap();
            for job in todo {
                job(&mut nl);
            }
        });
        Some(Self {
            jobs,
            tid: started.recv().ok()?,
            address: address.into(),
        })
    }

    fn run<T: Send + 'static>(&self, f: impl FnOnce(&mut Netlink) -> T + Send + 'static) -> T {
        let (done, result) = channel();
        self.jobs
            .send(Box::new(move |nl| done.send(f(nl)).unwrap()))
            .unwrap();
        result.recv().expect("the node's thread is there")
    }

    fn ip(&self, args: &str) -> String {
        let args: Vec<String> = args.split(' ').map(str::to_owned).collect();
        self.run(move |_| {
            let out = Command::new("ip").args(&args).output().unwrap();
            assert!(out.status.success(), "ip {args:?}: {out:?}");
            String::from_utf8(out.stdout).unwrap()
        })
    }

    fn known(&self) -> Machine {
        Machine {
            key: self.run(|nl| nl.tunnel_key()).unwrap(),
            address: self.address,
        }
    }

    fn list(&self, others: &[Machine]) {
        let others = others.to_vec();
        self.run(move |nl| nl.machines(&others)).unwrap();
    }

    fn guest(&self, last: u8) -> OwnedFd {
        self.run(move |nl| {
            let (_, tap) = nl.guest_port(network(), mac(last)).unwrap();
            rustix::io::ioctl_fionbio(&tap, true).unwrap();
            tap
        })
    }
}

fn network() -> Network {
    Network::new(5000).unwrap()
}

fn mac(last: u8) -> Mac {
    Mac::new([2, 0x4e, 0, 0, 0, last]).unwrap()
}

/// Machines on one wire, a bridge in a namespace of its own that comes last,
/// each with its own address there. None where the test may not make
/// namespaces, or the kernel has no WireGuard, VXLAN or veth, which CI's has.
fn cluster(count: u8) -> Option<(Vec<Node>, Node)> {
    let required = std::env::var_os("NL_NETNS_REQUIRED").is_some();
    let nodes: Vec<Node> = (1..=count)
        .map(|n| Node::new([10, 9, 0, n]))
        .collect::<Option<_>>()?;
    let hub = Node::new([10, 9, 0, 250])?;
    hub.ip("link add hub type bridge");
    hub.ip("addr add 10.9.0.250/24 dev hub");
    hub.ip("link set hub up");
    for (n, node) in nodes.iter().enumerate() {
        let tid = node.tid;
        let made = hub.run(move |_| {
            let args = format!("link add port{n} type veth peer name wire netns {tid}");
            Command::new("ip").args(args.split(' ')).output().unwrap()
        });
        if !made.status.success() {
            assert!(!required, "{made:?}");
            return None;
        }
        hub.ip(&format!("link set port{n} master hub up"));
        node.ip(&format!("addr add {}/24 dev wire", node.address));
        node.ip("link set wire up");
        node.ip("link set lo up");
        match node.run(|nl| nl.tunnel_key()) {
            Ok(_) => {}
            Err(Error::Kernel {
                errno: Errno::OPNOTSUPP,
                ..
            }) if !required => return None,
            Err(e) => panic!("{e}"),
        }
    }
    Some((nodes, hub))
}

/// A frame of `len` bytes, with the header a guest's tap has in front.
fn frame(from: Mac, to: Mac, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; 10];
    out.extend(to.bytes());
    out.extend(from.bytes());
    // An EtherType for experiments: nothing on the way looks inside.
    out.extend([0x88, 0xb5]);
    out.extend(b"a guest's secret");
    out.resize(10 + len, 0x5a);
    out
}

/// Whether `to` gets `frame` that `from` sends now and then. WireGuard waits 5
/// seconds before it tries again to reach a machine that didn't know it yet.
fn arrives(from: &OwnedFd, to: &OwnedFd, frame: &[u8]) -> bool {
    passes(from, to, frame, Duration::from_secs(20))
}

/// Whether it doesn't, between machines that have talked or been cut off.
fn is_lost(from: &OwnedFd, to: &OwnedFd, frame: &[u8]) -> bool {
    !passes(from, to, frame, Duration::from_secs(1))
}

fn passes(from: &OwnedFd, to: &OwnedFd, frame: &[u8], within: Duration) -> bool {
    let mut buf = [0u8; 2048];
    // What an earlier call sent more than once.
    std::thread::sleep(Duration::from_millis(50));
    while rustix::io::read(to, &mut buf).is_ok() {}
    let start = Instant::now();
    let mut sent = None;
    while start.elapsed() < within {
        if sent.is_none_or(|at: Instant| at.elapsed() > Duration::from_millis(200)) {
            rustix::io::write(from, frame).unwrap();
            sent = Some(Instant::now());
        }
        match rustix::io::read(to, &mut buf) {
            // Past the tap's own header, which the kernel fills in.
            Ok(n) if buf[10..n] == frame[10..] => return true,
            Ok(_) => {}
            Err(Errno::AGAIN) => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => panic!("{e}"),
        }
    }
    false
}

#[test]
fn a_network_crosses_machines_and_a_machine_off_the_list_is_cut_off() {
    let Some((nodes, hub)) = cluster(3) else {
        return;
    };
    let known: Vec<Machine> = nodes.iter().map(Node::known).collect();
    let but = |n: usize| -> Vec<Machine> {
        known
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != n)
            .map(|(_, m)| *m)
            .collect()
    };
    // The first has its tunnel before it hears of the others, the rest after.
    let a = nodes[0].guest(1);
    for (n, node) in nodes.iter().enumerate() {
        node.list(&but(n));
    }
    let b = nodes[1].guest(2);
    let c = nodes[2].guest(3);

    let wire = hub.run(|_| sys::every_frame().unwrap());
    let broadcast = |from: Mac| {
        let mut all = frame(from, from, 60);
        all[10..16].fill(0xff);
        all
    };
    assert!(arrives(&a, &b, &broadcast(mac(1))), "to everybody");
    assert!(arrives(&a, &c, &broadcast(mac(1))), "to everybody else");
    assert!(arrives(&b, &a, &frame(mac(2), mac(1), 60)), "back");
    // The largest there is, whole. A bridge leaves room for a VLAN's 4 bytes.
    let most = 14 + usize::from(TUNNEL_MTU);
    assert!(arrives(&a, &b, &frame(mac(1), mac(2), most)), "the largest");
    assert!(is_lost(&a, &b, &frame(mac(1), mac(2), most + 5)), "larger");

    // On the wire none of it can be read.
    let (mut buf, mut seen) = ([0u8; 2048], 0u32);
    while let Ok(n) = rustix::io::read(&wire, &mut buf) {
        seen += 1;
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        assert!(!text.contains("secret"), "{text}");
    }
    assert!(seen > 0, "nothing on the wire");

    // N1: one address, between the machines alone, and no route by it.
    let addresses = nodes[0].ip("-o addr show");
    let nls: Vec<&str> = addresses.lines().filter(|l| l.contains(" nl")).collect();
    let inside = known[0].key.inside().to_string();
    assert!(nls.len() == 1 && nls[0].contains(&inside), "{addresses}");
    let routes = nodes[0].ip("route show");
    assert!(!routes.contains("nl"), "{routes}");

    // The same list again changes nothing.
    let before = nodes[0].run(|nl| nl.wireguard_has()).unwrap();
    nodes[0].list(&but(0));
    assert_eq!(nodes[0].run(|nl| nl.wireguard_has()).unwrap(), before);
    assert!(arrives(&a, &b, &frame(mac(1), mac(2), 60)), "still");

    // The second is taken off the lists of the others, not off its own.
    nodes[0].list(&[known[2]]);
    nodes[2].list(&[known[0]]);
    assert!(is_lost(&b, &a, &broadcast(mac(2))), "from it");
    assert!(is_lost(&a, &b, &broadcast(mac(1))), "to it");
    assert!(is_lost(&a, &b, &frame(mac(1), mac(2), 60)), "to its MAC");
    assert!(arrives(&a, &c, &broadcast(mac(1))), "the rest");
    let left = nodes[0].run(|_| {
        let out = Command::new("bridge")
            .args(["fdb", "show", "dev", "nlx5000"])
            .output();
        String::from_utf8(out.unwrap().stdout).unwrap()
    });
    assert!(left.contains(&known[2].key.inside().to_string()), "{left}");
    assert!(!left.contains(&known[1].key.inside().to_string()), "{left}");
}

#[test]
fn a_helper_that_starts_again_and_a_machine_that_does() {
    let Some((nodes, _hub)) = cluster(2) else {
        return;
    };
    let known: Vec<Machine> = nodes.iter().map(Node::known).collect();
    nodes[0].list(&known[1..]);
    nodes[1].list(&known[..1]);
    let (a, b) = (nodes[0].guest(1), nodes[1].guest(2));
    let mut all = frame(mac(1), mac(1), 60);
    all[10..16].fill(0xff);
    assert!(arrives(&a, &b, &all));

    // The helper again: its key and its machines are the kernel's, and it can
    // make another network's tunnel before it has a new list.
    nodes[0].run(|nl| *nl = Netlink::standalone(MAX_LEARNED).unwrap());
    assert_eq!(nodes[0].known(), known[0]);
    assert!(arrives(&a, &b, &all));
    let other = Network::new(5001).unwrap();
    let guest = |node: &Node| {
        node.run(move |nl| {
            let (_, tap) = nl.guest_port(other, mac(1)).unwrap();
            rustix::io::ioctl_fionbio(&tap, true).unwrap();
            tap
        })
    };
    let (c, d) = (guest(&nodes[0]), guest(&nodes[1]));
    assert!(arrives(&c, &d, &all), "another network");
    assert!(is_lost(&c, &b, &all), "a network the frame isn't of");

    // The other machine again: another key at the same address.
    nodes[1].ip("link del nlw0");
    nodes[1].run(|nl| *nl = Netlink::standalone(MAX_LEARNED).unwrap());
    let again = nodes[1].known();
    assert_ne!(again.key, known[1].key);
    nodes[1].list(&known[..1]);
    nodes[0].list(&[again]);
    let kept = nodes[0].run(|nl| nl.wireguard_has()).unwrap().machines;
    assert_eq!(kept, [again]);
    // Its tunnels went with the interface they were on, and come back with the
    // next request.
    drop(b);
    let b = nodes[1].guest(2);
    assert!(arrives(&a, &b, &all), "after a new key");
}

#[test]
fn more_machines_than_one_message_carries() {
    let Some((nodes, _hub)) = cluster(1) else {
        return;
    };
    let many: Vec<Machine> = (0..600u16)
        .map(|n| {
            let [hi, lo] = n.to_be_bytes();
            let mut key = [7u8; 32];
            key[..2].copy_from_slice(&[hi, lo]);
            Machine {
                key: Key(key),
                address: Ipv4Addr::new(10, 10, hi, lo),
            }
        })
        .collect();
    let has = |node: &Node| {
        let mut machines = node.run(|nl| nl.wireguard_has()).unwrap().machines;
        machines.sort();
        machines
    };
    let mut want = many.clone();
    want.sort();
    nodes[0].list(&many);
    assert!(has(&nodes[0]) == want, "not the ones that were set");
    nodes[0].list(&many[..1]);
    assert!(has(&nodes[0]) == many[..1], "not the one that is left");
}

#[test]
fn a_list_that_cannot_be_one_is_refused() {
    let machine = |key: u8, last: u8| Machine {
        key: Key([key; 32]),
        address: Ipv4Addr::new(10, 9, 0, last),
    };
    // Another key, at the same place inside.
    let mut near = machine(2, 3);
    near.key.0[31] = 9;
    let own = Key([1; 32]);
    assert!(check(own, &[machine(2, 2), machine(3, 3)]).is_ok());
    assert!(check(own, &[]).is_ok());
    // One was given the other's address.
    assert!(check(own, &[machine(2, 2), machine(3, 2)]).is_ok());
    let mut nowhere = machine(2, 2);
    nowhere.address = Ipv4Addr::BROADCAST;
    for (what, others) in [
        ("a key twice", vec![machine(2, 2), machine(2, 3)]),
        ("a place inside twice", vec![machine(2, 2), near]),
        ("its own key", vec![machine(1, 2)]),
        ("everybody's address", vec![nowhere]),
    ] {
        assert!(
            matches!(check(own, &others), Err(Error::Machines(_))),
            "{what}"
        );
    }
}
