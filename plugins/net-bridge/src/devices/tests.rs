#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::process::Command;

use super::*;

/// Runs `f` on a thread of its own in a new network namespace, and its
/// result; None where the test may not make one (no capability), unless
/// `NL_NETNS_REQUIRED` is set, as CI's root run sets it.
fn in_netns<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    std::thread::spawn(move || {
        if let Err(e) = sys::enter_new_netns() {
            assert!(
                std::env::var_os("NL_NETNS_REQUIRED").is_none(),
                "no network namespace: {e}"
            );
            return None;
        }
        Some(f())
    })
    .join()
    .unwrap()
}

/// `ip` or `bridge` with JSON out, from the calling thread, so in its
/// namespace: an independent reading of what the helper made.
fn read(tool: &str, args: &[&str]) -> String {
    let out = Command::new(tool).args(args).output().unwrap();
    assert!(out.status.success(), "{tool} {args:?}: {:?}", out);
    String::from_utf8(out.stdout).unwrap()
}

fn standalone() -> Netlink {
    Netlink::standalone(MAX_LEARNED).unwrap()
}

/// With a NIC for the VLANs: a bridge stands in for it, since this kernel
/// may have no dummy or veth. None where the kernel has no 802.1Q, which
/// the compute kernel and CI's both have.
fn with_uplink() -> Option<Netlink> {
    let mut nl = Netlink::open("eth9", MAX_LEARNED).unwrap();
    nl.request("make a stand-in NIC", |s| rtnl::new_bridge(s, "eth9", 16))
        .unwrap();
    match nl.network(Network::new(1).unwrap()) {
        Err(Error::Kernel {
            errno: Errno::OPNOTSUPP,
            ..
        }) if std::env::var_os("NL_NETNS_REQUIRED").is_none() => None,
        other => {
            other.unwrap();
            Some(nl)
        }
    }
}

/// Waits for a closed tap's port to go. The kernel removes it when the last
/// reference to the tap goes, and a child another test forks to run `ip`
/// holds one until it execs.
fn gone(nl: &mut Netlink, name: &str) {
    for _ in 0..200 {
        if nl.index(name).unwrap().is_none() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    panic!("{name} is still there");
}

fn mac(last: u8) -> Mac {
    Mac::new([0x52, 0x54, 0, 0, 0, last]).unwrap()
}

#[test]
fn a_guest_port_is_pinned_locked_and_up() {
    let Some(()) = in_netns(|| {
        let mut nl = standalone();
        let vlan = Network::new(120).unwrap();
        let (name, tap) = nl.guest_port(vlan, mac(1)).unwrap();
        assert!(crate::names::is_guest_port(&name));

        let link = read("ip", &["-d", "-j", "link", "show", &name]);
        assert!(link.contains("\"master\":\"nlb120\""), "{link}");
        assert!(link.contains("\"locked\":true"), "{link}");
        assert!(link.contains("\"learning\":false"), "{link}");
        assert!(link.contains("\"flood\":false"), "{link}");
        assert!(link.contains("\"mcast_flood\":false"), "{link}");
        // Where the kernel has IPv6 (the compute one does), it makes no
        // address for the port.
        if link.contains("addr_gen_mode") {
            assert!(link.contains("addr_gen_mode\":\"none\""), "{link}");
        }
        let fdb = read("bridge", &["-j", "fdb", "show", "dev", &name]);
        assert!(fdb.contains("\"mac\":\"52:54:00:00:00:01\""), "{fdb}");
        assert!(fdb.contains("\"state\":\"static\""), "{fdb}");
        assert!(fdb.contains("sticky"), "{fdb}");

        let bridge = read("ip", &["-d", "-j", "link", "show", "nlb120"]);
        assert!(!bridge.contains("\"vlan_filtering\":1"), "{bridge}");
        // N1: no address anywhere, link-local included, once all are up.
        let addrs = read("ip", &["-j", "addr", "show"]);
        assert!(!addrs.contains("\"local\":\"fe80"), "{addrs}");

        // The tap goes with its descriptor, and the pin with it.
        drop(tap);
        gone(&mut nl, &name);
        let links = read("ip", &["-j", "link", "show"]);
        assert!(!links.contains(&name), "{links}");
        let fdb = read("bridge", &["-j", "fdb", "show", "br", "nlb120"]);
        assert!(!fdb.contains("52:54:00:00:00:01"), "{fdb}");
    }) else {
        return;
    };
}

#[test]
fn a_mac_is_pinned_on_one_port_only() {
    let Some(()) = in_netns(|| {
        let mut nl = standalone();
        let v120 = Network::new(120).unwrap();
        let (a, tap) = nl.guest_port(v120, mac(1)).unwrap();
        assert!(matches!(nl.guest_port(v120, mac(1)), Err(Error::MacInUse)));
        // Another MAC, or the same one on another VLAN's bridge, is fine.
        let (_b, _tb) = nl.guest_port(v120, mac(2)).unwrap();
        let (_c, _tc) = nl.guest_port(Network::new(121).unwrap(), mac(1)).unwrap();
        // Once the first VM's tap is gone, its MAC can be pinned again.
        drop(tap);
        gone(&mut nl, &a);
        let (_d, _td) = nl.guest_port(v120, mac(1)).unwrap();
    }) else {
        return;
    };
}

#[test]
fn ports_never_share_a_name_and_the_responder_is_replaced() {
    let Some(()) = in_netns(|| {
        let mut nl = standalone();
        let v = Network::new(7).unwrap();
        let mut names = Vec::new();
        let mut taps = Vec::new();
        for n in 1..=5 {
            let (name, tap) = nl.guest_port(v, mac(n)).unwrap();
            names.push(name);
            taps.push(tap);
        }
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted, names, "names rise with the clock, each new");

        let first = nl.responder_port(v).unwrap();
        let second = nl.responder_port(v).unwrap();
        drop(first);
        let link = read("ip", &["-d", "-j", "link", "show", "nld7"]);
        assert!(link.contains("\"master\":\"nlb7\""), "{link}");
        assert!(link.contains("\"learning\":true"), "{link}");
        assert!(link.contains("\"locked\":false"), "{link}");
        drop(second);
    }) else {
        return;
    };
}

#[test]
fn a_vlan_has_its_uplink() {
    let Some(()) = in_netns(|| {
        let Some(mut nl) = with_uplink() else {
            return;
        };
        let (_port, _tap) = nl.guest_port(Network::new(120).unwrap(), mac(1)).unwrap();
        let uplink = read("ip", &["-d", "-j", "link", "show", "nlu120"]);
        assert!(uplink.contains("\"id\":120"), "{uplink}");
        assert!(uplink.contains("\"master\":\"nlb120\""), "{uplink}");
        assert!(uplink.contains("\"link\":\"eth9\""), "{uplink}");
        // Asked again, nothing new is made.
        let before = read("ip", &["-j", "link", "show"]);
        nl.network(Network::new(120).unwrap()).unwrap();
        assert_eq!(read("ip", &["-j", "link", "show"]), before);
    }) else {
        return;
    };
}

/// A bridge and an uplink a helper made and stopped before setting up.
#[test]
fn a_vlan_left_part_way_is_finished() {
    let Some(()) = in_netns(|| {
        let up = |name: &str| {
            let link = read("ip", &["-d", "-j", "link", "show", name]);
            assert!(link.contains("\"UP\""), "{link}");
            if link.contains("addr_gen_mode") {
                assert!(link.contains("addr_gen_mode\":\"none\""), "{link}");
            }
            link
        };
        let mut nl = standalone();
        nl.request("make a bridge", |s| rtnl::new_bridge(s, "nlb9", 16))
            .unwrap();
        nl.network(Network::new(9).unwrap()).unwrap();
        up("nlb9");

        let Some(mut nl) = with_uplink() else {
            return;
        };
        let nic = nl.index("eth9").unwrap().unwrap();
        nl.request("make an uplink", |s| rtnl::new_vlan(s, "nlu10", nic, 10))
            .unwrap();
        nl.network(Network::new(10).unwrap()).unwrap();
        up("nlb10");
        let uplink = up("nlu10");
        assert!(uplink.contains("\"master\":\"nlb10\""), "{uplink}");
    }) else {
        return;
    };
}

/// The machine's own network: its bridge is the init's, with the machine's
/// address, and stays as it is.
#[test]
fn a_port_on_the_machines_own_network() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::open("eth9", MAX_LEARNED).unwrap();
        let lan = Network::new(0).unwrap();
        let guest = Mac::new([0x02, 0x4e, 0, 0, 0, 1]).unwrap();
        let got = nl.guest_port(lan, guest);
        assert!(matches!(got, Err(Error::NoLan)), "{got:?}");
        assert!(matches!(nl.responder_port(lan), Err(Error::NoLan)));

        nl.request("make a bridge", |s| rtnl::new_bridge(s, "nll0", 16))
            .unwrap();
        read("ip", &["addr", "add", "192.0.2.9/24", "dev", "nll0"]);
        let before = read("ip", &["-d", "-j", "addr", "show", "nll0"]);
        let (name, _tap) = nl.guest_port(lan, guest).unwrap();
        assert!(name.starts_with("nla") && crate::names::is_guest_port(&name));
        let link = read("ip", &["-d", "-j", "link", "show", &name]);
        assert!(link.contains("\"master\":\"nll0\""), "{link}");
        assert!(link.contains("\"locked\":true"), "{link}");
        let _responder = nl.responder_port(lan).unwrap();
        let link = read("ip", &["-d", "-j", "link", "show", "nld0"]);
        assert!(link.contains("\"master\":\"nll0\""), "{link}");
        // Still down, as it was, and no way out was made beside it.
        let after = read("ip", &["-d", "-j", "addr", "show", "nll0"]);
        let plain = |s: &str| {
            let at = s.find("\"operstate\"").unwrap();
            let addresses = s.find("\"addr_info\"").unwrap();
            (s[..at].to_owned(), s[addresses..].to_owned())
        };
        assert_eq!(plain(&after), plain(&before));
        let links = read("ip", &["-j", "link", "show"]);
        assert!(
            !links.contains("nlu0") && !links.contains("nlb0"),
            "{links}"
        );

        // The other machines wouldn't know this one for a guest's.
        let got = nl.guest_port(lan, mac(1));
        assert!(matches!(got, Err(Error::NotGuests(_))), "{got:?}");
    }) else {
        return;
    };
}

#[test]
fn no_uplink_no_port() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::open("eth9", MAX_LEARNED).unwrap();
        let got = nl.guest_port(Network::new(5).unwrap(), mac(1));
        assert!(matches!(got, Err(Error::NoUplink(_))), "{got:?}");
    }) else {
        return;
    };
}

#[test]
fn no_uplink_named_refuses_vlans_and_asks_the_kernel_nothing() {
    let Some(()) = in_netns(|| {
        let mut nl = Netlink::open("", MAX_LEARNED).unwrap();
        let got = nl.uplink(Network::new(5).unwrap(), 1);
        assert!(
            matches!(got, Err(Error::NoUplink(ref n)) if n.is_empty()),
            "{got:?}"
        );
        let got = nl.guest_port(Network::new(5).unwrap(), mac(1));
        assert!(matches!(got, Err(Error::NoUplink(_))), "{got:?}");
    }) else {
        return;
    };
}
