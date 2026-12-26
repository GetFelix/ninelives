#![allow(clippy::unwrap_used)]

use super::*;

fn link(name: &str, parent: bool, kind: bool) -> Link {
    Link {
        index: 2,
        kind: ARPHRD_ETHER,
        flags: 0,
        name: name.into(),
        mac: Some([0x52, 0x54, 0, 1, 2, 3]),
        mtu: Some(1500),
        has_parent: parent,
        has_kind: kind,
        master: None,
    }
}

#[test]
fn any_takes_nics_on_a_device_and_nothing_made_in_software() {
    let any = Selector::new(["any"]).unwrap();
    assert!(any.chosen(&link("enp1s0", true, false)));
    for (name, parent, kind) in [
        ("br0", false, true),     // a bridge
        ("nlu120", false, true),  // net-bridge's VLAN uplink
        ("nlt0a0b", false, true), // a tap
        ("veth0", false, true),
        ("weird", true, true),
        ("dummy", false, false),
    ] {
        assert!(!any.chosen(&link(name, parent, kind)), "{name}");
    }
    let mut lo = link("lo", true, false);
    assert!(!any.chosen(&lo));
    lo.name = "eth0".into();
    lo.kind = 772; // ARPHRD_LOOPBACK
    assert!(!any.chosen(&lo));
    let mut no_mac = link("eth0", true, false);
    no_mac.mac = None;
    assert!(!any.chosen(&no_mac));
}

/// On a machine with guests on the machines' own network the NIC is a port
/// of `nll0`, which has its MAC: the bridge is the machine's port, and the
/// NIC under it gets nothing, whichever rule would have taken it.
#[test]
fn on_the_lan_nll0_is_the_machines_port_and_its_nic_is_not() {
    let mut nic = link("enp1s0", true, true);
    nic.index = 2;
    nic.master = Some(7);
    let mut nll0 = link("nll0", false, true);
    nll0.index = 7;
    let any = Selector::new(["any"]).unwrap();
    assert!(any.chosen(&nll0));
    assert!(!any.chosen(&nic));
    let by_mac = Selector::new(["mac:52:54:00:01:02:03"]).unwrap();
    assert!(by_mac.chosen(&nll0));
    assert!(!by_mac.chosen(&nic));
    let by_name = Selector::new(["name:enp1s0"]).unwrap();
    assert!(!by_name.chosen(&nic));
    assert!(Selector::new(["name:nll0"]).unwrap().chosen(&nll0));
    // Another bridge is still not a NIC, nor is nll0 a port of something.
    assert!(!any.chosen(&link("nlb3", false, true)));
    nll0.master = Some(9);
    assert!(!any.chosen(&nll0));
}

#[test]
fn a_name_or_a_mac_takes_that_link_as_the_image_named_it() {
    let s = Selector::new(["name:veth0", "mac:52:54:00:aa:bb:cc"]).unwrap();
    assert!(s.chosen(&link("veth0", false, true)));
    assert!(!s.chosen(&link("veth1", false, true)));
    let mut m = link("eth9", false, true);
    m.mac = Some([0x52, 0x54, 0, 0xaa, 0xbb, 0xcc]);
    assert!(s.chosen(&m));
    assert!(!s.chosen(&link("lo", true, false)));
}

#[test]
fn bad_arguments_are_refused() {
    for bad in [
        "",
        "all",
        "name:",
        "name:a/b",
        "name:sixteen-chars-xx",
        "mac:52:54:00:aa:bb",
        "mac:52:54:00:aa:bb:cc:dd",
        "mac:5:54:00:aa:bb:cc",
        "mac:zz:54:00:aa:bb:cc",
        "ifindex:2",
    ] {
        assert!(Selector::new([bad]).is_err(), "{bad}");
    }
    assert!(Selector::new([]).is_err());
}
