use super::*;

fn named(name: &str) -> Network {
    sample().into_iter().find(|n| n.name == name).unwrap()
}

fn shown(name: &str) -> Object {
    named(name).object(&leases())
}

fn heard(machine: &str, misses: &[&str]) -> Heard {
    Heard {
        machine: machine.to_string(),
        misses: Some(misses.iter().map(|m| m.to_string()).collect()),
    }
}

#[test]
fn a_switch_port_that_drops_the_vlan_gives_the_designs_sentence_once() {
    let all = [
        heard("node-1", &["node-3"]),
        heard("node-2", &["node-3"]),
        heard("node-3", &["node-1", "node-2"]),
    ];
    assert_eq!(
        deaf(&all, 3000),
        ["node-3 does not hear node-1 and node-2 on VLAN 3000: allow it on their switch ports."]
    );
}

#[test]
fn a_machine_that_only_one_side_misses_is_told_too() {
    let all = [
        heard("a", &["b"]),
        heard("b", &[]),
        heard("c", &["a", "b", "d"]),
        Heard {
            machine: "d".to_string(),
            misses: None,
        },
    ];
    let says = deaf(&all, 7);
    assert_eq!(says.len(), 2);
    assert!(says[0].starts_with("c does not hear a, b and d on VLAN 7"));
    assert!(says[1].starts_with("a does not hear b on VLAN 7"));
    assert!(deaf(&all[1..2], 7).is_empty());
}

#[test]
fn only_a_network_with_machines_cut_off_says_so() {
    assert_eq!(shown("plant").state, "machines cut off");
    assert!(shown("plant").means.contains("worker-3 on VLAN 30"));
    for name in ["lab", "office", "shop"] {
        assert_eq!(shown(name).state, "ready", "{name}");
    }
}

#[test]
fn only_a_vlan_is_said_to_be_open_on_the_wire() {
    for (name, open) in [
        ("lab", true),
        ("plant", true),
        ("office", false),
        ("shop", false),
    ] {
        let notes = shown(name).notes;
        let says = notes.iter().any(|n| n.contains("not encrypted"));
        assert_eq!(says, open, "{name}");
    }
}

#[test]
fn a_network_says_what_carries_it() {
    for (name, kind, by) in [
        ("lab", "private", "VLAN 20"),
        ("office", "LAN", "neither"),
        ("shop", "private", "tunnel 4096"),
    ] {
        let o = shown(name);
        assert_eq!(o.field("kind"), Some(kind));
        assert_eq!(o.field("vlan_or_tunnel"), Some(by));
    }
}

#[test]
fn what_is_in_use_counts_addresses_of_the_range_only() {
    assert_eq!(shown("lab").field("in_use"), Some("4 of 240 addresses"));
    assert_eq!(shown("office").field("in_use"), Some("1 of 39 addresses"));
    // One fixed address below the range, and a card that got none.
    assert_eq!(
        shown("plant").field("in_use"),
        Some("0 of 240 addresses, and 1 fixed outside them")
    );
}

#[test]
fn a_network_lists_each_vm_once_and_every_card() {
    let mut twice = leases();
    twice.insert(
        1,
        Lease {
            card: 1,
            ..leases()[0].clone()
        },
    );
    let lab = named("lab").object(&twice);
    assert_eq!(lab.attached.len(), 4);
    assert_eq!(lab.rows[0].rows.len(), 5);
    assert!(shown("shop").attached.is_empty());
}

#[test]
fn a_lease_names_its_decision_and_a_refusal_its_reason() {
    let plant = &shown("plant").rows[0].rows;
    assert_eq!(plant[0][0].text, "10.30.0.5");
    assert_eq!(plant[0][3].text, "/proc/vm-placement@97");
    assert_eq!(
        plant[1][0].text,
        "none, taken: card 1 of pg-replica has the address"
    );
    assert_eq!(plant[1][1].to, Some(Ref::new(VM, "win-test")));
}

#[test]
fn no_address_of_the_sample_is_leased_twice() {
    let mut all: Vec<_> = leases()
        .into_iter()
        .filter_map(|l| Some((l.network, l.leased?.1)))
        .collect();
    let before = all.len();
    all.sort();
    all.dedup();
    assert_eq!(all.len(), before);
}
