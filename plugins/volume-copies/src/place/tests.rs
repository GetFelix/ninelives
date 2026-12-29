#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;

const GIB: u64 = 1 << 30;

fn machine(room_gib: u64, labels: &[&str]) -> Machine {
    Machine {
        room_bytes: room_gib * GIB,
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        plugins: BTreeSet::from([PLUGIN.to_owned()]),
    }
}

fn names(list: &[(&str, Machine)]) -> BTreeMap<String, Machine> {
    list.iter()
        .map(|(n, m)| ((*n).to_owned(), m.clone()))
        .collect()
}

#[test]
fn most_room_first_then_name() {
    let machines = names(&[
        ("a", machine(100, &[])),
        ("b", machine(300, &[])),
        ("c", machine(300, &[])),
    ]);
    let got = choose(&machines, &BTreeMap::new(), 10 * GIB, &BTreeSet::new()).unwrap();
    assert_eq!(got, ["b".to_owned(), "c".to_owned()]);

    // What is promised already counts against the room.
    let promised = BTreeMap::from([("b".to_owned(), 250 * GIB)]);
    let got = choose(&machines, &promised, 10 * GIB, &BTreeSet::new()).unwrap();
    assert_eq!(got, ["c".to_owned(), "a".to_owned()]);
}

#[test]
fn the_second_copy_goes_to_another_site_then_another_rack() {
    let machines = names(&[
        ("a", machine(500, &["site=x", "rack=1"])),
        ("b", machine(400, &["site=x", "rack=1"])),
        ("c", machine(300, &["site=x", "rack=2"])),
        ("d", machine(200, &["site=y", "rack=1"])),
    ]);
    let none = BTreeSet::new();
    assert_eq!(
        choose(&machines, &BTreeMap::new(), GIB, &none).unwrap(),
        ["a".to_owned(), "d".to_owned()]
    );

    let mut one_site = machines.clone();
    one_site.remove("d");
    assert_eq!(
        choose(&one_site, &BTreeMap::new(), GIB, &none).unwrap(),
        ["a".to_owned(), "c".to_owned()]
    );

    // Without labels the order alone decides.
    let bare = names(&[
        ("a", machine(500, &[])),
        ("b", machine(400, &[])),
        ("c", machine(300, &["rack=2"])),
    ]);
    assert_eq!(
        choose(&bare, &BTreeMap::new(), GIB, &none).unwrap(),
        ["a".to_owned(), "b".to_owned()]
    );
}

#[test]
fn fewer_than_two_fit_says_why_each_was_passed_over() {
    let mut no_plugin = machine(500, &[]);
    no_plugin.plugins.clear();
    let machines = names(&[
        ("a", machine(500, &["tenant=t"])),
        ("b", no_plugin),
        ("c", machine(500, &[])),
        ("d", machine(5, &["tenant=t"])),
    ]);
    let want = BTreeSet::from(["tenant=t".to_owned()]);
    let passed = choose(&machines, &BTreeMap::new(), 10 * GIB, &want).unwrap_err();
    assert_eq!(passed.get("b"), Some(&Reason::NoPlugin));
    assert_eq!(passed.get("c"), Some(&Reason::Label("tenant=t".to_owned())));
    assert_eq!(passed.get("d"), Some(&Reason::Room { left: 5 * GIB }));
    assert!(!passed.contains_key("a"));
}

#[test]
fn dedicated_tenant_and_trust_workers_never_take_other_tenants_volumes() {
    let machines = names(&[
        ("untrusted-1", machine(900, &["trust=untrusted"])),
        ("acme-1", machine(800, &["tenant=acme"])),
        ("shared-1", machine(200, &["site=a"])),
        ("shared-2", machine(200, &["site=b"])),
    ]);
    // Unlabelled volume skips both larger dedicated workers and uses shared-1 + shared-2.
    let got = choose(&machines, &BTreeMap::new(), 10 * GIB, &BTreeSet::new()).unwrap();
    assert_eq!(got, ["shared-1".to_owned(), "shared-2".to_owned()]);

    // If only one shared worker exists, the dedicated ones report Reason::Dedicated.
    let mut few = machines.clone();
    few.remove("shared-2");
    let passed = choose(&few, &BTreeMap::new(), 10 * GIB, &BTreeSet::new()).unwrap_err();
    assert_eq!(
        passed.get("untrusted-1"),
        Some(&Reason::Dedicated("trust=untrusted".to_owned()))
    );
    assert_eq!(
        passed.get("acme-1"),
        Some(&Reason::Dedicated("tenant=acme".to_owned()))
    );
}
