#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use super::*;

fn machine(vcpus: u32, memory_mib: u64, labels: &[&str]) -> Machine {
    Machine {
        vcpus,
        memory_mib,
        pool_bytes: 1 << 40,
        labels: labels.iter().map(|l| (*l).to_owned()).collect(),
        plugins: PLUGINS.iter().map(|p| (*p).to_owned()).collect(),
        heard: BTreeMap::new(),
        arm: false,
        stops_ms: 0,
        migrate_addr: None,
    }
}

fn need(vcpus: u32, memory_mib: u64) -> Need {
    Need {
        vcpus,
        memory_mib,
        pool_bytes: 10 << 30,
        files: 2,
    }
}

#[test]
fn a_machine_has_so_many_volumes_and_no_more() {
    let promised = |files| Need {
        files,
        ..Need::default()
    };
    let passed = |files| {
        let machine = machine(8, 8192, &[]);
        passed(&machine, promised(files), need(1, 1024), &BTreeSet::new())
    };
    assert_eq!(passed(MAX_FILES - 2), None);
    assert_eq!(passed(MAX_FILES - 1), Some(Reason::Files));
}

#[test]
fn the_machine_with_most_memory_left_and_why_others_were_passed_over() {
    let mut machines = BTreeMap::new();
    machines.insert("pve-1".to_owned(), machine(8, 16_384, &["ssd"]));
    machines.insert("pve-2".to_owned(), machine(8, 32_768, &["ssd"]));
    machines.insert("pve-3".to_owned(), machine(8, 65_536, &[]));
    let mut bare = machine(8, 65_536, &["ssd"]);
    bare.plugins.remove("storage-local");
    machines.insert("pve-4".to_owned(), bare);
    let labels: BTreeSet<String> = ["ssd".to_owned()].into();
    let (best, passed) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(2, 4096),
        &labels,
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("pve-2"));
    assert_eq!(
        passed,
        [
            ("pve-3".to_owned(), Reason::NoLabel("ssd".to_owned())),
            ("pve-4".to_owned(), Reason::NoPlugin("storage-local")),
        ]
    );
    // What is promised counts: pve-2 has 4 GiB left.
    let mut promised = BTreeMap::new();
    promised.insert(
        "pve-2".to_owned(),
        Promised {
            need: need(2, 28_672),
            vms: 3,
        },
    );
    let (best, passed) = choose(
        &machines,
        &promised,
        |_| need(2, 8192),
        &labels,
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("pve-1"));
    assert_eq!(
        passed.first(),
        Some(&(
            "pve-2".to_owned(),
            Reason::Memory {
                left: 4096,
                asked: 8192
            }
        ))
    );
    // None fits: every machine's reason.
    let (best, passed) = choose(
        &machines,
        &promised,
        |_| need(16, 1024),
        &BTreeSet::new(),
        &Clocks::default(),
    );
    assert_eq!(best, None);
    assert_eq!(passed.len(), 4);
    assert!(matches!(
        passed.first(),
        Some((_, Reason::Vcpus { left: 8, asked: 16 }))
    ));
}

#[test]
fn ties_go_to_fewer_vms_then_the_first_name() {
    let mut machines = BTreeMap::new();
    machines.insert("b".to_owned(), machine(8, 8192, &[]));
    machines.insert("a".to_owned(), machine(8, 8192, &[]));
    let (best, _) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(1, 1024),
        &BTreeSet::new(),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("a"));
    let mut promised = BTreeMap::new();
    promised.insert(
        "a".to_owned(),
        Promised {
            need: Need::default(),
            vms: 1,
        },
    );
    let (best, _) = choose(
        &machines,
        &promised,
        |_| need(1, 1024),
        &BTreeSet::new(),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("b"));
}

/// Two brokers whose clocks differ don't make the time pass twice.
#[test]
fn a_clock_moves_on_by_what_is_new() {
    let mut clocks = Clocks::default();
    let start = clocks.spoke("vm-qemu", 1_000_000);
    for at in [1_006_000, 1_000_000, 1_006_000, 1_007_000] {
        clocks.spoke("vm-qemu", at);
    }
    assert_eq!(clocks.now("vm-qemu"), start + 7_000);
    assert_eq!(clocks.spoke("vm-qemu", 9_000_000), start + 7_000 + MOST_MS);
    assert_eq!(clocks.now("storage-local"), 0);
}

#[test]
fn dedicated_tenant_and_trust_workers_reject_other_tenants_and_unlabelled_vms() {
    let mut machines = BTreeMap::new();
    // Bigger machine dedicated to untrusted tenants, smaller shared machine, and tenant=acme worker.
    machines.insert(
        "untrusted-1".to_owned(),
        machine(16, 65_536, &["trust=untrusted", "ssd"]),
    );
    machines.insert("shared-1".to_owned(), machine(8, 16_384, &["ssd"]));
    machines.insert(
        "acme-1".to_owned(),
        machine(16, 65_536, &["tenant=acme", "ssd"]),
    );

    // An unlabelled VM must NOT land on untrusted-1 or acme-1 despite their extra memory.
    let (best, passed) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(2, 4096),
        &BTreeSet::from(["ssd".to_owned()]),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("shared-1"));
    assert_eq!(
        passed,
        [
            (
                "acme-1".to_owned(),
                Reason::Dedicated("tenant=acme".to_owned())
            ),
            (
                "untrusted-1".to_owned(),
                Reason::Dedicated("trust=untrusted".to_owned())
            ),
        ]
    );

    // An untrusted-tenant VM lands ONLY on untrusted-1.
    let (best, passed) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(2, 4096),
        &BTreeSet::from(["trust=untrusted".to_owned()]),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("untrusted-1"));
    assert_eq!(
        passed,
        [
            (
                "acme-1".to_owned(),
                Reason::NoLabel("trust=untrusted".to_owned())
            ),
            (
                "shared-1".to_owned(),
                Reason::NoLabel("trust=untrusted".to_owned())
            ),
        ]
    );

    // Moving the trust=untrusted label from untrusted-1 to shared-1 moves eligibility.
    machines
        .get_mut("untrusted-1")
        .unwrap()
        .labels
        .remove("trust=untrusted");
    machines
        .get_mut("shared-1")
        .unwrap()
        .labels
        .insert("trust=untrusted".to_owned());
    let (best, _) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(2, 4096),
        &BTreeSet::from(["trust=untrusted".to_owned()]),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("shared-1"));
    // And untrusted-1 is now eligible for shared workloads.
    let (best, _) = choose(
        &machines,
        &BTreeMap::new(),
        |_| need(2, 4096),
        &BTreeSet::new(),
        &Clocks::default(),
    );
    assert_eq!(best.as_deref(), Some("untrusted-1"));
}

#[test]
fn conflicting_exclusive_labels_are_detected() {
    assert_eq!(
        exclusive_conflict(&BTreeSet::from([
            "tenant=a".to_owned(),
            "tenant=b".to_owned()
        ])),
        Some("tenant=")
    );
    assert_eq!(
        exclusive_conflict(&BTreeSet::from([
            "tenant=a".to_owned(),
            "trust=untrusted".to_owned(),
            "ssd".to_owned()
        ])),
        None
    );
}
