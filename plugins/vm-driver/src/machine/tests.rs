#![allow(clippy::unwrap_used)]

use super::*;

const MEMINFO: &str = "MemTotal:       16384000 kB\nMemFree:          812344 kB\n";
const KEEP: Keep = Keep {
    vcpus: 1,
    memory_mib: 1000,
};

fn labels(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

#[test]
fn what_is_left_for_vms() {
    let has = |processors, ceiling| {
        let machine = Machine::new(processors, MEMINFO, ceiling, KEEP, labels(&["ssd"]));
        serde_json::Value::from(machine.unwrap().has())
    };
    let left = |vcpus: u32, mib: u64| serde_json::json!({"vcpus": vcpus, "memory_mib": mib, "labels": ["ssd"], "processor": Board::HERE.processor()});
    assert_eq!(has(8, None), left(7, 15_000));
    // The group's limit where it is the smaller one.
    assert_eq!(has(8, Some(4 << 30)), left(7, 3096));
    assert_eq!(has(8, Some(1 << 40)), left(7, 15_000));
    // Less than it keeps: nothing for VMs.
    assert_eq!(has(1, Some(1 << 20)), left(0, 0));
}

#[test]
fn nothing_the_controller_would_not_take() {
    let new = |meminfo: &str, labels| Machine::new(8, meminfo, None, KEEP, labels);
    assert!(new("MemFree: 5 kB\n", labels(&[])).is_err());
    assert!(new("MemTotal: 5\n", labels(&[])).is_err());
    assert!(new(MEMINFO, labels(&["SSD"])).is_err());
    let many = |n| (0..n).map(|i| format!("l{i}")).collect::<BTreeSet<_>>();
    assert!(new(MEMINFO, many(MAX_LABELS)).is_ok());
    assert!(new(MEMINFO, many(MAX_LABELS + 1)).is_err());
}
