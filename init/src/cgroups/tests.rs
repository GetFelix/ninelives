use super::*;
use crate::config::tests::VALID;
use crate::config::{self, Config};

fn valid() -> Config {
    config::load(VALID.as_bytes()).expect("VALID loads")
}

fn steps(c: &Config) -> Vec<Step> {
    let services: Vec<&Service> = c.services.iter().collect();
    plan(&services, c.machine.init_uid)
}

fn position(steps: &[Step], want: &Step) -> usize {
    steps
        .iter()
        .position(|s| s == want)
        .unwrap_or_else(|| panic!("{want:?} not in the plan"))
}

fn mkdir(group: &str) -> Step {
    Step::Mkdir(group.to_owned())
}

fn write(group: &str, file: &'static str, value: &str) -> Step {
    Step::Write {
        group: group.to_owned(),
        file,
        value: value.to_owned(),
    }
}

fn own(group: &str, file: &'static str, uid: u32) -> Step {
    Step::Own {
        group: group.to_owned(),
        file,
        uid,
    }
}

fn written(steps: &[Step], group: &str, file: &str) -> Option<String> {
    steps.iter().rev().find_map(|s| match s {
        Step::Write {
            group: g,
            file: f,
            value,
        } if g == group && *f == file => Some(value.clone()),
        _ => None,
    })
}

#[test]
fn each_service_has_its_place_in_the_tree() {
    assert_eq!(group("firewall"), "ninelives/system/firewall");
    assert_eq!(group("renew-felixd"), "ninelives/system/renew-felixd");
    assert_eq!(group("felix-controlplane"), "ninelives/felix/controlplane");
    assert_eq!(group("felix-broker"), "ninelives/felix/broker");
    assert_eq!(group("felixd"), "ninelives/felixd");
}

#[test]
fn every_group_exists_before_anything_in_it() {
    let steps = steps(&valid());
    for (i, step) in steps.iter().enumerate() {
        let g = match step {
            Step::Mkdir(g) => parent(g).to_owned(),
            Step::Write { group, .. } | Step::Own { group, .. } => group.clone(),
        };
        if g.is_empty() {
            continue;
        }
        assert!(
            position(&steps, &mkdir(&g)) < i,
            "{step:?} comes before its group"
        );
    }
}

#[test]
fn controllers_are_enabled_from_the_root_down_before_they_are_used() {
    let steps = steps(&valid());
    let root = position(&steps, &write("", "cgroup.subtree_control", INNER));
    let top = position(&steps, &write(TOP, "cgroup.subtree_control", INNER));
    let system = position(
        &steps,
        &write("ninelives/system", "cgroup.subtree_control", INNER),
    );
    let time = "ninelives/system/time";
    let weight = position(&steps, &write(time, "cpu.weight", "100"));
    let service = position(&steps, &write(time, "cgroup.subtree_control", SERVICE));
    let oom = position(
        &steps,
        &write(&format!("{time}/run"), "memory.oom.group", "1"),
    );
    assert!(root < top && top < system && system < weight);
    assert!(service < oom);
}

#[test]
fn each_service_group_gets_its_limits_and_two_leaves() {
    let steps = steps(&valid());
    let g = "ninelives/felix/broker";
    for (file, value) in [
        ("cpu.weight", "1000"),
        ("io.weight", "default 1000"),
        ("memory.min", "1073741824"),
        ("memory.low", "1073741824"),
        ("memory.max", "max"),
        ("pids.max", "4096"),
        ("cgroup.subtree_control", "+memory +pids"),
    ] {
        assert_eq!(written(&steps, g, file).as_deref(), Some(value), "{file}");
    }
    assert!(steps.contains(&mkdir(&format!("{g}/launcher"))));
    assert!(steps.contains(&mkdir(&format!("{g}/run"))));
    assert_eq!(
        written(&steps, &format!("{g}/run"), "memory.oom.group").as_deref(),
        Some("1")
    );
    // No limit sits on a leaf: they cover the service and its launcher.
    assert_eq!(written(&steps, &format!("{g}/run"), "memory.max"), None);
}

#[test]
fn only_placement_and_kill_files_change_owner() {
    let c = valid();
    let steps = steps(&c);
    let felixd = c
        .services
        .iter()
        .find(|s| s.name == "felixd")
        .expect("felixd");
    let g = "ninelives/felixd";
    let init = c.machine.init_uid;
    for want in [
        own(g, "cgroup.procs", felixd.uid),
        own(&format!("{g}/run"), "cgroup.procs", felixd.uid),
        own(&format!("{g}/launcher"), "cgroup.procs", init),
        own(&format!("{g}/run"), "cgroup.kill", init),
        own(g, "cgroup.kill", init),
    ] {
        assert!(steps.contains(&want), "{want:?}");
    }
    for step in &steps {
        if let Step::Own { file, .. } = step {
            assert!(["cgroup.procs", "cgroup.kill"].contains(file), "{step:?}");
        }
    }
    // Five per service, nothing else.
    let owned = steps
        .iter()
        .filter(|s| matches!(s, Step::Own { .. }))
        .count();
    assert_eq!(owned, 5 * c.services.len());
}

#[test]
fn inner_groups_protect_the_sum_of_their_children() {
    let steps = steps(&valid());
    // felix-controlplane 512M and felix-broker 1G; every other service 0.
    let felix = (512 + 1024) * 1024 * 1024u64;
    for g in [TOP, "ninelives/felix"] {
        assert_eq!(
            written(&steps, g, "memory.min"),
            Some(felix.to_string()),
            "{g}"
        );
        assert_eq!(
            written(&steps, g, "memory.low"),
            Some(felix.to_string()),
            "{g}"
        );
    }
    assert_eq!(
        written(&steps, "ninelives/system", "memory.min").as_deref(),
        Some("0")
    );
}

#[test]
fn a_child_without_a_bound_makes_the_sum_unbounded() {
    let mut c = valid();
    for s in &mut c.services {
        if s.name == "time" {
            s.cgroup.memory_min = Memory::Max;
            s.cgroup.memory_low = Memory::Max;
        }
    }
    let steps = steps(&c);
    assert_eq!(
        written(&steps, "ninelives/system", "memory.min").as_deref(),
        Some("max")
    );
    assert_eq!(written(&steps, TOP, "memory.low").as_deref(), Some("max"));
    assert_eq!(add(Memory::Bytes(u64::MAX), Memory::Bytes(1)), Memory::Max);
}

#[test]
fn an_inner_group_with_no_service_is_not_made() {
    let mut c = valid();
    c.services.retain(|s| !s.name.starts_with("felix-"));
    let steps = steps(&c);
    assert!(!steps.contains(&mkdir("ninelives/felix")));
    assert!(steps.contains(&mkdir("ninelives/system")));
    let none = plan(&[], 900);
    assert_eq!(
        none,
        [
            write("", "cgroup.subtree_control", INNER),
            mkdir(TOP),
            write(TOP, "cgroup.subtree_control", INNER),
            mkdir(INIT),
            write(TOP, "memory.min", "0"),
            write(TOP, "memory.low", "0"),
            write(INIT, "cgroup.procs", "0"),
        ]
    );
}

#[test]
fn the_init_moves_itself_last() {
    let steps = steps(&valid());
    assert_eq!(steps.last(), Some(&write(INIT, "cgroup.procs", "0")));
}

fn with_pool() -> Config {
    use crate::config::pool::tests::{POOL, with_pool};
    config::load(with_pool(POOL).as_bytes()).unwrap_or_else(|p| panic!("{p:#?}"))
}

#[test]
fn a_pool_gets_a_root_owned_ceiling_and_one_group_per_slot() {
    let c = with_pool();
    let steps = steps(&c);
    let g = "ninelives/felixd";
    let children = "ninelives/felixd/children";
    assert_eq!(children, super::children("felixd"));
    // The service's group: its own limits plus the ceiling, every
    // controller passed down.
    assert_eq!(
        written(&steps, g, "memory.max"),
        Some(((2u64 << 30) + (1 << 30)).to_string())
    );
    assert_eq!(written(&steps, g, "pids.max").as_deref(), Some("1088"));
    assert_eq!(
        written(&steps, g, "cgroup.subtree_control").as_deref(),
        Some(POOL)
    );
    // The service's own limits now sit on run/.
    let run = "ninelives/felixd/run";
    assert_eq!(
        written(&steps, run, "memory.max"),
        Some((2u64 << 30).to_string())
    );
    assert_eq!(written(&steps, run, "pids.max").as_deref(), Some("1024"));
    for (file, value) in [
        ("cpu.weight", "100"),
        ("memory.max", "1073741824"),
        ("pids.max", "64"),
        ("cgroup.subtree_control", POOL),
    ] {
        assert_eq!(
            written(&steps, children, file).as_deref(),
            Some(value),
            "{file}"
        );
    }
    for i in 0..4 {
        let slot = format!("{children}/{i}");
        assert_eq!(slot, super::slot("felixd", i));
        for g in [&slot, &format!("{slot}/launcher"), &format!("{slot}/run")] {
            assert!(steps.contains(&mkdir(g)), "{g}");
        }
        assert_eq!(
            written(&steps, &format!("{slot}/run"), "memory.oom.group").as_deref(),
            Some("1")
        );
        // No limit is written on a slot: the service sets them.
        for file in SLOT_LIMITS {
            assert_eq!(written(&steps, &slot, file), None, "{file}");
        }
    }
    assert!(!steps.contains(&mkdir(&format!("{children}/4"))));
}

#[test]
fn a_slot_s_limits_are_the_service_s_and_its_placement_the_slot_s() {
    let c = with_pool();
    let steps = steps(&c);
    let felixd = c.services.iter().find(|s| s.name == "felixd").unwrap();
    let init = c.machine.init_uid;
    for i in 0..4u32 {
        let slot = super::slot("felixd", i);
        let uid = 200_000 + i;
        for file in SLOT_LIMITS {
            assert!(
                steps.contains(&own(&slot, file, felixd.uid)),
                "{slot} {file}"
            );
        }
        for want in [
            own(&slot, "cgroup.procs", uid),
            own(&format!("{slot}/run"), "cgroup.procs", uid),
            own(&format!("{slot}/launcher"), "cgroup.procs", init),
            own(&format!("{slot}/run"), "cgroup.kill", felixd.uid),
        ] {
            assert!(steps.contains(&want), "{want:?}");
        }
    }
    // Nothing under children/ itself, or above it, is given away beyond
    // what a service without a pool gives.
    let children = super::children("felixd");
    for step in &steps {
        if let Step::Own { group, .. } = step {
            assert_ne!(group, &children, "{step:?}");
        }
    }
    let owned = steps
        .iter()
        .filter(|s| matches!(s, Step::Own { .. }))
        .count();
    assert_eq!(owned, 5 * c.services.len() + 4 * (SLOT_LIMITS.len() + 4));
}

#[test]
fn a_pool_s_controllers_are_enabled_before_its_slots_use_them() {
    let steps = steps(&with_pool());
    let service = position(
        &steps,
        &write("ninelives/felixd", "cgroup.subtree_control", POOL),
    );
    let children = super::children("felixd");
    let mk = position(&steps, &mkdir(&children));
    let pool = position(&steps, &write(&children, "cgroup.subtree_control", POOL));
    let slot = super::slot("felixd", 0);
    let first = position(&steps, &mkdir(&slot));
    let slot_ctl = position(&steps, &write(&slot, "cgroup.subtree_control", SLOT));
    let oom = position(
        &steps,
        &write(&format!("{slot}/run"), "memory.oom.group", "1"),
    );
    assert!(service < mk && mk < pool && pool < first && first < slot_ctl && slot_ctl < oom);
    assert_eq!(steps.last(), Some(&write(INIT, "cgroup.procs", "0")));
}

#[test]
fn an_unbounded_service_makes_its_pool_group_unbounded_too() {
    let mut c = with_pool();
    for s in &mut c.services {
        if s.name == "felixd" {
            s.cgroup.memory_max = Memory::Max;
        }
    }
    let steps = steps(&c);
    assert_eq!(
        written(&steps, "ninelives/felixd", "memory.max").as_deref(),
        Some("max")
    );
    assert_eq!(
        written(&steps, &super::children("felixd"), "memory.max").as_deref(),
        Some("1073741824")
    );
}
