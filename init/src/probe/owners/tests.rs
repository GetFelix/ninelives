use super::{Entry, owner_problems};
use crate::cgroups::Step;

fn plan() -> Vec<Step> {
    vec![
        Step::Mkdir("ninelives".to_owned()),
        Step::Mkdir("ninelives/system/a".to_owned()),
        Step::Mkdir("ninelives/system/a/run".to_owned()),
        Step::Write {
            group: "ninelives/system/a".to_owned(),
            file: "pids.max",
            value: "16".to_owned(),
        },
        Step::Own {
            group: "ninelives/system/a/run".to_owned(),
            file: "cgroup.procs",
            uid: 1901,
        },
        Step::Own {
            group: "ninelives/system/a/run".to_owned(),
            file: "cgroup.kill",
            uid: 900,
        },
    ]
}

fn entry(path: &str, uid: u32, mode: u32, dir: bool) -> Entry {
    Entry {
        path: path.to_owned(),
        uid,
        gid: 0,
        mode,
        dir,
    }
}

fn good() -> Vec<Entry> {
    vec![
        entry("ninelives", 0, 0o755, true),
        entry("ninelives/system/a", 0, 0o755, true),
        entry("ninelives/system/a/pids.max", 0, 0o644, false),
        entry("ninelives/system/a/cgroup.events", 0, 0o444, false),
        entry("ninelives/system/a/run", 0, 0o755, true),
        entry("ninelives/system/a/run/cgroup.procs", 1901, 0o644, false),
        entry("ninelives/system/a/run/cgroup.kill", 900, 0o200, false),
    ]
}

#[test]
fn the_plans_tree_passes() {
    assert_eq!(owner_problems(&plan(), &good()), Vec::<String>::new());
}

#[test]
fn a_file_the_plan_does_not_give_away_is_roots() {
    let mut e = good();
    if let Some(f) = e.get_mut(2) {
        f.uid = 1901;
    }
    assert_eq!(
        owner_problems(&plan(), &e),
        ["ninelives/system/a/pids.max: owner 1901, not 0"]
    );
}

#[test]
fn a_given_file_has_the_plans_owner() {
    let mut e = good();
    if let Some(f) = e.get_mut(6) {
        f.uid = 1901;
    }
    assert_eq!(
        owner_problems(&plan(), &e),
        ["ninelives/system/a/run/cgroup.kill: owner 1901, not 900"]
    );
}

#[test]
fn every_group_and_file_belongs_to_roots_group() {
    let mut e = good();
    if let Some(f) = e.get_mut(4) {
        f.gid = 1901;
    }
    assert_eq!(
        owner_problems(&plan(), &e),
        ["ninelives/system/a/run: group 1901, not 0"]
    );
}

#[test]
fn nothing_is_writable_by_group_or_others() {
    for mode in [0o664, 0o646, 0o777] {
        let mut e = good();
        if let Some(f) = e.get_mut(5) {
            f.mode = mode;
        }
        assert_eq!(owner_problems(&plan(), &e).len(), 1, "{mode:o}");
    }
}

#[test]
fn a_group_the_init_did_not_make_fails() {
    let mut e = good();
    e.push(entry("ninelives/system/a/run/extra", 1901, 0o755, true));
    assert_eq!(
        owner_problems(&plan(), &e),
        ["ninelives/system/a/run/extra: a group the init did not make"]
    );
}

#[test]
fn a_missing_group_or_given_file_fails() {
    let e: Vec<Entry> = good()
        .into_iter()
        .filter(|e| e.path != "ninelives/system/a/run" && !e.path.ends_with("cgroup.procs"))
        .collect();
    assert_eq!(
        owner_problems(&plan(), &e),
        [
            "ninelives/system/a/run: the group is missing",
            "ninelives/system/a/run/cgroup.procs: missing",
        ]
    );
}
