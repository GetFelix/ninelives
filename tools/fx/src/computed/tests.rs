//! `/vm` and `/node` against two in-memory logs, the namespace connected to
//! and vm-placement's (`system`), holding what vm-placement, vm-qemu's
//! driver and felixd write: vm-placement's view `desired`, observed entries,
//! the controller's `desired` outputs, the drivers' events on `obs.vm-qemu`,
//! `nodes` and `sys.facts`, in the shapes of drivers/controller-view
//! ([`ninelives_reader::testing::drivers`]). `/vol` is in
//! `volumes/tests.rs`.

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::lease::Lease;
use felixd_core::output::{Addressed, OutputHeader};
use ninelives_reader::testing::drivers::{self, put_view, view_elsewhere, view_entry};
use ninelives_reader::testing::{MemLog, claim, run};

use super::*;

const PLACEMENT: &str = "wl.vm-placement.out";
const EVENTS: &str = drivers::VM_EVENTS;

pub(super) fn put(log: &mut MemLog, cache: &str, key: &str, value: &[u8]) {
    log.caches
        .insert((cache.to_owned(), key.to_owned()), value.to_vec());
}

fn vm_entry(power: &str) -> Vec<u8> {
    drivers::vm_entry(power)
}

pub(super) fn observed_entry(state: &str, host: &str, acted_on: u64) -> Vec<u8> {
    drivers::observed(&drivers::vm_status(state), acted_on, 3, host)
}

pub(super) fn event(resource: &str, state: &str) -> Vec<u8> {
    drivers::event(resource, &drivers::vm_status(state), 1, 3, "h1")
}

/// vm-placement's `desired` output keyed `key`, at step `step`; an empty
/// value deletes it.
pub(super) fn desired_out(step: u64, key: &str, value: &[u8]) -> Vec<u8> {
    drivers::desired_out(step, key, value)
}

fn other_out(step: u64) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 1,
    };
    let addressed = Addressed {
        name: "answers",
        key: Some(b"7"),
        payload: b"{}",
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// web-1 runs on h1; db-1 is placed and no driver has seen it; old-1 was
/// made, then deleted, and h1's driver still reports it. stray-1 is in the
/// `views` cache of the namespace connected to, where no controller
/// writes, and in the old `desired` cache of `system`. node-a
/// and node-b are up, node-b draining; node-a holds `stats`.
/// The two namespaces read: the one connected to, `log`, where drivers and
/// machines write, and `control`, vm-placement's (`system`).
struct Cluster {
    log: MemLog,
    control: MemLog,
}

fn cluster() -> Cluster {
    let mut log = MemLog::default();
    let mut control = MemLog::default();
    put_view(
        &mut control,
        "vm-qemu.vm.web-1",
        view_entry(4, &vm_entry("on")),
    );
    put(
        &mut log,
        "observed",
        "vm-qemu.vm.web-1",
        &observed_entry("running", "h1", 4),
    );
    put_view(
        &mut control,
        "vm-qemu.vm.db-1",
        view_entry(5, &vm_entry("on")),
    );
    put_view(&mut control, "vm-qemu.vm.old-1", view_entry(6, b""));
    put(
        &mut log,
        "observed",
        "vm-qemu.vm.old-1",
        &observed_entry("stopping", "h1", 6),
    );
    put_view(
        &mut control,
        "vm-qemu.host.h1",
        view_entry(4, &drivers::host_list(&["web-1"])),
    );

    control.put(PLACEMENT, 0, claim(2, None, "node-a"));
    control.put(
        PLACEMENT,
        1,
        desired_out(10, "vm-qemu.vm.web-1", &vm_entry("off")),
    );
    control.put(PLACEMENT, 2, other_out(10));
    control.put(
        PLACEMENT,
        3,
        desired_out(11, "vm-qemu.vm.old-1", &vm_entry("on")),
    );
    control.put(
        PLACEMENT,
        4,
        desired_out(12, "vm-qemu.vm.web-1", &vm_entry("on")),
    );
    control.put(
        PLACEMENT,
        5,
        desired_out(13, "vm-qemu.vm.db-1", &vm_entry("on")),
    );
    control.put(PLACEMENT, 6, desired_out(14, "vm-qemu.vm.old-1", b""));

    put_view(
        &mut log,
        "vm-qemu.vm.stray-1",
        view_entry(1, &vm_entry("on")),
    );
    put(
        &mut control,
        "desired",
        "vm-qemu.vm.stray-1",
        &vm_entry("on"),
    );

    // Every machine's vm-qemu driver writes here, in system: h1 says what it
    // has first, then what it sees.
    control.put(EVENTS, 0, drivers::vm_machine_event("h1"));
    control.put(EVENTS, 1, event("vm-qemu.vm.web-1", "starting"));
    control.put(EVENTS, 2, event("vm-qemu.vm.old-1", "running"));
    control.put(EVENTS, 3, event("vm-qemu.vm.web-1", "running"));
    control.put(EVENTS, 4, b"not json".to_vec());
    control.put(EVENTS, 5, event("vm-qemu.vm.web-10", "running"));

    let node = br#"{"version":"0.2.0-preview.4","max_workloads":8,"held":1}"#;
    put(&mut log, "nodes", "node-a", node);
    put(&mut log, "nodes", "node-b", node);
    put(&mut log, "nodes", "Node C", node);
    put(&mut log, "drains", "node-b", b"{}");
    put(
        &mut log,
        "leases",
        "stats",
        &Lease::held("node-a", 1).encode(),
    );
    log.put(
        "sys.facts",
        0,
        br#"{"node":"node-a","every_ms":1000,"max_workloads":8}"#.to_vec(),
    );
    log.put(
        "sys.facts",
        1,
        br#"{"node":"node-b","every_ms":1000,"max_workloads":8}"#.to_vec(),
    );
    log.put(
        "sys.facts",
        2,
        br#"{"node":"node-a","every_ms":1000,"max_workloads":8,"held":1}"#.to_vec(),
    );
    Cluster { log, control }
}

fn path(text: &str) -> Path {
    parse(text).unwrap().unwrap()
}

fn ls_of(c: &Cluster, text: &str) -> Result<Listing, String> {
    run(ls(&c.log, &c.control, &path(text)))
}

fn cat_of(c: &Cluster, text: &str) -> Result<Catted, String> {
    run(cat(&c.log, &c.control, &path(text), 10))
}

fn at_of(c: &Cluster, offset: u64, text: &str) -> Result<Then> {
    run(at(&c.log, &c.control, &path(text), Target::Offset(offset)))
}

fn why_of(c: &Cluster, text: &str) -> Result<(String, At), String> {
    run(why_from(&c.log, &c.control, &path(text)))
}

pub(super) fn names_of(listing: &Listing) -> Vec<String> {
    listing
        .items
        .iter()
        .map(|i| match i {
            Item::Resource { name, .. } => name.clone(),
            Item::File { file, .. } => file.word().to_owned(),
            Item::Entry { name, .. } | Item::Link { name, .. } => name.clone(),
            Item::Described { name, .. } => name.clone(),
        })
        .collect()
}

#[test]
fn paths_under_vm_and_node_are_parsed_and_others_are_not_computed_here() {
    let p = path("/vm");
    assert_eq!((p.name, p.file), (None, None));
    assert_eq!(path("/vm/").name, None);
    assert_eq!(path("/vm/web-1").name.as_deref(), Some("web-1"));
    assert_eq!(path("/vm/web-1/").file, None);
    assert_eq!(path("/vm/web-1/spec").file, Some(File::Spec));
    assert_eq!(path("/node/node-a/log").file, Some(File::Log));
    assert_eq!(path("/node/").dir, Dir::Node);
    assert_eq!(path("/vm").control(), Some("system"));
    assert_eq!(path("/node").control(), None);
    for not_here in [
        "/net", "/net/lab", "/app/x", "/lib/", "/vol/pg", "/svc/vm", "/proc/x", "vm",
    ] {
        assert!(parse(not_here).is_none(), "{not_here:?}");
    }
    for bad in [
        "/vm/Web",
        "/vm/a.b",
        "/vm/web-1/status",
        "/vm/web-1/spec/x",
        "/node/node-a/spec",
        "/node/a b",
        "/vm//",
    ] {
        assert!(parse(bad).unwrap().is_err(), "{bad:?}");
    }
    let error = parse("/vm/Web").unwrap().unwrap_err();
    assert!(
        error.contains("a vm-qemu vm is named by its name"),
        "{error}"
    );
    assert!(matches!(asked("/vol/pg"), Some(Ok(Asked::Vol(_)))));
    assert!(matches!(asked("/net/office"), Some(Ok(Asked::Net(_)))));
    assert!(built("vm") && built("vol") && built("node") && built("lib") && built("app"));
    assert!(built("net") && !built("proc"));
}

#[test]
fn ls_vm_lists_the_vms_desired_with_what_was_observed() {
    let c = cluster();
    let listing = ls_of(&c, "/vm").unwrap();
    assert_eq!(names_of(&listing), ["db-1", "web-1"]);
    assert_eq!(
        text(&listing),
        "/vm/  computed: vm-qemu's vms\n\
         db-1/  wants on; not observed yet\n\
         web-1/  wants on; running on h1 (acted on desired version 4), which is lost or off: this is what it said last\n\
         vm: 2 from views keys vm-placement/desired/vm-qemu.vm.* in system, each with its observed entry here, \
         and vm-placement's vm/* records on wl.vm-placement.out in system, offsets 0 to 7\n"
    );
    let mut up = c;
    let node = br#"{"version":"0.2.0-preview.4","max_workloads":8,"held":1}"#;
    put(&mut up.log, "nodes", "h1", node);
    let shown = text(&ls_of(&up, "/vm").unwrap());
    assert!(
        shown.contains("running on h1 (acted on desired version 4)\n"),
        "{shown}"
    );
    let c = up;
    // The same records the reader lists for mission control.
    let listed = run(resources::list(
        &c.control,
        &c.log,
        resources::kind_in("vm").unwrap(),
    ))
    .unwrap();
    let names: Vec<&String> = listed.resources.keys().collect();
    assert_eq!(names, ["db-1", "web-1"]);
}

#[test]
fn ls_vm_surfaces_crash_exit_and_count() {
    let mut c = cluster();
    let node = br#"{"version":"0.2.0-preview.4","max_workloads":8,"held":1}"#;
    put(&mut c.log, "nodes", "h1", node);
    let status = serde_json::json!({
        "here": true,
        "state": "crashed",
        "exit": "signal 6 (SIGABRT)",
        "crashes": 2,
    })
    .to_string();
    let crashed = drivers::observed(&status, 4, 3, "h1");
    put(&mut c.log, "observed", "vm-qemu.vm.web-1", &crashed);
    let shown = text(&ls_of(&c, "/vm").unwrap());
    assert!(
        shown.contains(
            "web-1/  wants on; crashed (signal 6 (SIGABRT), crash #2) on h1 (acted on desired version 4)\n"
        ),
        "{shown}"
    );
}

/// vm-placement's `out` output keyed `vm/<name>`, as `Whereabouts::write`
/// writes it; an empty value is a deleted VM's.
fn placed_out(step: u64, name: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let key = format!("vm/{name}");
    let addressed = Addressed {
        name: "out",
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// The cluster, and vm-placement's records: web-1 on h1, whose machine now
/// refuses to start it; new-1 placed on h2, whose disk h2 refuses, so it has
/// no entry; next-1 placed and waiting for its disk; gone-1 placed and
/// deleted.
fn with_records() -> Cluster {
    let mut c = cluster();
    let node = br#"{"version":"0.2.0-preview.4","max_workloads":8,"held":1}"#;
    put(&mut c.log, "nodes", "h1", node);
    let records: [(&str, &[u8]); 6] = [
        (
            "web-1",
            br#"{"format":1,"host":"h1","made":4,"owner":"ann","refused":"its firmware file is missing"}"#,
        ),
        (
            "new-1",
            br#"{"format":1,"host":"h2","made":20,"owner":"ann","refused":"its disk new-1-disk0: no room in the pool"}"#,
        ),
        (
            "next-1",
            br#"{"format":1,"host":"h1","made":21,"owner":"bo"}"#,
        ),
        ("gone-1", br#"{"format":1,"host":"h1","made":22,"owner":"bo"}"#),
        ("gone-1", b""),
        ("bad-1", b"{not json"),
    ];
    for (i, (name, value)) in records.into_iter().enumerate() {
        let at = 7 + i as u64;
        c.control
            .put(PLACEMENT, at, placed_out(20 + at, name, value));
    }
    c
}

#[test]
fn a_vm_whose_disk_its_machine_refuses_is_listed_with_the_reason() {
    let c = with_records();
    let listing = ls_of(&c, "/vm").unwrap();
    assert_eq!(
        names_of(&listing),
        ["bad-1", "db-1", "new-1", "next-1", "web-1"]
    );
    assert_eq!(
        text(&listing),
        "/vm/  computed: vm-qemu's vms\n\
         bad-1/  vm-placement's record unreadable: not JSON: key must be a string at line 1 column 2 (wl.vm-placement.out@12)\n\
         db-1/  wants on; not observed yet\n\
         new-1/  refused: placed on h2, of ann, made by decision 20, and not on its machine's list yet: its machine refuses: its disk new-1-disk0: no room in the pool\n\
         next-1/  waiting: placed on h1, of bo, made by decision 21, and not on its machine's list yet: it waits for its disks to be there\n\
         web-1/  wants on; running on h1 (acted on desired version 4); its machine refuses: its firmware file is missing\n\
         vm: 2 from views keys vm-placement/desired/vm-qemu.vm.* in system, each with its observed entry here, \
         and vm-placement's vm/* records on wl.vm-placement.out in system, offsets 0 to 13; 3 more placed by \
         vm-placement and not on a machine's list yet, from its records\n"
    );
    // A program reads the state and the reason from the record's fields.
    let parsed: Value = serde_json::from_str(&json(&listing)).unwrap();
    let new = &parsed["entries"][2];
    assert_eq!(new["name"], "new-1");
    assert_eq!(new["record"]["state"], "refused");
    assert_eq!(new["record"]["host"], "h2");
    assert_eq!(
        new["record"]["refused"],
        "its disk new-1-disk0: no room in the pool"
    );
    assert_eq!(new["record"]["offset"], 8);
    assert_eq!(parsed["entries"][3]["record"]["state"], "waiting");
}

#[test]
fn a_refused_vm_is_shown_by_its_record_and_has_no_spec_or_state() {
    let c = with_records();
    let listing = ls_of(&c, "/vm/new-1").unwrap();
    assert_eq!(
        listing.heading,
        "computed: vm-qemu vm new-1, refused: placed on h2, of ann, made by decision 20, and not \
         on its machine's list yet: its machine refuses: its disk new-1-disk0: no room in the pool"
    );
    assert_eq!(names_of(&listing), ["state", "spec", "log"]);
    assert!(
        listing
            .from
            .ends_with(", and vm-placement's out output vm/new-1 at wl.vm-placement.out@8"),
        "{}",
        listing.from
    );
    let record = cat_of(&c, "/vm/new-1").unwrap();
    let cat::Shown::Records {
        stream, records, ..
    } = &record.shown
    else {
        panic!("its record");
    };
    assert_eq!(stream.name, PLACEMENT);
    assert_eq!(records.iter().map(|r| r.offset).collect::<Vec<_>>(), [8]);
    let cat::Through::Computed { points } = &record.through else {
        panic!("computed");
    };
    assert_eq!(
        points,
        "vm-placement's out output vm/new-1 in system, wl.vm-placement.out@8: on h2, of ann, made \
         by decision 20; its machine refuses: its disk new-1-disk0: no room in the pool"
    );
    for file in ["spec", "state"] {
        let error = cat_of(&c, &format!("/vm/new-1/{file}")).unwrap_err();
        assert!(
            error.starts_with(&format!(
                "vm-qemu vm new-1 has no {file} yet: refused: placed on h2"
            )),
            "{error}"
        );
        assert!(
            error.ends_with("fx cat /vm/new-1 shows vm-placement's record of it"),
            "{error}"
        );
    }
    // A VM on its machine's list says what its machine refuses too, and its
    // record is shown the same way.
    let web = ls_of(&c, "/vm/web-1").unwrap();
    assert_eq!(
        web.heading,
        "computed: vm-qemu vm web-1; its machine refuses: its firmware file is missing"
    );
    let record = cat_of(&c, "/vm/web-1").unwrap();
    let cat::Through::Computed { points } = &record.through else {
        panic!("computed");
    };
    assert!(points.contains("wl.vm-placement.out@7: on h1"), "{points}");
    // A deleted one is gone, and one never placed has no record.
    for gone in ["/vm/gone-1", "/vm/never-1"] {
        assert!(
            ls_of(&c, gone).unwrap_err().starts_with("no vm-qemu vm"),
            "{gone}"
        );
    }
}

#[test]
fn a_deleted_vm_has_no_path() {
    let c = cluster();
    let error = ls_of(&c, "/vm/old-1").unwrap_err();
    assert!(
        error.starts_with(
            "no vm-qemu vm old-1: vm-placement's view desired in system has no value for \
             vm-qemu.vm.old-1"
        ),
        "{error}"
    );
    assert!(error.contains("fx at <time> /vm/old-1"), "{error}");
    assert!(cat_of(&c, "/vm/old-1/state").is_err());
    assert!(why_of(&c, "/vm/old-1").is_err());
    assert!(ls_of(&c, "/vm/never").is_err());
}

#[test]
fn a_vms_directory_says_what_each_name_points_at() {
    let c = cluster();
    let listing = ls_of(&c, "/vm/web-1").unwrap();
    assert_eq!(listing.path, "/vm/web-1/");
    assert_eq!(names_of(&listing), ["state", "spec", "log"]);
    let shown = text(&listing);
    assert!(
        shown.contains(
            "\nstate  cache observed key vm-qemu.vm.web-1  (what vm-qemu's driver last saw)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\nspec  cache views key vm-placement/desired/vm-qemu.vm.web-1  (what vm-placement wants, from its desired outputs)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\nlog  stream obs.vm-qemu in system  (the records about vm-qemu.vm.web-1)\n"
        ),
        "{shown}"
    );
    // One name alone.
    let listing = ls_of(&c, "/vm/web-1/spec").unwrap();
    assert!(!listing.directory);
    assert_eq!(names_of(&listing), ["spec"]);
}

#[test]
fn a_vm_wanted_and_not_observed_has_a_spec_and_no_state_or_events_yet() {
    let c = cluster();
    let shown = text(&ls_of(&c, "/vm/db-1").unwrap());
    assert!(
        shown.contains("(what vm-qemu's driver last saw, not written yet)"),
        "{shown}"
    );
    // The drivers' one stream is there before any driver says a word of it.
    assert!(
        shown.contains("\nlog  stream obs.vm-qemu in system"),
        "{shown}"
    );
    let spec = cat_of(&c, "/vm/db-1/spec").unwrap();
    let cat::Shown::Value { cache, key, value } = &spec.shown else {
        panic!("a value");
    };
    assert_eq!(
        (cache.as_str(), key.as_str()),
        ("views", "vm-placement/desired/vm-qemu.vm.db-1")
    );
    assert_eq!(value.kept, vm_entry("on"));
    assert!(
        cat::text(&spec).starts_with(
            "/vm/db-1/spec  cache views key vm-placement/desired/vm-qemu.vm.db-1  (computed: what \
             vm-placement wants, from its desired outputs, folded from wl.vm-placement.out@5)\n"
        ),
        "{}",
        cat::text(&spec)
    );
    let error = cat_of(&c, "/vm/db-1/state").unwrap_err();
    assert!(error.contains("no state yet"), "{error}");
    let log = cat_of(&c, "/vm/db-1/log").unwrap();
    let cat::Shown::Records { records, tail, .. } = &log.shown else {
        panic!("records");
    };
    assert!(records.is_empty());
    assert_eq!(*tail, 6);
}

#[test]
fn cat_shows_a_vms_state_spec_and_the_log_records_about_it() {
    let c = cluster();
    let state = cat_of(&c, "/vm/web-1/state").unwrap();
    let cat::Shown::Value { cache, value, .. } = &state.shown else {
        panic!("a value");
    };
    assert_eq!(cache, "observed");
    assert_eq!(value.kept, observed_entry("running", "h1", 4));
    let shown = cat::text(&state);
    assert!(
        shown.starts_with(
            "/vm/web-1/state  cache observed key vm-qemu.vm.web-1  (computed: what vm-qemu's driver last saw)\n"
        ),
        "{shown}"
    );

    let events = cat_of(&c, "/vm/web-1/log").unwrap();
    let cat::Shown::Records {
        stream, records, ..
    } = &events.shown
    else {
        panic!("records");
    };
    assert_eq!(stream.name, EVENTS);
    // Not the machine's own word, old-1's, the record that does not read or
    // web-10's.
    let offsets: Vec<u64> = records.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [1, 3]);
    assert_eq!(
        records
            .first()
            .and_then(|r| r.meta.publisher.as_ref())
            .map(|p| p.kept.clone()),
        Some(b"obs.vm-qemu-writer".to_vec())
    );
    // The last one only.
    let one = run(cat(&c.log, &c.control, &path("/vm/web-1/log"), 1)).unwrap();
    let cat::Shown::Records { records, .. } = &one.shown else {
        panic!("records");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records.first().map(|r| r.offset), Some(3));
    // JSON says how it was resolved.
    let j: Value = serde_json::from_str(&cat::json(&events)).unwrap();
    assert_eq!(j["through"]["kind"], "computed");
    assert_eq!(j["stream"], EVENTS);
}

#[test]
fn ls_node_lists_the_machines_in_the_nodes_cache() {
    let c = cluster();
    let listing = ls_of(&c, "/node").unwrap();
    assert_eq!(names_of(&listing), ["node-a", "node-b"]);
    let shown = text(&listing);
    assert!(
        shown.contains("\nnode-a/  felixd 0.2.0-preview.4, holds 1 of 8, 1 lease\n"),
        "{shown}"
    );
    assert!(
        shown.contains("\nnode-b/  felixd 0.2.0-preview.4, holds 1 of 8, 0 leases, draining\n"),
        "{shown}"
    );
    assert!(
        shown.contains("1 more whose names are no path segment"),
        "{shown}"
    );
    // The same records a look gives mission control.
    let machines = run(cluster::machines(&c.log)).unwrap();
    assert_eq!(machines.len(), 3);

    let one = ls_of(&c, "/node/node-a").unwrap();
    assert_eq!(names_of(&one), ["state", "log"]);
    let error = ls_of(&c, "/node/node-z").unwrap_err();
    assert!(error.contains("no machine node-z"), "{error}");
}

#[test]
fn cat_shows_a_nodes_entry_and_its_facts() {
    let c = cluster();
    let state = cat_of(&c, "/node/node-a/state").unwrap();
    let cat::Shown::Value { cache, key, .. } = &state.shown else {
        panic!("a value");
    };
    assert_eq!((cache.as_str(), key.as_str()), ("nodes", "node-a"));
    let facts = cat_of(&c, "/node/node-a/log").unwrap();
    let cat::Shown::Records {
        stream, records, ..
    } = &facts.shown
    else {
        panic!("records");
    };
    assert_eq!(stream.name, "sys.facts");
    let offsets: Vec<u64> = records.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [0, 2]);
    assert!(cat_of(&c, "/node/node-z/log").is_err());
    assert!(cat_of(&c, "/node/node-z/state").is_err());
}

#[test]
fn a_directory_is_not_catted() {
    let c = cluster();
    for dir in ["/vm", "/vm/web-1", "/node/node-a/"] {
        let error = cat_of(&c, dir).unwrap_err();
        assert!(error.contains("is a directory"), "{dir}: {error}");
    }
}

#[test]
fn at_shows_a_vms_spec_as_it_was_and_a_deleted_one_before_its_delete() {
    let c = cluster();
    // web-1 was made off at 1, and turned on at 4.
    let then = at_of(&c, 3, "/vm/web-1").unwrap();
    let Found::Record {
        offset,
        step,
        payload,
        deleted,
        ..
    } = &then.found
    else {
        panic!("a record");
    };
    assert_eq!((*offset, *step, *deleted), (1, Some((10, 2)), false));
    assert_eq!(payload.kept, vm_entry("off"));
    let shown = at_text(&then);
    assert!(
        shown.starts_with(
            "/vm/web-1  as of wl.vm-placement.out below offset 4  (computed: vm-placement's desired outputs for vm-qemu.vm.web-1, in system)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("fx why /proc/vm-placement@1 --namespace system says"),
        "{shown}"
    );
    assert_eq!(then.namespace, Some("system"));
    let now = at_of(&c, 6, "/vm/web-1/spec").unwrap();
    assert!(matches!(now.found, Found::Record { offset: 4, .. }));

    // old-1 has no path now, and fx at before its delete still shows it.
    let before = at_of(&c, 5, "/vm/old-1").unwrap();
    assert!(matches!(
        before.found,
        Found::Record {
            offset: 3,
            deleted: false,
            ..
        }
    ));
    let after = at_of(&c, 6, "/vm/old-1").unwrap();
    assert!(matches!(
        after.found,
        Found::Record {
            offset: 6,
            deleted: true,
            ..
        }
    ));
    assert!(at_text(&after).contains("\ndeleted at wl.vm-placement.out@6 (step 14, epoch 2)\n"));
    // Before it was made: it did not exist.
    let never = at_of(&c, 2, "/vm/old-1").unwrap();
    assert_eq!(never.found, Found::Never);
    let j: Value = serde_json::from_str(&at_json(&never)).unwrap();
    assert_eq!(j["found"], Value::Null);
    // By time: everything appended before offset 4's time.
    let by_time = run(at(
        &c.log,
        &c.control,
        &path("/vm/web-1"),
        Target::Time(1_700_000_000_000_004),
    ))
    .unwrap();
    assert!(matches!(by_time.found, Found::Record { offset: 1, .. }));
    // Past the stream's end is refused.
    assert!(at_of(&c, 10, "/vm/web-1").is_err());
}

#[test]
fn at_refuses_what_is_not_on_the_log_and_says_where_it_is() {
    let c = cluster();
    let error = at_of(&c, 3, "/vm/web-1/state").unwrap_err().to_string();
    assert!(error.contains("keeps no history"), "{error}");
    assert!(error.contains("fx at /vm/web-1/spec"), "{error}");
    let error = at_of(&c, 3, "/vm/web-1/log").unwrap_err().to_string();
    assert!(error.contains("fx cat /vm/web-1/log"), "{error}");
    let error = at_of(&c, 1, "/node/node-a/state").unwrap_err().to_string();
    assert!(error.contains("keeps no history and expires"), "{error}");
    let error = at_of(&c, 1, "/vm").unwrap_err().to_string();
    assert!(error.contains("is a directory"), "{error}");
}

#[test]
fn at_shows_a_nodes_last_fact_before_then() {
    let c = cluster();
    let then = at_of(&c, 1, "/node/node-a").unwrap();
    assert!(matches!(
        then.found,
        Found::Record {
            offset: 0,
            step: None,
            ..
        }
    ));
    let then = at_of(&c, 2, "/node/node-a/log").unwrap();
    assert!(matches!(then.found, Found::Record { offset: 2, .. }));
    assert_eq!(at_of(&c, 0, "/node/node-b").unwrap().found, Found::Never);
}

#[test]
fn at_says_when_history_is_trimmed_rather_than_guess() {
    let mut c = cluster();
    c.control.floors.insert(PLACEMENT.to_owned(), 5);
    let error = at_of(&c, 5, "/vm/old-1").unwrap_err().to_string();
    assert!(
        error.contains("no longer holds records below offset 5"),
        "{error}"
    );
    // What is still held answers.
    assert!(at_of(&c, 6, "/vm/old-1").is_ok());
}

#[test]
fn why_walks_back_from_the_output_that_set_the_spec() {
    let c = cluster();
    let (lead, start) = why_of(&c, "/vm/web-1").unwrap();
    assert_eq!(start.path(), "/proc/vm-placement@4");
    assert!(
        lead.contains("was last written by vm-placement: /proc/vm-placement@4"),
        "{lead}"
    );
    let (_, start) = why_of(&c, "/vm/db-1/spec").unwrap();
    assert_eq!(start.offset, 5);
    for refused in [
        "/vm/web-1/state",
        "/vm/web-1/log",
        "/node/node-a",
        "/node/node-a/log",
        "/vm",
    ] {
        assert!(why_of(&c, refused).is_err(), "{refused}");
    }
}

#[test]
fn a_spec_too_large_for_the_cache_is_read_from_the_output_it_names() {
    let mut c = cluster();
    put_view(&mut c.control, "vm-qemu.vm.big-1", view_elsewhere(7));
    c.control.put(
        PLACEMENT,
        7,
        desired_out(15, "vm-qemu.vm.big-1", &vm_entry("off")),
    );
    let spec = cat_of(&c, "/vm/big-1/spec").unwrap();
    let cat::Shown::Value { value, .. } = &spec.shown else {
        panic!("a value");
    };
    assert_eq!(value.kept, vm_entry("off"));
    assert!(text(&ls_of(&c, "/vm").unwrap()).contains("\nbig-1/  wants off; not observed yet\n"));
    let (_, start) = why_of(&c, "/vm/big-1").unwrap();
    assert_eq!(start.path(), "/proc/vm-placement@7");
    // Once Felix no longer holds the record, the VM is still there, and its
    // spec is said to be out of reach.
    c.control.floors.insert(PLACEMENT.to_owned(), 8);
    assert!(names_of(&ls_of(&c, "/vm").unwrap()).contains(&"big-1".to_owned()));
    let error = cat_of(&c, "/vm/big-1/spec").unwrap_err();
    assert!(
        error.contains("wl.vm-placement.out@7, which Felix no longer holds"),
        "{error}"
    );
}

#[test]
fn json_lists_entries_in_fx_ls_shape_and_strings_from_the_log_are_escaped() {
    let mut c = cluster();
    put(
        &mut c.log,
        "observed",
        "vm-qemu.vm.db-1",
        &observed_entry("running", "h\\u001b[31m2", 1),
    );
    let listing = ls_of(&c, "/vm/").unwrap();
    let shown = text(&listing);
    assert!(shown.contains("running on h\\x1b[31m2"), "{shown}");
    let j: Value = serde_json::from_str(&json(&listing)).unwrap();
    assert_eq!(j["path"], "/vm/");
    assert_eq!(j["directory"], true);
    assert_eq!(j["entries"][0]["path"], "/vm/db-1/");
    assert_eq!(j["entries"][0]["kind"], "resource");
    assert!(!j.to_string().contains('\u{1b}'));
    let one: Value = serde_json::from_str(&json(&ls_of(&c, "/vm/web-1").unwrap())).unwrap();
    assert_eq!(one["entries"][1]["path"], "/vm/web-1/spec");
    assert_eq!(one["entries"][1]["points"]["cache"], "views");
    assert_eq!(one["entries"][2]["points"]["stream"], "obs.vm-qemu");
    assert_eq!(one["entries"][2]["points"]["namespace"], "system");
}

#[test]
fn every_kind_is_in_a_reserved_directory() {
    for kind in &resources::KINDS {
        assert!(nl_names::BUILT_IN.contains(&kind.dir), "{}", kind.dir);
        assert!(built(kind.dir), "{}", kind.dir);
    }
    assert!(nl_names::BUILT_IN.contains(&NODE));
    assert!(nl_names::BUILT_IN.contains(&volumes::TOP));
    assert!(nl_names::BUILT_IN.contains(&library::TOP));
    assert!(nl_names::BUILT_IN.contains(&apps::TOP));
    assert!(nl_names::BUILT_IN.contains(&web::TOP));
}

#[test]
fn desired_is_read_in_the_control_namespace_only() {
    let c = cluster();
    // stray-1 is in the views cache of the namespace connected to, where
    // no controller writes, and in system's old desired cache, which
    // nothing writes any more: it has no path.
    assert!(!names_of(&ls_of(&c, "/vm").unwrap()).contains(&"stray-1".to_owned()));
    assert!(ls_of(&c, "/vm/stray-1").is_err());
    assert!(cat_of(&c, "/vm/stray-1/spec").is_err());
    // Nothing in the control namespace: no VMs, whatever the other holds.
    let empty = Cluster {
        log: cluster().log,
        control: MemLog::default(),
    };
    assert!(ls_of(&empty, "/vm").unwrap().items.is_empty());
    // A spec's history is on the control namespace's stream.
    let swapped = Cluster {
        log: cluster().control,
        control: cluster().log,
    };
    assert!(at_of(&swapped, 3, "/vm/web-1").is_err());
}

#[test]
fn sizes_are_whole_gib_or_bytes() {
    assert_eq!(size(20 << 30), "20 GiB");
    assert_eq!(size(540_672), "540672 bytes");
    assert_eq!(size(0), "0 bytes");
    assert_eq!(size((1 << 30) + 1), "1073741825 bytes");
}
