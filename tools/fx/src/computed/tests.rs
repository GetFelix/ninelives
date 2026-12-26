//! `/vm`, `/vol` and `/node` against two in-memory logs, the namespace
//! connected to and vm-placement's (`system`), holding what vm-placement,
//! vm-qemu's and storage-local's drivers and felixd write: desired and
//! observed entries, the controller's `desired` outputs, a host's events,
//! `nodes` and `sys.facts`.

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::lease::Lease;
use felixd_core::output::{Addressed, OutputHeader};
use ninelives_reader::testing::{MemLog, claim, run};

use super::*;

const PLACEMENT: &str = "wl.vm-placement.out";
const EVENTS: &str = "obs.h1.vm-qemu";
const VOLUME_EVENTS: &str = "obs.h1.storage-local";

/// A volume's desired entry, as vm-placement writes it.
fn volume_entry(owner: &str, length: u64) -> Vec<u8> {
    format!(r#"{{"format":1,"host":"h1","owner":"{owner}","length":{length}}}"#).into_bytes()
}

fn put(log: &mut MemLog, cache: &str, key: &str, value: &[u8]) {
    log.caches
        .insert((cache.to_owned(), key.to_owned()), value.to_vec());
}

fn vm_entry(power: &str) -> Vec<u8> {
    format!(r#"{{"format":1,"power":"{power}","spec":{{"vcpus":2}}}}"#).into_bytes()
}

fn observed_entry(state: &str, host: &str, acted_on: u64) -> Vec<u8> {
    format!(
        r#"{{"format":1,"value":{{"status":{{"state":"{state}","here":true}},"acted_on":{acted_on},"epoch":3,"host":"{host}"}}}}"#
    )
    .into_bytes()
}

fn event(resource: &str, state: &str) -> Vec<u8> {
    format!(
        r#"{{"format":1,"value":{{"resource":"{resource}","observed":{{"status":{{"state":"{state}"}},"acted_on":1,"epoch":3,"host":"h1"}}}}}}"#
    )
    .into_bytes()
}

/// vm-placement's `desired` output keyed `key`, at step `step`; an empty
/// value deletes it.
fn desired_out(step: u64, key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name: "desired",
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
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
/// made, then deleted, and h1's driver still reports it. web-1's disk
/// v1f-d0 is present on h1 and its variable store v1f-vars is asked for;
/// v0e-d0 was made and deleted. stray-1 and v9-d0 are in the `desired`
/// cache of the namespace connected to, where no controller writes. node-a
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
    put(&mut control, "desired", "vm-qemu.vm.web-1", &vm_entry("on"));
    put(
        &mut log,
        "observed",
        "vm-qemu.vm.web-1",
        &observed_entry("running", "h1", 4),
    );
    put(&mut control, "desired", "vm-qemu.vm.db-1", &vm_entry("on"));
    put(
        &mut log,
        "observed",
        "vm-qemu.vm.old-1",
        &observed_entry("stopping", "h1", 6),
    );
    put(
        &mut control,
        "desired",
        "vm-qemu.host.h1",
        br#"{"format":1,"vms":["web-1"]}"#,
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

    let d0 = volume_entry("web-1", 20 << 30);
    let vars = volume_entry("web-1", 540_672);
    put(&mut control, "desired", "storage-local.volume.v1f-d0", &d0);
    put(
        &mut control,
        "desired",
        "storage-local.volume.v1f-vars",
        &vars,
    );
    let present = observed_entry("present", "h1", 7);
    put(
        &mut log,
        "observed",
        "storage-local.volume.v1f-d0",
        &present,
    );
    control.put(
        PLACEMENT,
        7,
        desired_out(15, "storage-local.volume.v1f-d0", &d0),
    );
    let old = volume_entry("old-1", 1 << 30);
    control.put(
        PLACEMENT,
        8,
        desired_out(16, "storage-local.volume.v0e-d0", &old),
    );
    control.put(
        PLACEMENT,
        9,
        desired_out(17, "storage-local.volume.v0e-d0", b""),
    );
    log.put(
        VOLUME_EVENTS,
        0,
        event("storage-local.volume.v1f-d0", "present"),
    );
    put(&mut log, "desired", "vm-qemu.vm.stray-1", &vm_entry("on"));
    put(&mut log, "desired", "storage-local.volume.v9-d0", &old);

    log.put(EVENTS, 0, event("vm-qemu.vm.web-1", "starting"));
    log.put(EVENTS, 1, event("vm-qemu.vm.old-1", "running"));
    log.put(EVENTS, 2, event("vm-qemu.vm.web-1", "running"));
    log.put(EVENTS, 3, b"not json".to_vec());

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
    assert_eq!(path("/vol/v1f-d0/log").file, Some(File::Log));
    assert_eq!(path("/vol/v1f-d0").control(), Some("system"));
    assert_eq!(path("/vm").control(), Some("system"));
    assert_eq!(path("/node").control(), None);
    for not_here in [
        "/net", "/net/lab", "/app/x", "/lib/", "/svc/vm", "/proc/x", "vm",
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
        "/vol/V1",
        "/vol/v1f-d0/status",
    ] {
        assert!(parse(bad).unwrap().is_err(), "{bad:?}");
    }
    let error = parse("/vol/V1").unwrap().unwrap_err();
    assert!(
        error.contains("a storage-local volume is named by its id"),
        "{error}"
    );
    assert!(built("vm") && built("vol") && built("node") && built("lib") && built("app"));
    for not_built in ["net", "proc"] {
        assert!(!built(not_built), "{not_built}");
    }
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
         web-1/  wants on; running on h1 (acted on desired version 4)\n\
         vm: 2 from desired keys vm-qemu.vm.* in system, each with its observed entry here\n"
    );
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
fn a_deleted_vm_has_no_path() {
    let c = cluster();
    let error = ls_of(&c, "/vm/old-1").unwrap_err();
    assert!(
        error.starts_with("no vm-qemu vm old-1: desired in system has no entry"),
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
            "\nspec  cache desired key vm-qemu.vm.web-1  (what vm-placement wants, from its desired outputs)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains("\nlog  stream obs.h1.vm-qemu  (the records about vm-qemu.vm.web-1)\n"),
        "{shown}"
    );
    // One name alone.
    let listing = ls_of(&c, "/vm/web-1/spec").unwrap();
    assert!(!listing.directory);
    assert_eq!(names_of(&listing), ["spec"]);
}

#[test]
fn a_vm_desired_and_not_observed_has_a_spec_and_no_state_or_log_yet() {
    let c = cluster();
    let shown = text(&ls_of(&c, "/vm/db-1").unwrap());
    assert!(
        shown.contains("(what vm-qemu's driver last saw, not written yet)"),
        "{shown}"
    );
    assert!(shown.contains("\nlog  no stream yet"), "{shown}");
    let spec = cat_of(&c, "/vm/db-1/spec").unwrap();
    let cat::Shown::Value { cache, key, value } = &spec.shown else {
        panic!("a value");
    };
    assert_eq!(
        (cache.as_str(), key.as_str()),
        ("desired", "vm-qemu.vm.db-1")
    );
    assert_eq!(value.kept, vm_entry("on"));
    let error = cat_of(&c, "/vm/db-1/state").unwrap_err();
    assert!(error.contains("no state yet"), "{error}");
    let error = cat_of(&c, "/vm/db-1/log").unwrap_err();
    assert!(error.contains("no log yet"), "{error}");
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
    let offsets: Vec<u64> = records.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [0, 2]);
    // The last one only.
    let one = run(cat(&c.log, &c.control, &path("/vm/web-1/log"), 1)).unwrap();
    let cat::Shown::Records { records, .. } = &one.shown else {
        panic!("records");
    };
    assert_eq!(records.len(), 1);
    assert_eq!(records.first().map(|r| r.offset), Some(2));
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
fn why_says_when_the_entry_has_no_output_behind_it() {
    let mut c = cluster();
    put(
        &mut c.control,
        "desired",
        "vm-qemu.vm.hand-1",
        &vm_entry("on"),
    );
    let error = why_of(&c, "/vm/hand-1").unwrap_err();
    assert!(
        error.contains("something other than vm-placement wrote it"),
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
    assert_eq!(one["entries"][1]["points"]["cache"], "desired");
}

#[test]
fn every_kind_is_in_a_reserved_directory() {
    for kind in &resources::KINDS {
        assert!(nl_names::BUILT_IN.contains(&kind.dir), "{}", kind.dir);
        assert!(built(kind.dir), "{}", kind.dir);
    }
    assert!(nl_names::BUILT_IN.contains(&NODE));
    assert!(nl_names::BUILT_IN.contains(&library::TOP));
    assert!(nl_names::BUILT_IN.contains(&apps::TOP));
}

#[test]
fn ls_vol_lists_volumes_by_id_with_their_vm_and_size() {
    let c = cluster();
    let listing = ls_of(&c, "/vol").unwrap();
    assert_eq!(names_of(&listing), ["v1f-d0", "v1f-vars"]);
    assert_eq!(
        text(&listing),
        "/vol/  computed: storage-local's volumes\n\
         v1f-d0/  of web-1, 20 GiB, on h1; present on h1 (acted on desired version 7)\n\
         v1f-vars/  of web-1, 540672 bytes, on h1; not observed yet\n\
         vol: 2 from desired keys storage-local.volume.* in system, each with its observed entry here\n"
    );
    // The same records the reader lists for mission control.
    let kind = resources::kind_in("vol").unwrap();
    let listed = run(resources::list(&c.control, &c.log, kind)).unwrap();
    let names: Vec<&String> = listed.resources.keys().collect();
    assert_eq!(names, ["v1f-d0", "v1f-vars"]);
}

#[test]
fn a_volumes_names_point_at_storage_locals_records() {
    let c = cluster();
    let shown = text(&ls_of(&c, "/vol/v1f-d0").unwrap());
    assert!(
        shown.contains(
            "\nstate  cache observed key storage-local.volume.v1f-d0  (what storage-local's driver last saw)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\nspec  cache desired key storage-local.volume.v1f-d0  (what vm-placement wants, from its desired outputs)\n"
        ),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\nlog  stream obs.h1.storage-local  (the records about storage-local.volume.v1f-d0)\n"
        ),
        "{shown}"
    );
    let spec = cat_of(&c, "/vol/v1f-d0/spec").unwrap();
    let cat::Shown::Value { cache, value, .. } = &spec.shown else {
        panic!("a value");
    };
    assert_eq!(cache, "desired");
    assert_eq!(value.kept, volume_entry("web-1", 20 << 30));
    let events = cat_of(&c, "/vol/v1f-d0/log").unwrap();
    let cat::Shown::Records {
        stream, records, ..
    } = &events.shown
    else {
        panic!("records");
    };
    assert_eq!(stream.name, VOLUME_EVENTS);
    assert_eq!(records.len(), 1);
    assert!(cat_of(&c, "/vol/v1f-vars/state").is_err());
}

#[test]
fn a_deleted_volume_has_no_path_and_at_still_shows_it() {
    let c = cluster();
    let error = ls_of(&c, "/vol/v0e-d0").unwrap_err();
    assert!(
        error.starts_with("no storage-local volume v0e-d0"),
        "{error}"
    );
    let before = at_of(&c, 8, "/vol/v0e-d0").unwrap();
    assert!(matches!(
        before.found,
        Found::Record {
            offset: 8,
            deleted: false,
            ..
        }
    ));
    let after = at_of(&c, 9, "/vol/v0e-d0/spec").unwrap();
    assert!(matches!(
        after.found,
        Found::Record {
            offset: 9,
            deleted: true,
            ..
        }
    ));
    let (_, start) = why_of(&c, "/vol/v1f-d0").unwrap();
    assert_eq!(start.offset, 7);
    assert!(why_of(&c, "/vol/v0e-d0").is_err());
}

#[test]
fn desired_is_read_in_the_control_namespace_only() {
    let c = cluster();
    // stray-1 and v9-d0 are in the desired cache of the namespace connected
    // to, where no controller writes: neither has a path.
    assert!(!names_of(&ls_of(&c, "/vm").unwrap()).contains(&"stray-1".to_owned()));
    assert!(!names_of(&ls_of(&c, "/vol").unwrap()).contains(&"v9-d0".to_owned()));
    assert!(ls_of(&c, "/vm/stray-1").is_err());
    assert!(cat_of(&c, "/vm/stray-1/spec").is_err());
    // Nothing in the control namespace: no VMs, whatever the other holds.
    let empty = Cluster {
        log: cluster().log,
        control: MemLog::default(),
    };
    assert!(ls_of(&empty, "/vm").unwrap().items.is_empty());
    assert!(ls_of(&empty, "/vol").unwrap().items.is_empty());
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
