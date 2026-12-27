//! `/vol` against two in-memory logs: `system`, where vm-placement writes a
//! record of each volume and its `desired` outputs, felixd folds those into
//! its view, and storage-local's drivers write their events; and the
//! namespace connected to, where storage-local's driver writes what it saw.
//! The view, events and entries are in drivers/controller-view's shapes
//! ([`ninelives_reader::testing::drivers`]).

#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};
use ninelives_reader::testing::drivers::{self, put_view, view_entry};
use ninelives_reader::testing::{MemLog, claim, run};
use serde_json::Value;

use super::super::tests::desired_out;
use super::super::{json, text};
use super::*;

const PLACEMENT: &str = "wl.vm-placement.out";
const EVENTS: &str = drivers::VOLUME_EVENTS;

/// As vm-placement writes them (the reader's tests hold its bytes exactly).
const PG: &str = r#"{"format":1,"id":"v1","length":1073741824,"made":1,"owner":"ann"}"#;
const DISK: &str = r#"{"format":1,"host":"pve-2","id":"v3-d0","image":"lib/debian","length":21474836480,"made":3,"owner":"ann","vm":"db"}"#;
const SPARE: &str = r#"{"deleting":true,"format":1,"host":"pve-2","id":"v7","length":540672,"made":7,"owner":"bo","refused":"the volume's file is still open"}"#;
/// Fields this build does not know, and an owner with a byte a terminal
/// would act on.
const LATER: &str = r#"{"format":1,"id":"v9","length":5,"owner":"bo\u001b[31m","made":9,"copies":2,"snapshots":[]}"#;

fn out(step: u64, name: &str, key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name,
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

fn volume(step: u64, name: &str, value: &str) -> Vec<u8> {
    out(step, "out", &format!("volume/{name}"), value.as_bytes())
}

/// A storage-local desired entry, as vm-placement writes it.
fn file_entry() -> Vec<u8> {
    br#"{"format":1,"host":"pve-2","owner":"db","length":21474836480,"image":"lib/debian"}"#
        .to_vec()
}

/// What storage-local's driver on pve-2 says of a file.
fn file_event(id: &str) -> Vec<u8> {
    let status = drivers::volume_status(21_474_836_480, "v3-vars", "pve-2");
    drivers::event(
        &format!("storage-local.volume.{id}"),
        &status,
        2,
        3,
        "pve-2",
    )
}

struct Cluster {
    log: MemLog,
    control: MemLog,
}

/// pg is made by itself, on no machine; db-disk0 is made with VM db on
/// pve-2, which no longer has a `nodes` entry, and its file is present
/// there; a refusal is answered; scratch is made and deleted; spare's
/// delete is under way; broken's record does not read; later's has fields
/// this build does not know.
fn cluster() -> Cluster {
    let mut log = MemLog::default();
    let mut control = MemLog::default();
    let refused = br#"{"format":1,"request":40,"volume":"big","outcome":"refused","word":"no_room","reason":"no machine has room"}"#;
    let records = [
        claim(2, None, "node-a"),
        volume(1, "pg", PG),
        desired_out(3, "storage-local.volume.v3-d0", &file_entry()),
        volume(3, "db-disk0", DISK),
        out(4, "answers", "4", refused),
        volume(5, "scratch", PG),
        volume(6, "scratch", ""),
        volume(7, "spare", SPARE),
        volume(8, "broken", "{not json"),
        volume(9, "later", LATER),
    ];
    for (at, record) in (0..).zip(records) {
        control.put(PLACEMENT, at, record);
    }
    put_view(
        &mut control,
        "storage-local.volume.v3-d0",
        view_entry(2, &file_entry()),
    );
    let status = drivers::volume_status(21_474_836_480, "v3-vars", "pve-2");
    log.caches.insert(
        (
            "observed".to_owned(),
            "storage-local.volume.v3-d0".to_owned(),
        ),
        drivers::observed(&status, 2, 3, "pve-2"),
    );
    // Every machine's storage-local driver writes here, in system.
    let has = br#"{"format":1,"value":{"resource":"storage-local.host.pve-2","observed":{"status":{"pool_bytes":1000000000000,"incarnation":"0123456789abcdef0123456789abcdef"},"acted_on":0,"epoch":1,"host":"pve-2"}}}"#;
    control.put(EVENTS, 0, has.to_vec());
    control.put(EVENTS, 1, file_event("v3-d0"));
    control.put(EVENTS, 2, file_event("v7"));
    control.put(EVENTS, 3, file_event("v3-d0"));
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
    run(at(&c.control, &path(text), Target::Offset(offset)))
}

fn why_of(c: &Cluster, text: &str) -> Result<(String, At), String> {
    run(why_from(&c.control, &path(text)))
}

fn names(listing: &Listing) -> Vec<String> {
    super::super::tests::names_of(listing)
}

#[test]
fn paths_under_vol_are_parsed() {
    assert_eq!(path("/vol").name, None);
    assert_eq!(path("/vol/").name, None);
    assert_eq!(path("/vol/pg").name.as_deref(), Some("pg"));
    assert_eq!(path("/vol/pg/").file, None);
    assert_eq!(path("/vol/pg/spec").file, Some(File::Spec));
    assert_eq!(path("/vol/db-disk0/log").file, Some(File::Log));
    for bad in [
        "/vol/PG",
        "/vol/pg/status",
        "/vol//",
        "/vol/pg/spec/x",
        "/vol/a.b",
    ] {
        assert!(parse(bad).unwrap().is_err(), "{bad:?}");
    }
    let error = parse("/vol/PG").unwrap().unwrap_err();
    assert!(error.contains("a volume is named by its name"), "{error}");
    for not_here in ["/volume", "/vm/pg", "vol"] {
        assert!(parse(not_here).is_none(), "{not_here:?}");
    }
    let asked = super::super::asked("/vol/pg").unwrap().unwrap();
    assert_eq!(asked.control(), Some("system"));
    assert_eq!(asked.top(), "vol");
}

#[test]
fn ls_vol_lists_each_volumes_latest_record() {
    let c = cluster();
    let listing = ls_of(&c, "/vol").unwrap();
    // Neither the refusal answer nor scratch, which is gone.
    assert_eq!(
        names(&listing),
        ["broken", "db-disk0", "later", "pg", "spare"]
    );
    assert_eq!(
        text(&listing),
        "/vol/  computed: vm-placement's volumes\n\
         broken/  record unreadable: not JSON: key must be a string at line 1 column 2 (wl.vm-placement.out@8)\n\
         db-disk0/  attached: 20 GiB, of ann, in VM db on pve-2, made by decision 3, from image lib/debian, id v3-d0\n\
         later/  detached: 5 bytes, of bo\\x1b[31m, in no VM, 2 copies, on no machine yet, made by decision 9, id v9\n\
         pg/  detached: 1 GiB, of ann, in no VM, on no machine yet, made by decision 1, id v1\n\
         spare/  deleting: 540672 bytes, of bo, in no VM, on pve-2, made by decision 7, id v7; its machine refuses: the volume's file is still open\n\
         /vol: 5 from vm-placement's out outputs volume/* on wl.vm-placement.out in system, offsets 0 to 10\n"
    );
    // The same records the reader folds for mission control.
    let folded = run(Volumes::read(&c.control)).unwrap();
    let keys: Vec<&String> = folded.volumes.keys().collect();
    assert_eq!(keys, ["broken", "db-disk0", "later", "pg", "spare"]);
}

/// A volume of two copies, as vm-placement and volume-copies write it on a
/// cluster.
#[test]
fn a_volume_of_two_copies_says_where_they_are_and_which_has_every_write() {
    const C: &str = r#"{"copies":2,"format":1,"id":"v46","length":1073741824,"made":70,"owner":"ann","vm":"c"}"#;
    let entry = |current: &str| {
        format!(
            r#"{{"format":1,"hosts":["worker-1"],"peers":{{}},"record":{{"length":1073741824,"epoch":2,
            "holder":"worker-1","generation":4,"current":[{current}],
            "copies":{{"54fa":"worker-2","e48e":"worker-1"}}}}}}"#
        )
    };
    let mut c = cluster();
    c.control.put(PLACEMENT, 10, volume(70, "c-os", C));
    let mut put = |value: String| {
        c.control.caches.insert(
            (
                "views".to_owned(),
                "volume-copies/desired/storage-replicated.volume.v46".to_owned(),
            ),
            view_entry(24, value.as_bytes()),
        );
        let listing = ls_of(&c, "/vol").unwrap();
        let shown = text(&listing);
        let line = shown.lines().find(|l| l.starts_with("c-os/")).unwrap();
        line.to_owned()
    };
    assert_eq!(
        put(entry(r#""e48e""#)),
        "c-os/  attached: 1 GiB, of ann, in VM c, 2 copies: worker-1 (in use, up to date), \
         worker-2 (behind), made by decision 70, id v46"
    );
    let both = put(entry(r#""54fa","e48e""#));
    assert!(both.contains("worker-2 (up to date)"), "{both}");
    let unread = put("{}".to_owned());
    assert!(
        unread.contains("2 copies, whose record is unreadable: not format 1"),
        "{unread}"
    );

    put(entry(r#""e48e""#));
    let shown = text(&ls_of(&c, "/vol/c-os").unwrap());
    for has in [
        "key storage-replicated.volume.v46.worker-1  (what storage-replicated's driver last saw",
        "key volume-copies/desired/storage-replicated.volume.v46  (what volume-copies wants",
        "obs.storage-replicated",
    ] {
        assert!(shown.contains(has), "{shown}");
    }
    let spec = cat_of(&c, "/vol/c-os/spec").unwrap();
    let cat::Shown::Value { value, .. } = &spec.shown else {
        panic!("not a value");
    };
    assert_eq!(value.kept, entry(r#""e48e""#).into_bytes());
}

#[test]
fn ls_vol_json_has_each_records_fields_and_an_error_for_one_that_does_not_read() {
    let c = cluster();
    let j: Value = serde_json::from_str(&json(&ls_of(&c, "/vol").unwrap())).unwrap();
    assert_eq!(j["directory"], true);
    let entries = j["entries"].as_array().unwrap();
    let broken = &entries[0];
    assert_eq!(broken["path"], "/vol/broken/");
    assert_eq!(broken["record"]["offset"], 8);
    assert!(
        broken["record"]["error"]
            .as_str()
            .unwrap()
            .starts_with("not JSON")
    );
    let disk = &entries[1]["record"];
    assert_eq!(disk["state"], "attached");
    assert_eq!(disk["id"], "v3-d0");
    assert_eq!(disk["length"], 21_474_836_480_u64);
    assert_eq!(disk["vm"], "db");
    assert_eq!(disk["host"], "pve-2");
    assert_eq!(disk["image"], "lib/debian");
    assert_eq!(disk["made"], 3);
    let pg = &entries[3]["record"];
    assert_eq!((&pg["vm"], &pg["host"]), (&Value::Null, &Value::Null));
    let spare = &entries[4]["record"];
    assert_eq!(spare["state"], "deleting");
    assert_eq!(spare["deleting"], true);
    // Escaped as every listing is.
    assert!(!j.to_string().contains('\u{1b}'));
}

#[test]
fn a_volumes_names_point_at_its_files_records_by_id() {
    let c = cluster();
    let listing = ls_of(&c, "/vol/db-disk0").unwrap();
    assert_eq!(listing.path, "/vol/db-disk0/");
    assert_eq!(names(&listing), ["state", "spec", "log"]);
    let shown = text(&listing);
    assert!(
        shown.starts_with(
            "/vol/db-disk0/  computed: volume db-disk0, attached: 20 GiB, of ann, in VM db on pve-2"
        ),
        "{shown}"
    );
    for line in [
        "\nstate  cache observed key storage-local.volume.v3-d0  (what storage-local's driver last saw)\n",
        "\nspec  cache views key vm-placement/desired/storage-local.volume.v3-d0  (what vm-placement wants, from its desired outputs)\n",
        "\nlog  stream obs.storage-local in system  (the records about storage-local.volume.v3-d0)\n",
        "\n/vol: computed from vm-placement's out output volume/db-disk0 at wl.vm-placement.out@3 in system",
    ] {
        assert!(shown.contains(line), "{shown}");
    }
    let one = ls_of(&c, "/vol/db-disk0/spec").unwrap();
    assert!(!one.directory);
    assert_eq!(names(&one), ["spec"]);
}

#[test]
fn cat_shows_a_volumes_record_spec_state_and_log() {
    let c = cluster();
    let record = cat_of(&c, "/vol/db-disk0").unwrap();
    let cat::Shown::Records {
        stream,
        workload,
        records,
        ..
    } = &record.shown
    else {
        panic!("a record");
    };
    assert_eq!(stream.name, PLACEMENT);
    assert_eq!(workload.as_deref(), Some("vm-placement"));
    assert_eq!(records.len(), 1);
    let cat::What::Output { name, payload, .. } = &records[0].what else {
        panic!("an output");
    };
    assert_eq!(
        (name.as_str(), payload.kept.as_slice()),
        ("out", DISK.as_bytes())
    );
    let j: Value = serde_json::from_str(&cat::json(&record)).unwrap();
    assert_eq!(j["through"]["kind"], "computed");

    let spec = cat_of(&c, "/vol/db-disk0/spec").unwrap();
    let cat::Shown::Value { cache, key, value } = &spec.shown else {
        panic!("a value");
    };
    assert_eq!(
        (cache.as_str(), key.as_str()),
        ("views", "vm-placement/desired/storage-local.volume.v3-d0")
    );
    assert_eq!(value.kept, file_entry());
    assert!(
        cat::text(&spec).contains("folded from wl.vm-placement.out@2)\n"),
        "{}",
        cat::text(&spec)
    );
    let state = cat_of(&c, "/vol/db-disk0/state").unwrap();
    let cat::Shown::Value { cache, .. } = &state.shown else {
        panic!("a value");
    };
    assert_eq!(cache, "observed");
    let log = cat_of(&c, "/vol/db-disk0/log").unwrap();
    let cat::Shown::Records {
        stream, records, ..
    } = &log.shown
    else {
        panic!("records");
    };
    assert_eq!(stream.name, EVENTS);
    let offsets: Vec<u64> = records.iter().map(|r| r.offset).collect();
    assert_eq!(offsets, [1, 3]);
    assert!(cat_of(&c, "/vol").is_err());
}

#[test]
fn a_volume_on_no_machine_has_a_record_and_no_spec_state_or_events_yet() {
    let c = cluster();
    let shown = text(&ls_of(&c, "/vol/pg").unwrap());
    assert!(shown.contains("in no VM, on no machine yet"), "{shown}");
    assert!(
        shown.contains("(what vm-placement wants, from its desired outputs, not written yet)"),
        "{shown}"
    );
    assert!(
        shown.contains("\nlog  stream obs.storage-local in system"),
        "{shown}"
    );
    assert!(cat_of(&c, "/vol/pg").is_ok());
    let error = cat_of(&c, "/vol/pg/spec").unwrap_err();
    assert!(error.contains("no spec yet"), "{error}");
    assert!(error.contains("first VM that uses it"), "{error}");
    assert!(
        cat_of(&c, "/vol/pg/state")
            .unwrap_err()
            .contains("no state yet")
    );
    let log = cat_of(&c, "/vol/pg/log").unwrap();
    let cat::Shown::Records { records, .. } = &log.shown else {
        panic!("records");
    };
    assert!(records.is_empty());
    let error = why_of(&c, "/vol/pg/spec").unwrap_err();
    assert!(error.contains("on no machine yet"), "{error}");
}

#[test]
fn a_deleting_volume_is_listed_as_deleting_until_its_record_is_gone() {
    let c = cluster();
    let shown = text(&ls_of(&c, "/vol/spare").unwrap());
    assert!(
        shown.contains("computed: volume spare, deleting: "),
        "{shown}"
    );
    // No observed entry: its file's state is not known here.
    assert!(cat_of(&c, "/vol/spare/state").is_err());
}

#[test]
fn a_gone_volume_has_no_path_and_at_still_shows_it() {
    let c = cluster();
    let error = ls_of(&c, "/vol/scratch").unwrap_err();
    assert!(error.starts_with("no volume scratch:"), "{error}");
    assert!(error.contains("says it is gone"), "{error}");
    assert!(error.contains("fx at <time> /vol/scratch"), "{error}");
    assert!(cat_of(&c, "/vol/scratch").is_err());
    assert!(why_of(&c, "/vol/scratch").is_err());
    let error = ls_of(&c, "/vol/never").unwrap_err();
    assert!(error.contains("never made"), "{error}");

    let before = at_of(&c, 5, "/vol/scratch").unwrap();
    assert!(matches!(
        before.found,
        Found::Record {
            offset: 5,
            deleted: false,
            ..
        }
    ));
    assert_eq!(before.namespace, Some("system"));
    let after = at_of(&c, 6, "/vol/scratch").unwrap();
    assert!(matches!(
        after.found,
        Found::Record {
            offset: 6,
            deleted: true,
            ..
        }
    ));
    assert!(matches!(
        at_of(&c, 4, "/vol/scratch").unwrap().found,
        Found::Never
    ));
    // Its spec, then and now: it had none, being on no machine.
    assert!(at_of(&c, 5, "/vol/scratch/spec").is_ok_and(|t| t.found == Found::Never));
    assert!(at_of(&c, 6, "/vol/scratch/spec").is_err());
}

#[test]
fn a_record_that_does_not_read_is_a_line_not_a_failure() {
    let c = cluster();
    let error = ls_of(&c, "/vol/broken").unwrap_err();
    assert!(error.contains("does not read"), "{error}");
    assert!(error.contains("fx cat /vol/broken"), "{error}");
    // The record itself is still there to see, and to walk back from.
    assert!(cat_of(&c, "/vol/broken").is_ok());
    assert_eq!(why_of(&c, "/vol/broken").unwrap().1.offset, 8);
    assert!(cat_of(&c, "/vol/broken/spec").is_err());
}

#[test]
fn at_and_why_read_a_volumes_record_and_its_spec_on_vm_placements_stream() {
    let c = cluster();
    let then = at_of(&c, 9, "/vol/db-disk0").unwrap();
    assert!(matches!(then.found, Found::Record { offset: 3, .. }));
    assert!(then.what.contains("out outputs for volume/db-disk0"));
    let spec = at_of(&c, 9, "/vol/db-disk0/spec").unwrap();
    assert!(matches!(spec.found, Found::Record { offset: 2, .. }));
    assert!(spec.what.contains("storage-local.volume.v3-d0"));
    // Before the volume was made it had no spec.
    assert!(at_of(&c, 2, "/vol/db-disk0/spec").is_err());

    let (lead, start) = why_of(&c, "/vol/db-disk0").unwrap();
    assert_eq!((start.stream.name.as_str(), start.offset), (PLACEMENT, 3));
    assert!(lead.contains("its record"), "{lead}");
    let (lead, start) = why_of(&c, "/vol/db-disk0/spec").unwrap();
    assert_eq!(start.offset, 2);
    assert!(
        lead.contains("its spec, views key vm-placement/desired/storage-local.volume.v3-d0"),
        "{lead}"
    );
    for refused in ["/vol/db-disk0/state", "/vol/db-disk0/log", "/vol/"] {
        assert!(why_of(&c, refused).is_err(), "{refused}");
        assert!(at_of(&c, 9, refused).is_err(), "{refused}");
    }
}

#[test]
fn records_are_read_in_vm_placements_namespace_only() {
    let c = cluster();
    // Read as if the namespace connected to were vm-placement's: nothing.
    let swapped = Cluster {
        log: cluster().control,
        control: cluster().log,
    };
    assert!(ls_of(&swapped, "/vol").unwrap().items.is_empty());
    assert!(ls_of(&swapped, "/vol/pg").is_err());
    assert!(!ls_of(&c, "/vol").unwrap().items.is_empty());
}

#[test]
fn a_stream_read_in_part_says_so() {
    let mut c = cluster();
    c.control.floors.insert(PLACEMENT.to_owned(), 4);
    let listing = ls_of(&c, "/vol").unwrap();
    // pg and db-disk0 were last written below the floor.
    assert_eq!(names(&listing), ["broken", "later", "spare"]);
    assert!(
        listing.from.contains("what is below 4 is not read"),
        "{}",
        listing.from
    );
    let error = ls_of(&c, "/vol/pg").unwrap_err();
    assert!(error.contains("fx reads back no further"), "{error}");
}
