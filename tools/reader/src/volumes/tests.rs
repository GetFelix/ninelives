#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};

use super::*;
use crate::testing::{MemLog, claim, run};

const STREAM: &str = "wl.vm-placement.out";

/// What `nl_vm_placement::VolumeOut::write` writes, byte for byte, for the
/// volumes of its test `a_volume_says_whose_it_is_and_where`
/// (plugins/vm-placement/src/placement/tests.rs on `controllers/vm-placement`):
/// `pg` made by itself, `db-disk0` made with VM `db` from an image, and `pg`
/// again once its delete was asked for. Printed from that branch's own
/// `VolumeOut` with the same fields.
const MADE: &str = r#"{"format":1,"id":"v7","length":1073741824,"made":7,"owner":"ann"}"#;
const DISK: &str = r#"{"format":1,"host":"pve-2","id":"v8-d0","image":"lib/debian","length":1073741824,"made":8,"owner":"ann","vm":"db"}"#;
const DELETING: &str = r#"{"deleting":true,"format":1,"host":"pve-2","id":"v7","length":1073741824,"made":7,"owner":"ann"}"#;

/// vm-placement's output `name` keyed `key`.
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

/// pg is made, db-disk0 made with db, a VM's whereabouts and an answer
/// between them, scratch made and deleted, pg's delete asked for, a record
/// that does not read, one with fields this build does not know, and one
/// whose name is too long for a path.
fn placement() -> MemLog {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |log: &mut MemLog, payload: Vec<u8>| {
        log.put(STREAM, at, payload);
        at += 1;
    };
    put(&mut log, claim(2, None, "node-a"));
    put(&mut log, volume(7, "pg", MADE));
    put(&mut log, out(7, "answers", "7", br#"{"format":1}"#));
    put(&mut log, volume(8, "db-disk0", DISK));
    put(&mut log, out(8, "out", "vm/db", br#"{"format":1}"#));
    put(
        &mut log,
        out(8, "desired", "storage-local.volume.v8-d0", b"{}"),
    );
    put(&mut log, volume(9, "scratch", MADE));
    put(&mut log, volume(10, "scratch", ""));
    put(&mut log, volume(11, "pg", DELETING));
    put(&mut log, volume(12, "broken", "{not json"));
    let later =
        r#"{"format":1,"id":"v9","length":5,"owner":"bo","made":9,"copies":2,"snapshots":[]}"#;
    put(&mut log, volume(13, "later", later));
    put(&mut log, volume(14, &"x".repeat(70), MADE));
    log
}

#[test]
fn a_record_from_vm_placement_decodes() {
    assert_eq!(
        decode(MADE.as_bytes()).unwrap(),
        Volume {
            id: "v7".to_owned(),
            length: 1 << 30,
            owner: "ann".to_owned(),
            made: 7,
            image: None,
            host: None,
            vm: None,
            deleting: false,
            refused: None,
            copies: 1,
            snapshots: Vec::new(),
            restoring: None,
            from: None,
            storage: None,
        }
    );
    let disk = decode(DISK.as_bytes()).unwrap();
    assert_eq!(
        (
            disk.host.as_deref(),
            disk.vm.as_deref(),
            disk.image.as_deref()
        ),
        (Some("pve-2"), Some("db"), Some("lib/debian"))
    );
    assert!(!disk.deleting);
    assert!(decode(DELETING.as_bytes()).unwrap().deleting);
    let waits = MADE.replace("}", r#","refused":"no room"}"#);
    assert_eq!(
        decode(waits.as_bytes()).unwrap().refused.as_deref(),
        Some("no room")
    );
}

/// A volume made from another's snapshot, with two of its own, one being
/// taken, and a roll back under way, as `VolumeOut::write` writes it: keys in
/// order, `state` only while a snapshot isn't just there.
const SNAPPED: &str = r#"{"format":1,"from":"pg/monday","host":"pve-2","id":"v20","length":2147483648,"made":20,"owner":"ann","restoring":"first","snapshots":[{"length":1073741824,"made":21,"name":"first"},{"length":2147483648,"made":22,"name":"second","state":"taking"}]}"#;

#[test]
fn a_volumes_snapshots_roll_back_and_source_are_read() {
    let v = decode(SNAPPED.as_bytes()).unwrap();
    assert_eq!(v.from.as_deref(), Some("pg/monday"));
    assert_eq!(v.restoring.as_deref(), Some("first"));
    assert_eq!(
        v.snapshots,
        [
            Snapshot {
                name: "first".to_owned(),
                length: 1 << 30,
                made: 21,
                state: None,
            },
            Snapshot {
                name: "second".to_owned(),
                length: 2 << 30,
                made: 22,
                state: Some("taking".to_owned()),
            },
        ]
    );
    let bad = r#"{"format":1,"id":"v","length":1,"owner":"o","made":1,"snapshots":[{"name":"a"}]}"#;
    assert_eq!(
        decode(bad.as_bytes()).unwrap_err(),
        "a snapshot's no length"
    );
    let bad = r#"{"format":1,"id":"v","length":1,"owner":"o","made":1,"snapshots":{}}"#;
    assert_eq!(
        decode(bad.as_bytes()).unwrap_err(),
        "snapshots is not a list"
    );
}

#[test]
fn a_record_that_does_not_read_says_why() {
    for (bytes, why) in [
        (&b"{not json"[..], "not JSON"),
        (b"[1]", "not a JSON object"),
        (br#"{"id":"v1"}"#, "no format"),
        (br#"{"format":2,"id":"v1"}"#, "format 2, not 1"),
        (br#"{"format":1,"length":1,"owner":"a","made":1}"#, "no id"),
        (
            br#"{"format":1,"id":"v1","length":-1,"owner":"a","made":1}"#,
            "length is not",
        ),
        (
            br#"{"format":1,"id":"v1","length":1,"owner":"a","made":1,"vm":3}"#,
            "vm is not a string",
        ),
        (
            br#"{"format":1,"id":"v1","length":1,"owner":"a","made":1,"deleting":"yes"}"#,
            "deleting is not",
        ),
    ] {
        let error = decode(bytes).unwrap_err();
        assert!(error.starts_with(why), "{error}");
    }
}

#[test]
fn every_volume_is_its_latest_record() {
    let volumes = run(Volumes::read(&placement())).unwrap();
    let names: Vec<&String> = volumes.volumes.keys().collect();
    assert_eq!(names, ["broken", "db-disk0", "later", "pg"]);
    let pg = &volumes.volumes["pg"];
    assert_eq!(pg.at, 8);
    assert!(pg.volume.as_ref().unwrap().deleting);
    assert_eq!(
        volumes.volumes["db-disk0"].volume.as_ref().unwrap().id,
        "v8-d0"
    );
    // A record that does not read is kept, with why.
    assert!(volumes.volumes["broken"].volume.is_err());
    // Fields it does not know are passed over.
    assert_eq!(
        volumes.volumes["later"].volume.as_ref().unwrap().owner,
        "bo"
    );
    assert_eq!(volumes.unnamed(), 1);
    assert_eq!((volumes.from, volumes.next, volumes.whole), (0, 12, true));
}

#[test]
fn a_vms_latest_record_is_folded_beside_the_volumes() {
    let vm =
        |step, name: &str, value: &str| out(step, "out", &format!("vm/{name}"), value.as_bytes());
    let mut log = placement();
    let read = run(Volumes::read(&log)).unwrap();
    // The one there has a record that says nothing.
    assert_eq!(read.vms["db"].at, 4);
    assert_eq!(read.vms["db"].value, Err("no host".to_owned()));
    let web = r#"{"format":1,"host":"pve-2","made":9,"owner":"ann","refused":"its disk web-disk0: no room"}"#;
    log.put(STREAM, 12, vm(15, "web", web));
    log.put(STREAM, 13, vm(16, "db", ""));
    log.put(STREAM, 14, out(16, "out", "nics/web", b"{}"));
    let mut read = read;
    run(read.more(&log)).unwrap();
    assert_eq!(read.vms.keys().collect::<Vec<_>>(), ["web"]);
    let placed = Placed {
        host: "pve-2".to_owned(),
        owner: "ann".to_owned(),
        made: 9,
        refused: Some("its disk web-disk0: no room".to_owned()),
    };
    assert_eq!(read.vms["web"].value, Ok(placed));
}

#[test]
fn reading_again_folds_only_what_is_new() {
    let mut log = placement();
    let mut volumes = run(Volumes::read(&log)).unwrap();
    log.put(STREAM, 12, volume(15, "pg", ""));
    log.put(STREAM, 13, volume(16, &"x".repeat(70), ""));
    log.put(STREAM, 14, volume(17, "new", MADE));
    let before = log.reads.get();
    run(volumes.more(&log)).unwrap();
    assert_eq!(log.reads.get() - before, 3);
    let names: Vec<&String> = volumes.volumes.keys().collect();
    assert_eq!(names, ["broken", "db-disk0", "later", "new"]);
    assert_eq!(volumes.unnamed(), 0);
    assert_eq!(volumes.next, 15);
    // A stream made again from the start is folded anew.
    let mut again = MemLog::default();
    again.put(STREAM, 0, volume(1, "only", MADE));
    run(volumes.more(&again)).unwrap();
    let names: Vec<&String> = volumes.volumes.keys().collect();
    assert_eq!(names, ["only"]);
}

#[test]
fn a_trimmed_stream_is_said_to_be_read_in_part() {
    let mut log = placement();
    log.floors.insert(STREAM.to_owned(), 4);
    let volumes = run(Volumes::read(&log)).unwrap();
    assert!(!volumes.whole);
    assert_eq!(volumes.from, 4);
    // pg's first record is trimmed, and its last is not.
    let names: Vec<&String> = volumes.volumes.keys().collect();
    assert_eq!(names, ["broken", "later", "pg"]);
}

#[test]
fn no_stream_is_no_volumes() {
    let volumes = run(Volumes::read(&MemLog::default())).unwrap();
    assert!(volumes.volumes.is_empty());
    assert!(volumes.whole);
    assert_eq!(run(one(&MemLog::default(), "pg")).unwrap(), One::Never);
}

#[test]
fn one_reads_back_for_a_volumes_latest_record() {
    let log = placement();
    let One::There(pg) = run(one(&log, "pg")).unwrap() else {
        panic!("pg is there");
    };
    assert_eq!(pg.at, 8);
    assert!(pg.volume.unwrap().deleting);
    assert_eq!(run(one(&log, "scratch")).unwrap(), One::Gone { at: 7 });
    assert_eq!(run(one(&log, "never")).unwrap(), One::Never);
    let One::There(broken) = run(one(&log, "broken")).unwrap() else {
        panic!("broken is there");
    };
    assert!(broken.volume.is_err());
    // Trimmed above the record: not known.
    let mut trimmed = placement();
    trimmed.floors.insert(STREAM.to_owned(), 9);
    assert_eq!(
        run(one(&trimmed, "db-disk0")).unwrap(),
        One::Unread { from: 9 }
    );
    assert!(matches!(
        run(one(&trimmed, "broken")).unwrap(),
        One::There(_)
    ));
}

#[test]
fn keys_and_streams_are_named_as_the_design_names_them() {
    assert_eq!(stream(), STREAM);
    assert_eq!(key("pg"), "volume/pg");
    assert_eq!(file_key(PLUGIN, "v7"), "storage-local.volume.v7");
    assert_eq!(events(PLUGIN), "obs.storage-local");
    let boxed = MADE.replace('}', r#","storage":"nas"}"#);
    let boxed = decode(boxed.as_bytes()).unwrap();
    assert_eq!(boxed.file_key(), "storage-box.volume.v7");
    assert_eq!(NAMESPACE, "system");
}

#[test]
fn what_is_wanted_of_a_file_is_in_vm_placements_view() {
    use crate::testing::drivers::{put_view, view_entry, volume_entry};
    let mut system = MemLog::default();
    let entry = volume_entry("h1", "v8-vars", 1 << 30);
    put_view(
        &mut system,
        "storage-local.volume.v8-d0",
        view_entry(9, &entry),
    );
    put_view(&mut system, "storage-local.volume.v7", view_entry(4, b""));
    let found = run(wanted(&system, "storage-local.volume.v8-d0"))
        .unwrap()
        .unwrap();
    assert_eq!((found.at, found.value), (9, entry));
    // Deleted, and never on a machine.
    assert_eq!(
        run(wanted(&system, "storage-local.volume.v7")).unwrap(),
        None
    );
    assert_eq!(
        run(wanted(&system, "storage-local.volume.v6")).unwrap(),
        None
    );
    // The old desired cache is not read.
    let mut old = MemLog::default();
    old.caches.insert(
        ("desired".to_owned(), file_key(PLUGIN, "v8-d0")),
        b"{\"format\":1}".to_vec(),
    );
    assert_eq!(
        run(wanted(&old, "storage-local.volume.v8-d0")).unwrap(),
        None
    );
}

#[test]
fn storage_boxes_are_folded_alongside_volumes() {
    use felixd_core::output::{Addressed, OutputHeader, encode_addressed};
    let out = |key: &str, payload: &[u8]| {
        encode_addressed(
            OutputHeader {
                input_offset: 1,
                index: 0,
            },
            2,
            Addressed {
                name: OUTPUT,
                key: Some(key.as_bytes()),
                payload,
            },
        )
        .unwrap()
    };
    let mut log = MemLog::default();
    log.put(
        &stream(),
        0,
        out(
            "storage/nas",
            br#"{"format":1,"kind":"nfs","address":"10.0.0.5","path":"/volume1/vms","user":0,"group":0,"owner":"ann"}"#,
        ),
    );
    log.put(
        &stream(),
        1,
        out(
            "storage/san",
            br#"{"format":1,"kind":"iscsi","address":"10.0.0.6","port":3260,"target":"iqn.2026-12.org.example:vms","user":"nl","credential":"san-login","owner":"ann"}"#,
        ),
    );
    log.put(
        &stream(),
        2,
        out(
            "storage/old",
            br#"{"format":1,"kind":"nfs","address":"10.0.0.9","path":"/old","user":0,"group":0,"owner":"ann"}"#,
        ),
    );
    log.put(&stream(), 3, out("storage/old", b""));

    let found = run(Volumes::read(&log)).unwrap();
    let boxes = found.storage_boxes();
    assert_eq!(boxes.len(), 2);
    assert_eq!(boxes[0].name, "nas");
    assert_eq!(boxes[1].name, "san");
}
