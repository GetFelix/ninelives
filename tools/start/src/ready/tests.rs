#![allow(clippy::unwrap_used, clippy::panic, clippy::arithmetic_side_effects)]

use ninelives_reader::testing::{claim, run};
use serde_json::json;

use super::*;
use crate::start::tests::{
    Admission, Cluster, NEW, OLD, alert, asked, decided_record, given, node, put, wasm,
};

/// A look at a cluster that can start the alert, with `change` made.
fn look(change: impl FnOnce(&Cluster)) -> Ready {
    let cluster = Cluster::new(Admission::Decides);
    change(&cluster);
    let (entry, given) = (alert(), given(Stream::New));
    run(ready(&cluster, &asked(&entry, &given), None)).unwrap()
}

#[test]
fn everything_missing_is_said_at_once() {
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        log.cache.clear();
        log.caches.clear();
        log.put("wl.boiler-alert.out", 0, vec![4, 1]);
    });
    let words: Vec<&str> = found.reasons.iter().map(Reason::word).collect();
    assert_eq!(
        words,
        ["no_admission", "no_module", "no_machine", "name_used"]
    );
    assert_eq!(found.module_bytes, None);
}

#[test]
fn a_ready_cluster_says_how_long_the_module_is() {
    let found = look(|_| {});
    let whole = Ready {
        module_bytes: Some(wasm().len()),
        ..Ready::default()
    };
    assert_eq!(found, whole);
}

/// The module that decided before admission's upgrade may no longer run, and
/// an admission that never decided has not said what it reads.
#[test]
fn a_level_nothing_says_is_left_to_admission() {
    let upgraded = look(|cluster| {
        let spec = json!({
            "module": "a".repeat(64), "input": "sys.intake", "output": "wl.admission.out",
            "state": "running", "upgrades": [{"at": 2, "module": "b".repeat(64)}],
        });
        let mut log = cluster.log.borrow_mut();
        log.cache
            .insert("admission".to_owned(), spec.to_string().into_bytes());
    });
    let silent = look(|cluster| {
        cluster.log.borrow_mut().streams.remove("wl.admission.out");
    });
    for found in [upgraded, silent] {
        assert_eq!(found.reasons, []);
        assert!(found.unchecked[0].contains("decided nothing since"));
    }
}

#[test]
fn the_latest_decision_is_found_behind_other_records() {
    let decided = json!({
        "format": 1, "request": 9, "id": "x", "reads": OLD,
        "outcome": "rejected", "reason": "not_owner", "detail": "",
    });
    let found = look(|cluster| {
        let mut log = cluster.log.borrow_mut();
        log.put("wl.admission.out", 2, decided_record(9, &decided));
        for offset in 3..100 {
            log.put("wl.admission.out", offset, claim(1, None, "node-a"));
        }
    });
    let old = Reason::AdmissionReads {
        reads: OLD,
        needs: NEW,
    };
    assert_eq!(found.reasons, [old]);
}

/// Someone may be allowed to ask, and not to list the machines.
#[test]
fn machines_nobody_may_list_are_left_to_the_cluster() {
    let found = look(|cluster| {
        let refused = ReadError::Refused("cache.read is not granted".to_owned());
        cluster.log.borrow_mut().broken = Some(refused);
    });
    assert_eq!(found.reasons, []);
    let [unchecked] = found.unchecked.as_slice() else {
        panic!("{:?}", found.unchecked)
    };
    assert!(unchecked.contains("whether a machine can run it: cache.read is not granted"));
}

/// One machine that is new enough is enough, as long as admission is on one.
#[test]
fn an_older_machine_beside_a_newer_one_is_no_reason() {
    let found = look(|cluster| {
        put(&mut cluster.log.borrow_mut(), "nodes", "node-b", node(OLD));
    });
    assert_eq!(found.reasons, []);
}

#[test]
fn a_module_in_chunks_is_as_long_as_its_manifest_says() {
    let bytes = vec![7; module::MAX_WHOLE_BYTES + 1];
    let hash = module::hash(&bytes);
    let head = module::split(&bytes).head.into_owned();
    assert_eq!(length(&hash, &head), Ok(bytes.len() as u64));
    // A form of a newer felixd is said, and not taken for a length.
    let newer = br#"{"format":2,"bytes":9,"chunks":[]}"#;
    assert!(length(&hash, newer).unwrap_err().contains("format 2"));
}
