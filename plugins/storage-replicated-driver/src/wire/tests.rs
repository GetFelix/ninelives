#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn lists_entries_and_requests_read_and_write_as_volume_copies_has_them() {
    assert_eq!(
        host_volumes(br#"{"format": 1, "volumes": ["v1", "v2"]}"#).unwrap(),
        BTreeSet::from(["v1".to_owned(), "v2".to_owned()])
    );
    for bad in [
        &br#"{"format": 2, "volumes": []}"#[..],
        br#"{"format": 1, "volumes": [], "more": 1}"#,
        b"[]",
    ] {
        assert!(host_volumes(bad).is_err());
    }
    let entry = br#"{"format": 1, "hosts": ["a"], "record": {"length": 4096, "epoch": 0,
        "holder": null, "start": null, "newest": null, "generation": 1, "current": ["c1"],
        "copies": {"c1": "a"}, "placed": ["a", "b"], "clean": false, "labels": [],
        "replacing": {}}}"#;
    let r = record(entry).unwrap();
    assert_eq!(
        (r.length, r.copies.get("c1").map(String::as_str)),
        (4096, Some("a"))
    );
    assert!(record(br#"{"format": 2, "record": {}}"#).is_err());
    for bad in [
        "storage-replicated.volume.",
        "storage-replicated.volume.v1",
        "storage-replicated.volume..a",
        "storage-replicated.volume.v1.",
        "storage-local.volume.v1.a",
    ] {
        assert!(volume(bad).is_err(), "{bad}");
        assert_eq!(entry_key(bad), bad);
    }
    let ask = Ask::Made {
        copy: "c2".to_owned(),
    };
    let e: serde_json::Value =
        serde_json::from_slice(&ask_event("b", "v1", &ask, 3).unwrap()).unwrap();
    assert_eq!(
        e,
        json!({"format": 1, "value": {"resource": "storage-replicated.ask.v1",
            "observed": {"status": {"ask": "made", "copy": "c2"}, "acted_on": 0, "epoch": 3,
            "host": "b"}}})
    );
}

/// Two machines follow one volume at once, each under a claim of its own.
#[test]
fn a_machines_copy_is_its_own_resource_and_reads_the_volumes_entry() {
    let (a, b) = (copy_key("v1", "worker-1"), copy_key("v1", "rack.worker-2"));
    assert_eq!(a, "storage-replicated.volume.v1.worker-1");
    assert_ne!(a, b);
    for key in [&a, &b] {
        assert_eq!(volume(key).unwrap(), "v1");
        assert_eq!(entry_key(key), "storage-replicated.volume.v1");
    }
    // A machine named as a volume is, and one whose name ends another's.
    let same = copy_key("v1", "v1");
    assert_eq!(
        (volume(&same).unwrap(), entry_key(&same)),
        ("v1", "storage-replicated.volume.v1")
    );
}
