#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{Addressed, OutputHeader, encode_addressed};
use serde_json::json;

use super::*;
use crate::testing::{MemLog, claim, run};

#[test]
fn the_boxes_that_are_there() {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |payload: Vec<u8>| {
        log.put("wl.vm-placement.out", at, payload);
        at += 1;
    };
    let out = |name: &str, key: &str, value: &[u8]| {
        let header = OutputHeader {
            input_offset: 1,
            index: 0,
        };
        let addressed = Addressed {
            name,
            key: Some(key.as_bytes()),
            payload: value,
        };
        encode_addressed(header, 2, addressed).unwrap()
    };
    let nas = json!({"format": 1, "kind": "nfs", "address": "10.0.0.5", "path": "/vms"});
    let nas = nas.to_string();
    put(claim(2, None, "node-a"));
    put(out("out", "storage/old", nas.as_bytes()));
    put(out("out", "storage/nas", nas.as_bytes()));
    put(out("out", "volume/nas", b"{}"));
    put(out("answers", "storage/x", nas.as_bytes()));
    put(out("out", "storage/later", br#"{"format":2}"#));
    put(out("out", "storage/old", b""));
    let found = run(Boxes::read(&log)).unwrap();
    assert!(found.whole);
    assert_eq!(found.boxes.keys().collect::<Vec<_>>(), ["nas"]);
    let nas = found.boxes.get("nas").unwrap();
    assert_eq!(nas.get("path"), Some(&json!("/vms")));
}
