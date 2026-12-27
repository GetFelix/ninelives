#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};

use super::*;
use crate::testing::{MemLog, claim, run};

const STREAM: &str = "wl.vm-placement.out";

/// As `nl_vm_placement::Whereabouts::write` writes them: keys in order, and
/// `refused` only while the machine refuses something.
const WEB: &str = r#"{"format":1,"host":"pve-2","made":12,"owner":"ann","refused":"its disk web-disk0: no room in the pool"}"#;
const DB: &str = r#"{"format":1,"host":"pve-1","made":8,"owner":"ann"}"#;

fn out(step: u64, key: &str, value: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: step,
        index: 0,
    };
    let addressed = Addressed {
        name: "out",
        key: Some(key.as_bytes()),
        payload: value,
    };
    output::encode_addressed(header, 2, addressed).unwrap()
}

/// db placed, a volume's record between, web placed and refused its disk,
/// old placed and deleted, one record that does not read.
fn placement() -> MemLog {
    let mut log = MemLog::default();
    let records = [
        claim(2, None, "node-a"),
        out(8, "vm/db", DB.as_bytes()),
        out(9, "volume/db-disk0", br#"{"format":1}"#),
        out(12, "vm/web", WEB.as_bytes()),
        out(13, "vm/old", DB.as_bytes()),
        out(14, "vm/old", b""),
        out(15, "vm/broken", b"{not json"),
    ];
    for (at, record) in records.into_iter().enumerate() {
        log.put(STREAM, at as u64, record);
    }
    log
}

#[test]
fn a_record_says_where_whose_and_what_its_machine_refuses() {
    let web = decode(WEB.as_bytes()).unwrap();
    assert_eq!(
        web,
        Vm {
            host: "pve-2".to_owned(),
            owner: "ann".to_owned(),
            made: 12,
            refused: Some("its disk web-disk0: no room in the pool".to_owned()),
        }
    );
    assert_eq!(decode(DB.as_bytes()).unwrap().refused, None);
    let later = br#"{"format":1,"host":"h","made":1,"owner":"o","more":true}"#;
    assert!(decode(later).is_ok());
    assert!(decode(br#"{"format":2}"#).unwrap_err().contains("format 2"));
    assert_eq!(
        decode(br#"{"format":1,"host":"h","made":1}"#).unwrap_err(),
        "no owner"
    );
}

#[test]
fn every_vm_is_its_latest_record_and_a_deleted_one_is_not_there() {
    let placed = run(Placed::read(&placement())).unwrap();
    let names: Vec<&str> = placed.vms.keys().map(String::as_str).collect();
    assert_eq!(names, ["broken", "db", "web"]);
    assert_eq!(placed.vms["web"].at, 3);
    assert!(placed.vms["web"].vm.as_ref().unwrap().refused.is_some());
    assert!(placed.vms["broken"].vm.is_err());
    assert!(placed.whole);
    assert_eq!((placed.from, placed.next), (0, 7));
    let none = run(Placed::read(&MemLog::default())).unwrap();
    assert!(none.vms.is_empty() && none.whole);
}

#[test]
fn one_reads_back_for_a_vms_latest_record() {
    let log = placement();
    match run(one(&log, "web")).unwrap() {
        One::There(found) => assert_eq!(found.at, 3),
        other => panic!("{other:?}"),
    }
    assert_eq!(run(one(&log, "old")).unwrap(), One::Gone { at: 5 });
    assert_eq!(run(one(&log, "new")).unwrap(), One::Never);
    assert_eq!(key("web"), "vm/web");
}
