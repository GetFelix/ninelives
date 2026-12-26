#![allow(clippy::arithmetic_side_effects)]

use felixd_core::output::{self, Addressed, OutputHeader};

use super::*;
use crate::testing::{MemLog, claim, run};

const STREAM: &str = "wl.vm-placement.out";

/// What `nl_vm_placement::placement::MachineLabels::write` writes, byte for
/// byte, in its tests: the image's ssd, and gpu set over it with ssd taken
/// away.
const IMAGE: &str = r#"{"format":1,"image":["ssd"],"labels":["ssd"],"set":{}}"#;
const SET: &str = r#"{"format":1,"image":["ssd"],"labels":["gpu"],"set":{"gpu":true,"ssd":false}}"#;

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

fn placement() -> MemLog {
    let mut log = MemLog::default();
    let mut at = 0;
    let mut put = |log: &mut MemLog, payload: Vec<u8>| {
        log.put(STREAM, at, payload);
        at += 1;
    };
    put(&mut log, claim(2, None, "node-a"));
    put(&mut log, out(3, "out", "labels/a", IMAGE.as_bytes()));
    put(&mut log, out(4, "out", "labels/b", IMAGE.as_bytes()));
    put(&mut log, out(5, "answers", "5", br#"{"format":1}"#));
    put(&mut log, out(5, "out", "labels/a", SET.as_bytes()));
    // An answer under the same key is not the machine's record.
    put(&mut log, out(6, "answers", "labels/b", br#"{"format":1}"#));
    put(&mut log, out(7, "out", "labels/b", b""));
    put(&mut log, out(8, "out", "labels/c", b"{not json"));
    log
}

#[test]
fn a_record_from_vm_placement_decodes() {
    let labels = decode(SET.as_bytes()).unwrap();
    assert_eq!(labels.image, ["ssd".to_owned()].into());
    assert_eq!(
        labels.set,
        [("gpu".to_owned(), true), ("ssd".to_owned(), false)].into()
    );
    assert_eq!(labels.labels, ["gpu".to_owned()].into());
    let later = r#"{"format":1,"image":[],"labels":[],"set":{},"since":4}"#;
    assert!(decode(later.as_bytes()).is_ok());
    for bad in [
        r#"{"format":2,"image":[],"labels":[],"set":{}}"#,
        r#"{"image":[],"labels":[],"set":{}}"#,
        r#"{"format":1,"image":[],"labels":[],"set":{"gpu":"yes"}}"#,
        r#"{"format":1,"image":"ssd","labels":[],"set":{}}"#,
        r#"{"format":1,"image":[1],"labels":[],"set":{}}"#,
        "[]",
    ] {
        assert!(decode(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn one_reads_back_for_a_machines_latest_record() {
    let log = placement();
    let One::There { at, labels } = run(one(&log, "a")).unwrap() else {
        panic!("a");
    };
    assert_eq!((at, labels.unwrap().labels), (4, ["gpu".to_owned()].into()));
    assert_eq!(run(one(&log, "b")).unwrap(), One::Gone { at: 6 });
    assert!(matches!(
        run(one(&log, "c")).unwrap(),
        One::There {
            at: 7,
            labels: Err(_)
        }
    ));
    assert_eq!(run(one(&log, "z")).unwrap(), One::Never);
    assert_eq!(run(one(&MemLog::default(), "a")).unwrap(), One::Never);
}
