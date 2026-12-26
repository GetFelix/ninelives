#![allow(clippy::unwrap_used)]

use felixd_core::output::{Addressed, OutputHeader};

use super::*;

/// A record of the workload's output, as felixd writes it.
fn written(name: &str, key: Option<&[u8]>, payload: &[u8]) -> Vec<u8> {
    let header = OutputHeader {
        input_offset: 7,
        index: 0,
    };
    let out = Addressed { name, key, payload };
    output::encode_addressed(header, 1, out).unwrap()
}

#[test]
fn a_list_is_one_output_alone() {
    let key = Some(KEY.as_bytes());
    assert_eq!(list_in(&written(OUTPUT, key, b"x")), Some(b"x".to_vec()));
    assert_eq!(list_in(&written("other", key, b"x")), None);
    assert_eq!(list_in(&written(OUTPUT, Some(b"machine"), b"x")), None);
    assert_eq!(list_in(&written(OUTPUT, None, b"x")), None);
    assert_eq!(list_in(b""), None);
    assert_eq!(list_in(b"{}"), None);
}
