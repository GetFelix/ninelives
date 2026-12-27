#![allow(clippy::unwrap_used)]

use serde_json::json;

use super::*;

const KEY: &str = "bucket/2/core-1";

fn told(entries: &[(&str, Value)]) -> Told {
    let records = entries.iter();
    records
        .map(|(key, record)| (*key, record.to_string().into_bytes()))
        .collect()
}

fn version(state: &str) -> Value {
    json!({"format": 1, "type": "credential.version", "state": state,
        "for": [{"bucket": "https://s3.example/a"}, {"new": "kind"}]})
}

fn versions(told: &Told) -> Vec<u32> {
    told.in_use("bucket").map(|(version, _)| version).collect()
}

#[test]
fn a_version_is_in_use_once_one_says_so_and_until_one_says_it_ended() {
    let mut told = told(&[
        ("bucket/1/core-1", version("in_use")),
        ("bucket/1/core-2", version("ended")),
        (KEY, version("in_use")),
        ("bucket/2/core-2", version("waits")),
        ("bucket/3/core-1", version("waits")),
        ("bucket/4/core-1", version("burnt")),
        // No machine's.
        ("bucket/5", version("in_use")),
        ("bucket/6/core-1/x", version("in_use")),
        ("bucket/x/core-1", version("in_use")),
        ("bucket/10/core-1", version("in_use")),
        ("other/9/core-1", version("in_use")),
    ]);
    // Ten is after two. A kind of target that this doesn't know is left out.
    let bucket = Target::bucket("https://s3.example/a").unwrap();
    let both: Vec<_> = told.in_use("bucket").collect();
    let only = [bucket];
    assert_eq!(both, [(2, only.as_slice()), (10, only.as_slice())]);
    assert_eq!(told.in_use("none").count(), 0);

    // It was deleted, or reads as nothing any more.
    told.take(KEY, None);
    assert_eq!(versions(&told), [10]);
    told.take("bucket/10/core-1", Some(b"{}"));
    assert!(versions(&told).is_empty());
}

#[test]
fn a_record_that_is_something_else_says_nothing() {
    for (field, other) in [
        ("format", json!(2)),
        ("type", json!("credential.given")),
        ("state", json!(1)),
        ("for", json!("all")),
    ] {
        let mut record = version("in_use");
        *record.get_mut(field).unwrap() = other;
        let told = told(&[(KEY, record)]);
        assert!(versions(&told).is_empty(), "{field}");
    }
}
