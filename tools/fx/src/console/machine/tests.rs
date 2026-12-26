#![allow(clippy::unwrap_used, clippy::panic)]

use ninelives_reader::testing::MemLog;
use serde_json::json;

use super::*;

/// vm-placement's view with `vm/web-1` as `value`.
fn view(value: Option<Json>) -> MemLog {
    let mut log = MemLog::default();
    let value = match value {
        Some(value) => Value::Payload(value.to_string().into_bytes()),
        None => Value::Deleted,
    };
    let at = ("views".to_owned(), "vm-placement/out/vm/web-1".to_owned());
    log.caches.insert(at, Entry { at: 3, value }.encode());
    log
}

#[tokio::test]
async fn the_machine_is_the_one_in_the_controllers_record() {
    let on = |host: &str| json!({"format": 1, "host": host, "owner": "p:ann", "made": 7});
    let there = view(Some(on("node-2")));
    assert_eq!(of(&there, "web-1").await, Ok("node-2".to_owned()));
    let none = |why: &str| Err(Stopped::Refused(why.to_owned()));
    let no = "no VM web-2 is on a machine: vm-placement has none of that name";
    assert_eq!(of(&there, "web-2").await, none(no));
    // Deleted, or nothing that is a machine's name.
    for gone in [
        None,
        Some(json!({"format": 1})),
        Some(on("")),
        Some(on("a.b")),
    ] {
        let of = of(&view(gone), "web-1").await;
        assert_eq!(of, none(&no.replace("web-2", "web-1")));
    }
}

#[tokio::test]
async fn a_refused_read_names_what_it_takes() {
    let mut log = view(None);
    log.refused.push("views".to_owned());
    let Err(Stopped::Refused(why)) = of(&log, "web-1").await else {
        panic!("a machine")
    };
    assert!(why.contains("vm-placement/out/vm/web-1"), "{why}");
    assert!(why.contains("cache.read"), "{why}");
}
