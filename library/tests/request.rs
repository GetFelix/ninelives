//! What admission makes of each request about the library and about apps.

#![deny(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use nl_library::Entry;
use nl_library::request::{App, Item, Offer, Refused, offer, start, stop, update};
use serde_json::{Value, json};

const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn body() -> Value {
    json!({
        "entry": "getfelix/receipts",
        "version": "1.4.0",
        "manifest": format!("sha256:{HASH}"),
        "items": [
            {"workload": {"id": "receipts-desk", "spec": {}, "module_bytes": 1, "replication_factor": 3}},
            {"type": "ninelives:vm/create@1", "key": "receipts-reader", "body": {"vcpus": 1}},
        ],
    })
}

/// The reason a changed body is refused for.
fn reason(change: impl FnOnce(&mut Value)) -> &'static str {
    let mut body = body();
    change(&mut body);
    start("receipts", &body).unwrap_err().reason
}

#[test]
fn an_app_is_started_whole() {
    let App { entry, items } = start("receipts", &body()).unwrap();
    assert_eq!(entry.entry.to_string(), "getfelix/receipts");
    assert_eq!(
        (entry.version.to_string(), &*entry.manifest),
        ("1.4.0".to_owned(), HASH)
    );
    let names: Vec<&str> = items.iter().map(Item::name).collect();
    assert_eq!(names, ["receipts-desk", "receipts-reader"]);
    assert!(matches!(&items[1], Item::Resource { body, .. } if body["vcpus"] == 1));
}

/// One thing wrong at a time refuses the whole.
#[test]
fn an_app_with_one_wrong_item_is_refused() {
    assert_eq!(reason(|b| b["items"] = json!([])), "invalid_body");
    assert_eq!(reason(|b| b["extra"] = json!(1)), "invalid_body");
    assert_eq!(reason(|b| b["version"] = json!("1.04.0")), "invalid_body");
    assert_eq!(reason(|b| b["manifest"] = json!("latest")), "invalid_body");
    assert_eq!(
        reason(|b| b["entry"] = json!("index/receipts")),
        "invalid_body"
    );
    assert_eq!(reason(|b| b["items"][0]["also"] = json!(1)), "invalid_body");
    assert_eq!(
        reason(|b| b["items"][1]["host"] = json!("m1")),
        "invalid_body"
    );
    assert_eq!(
        reason(|b| b["items"][0]["workload"] = json!({})),
        "invalid_body"
    );
    for many in [33, 100] {
        let items: Vec<Value> = (0..many)
            .map(|n| json!({"workload": {"id": format!("receipts-{n}")}}))
            .collect();
        assert_eq!(reason(|b| b["items"] = json!(items)), "invalid_body");
    }
    // Two items under one name, even of two types, would be one path.
    let twice = reason(|b| b["items"][1]["key"] = json!("receipts-desk"));
    assert_eq!(twice, "invalid_body");
    // Only what starts something is part of a start.
    for kind in [
        "ninelives:vm/delete@1",
        "ninelives:node/reboot@1",
        "ninelives:app/start@1",
    ] {
        assert_eq!(
            reason(|b| b["items"][1]["type"] = json!(kind)),
            "unknown_type"
        );
    }
}

/// An app cannot start something under a name that reads as another's.
#[test]
fn what_an_app_starts_is_named_after_it() {
    for name in [
        "admission",
        "receipts",
        "receipts-",
        "receiptsdesk",
        "receipts-A",
        "other-desk",
    ] {
        let named = reason(|b| b["items"][0]["workload"]["id"] = json!(name));
        assert_eq!(named, "not_its_own", "{name}");
    }
    let long = format!("receipts-{}", "x".repeat(56));
    let named = reason(|b| b["items"][1]["key"] = json!(long));
    assert_eq!(named, "not_its_own");
    for key in ["", "Receipts", "a/b", &"a".repeat(49)] {
        assert_eq!(
            start(key, &body()).unwrap_err().reason,
            "invalid_key",
            "{key}"
        );
    }
}

#[test]
fn an_update_keeps_the_entry_and_a_stop_says_nothing_more() {
    let running = |name: &str| {
        let mut other = body();
        other["entry"] = json!(name);
        start("receipts", &other).unwrap().entry.entry
    };
    assert!(update("receipts", &body(), &running("getfelix/receipts")).is_ok());
    let other = update("receipts", &body(), &running("getfelix/wiki")).unwrap_err();
    assert_eq!(other.reason, "another_entry");
    assert_eq!(stop("receipts", &json!({})), Ok(()));
    // Someone who asks for the volumes too is told no, not half obeyed.
    let volumes = stop("receipts", &json!({"volumes": "delete"})).unwrap_err();
    assert!(volumes.detail.contains("volumes"), "{volumes:?}");
}

#[test]
fn a_version_means_one_manifest() {
    let signed = BTreeSet::from(["getfelix".to_owned()]);
    let ask = |key: &str, hash: &str, withdraw, known: Option<&str>| -> Result<Offer, Refused> {
        let body = json!({"version": "1.0.0", "manifest": format!("sha256:{hash}")});
        offer(key, &body, withdraw, &signed, |_| known.map(str::to_owned))
    };
    let other = HASH.replace('0', "f");
    assert_eq!(
        ask("ours.desk", HASH, false, None)
            .unwrap()
            .entry
            .to_string(),
        "ours/desk"
    );
    assert!(ask("ours.desk", HASH, false, Some(HASH)).is_ok());
    assert!(ask("ours.desk", HASH, true, Some(HASH)).is_ok());
    let reason = |asked: Result<Offer, Refused>| asked.unwrap_err().reason;
    assert_eq!(
        reason(ask("ours.desk", HASH, false, Some(&other))),
        "another_manifest"
    );
    assert_eq!(
        reason(ask("ours.desk", HASH, true, Some(&other))),
        "another_manifest"
    );
    assert_eq!(reason(ask("ours.desk", HASH, true, None)), "no_such");
    // A name whose entries are signed is nobody else's to use.
    assert_eq!(
        reason(ask("getfelix.desk", HASH, false, None)),
        "signed_publisher"
    );
    for key in ["ours", "ours/desk", "index.desk", "ours.desk.x", ".desk"] {
        assert_eq!(reason(ask(key, HASH, false, None)), "invalid_key", "{key}");
    }
    assert_eq!(reason(ask("ours.desk", "00", false, None)), "invalid_body");
}

/// What a refusal repeats of a request is on the log and on a screen.
#[test]
fn a_refusal_repeats_nothing_that_hides() {
    let key = format!("a\u{202e}\n{}", "x".repeat(10_000));
    let refused = start(&key, &body()).unwrap_err();
    assert!(refused.detail.len() < 400, "{}", refused.detail.len());
    assert!(
        !refused
            .detail
            .chars()
            .any(|c| c.is_control() || c == '\u{202e}')
    );
}

/// The entries kept here can be asked for by the names requests use.
#[test]
fn a_kept_entry_has_a_key() {
    let bytes = std::fs::read("entries/getfelix/threshold-alert.toml").unwrap();
    let entry: Entry = nl_library::read(&bytes).unwrap();
    let key = format!("{}.{}", entry.id.publisher, entry.id.name);
    let body = json!({"version": entry.version.to_string(), "manifest": format!("sha256:{HASH}")});
    let asked = offer(&key, &body, false, &BTreeSet::new(), |_| None).unwrap();
    assert_eq!((asked.entry, asked.version), (entry.id, entry.version));
}
