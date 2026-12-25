use serde_json::json;

use super::*;

#[test]
fn the_three_forms_are_read() {
    assert_eq!(
        Target::from_request(&json!({"stream": "orders"})),
        Ok(Target::Stream {
            stream: "orders".to_owned()
        })
    );
    assert_eq!(
        Target::from_request(&json!({"workload": "stats"})),
        Ok(Target::Workload {
            workload: "stats".to_owned()
        })
    );
    assert_eq!(
        Target::from_request(&json!({"key": "eur", "cache": "prices"})),
        Ok(Target::Cache {
            cache: "prices".to_owned(),
            key: "eur".to_owned()
        })
    );
}

#[test]
fn a_target_is_written_as_it_was_given() {
    let cases = [
        json!({"stream": "wl.stats.out"}),
        json!({"workload": "stats"}),
        json!({"cache": "prices", "key": "eur"}),
    ];
    for value in cases {
        let target = Target::from_request(&value).unwrap();
        assert_eq!(serde_json::to_value(&target).unwrap(), value);
        let back: Target = serde_json::from_value(value).unwrap();
        assert_eq!(back, target);
    }
}

#[test]
fn other_forms_are_refused() {
    for bad in [
        json!("orders"),
        json!(null),
        json!({}),
        json!({"stream": 5}),
        json!({"stream": "a", "workload": "b"}),
        json!({"stream": "a", "extra": 1}),
        json!({"cache": "prices"}),
        json!({"key": "eur"}),
        json!({"cache": "prices", "key": 1}),
        json!({"cache": "prices", "key": "eur", "stream": "x"}),
    ] {
        assert!(Target::from_request(&bad).is_err(), "{bad} accepted");
    }
}

#[test]
fn a_stream_follows_the_stream_name_rule_outside_sys() {
    let ok = |s: &str| Target::from_request(&json!({"stream": s})).is_ok();
    assert!(ok("orders"));
    assert!(ok("Orders_2.eu-west"));
    assert!(ok(&"s".repeat(255)));
    assert!(!ok(&"s".repeat(256)));
    assert!(!ok(""));
    assert!(!ok("or ders"));
    assert!(!ok("orders/eu"));
    assert!(!ok("sys.specs"));
    assert!(!ok("sys.names.in"));
}

#[test]
fn a_workload_follows_felixds_id_rule() {
    let ok = |s: &str| Target::from_request(&json!({"workload": s})).is_ok();
    assert!(ok("stats"));
    assert!(ok("a-1"));
    assert!(ok(&"w".repeat(64)));
    assert!(!ok(&"w".repeat(65)));
    assert!(!ok(""));
    assert!(!ok("Stats"));
    assert!(!ok("a_b"));
    assert!(!ok("a.b"));
}

#[test]
fn the_id_rule_is_felixds() {
    let mut ids: Vec<String> = (0..=255u8)
        .filter_map(|b| String::from_utf8(vec![b'a', b]).ok())
        .collect();
    ids.extend(["", "-", "admission"].map(str::to_owned));
    ids.push("x".repeat(64));
    ids.push("x".repeat(65));
    for id in ids {
        assert_eq!(
            valid_id(&id),
            felixd_core::names::validate_id(&id).is_ok(),
            "{id:?}"
        );
    }
}

#[test]
fn a_cache_names_a_cache_and_a_key() {
    let ok = |c: &str, k: &str| Target::from_request(&json!({"cache": c, "key": k})).is_ok();
    assert!(ok("prices", "eur"));
    assert!(ok("prices", "a key with spaces/and:colons"));
    assert!(ok("prices", &"k".repeat(255)));
    assert!(!ok("prices", &"k".repeat(256)));
    assert!(!ok("prices", ""));
    assert!(!ok("", "eur"));
    assert!(!ok("pri ces", "eur"));
}
