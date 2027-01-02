//! Every entry kept here is read whole, and each setting's own default and
//! bounds hold for it.

#![deny(unsafe_code)]
// Helpers outside a #[test] are not covered by clippy.toml's allowances.
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::collections::BTreeMap;
use std::path::Path;

use nl_library::entry::{Entry, Source};
use nl_library::{read, settings};

fn entries() -> Vec<(String, Entry)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("entries");
    let mut found = Vec::new();
    for publisher in std::fs::read_dir(root).unwrap() {
        let publisher = publisher.unwrap().path();
        for file in std::fs::read_dir(&publisher).unwrap() {
            let file = file.unwrap().path();
            let entry = read(&std::fs::read(&file).unwrap())
                .unwrap_or_else(|problems| panic!("{}: {problems:#?}", file.display()));
            let name = file.file_stem().unwrap().to_str().unwrap();
            let publisher = publisher.file_name().unwrap().to_str().unwrap();
            found.push((format!("{publisher}/{name}"), entry));
        }
    }
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

fn given(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn each_entry_is_where_its_id_says() {
    let entries = entries();
    let ids: Vec<&str> = entries.iter().map(|(id, _)| id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "getfelix/caddy",
            "getfelix/calibrate-scale",
            "getfelix/check-records",
            "getfelix/counter-totalizer",
            "getfelix/excursion-budget",
            "getfelix/filter-and-route",
            "getfelix/forgejo",
            "getfelix/heartbeat-watch",
            "getfelix/join-streams",
            "getfelix/latest-value",
            "getfelix/machine-state",
            "getfelix/mask-fields",
            "getfelix/mqtt-normalize",
            "getfelix/only-changes",
            "getfelix/openbao",
            "getfelix/order-check",
            "getfelix/postgres",
            "getfelix/rate-of-change",
            "getfelix/remove-duplicates",
            "getfelix/rolling-summary",
            "getfelix/sensor-correlate",
            "getfelix/sensor-quality",
            "getfelix/smooth-signal",
            "getfelix/threshold-alert"
        ]
    );
    for (id, entry) in &entries {
        assert_eq!(*id, entry.id.to_string());
        assert!(entry.category.is_some(), "{id} is in no category");
        if entry.programs[0].is_container() {
            assert!(entry.programs[0].container.is_some(), "{id}");
            continue;
        }
        let names = &entry.programs[0].names;
        assert!(names.iter().all(|name| name.read == Source::Asked));
        // Only a module that goes by names can tell two streams apart.
        assert_eq!(names.len() > 1, entry.programs[0].by_name);
    }
}

/// What the `library` program offers is what is kept here.
#[test]
fn every_entry_is_shipped() {
    use sha2::{Digest, Sha256};

    let shipped = nl_library::shipped::SHIPPED;
    let mut all = Sha256::new();
    for (text, expected) in shipped.iter().zip(nl_library::shipped::SHIPPED_HASHES) {
        let digest = Sha256::digest(text.as_bytes());
        all.update(digest);
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(actual, expected, "SHIPPED_HASHES out of date");
    }
    let all_hex: String = all.finalize().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        all_hex,
        nl_library::shipped::SHIPPED_ALL,
        "SHIPPED_ALL out of date"
    );
    let shipped: Vec<Entry> = shipped.map(|text| read(text.as_bytes()).unwrap()).into();
    let kept: Vec<Entry> = entries().into_iter().map(|(_, entry)| entry).collect();
    assert_eq!(shipped, kept);
}

/// The settings each workload is started with in felixd's own README for it.
#[test]
fn the_settings_felixd_shows_for_each_are_accepted() {
    let shown = [
        (
            "getfelix/caddy",
            given(&[
                ("domain", "git.example.com"),
                ("upstream", "10.42.0.10:3000"),
            ]),
        ),
        (
            "getfelix/calibrate-scale",
            given(&[("preset", "c-to-f"), ("offset", "-0.5"), ("decimals", "1")]),
        ),
        (
            "getfelix/check-records",
            given(&[("schema", r#"{"type":"object","required":["id"]}"#)]),
        ),
        (
            "getfelix/counter-totalizer",
            given(&[
                ("mode", "integrate"),
                ("rate-unit", "per-hour"),
                ("unit", "kWh"),
            ]),
        ),
        (
            "getfelix/excursion-budget",
            given(&[
                ("above", "-15"),
                ("window", "24h"),
                ("budget", "30m"),
                ("max-degree-minutes", "120"),
            ]),
        ),
        (
            "getfelix/filter-and-route",
            given(&[
                ("field", "/level"),
                ("routes", "error=errors,warn=warnings"),
            ]),
        ),
        (
            "getfelix/forgejo",
            given(&[("domain", "git.example.com"), ("network", "lan")]),
        ),
        (
            "getfelix/heartbeat-watch",
            given(&[
                ("key", "/device"),
                ("timeout", "2m"),
                ("lwt-field", "/status"),
                ("lwt-value", "NDEATH"),
            ]),
        ),
        (
            "getfelix/join-streams",
            given(&[
                ("key", "/sku"),
                ("reference-key", "/id"),
                ("into", "product"),
            ]),
        ),
        ("getfelix/latest-value", given(&[("key", "/id")])),
        (
            "getfelix/machine-state",
            given(&[
                ("idle-above", "0.5"),
                ("run-above", "5"),
                ("fault-above", "25"),
                ("debounce", "10s"),
            ]),
        ),
        (
            "getfelix/mask-fields",
            given(&[
                ("keep", "/page,/at"),
                ("hash", "/user/email"),
                ("salt", "6f1c0a5be2d94c7788a3"),
            ]),
        ),
        (
            "getfelix/mqtt-normalize",
            given(&[
                ("topic-field", "/topic"),
                ("payload-field", "/payload"),
                ("pattern", "{site}/{zone}/{device}/{metric}"),
            ]),
        ),
        (
            "getfelix/only-changes",
            given(&[("key", "/door"), ("value", "/state")]),
        ),
        (
            "getfelix/openbao",
            given(&[("domain", "vault.internal"), ("network", "lan")]),
        ),
        (
            "getfelix/order-check",
            given(&[("first-order-over", "300")]),
        ),
        (
            "getfelix/postgres",
            given(&[("database", "forgejo"), ("user", "forgejo")]),
        ),
        (
            "getfelix/rate-of-change",
            given(&[
                ("key", "/device"),
                ("value", "/value"),
                ("max-rise", "5"),
                ("drift-sigma", "3.5"),
            ]),
        ),
        (
            "getfelix/remove-duplicates",
            given(&[("same", "/id"), ("within", "1d")]),
        ),
        (
            "getfelix/rolling-summary",
            given(&[("value", "/temp"), ("key", "/room"), ("every", "5m")]),
        ),
        (
            "getfelix/sensor-correlate",
            given(&[
                ("mode", "guarded"),
                ("primary", "/value"),
                ("guard", "/door"),
                ("guard-value", "closed"),
                ("above", "-15"),
            ]),
        ),
        (
            "getfelix/sensor-quality",
            given(&[
                ("min", "-40"),
                ("max", "120"),
                ("max-step", "15"),
                ("stuck-count", "5"),
            ]),
        ),
        (
            "getfelix/smooth-signal",
            given(&[
                ("method", "hampel"),
                ("window", "5"),
                ("hampel-sigma", "3.0"),
            ]),
        ),
        (
            "getfelix/threshold-alert",
            given(&[("value", "/temp"), ("above", "80"), ("for", "3m")]),
        ),
    ];
    for ((id, entry), (shown_id, given)) in entries().iter().zip(&shown) {
        assert_eq!(id, shown_id);
        assert_eq!(settings::problems(&entry.programs[0], given), [], "{id}");
    }
}

#[test]
fn what_the_module_would_refuse_is_found_first() {
    let entries = entries();
    let program = |id: &str| &entries.iter().find(|(i, _)| i == id).unwrap().1.programs[0];
    let at = |id: &str, given: &BTreeMap<String, String>| -> Vec<String> {
        settings::problems(program(id), given)
            .into_iter()
            .map(|p| p.to_string())
            .collect()
    };
    let threshold = "getfelix/threshold-alert";
    assert_eq!(
        at(threshold, &given(&[])),
        [r#"above: one of "Alert above" (above), "Alert below" (below) is needed"#]
    );
    assert_eq!(
        at(threshold, &given(&[("above", ""), ("below", "")])),
        [r#"above: one of "Alert above" (above), "Alert below" (below) is needed"#]
    );
    assert_eq!(
        at(
            threshold,
            &given(&[
                ("above", "warm"),
                ("for", "3"),
                ("key", "id"),
                ("max-keys", "0"),
                ("abvoe", "1")
            ])
        ),
        [
            "abvoe: is not a setting of this program",
            "key: is not a field such as /sensor/id",
            "above: is not a number",
            "for: is a length of time such as 90s, 5m, 2h or 1d",
            "max-keys: is at least 1",
        ]
    );
    assert_eq!(
        at(threshold, &given(&[("above", "1"), ("max-keys", "10.5")])),
        ["max-keys: is a whole number"]
    );
    assert_eq!(at("getfelix/latest-value", &given(&[])), ["key: is needed"]);
    assert_eq!(
        at("getfelix/rolling-summary", &given(&[("every", "0s")])),
        ["every: is at least 1s"]
    );
    let route = "getfelix/filter-and-route";
    for (routes, why) in [
        ("error", "\"error\" is not value=output"),
        (
            "error=Errors",
            "\"Errors\" is not 1 to 64 of a-z, 0-9 and -",
        ),
        ("a=x, a=y", "\"a\" comes twice"),
        (" , ", "holds no pair"),
    ] {
        assert_eq!(
            at(route, &given(&[("field", "/level"), ("routes", routes)])),
            [format!("routes: {why}")]
        );
    }
    assert_eq!(
        at(route, &given(&[("field", "/level"), ("other", "Rest")])),
        ["other: \"Rest\" is not 1 to 64 of a-z, 0-9 and -"]
    );
    assert_eq!(
        at(threshold, &given(&[("above", "9.5"), ("below", "10")])),
        [r#"above: is less than "Alert below" (below), which is 10"#]
    );
    let mask = "getfelix/mask-fields";
    assert_eq!(
        at(mask, &given(&[("salt", "6f1c0a5be2d94c77")])),
        [concat!(
            r#"keep: one of "Keep only" (keep), "Leave out" (remove), "#,
            r#""Put a digest in place of" (hash) is needed"#
        )]
    );
    assert_eq!(
        at(mask, &given(&[("keep", "/a/*/b, c"), ("remove", " , ")])),
        [
            "keep: \"c\" is not a field such as /user/email",
            "remove: holds no field"
        ]
    );
    let check = "getfelix/check-records";
    assert_eq!(
        at(check, &given(&[("schema", "7")])),
        ["schema: is JSON, but not an object"]
    );
    assert!(at(check, &given(&[("schema", "{")]))[0].starts_with("schema: is not JSON: "));
    let long = "x".repeat(settings::MAX_VALUE + 1);
    assert_eq!(
        at(route, &given(&[("field", "/a"), ("other", &long)])),
        ["other: is 4097 bytes, over 4096"]
    );
}

/// What a person set, by the setting's id.
type Case<'a> = &'a [(&'a str, &'a str)];

/// The settings each module of the release that its entry names refuses, a case for
/// every way its `configure` says no. A workload started with one is accepted
/// by admission and then fails on every node.
#[test]
fn nothing_a_released_module_refuses_gets_through() {
    let long = "a".repeat(65);
    let refused: &[(&str, &[Case])] = &[
        (
            "getfelix/threshold-alert",
            &[
                &[],
                &[("above", "warm")],
                &[("above", "inf")],
                &[("below", "1e999")],
                &[("above", "10"), ("below", "20")],
                &[("above", "-2"), ("below", "-1.5")],
                &[("above", "1"), ("value", "value")],
                &[("above", "1"), ("key", "id")],
                &[("above", "1"), ("for", "3")],
                &[("above", "1"), ("for", "1.5h")],
                &[("above", "1"), ("for", "4294967296s")],
                &[("above", "1"), ("max-keys", "0")],
                &[("above", "1"), ("max-keys", "10001")],
                &[("above", "1"), ("max-keys", "1.5")],
                &[("above", "1"), ("max-keys", "-1")],
                &[("above", "1"), ("over", "1")],
            ],
        ),
        (
            "getfelix/rolling-summary",
            &[
                &[("value", "value")],
                &[("key", "id")],
                &[("every", "0s")],
                &[("every", "0d")],
                &[("every", "5")],
                &[("max-keys", "0")],
                &[("max-keys", "2501")],
                &[("max-keys", "many")],
                &[("evry", "5m")],
            ],
        ),
        (
            "getfelix/latest-value",
            &[
                &[],
                &[("key", "")],
                &[("key", "id")],
                &[("key", "/id"), ("value", "state")],
                &[("key", "/id"), ("keep", "/state")],
            ],
        ),
        (
            "getfelix/filter-and-route",
            &[
                &[],
                &[("routes", "a=x")],
                &[("field", "level"), ("routes", "a=x")],
                &[("field", "/level")],
                &[("field", "/level"), ("routes", " , ")],
                &[("field", "/level"), ("routes", "a")],
                &[("field", "/level"), ("routes", "a=")],
                &[("field", "/level"), ("routes", "a=X")],
                &[("field", "/level"), ("routes", "a=x,a=y")],
                &[("field", "/level"), ("routes", "a=x, a =y")],
                &[("field", "/level"), ("other", "Rest")],
                &[("field", "/level"), ("other", "the rest")],
                &[("field", "/level"), ("other", " ")],
                &[("field", "/level"), ("other", &long)],
                &[("field", "/level"), ("routes", "a=x"), ("key", "id")],
                &[("field", "/level"), ("routes", "a=x"), ("rest", "y")],
            ],
        ),
        (
            "getfelix/remove-duplicates",
            &[
                &[("same", "id")],
                &[("key", "id")],
                &[("within", "0s")],
                &[("within", "1.5h")],
                &[("max-keys", "0")],
                &[("max-keys", "20001")],
                &[("seen", "1")],
            ],
        ),
        (
            "getfelix/only-changes",
            &[
                &[("key", "id")],
                &[("value", "state")],
                &[("by", "0")],
                &[("by", "-1")],
                &[("by", "inf")],
                &[("max-keys", "0")],
                &[("max-keys", "10001")],
                &[("max-keys", "1.5")],
                &[("over", "1")],
            ],
        ),
        (
            "getfelix/order-check",
            &[
                &[("most-orders", "0")],
                &[("most-orders", "101")],
                &[("most-orders", "2.5")],
                &[("within", "0s")],
                &[("within", "10")],
                &[("first-order-over", "-1")],
                &[("first-order-over", "lots")],
                &[("abroad-over", "1000000001")],
                &[("over", "1")],
            ],
        ),
        (
            "getfelix/mask-fields",
            &[
                &[],
                &[("salt", "0123456789abcdef")],
                &[("keep", "a")],
                &[("remove", "/a,b")],
                &[("hash", "/a")],
                &[("hash", "/a"), ("salt", "0123456789abcde")],
                &[("remove", "/a"), ("key", "id")],
            ],
        ),
        (
            "getfelix/check-records",
            &[
                &[],
                &[("schema", "{")],
                &[("schema", "7")],
                &[("schema", r#"{"type":"object"}"#), ("key", "id")],
            ],
        ),
        (
            "getfelix/join-streams",
            &[
                &[],
                &[("key", "id")],
                &[("key", "/id"), ("reference-key", "id")],
                &[("key", "/id"), ("missing", "Pass")],
                &[("key", "/id"), ("missing", "keep")],
                &[("key", "/id"), ("gone", "deleted")],
                &[("key", "/id"), ("max-keys", "0")],
                &[("key", "/id"), ("max-keys", "5001")],
            ],
        ),
        (
            "getfelix/calibrate-scale",
            &[
                &[("value", "value")],
                &[("key", "device")],
                &[("preset", "k-to-c")],
                &[("scale", "inf")],
                &[("offset", "abc")],
                &[("clamp-min", "10"), ("clamp-max", "5")],
                &[("decimals", "-1")],
                &[("decimals", "7")],
                &[("decimals", "1.5")],
                &[("unknown", "1")],
            ],
        ),
        (
            "getfelix/counter-totalizer",
            &[
                &[("mode", "sum")],
                &[("value", "value")],
                &[("key", "device")],
                &[("rate-unit", "per-day")],
                &[("bucket", "0s")],
                &[("bucket", "5")],
                &[("max-keys", "0")],
                &[("max-keys", "10001")],
                &[("max-keys", "1.5")],
            ],
        ),
        (
            "getfelix/machine-state",
            &[
                &[("value", "value")],
                &[("key", "device")],
                &[("idle-above", "10"), ("run-above", "5")],
                &[("run-above", "20"), ("fault-above", "10")],
                &[("debounce", "soon")],
                &[("max-keys", "0")],
                &[("max-keys", "10001")],
            ],
        ),
        (
            "getfelix/excursion-budget",
            &[
                &[],
                &[("above", "5"), ("below", "10")],
                &[("above", "5"), ("window", "30s")],
                &[("above", "5"), ("budget", "0s")],
                &[("above", "5"), ("max-degree-minutes", "0")],
                &[("above", "5"), ("max-keys", "0")],
                &[("above", "5"), ("max-keys", "10001")],
            ],
        ),
        (
            "getfelix/sensor-correlate",
            &[
                &[("mode", "other")],
                &[("key", "device")],
                &[("primary", "value")],
                &[("secondary", "backup")],
                &[("guard", "door")],
                &[("max-diff", "0")],
                &[("above", "1"), ("below", "5")],
                &[("max-keys", "0")],
                &[("max-keys", "10001")],
            ],
        ),
        (
            "getfelix/mqtt-normalize",
            &[
                &[("topic-field", "topic")],
                &[("payload-field", "payload")],
                &[("device-field", "device")],
                &[("value-field", "value")],
                &[("unknown", "1")],
            ],
        ),
        (
            "getfelix/heartbeat-watch",
            &[
                &[("key", "device")],
                &[("lwt-field", "status")],
                &[("timeout", "0s")],
                &[("timeout", "5")],
                &[("max-keys", "0")],
                &[("max-keys", "10001")],
            ],
        ),
        (
            "getfelix/sensor-quality",
            &[
                &[("key", "device")],
                &[("value", "val")],
                &[("min", "50"), ("max", "10")],
                &[("max-step", "0")],
                &[("stuck-count", "1")],
                &[("stuck-for", "0s")],
                &[("pass-bad", "keep")],
                &[("max-keys", "0")],
            ],
        ),
        (
            "getfelix/smooth-signal",
            &[
                &[("method", "kalman")],
                &[("alpha", "0")],
                &[("alpha", "1.5")],
                &[("window", "2")],
                &[("window", "26")],
                &[("hampel-sigma", "0.1")],
                &[("max-keys", "10001")],
            ],
        ),
        (
            "getfelix/rate-of-change",
            &[
                &[],
                &[("max-rise", "0")],
                &[("max-fall", "-1")],
                &[("drift-sigma", "0.2")],
                &[("max-rise", "5"), ("warmup", "1")],
                &[("max-rise", "5"), ("max-keys", "0")],
            ],
        ),
    ];
    let entries = entries();
    for (id, cases) in refused {
        let program = &entries.iter().find(|(i, _)| i == id).unwrap().1.programs[0];
        for case in *cases {
            let problems = settings::problems(program, &given(case));
            assert!(!problems.is_empty(), "{id} takes {case:?}");
        }
    }
}

/// What a module takes is not refused either, at the edge of each rule.
#[test]
fn the_edges_a_released_module_takes_are_taken() {
    let longest = "a".repeat(64);
    let taken: &[(&str, Case)] = &[
        (
            "getfelix/threshold-alert",
            &[("above", "20"), ("below", "20")],
        ),
        (
            "getfelix/threshold-alert",
            &[("above", "20.0"), ("below", "20")],
        ),
        ("getfelix/threshold-alert", &[("below", "20")]),
        (
            "getfelix/threshold-alert",
            &[("above", "1"), ("max-keys", "10000")],
        ),
        (
            "getfelix/rolling-summary",
            &[("max-keys", "2500"), ("every", "1s")],
        ),
        (
            "getfelix/filter-and-route",
            &[("field", "/l"), ("other", &longest)],
        ),
        (
            "getfelix/filter-and-route",
            &[("field", "/l"), ("other", " rest-1 ")],
        ),
        (
            "getfelix/filter-and-route",
            &[("field", "/l"), ("routes", "a=b=x, ,c=x")],
        ),
        (
            "getfelix/remove-duplicates",
            &[("within", "1s"), ("max-keys", "20000")],
        ),
        ("getfelix/only-changes", &[("by", "0.5")]),
        (
            "getfelix/order-check",
            &[
                ("most-orders", "100"),
                ("within", "1s"),
                ("first-order-over", "0"),
            ],
        ),
        (
            "getfelix/mask-fields",
            &[("hash", "/a"), ("salt", "0123456789abcdef")],
        ),
        (
            "getfelix/join-streams",
            &[("key", "/id"), ("missing", "reject"), ("max-keys", "5000")],
        ),
        (
            "getfelix/calibrate-scale",
            &[
                ("preset", "w-to-kw"),
                ("clamp-min", "0"),
                ("clamp-max", "0"),
                ("decimals", "0"),
            ],
        ),
        (
            "getfelix/counter-totalizer",
            &[("mode", "counter"), ("bucket", "1s"), ("max-keys", "10000")],
        ),
        (
            "getfelix/machine-state",
            &[
                ("idle-above", "5"),
                ("run-above", "5"),
                ("fault-above", "5"),
                ("debounce", "0s"),
                ("max-keys", "10000"),
            ],
        ),
        (
            "getfelix/excursion-budget",
            &[
                ("above", "20"),
                ("below", "20"),
                ("window", "1m"),
                ("budget", "1s"),
                ("max-degree-minutes", "0.000001"),
                ("max-keys", "10000"),
            ],
        ),
        (
            "getfelix/sensor-correlate",
            &[
                ("mode", "divergence"),
                ("max-diff", "0.000001"),
                ("above", "10"),
                ("below", "10"),
                ("max-keys", "10000"),
            ],
        ),
        (
            "getfelix/mqtt-normalize",
            &[("pattern", "{device}/{metric}")],
        ),
        (
            "getfelix/heartbeat-watch",
            &[("timeout", "1s"), ("max-keys", "10000")],
        ),
        (
            "getfelix/sensor-quality",
            &[
                ("min", "0"),
                ("max", "0"),
                ("stuck-count", "2"),
                ("pass-bad", "tag"),
            ],
        ),
        (
            "getfelix/smooth-signal",
            &[
                ("method", "median"),
                ("alpha", "0.01"),
                ("window", "25"),
                ("hampel-sigma", "10.0"),
            ],
        ),
        (
            "getfelix/rate-of-change",
            &[("drift-sigma", "0.5"), ("warmup", "2")],
        ),
    ];
    let entries = entries();
    for (id, case) in taken {
        let program = &entries.iter().find(|(i, _)| i == id).unwrap().1.programs[0];
        assert_eq!(
            settings::problems(program, &given(case)),
            [],
            "{id} {case:?}"
        );
    }
}
