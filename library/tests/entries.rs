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
            "getfelix/check-records",
            "getfelix/filter-and-route",
            "getfelix/join-streams",
            "getfelix/latest-value",
            "getfelix/mask-fields",
            "getfelix/only-changes",
            "getfelix/remove-duplicates",
            "getfelix/rolling-summary",
            "getfelix/threshold-alert"
        ]
    );
    for (id, entry) in &entries {
        assert_eq!(*id, entry.id.to_string());
        let names = &entry.programs[0].names;
        assert!(names.iter().all(|name| name.read == Source::Asked));
        // Only a module that goes by names can tell two streams apart.
        assert_eq!(names.len() > 1, entry.programs[0].by_name);
    }
}

/// The settings each workload is started with in felixd's own README for it.
#[test]
fn the_settings_felixd_shows_for_each_are_accepted() {
    let shown = [
        (
            "getfelix/check-records",
            given(&[("schema", r#"{"type":"object","required":["id"]}"#)]),
        ),
        (
            "getfelix/filter-and-route",
            given(&[
                ("field", "/level"),
                ("routes", "error=errors,warn=warnings"),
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
            "getfelix/mask-fields",
            given(&[
                ("keep", "/page,/at"),
                ("hash", "/user/email"),
                ("salt", "6f1c0a5be2d94c7788a3"),
            ]),
        ),
        (
            "getfelix/only-changes",
            given(&[("key", "/door"), ("value", "/state")]),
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
        ["above: one of above, below is needed"]
    );
    assert_eq!(
        at(threshold, &given(&[("above", ""), ("below", "")])),
        ["above: one of above, below is needed"]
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
            "key: says where a field is, such as /sensor/id",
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
    let mask = "getfelix/mask-fields";
    assert_eq!(
        at(mask, &given(&[("salt", "s")])),
        ["keep: one of keep, remove, hash is needed"]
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
