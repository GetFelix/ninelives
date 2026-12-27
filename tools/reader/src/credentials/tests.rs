use serde_json::json;

use super::*;

fn told(state: &str, more: Value) -> Vec<u8> {
    let mut record = json!({
        "format": 1, "type": "credential.version", "machine": "core-1",
        "credential": "t/system/nas-login", "version": 1, "state": state,
    });
    let more = more.as_object().unwrap().clone();
    record.as_object_mut().unwrap().extend(more);
    record.to_string().into_bytes()
}

fn entries(all: Vec<(&str, Vec<u8>)>) -> BTreeMap<String, Vec<u8>> {
    all.into_iter().map(|(k, v)| (k.to_owned(), v)).collect()
}

#[test]
fn versions_are_folded_from_what_each_core_machine_says() {
    let held = json!({"in": ["core-1", "core-2"], "for": [{"bucket": "https://s3.example/b"}], "set_by": "p:ana"});
    let one =
        json!({"in": ["core-3"], "for": [{"bucket": "https://s3.example/b"}], "set_by": "p:ana"});
    let all = Credentials::of(
        &entries(vec![
            ("key/core-1", b"a statement".to_vec()),
            ("value/00", b"sealed".to_vec()),
            (
                "state/t/system/s3/1/core-1",
                told("ended", json!({"missing": ["core-2", "core-3"]})),
            ),
            (
                "state/t/system/s3/1/core-2",
                told("ended", json!({"missing": ["core-3"]})),
            ),
            ("state/t/system/s3/1/core-3", told("in_use", held.clone())),
            ("state/t/system/s3/2/core-1", told("in_use", held)),
            ("state/t/system/s3/2/core-3", told("waits", one)),
            ("state/t/system/s3/3/core-1", told("burnt", json!({}))),
            // Not of this tenant or namespace, not a state, not a version.
            ("state/u/system/s3/9/core-1", told("in_use", json!({}))),
            ("state/t/other/s3/9/core-1", told("in_use", json!({}))),
            ("state/t/system/s3/x/core-1", told("in_use", json!({}))),
            ("state/t/system/s3/9", told("in_use", json!({}))),
            ("state/t/system/s3/9/core-1/x", told("in_use", json!({}))),
            ("state/t/system/s3/8/core-1", b"{}".to_vec()),
        ]),
        "t",
        "system",
    );
    assert_eq!(all.0.keys().collect::<Vec<_>>(), ["s3"]);
    let versions = &all.0["s3"];
    let states: Vec<_> = versions.iter().map(|(n, v)| (*n, v.state())).collect();
    assert_eq!(
        states,
        [(1, State::Ended), (2, State::InUse), (3, State::Burnt)]
    );
    // What core-2 has heard is so, whoever hasn't heard it.
    assert_eq!(versions[&1].missing(), BTreeSet::from(["core-3"]));
    assert_eq!(versions[&2].missing(), BTreeSet::new());
    assert_eq!(versions[&2].told().unwrap().held_by.len(), 2);
    assert_eq!(versions[&2].set().unwrap().1, "p:ana");
    // The next version is after the burnt one too.
    assert_eq!(all.newest("s3"), Some(3));
    assert_eq!(all.newest("other"), None);
}

#[test]
fn a_word_of_a_later_build_is_unknown() {
    let version = Version(
        [(
            "core-1".to_owned(),
            Told::read(&told("frozen", json!({}))).unwrap(),
        )]
        .into(),
    );
    assert_eq!(version.state(), State::Unknown);
    assert_eq!(Version::default().state(), State::Unknown);
}

#[test]
fn a_refusal_is_of_its_own_request() {
    let record = json!({
        "format": 1, "type": "credential.refused", "request": 7, "machine": "core-2",
        "word": "no_grant", "reason": "whoever signed it has no grant for that",
    });
    let raw = record.to_string().into_bytes();
    let found = refused(&raw, 7).unwrap();
    assert_eq!((&*found.machine, &*found.word), ("core-2", "no_grant"));
    assert_eq!(refused(&raw, 8), None);
    assert_eq!(refused(&told("in_use", json!({"request": 7})), 7), None);
    assert_eq!(refused(b"{", 7), None);
}
