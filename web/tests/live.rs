//! What a page that follows a view is sent.
#![deny(unsafe_code)]
// clippy.toml allows these in tests, but not in their helpers.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nl_web::live::{Follower, Full, MAX_BYTES, MAX_KEYS, Value, View};

fn bytes(text: &str) -> Value {
    Value::Bytes(text.as_bytes().to_vec())
}

/// What is sent until there is nothing more: the event's name, and its data.
fn sent(follower: &mut Follower, view: &View) -> Vec<(String, String)> {
    std::iter::from_fn(|| follower.next(view))
        .map(|event| read(&event))
        .collect()
}

/// An event as a browser reads it (the WHATWG's rules, as far as used here).
fn read(event: &str) -> (String, String) {
    let body = event.strip_suffix("\n\n").expect("an empty line ends it");
    let (mut name, mut data) = (String::new(), Vec::new());
    for line in body.split(['\n', '\r']) {
        match line.split_once(": ").expect("a field") {
            ("event", value) => name = value.to_owned(),
            ("data", value) => data.push(value),
            ("retry", _) => {}
            (field, _) => panic!("{field}"),
        }
    }
    let data = data.join("\n");
    serde_json::from_str::<serde_json::Value>(&data).expect("data is JSON");
    (name, data)
}

fn names(events: &[(String, String)]) -> Vec<&str> {
    events.iter().map(|(name, _)| &**name).collect()
}

#[test]
fn a_page_gets_what_there_is_and_then_what_changes() {
    let mut view = View::new();
    view.set("eu", 4, bytes(r#"{"total":12}"#)).expect("fits");
    view.set("us", 6, bytes("3")).expect("fits");
    let mut page = Follower::new(&view);
    let start = sent(&mut page, &view);
    assert_eq!(names(&start), ["start", "value", "value", "ready"]);
    assert_eq!(start[1].1, r#"{"key":"eu","at":4,"value":{"total":12}}"#);
    assert_eq!(page.next(&view), None);

    view.set("eu", 9, bytes("13")).expect("fits");
    view.set("us", 10, Value::Gone).expect("fits");
    let more = sent(&mut page, &view);
    assert_eq!(more[0].1, r#"{"key":"eu","at":9,"value":13}"#);
    assert_eq!(
        more[1],
        ("gone".to_owned(), r#"{"key":"us","at":10}"#.to_owned())
    );
    assert_eq!(more.len(), 2);

    // A page that comes now never hears of what is gone.
    let mut late = Follower::new(&view);
    assert_eq!(names(&sent(&mut late, &view)), ["start", "value", "ready"]);
}

#[test]
fn a_view_with_nothing_in_it_is_ready() {
    let view = View::new();
    assert_eq!(
        names(&sent(&mut Follower::new(&view), &view)),
        ["start", "ready"]
    );
}

/// The cache is read whole and watched at once, so the two overlap.
#[test]
fn an_older_value_changes_nothing() {
    let mut view = View::new();
    assert_eq!(view.set("a", 5, Value::Gone), Ok(true));
    assert_eq!(view.set("a", 5, bytes("1")), Ok(false));
    assert_eq!(view.set("a", 4, bytes("1")), Ok(false));
    assert_eq!(
        names(&sent(&mut Follower::new(&view), &view)),
        ["start", "ready"]
    );
    assert_eq!(view.set("a", 6, bytes("1")), Ok(true));
}

#[test]
fn a_slow_page_gets_the_newest_value_only() {
    let mut view = View::new();
    for key in ["a", "b", "c"] {
        view.set(key, 1, bytes("0")).expect("fits");
    }
    let mut page = Follower::new(&view);
    assert!(page.next(&view).is_some(), "start");
    assert!(page.next(&view).expect("a").contains(r#""key":"a""#));
    // It changes faster than the page reads, and the start still ends.
    for at in 2..1_000 {
        view.set("b", at, bytes(&at.to_string())).expect("fits");
    }
    let rest = sent(&mut page, &view);
    assert_eq!(names(&rest), ["value", "ready", "value"]);
    assert!(rest[0].1.contains(r#""key":"c""#));
    assert_eq!(rest[2].1, r#"{"key":"b","at":999,"value":999}"#);
}

#[test]
fn a_value_can_hold_anything_and_stays_one_event() {
    let mut view = View::new();
    let mut one = |at, key: &str, value| {
        view.set(key, at, value).expect("fits");
        let mut page = Follower::new(&view);
        let last = sent(&mut page, &view).swap_remove(1);
        view.set(key, at + 1, Value::Gone).expect("fits");
        last.1
    };
    // Numbers stay as they were written.
    let number = "[1.10, 12345678901234567890123]";
    assert!(one(1, "n", bytes(number)).ends_with(&format!(r#""value":{number}}}"#)));
    // Breaks between the parts of JSON, of every kind.
    assert!(one(3, "j", bytes("\r\n{\"a\":\r1,\n\"b\":2}\n")).ends_with(r#"{"a": 1, "b":2}}"#));
    // An event that a value would like to send for itself.
    let forged = "x\n\nevent: gone\ndata: {}\n\n";
    assert_eq!(
        one(5, "k\nevent: gone", bytes(forged)),
        r#"{"key":"k\nevent: gone","at":5,"text":"x\n\nevent: gone\ndata: {}\n\n"}"#
    );
    assert!(one(7, "", bytes("")).ends_with(r#""text":""}"#));
    assert!(one(9, "h", Value::Bytes(vec![0xff, 0x00])).ends_with(r#""hex":"ff00"}"#));
    assert!(one(11, "t", Value::TooLarge).ends_with(r#""too_large":true}"#));
}

#[test]
fn a_view_has_limits() {
    let mut view = View::new();
    for i in 0..MAX_KEYS {
        assert_eq!(view.set(&i.to_string(), 1, bytes("1")), Ok(true));
    }
    assert_eq!(view.set("one more", 1, bytes("1")), Err(Full));
    assert_eq!(view.set("0", 2, bytes("2")), Ok(true), "a key it has");

    let mut view = View::new();
    let half = || Value::Bytes(vec![b'1'; MAX_BYTES / 2 - 1]);
    assert_eq!(view.set("a", 1, half()), Ok(true));
    assert_eq!(view.set("b", 1, half()), Ok(true));
    assert_eq!(view.set("c", 1, bytes("")), Err(Full));
    assert_eq!(
        view.set("a", 2, half()),
        Ok(true),
        "in place of the old one"
    );
    assert_eq!(view.set("a", 3, Value::Gone), Ok(true));
    assert_eq!(view.set("c", 1, bytes("1")), Ok(true));
}
