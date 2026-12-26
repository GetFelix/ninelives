#![allow(clippy::unwrap_used)]

use serde_json::json;

use super::*;

#[test]
fn a_schedule_reads_and_off_takes_it_away() {
    let s = schedule(&json!({"every_s": 86400, "keep": {"last": 7, "monthly": 6}}))
        .unwrap()
        .unwrap();
    assert_eq!(s.every_s, 86400);
    assert_eq!((s.keep.last, s.keep.daily, s.keep.monthly), (7, 0, 6));
    assert_eq!(schedule(&json!({"off": true})), Ok(None));
}

#[test]
fn a_schedule_that_could_not_run_is_refused() {
    for body in [
        json!({"every_s": 60, "keep": {"last": 1}}),
        json!({"every_s": 86400, "keep": {}}),
        json!({"every_s": 86400, "keep": {"last": 1001}}),
        json!({"every_s": 86400 * 400, "keep": {"last": 1}}),
        json!({"every_s": 86400}),
        json!({"keep": {"last": 1}}),
        json!({"off": false}),
        json!({"off": true, "every_s": 86400}),
        json!({"every_s": 86400, "keep": {"last": 1}, "hourly": 3}),
        json!({"every_s": 86400, "keep": {"last": 1, "yearly": 3}}),
        json!([]),
    ] {
        assert!(schedule(&body).is_err(), "{body}");
    }
}

#[test]
fn a_backup_now_takes_nothing() {
    assert_eq!(now(&json!({})), Ok(()));
    assert_eq!(now(&serde_json::Value::Null), Ok(()));
    assert!(now(&json!({"vm": "web"})).is_err());
}
