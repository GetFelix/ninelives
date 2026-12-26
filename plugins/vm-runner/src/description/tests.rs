#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

const EXAMPLE: &str = r#"{"format": 1, "containers": [
   {"name": "ocr", "disk": "c0", "args": ["/usr/bin/ocr", "serve"],
    "env": {"OCR_LANGS": "eng"}, "user": "1000:1000", "dir": "/",
    "volumes": {"data": "/var/lib/ocr"},
    "check": {"http": 8080, "path": "/healthz", "every_s": 10}}],
 "volumes": ["data"],
 "generate": [{"name": "db-password", "bytes": 32,
               "file": "/run/secrets/db-password", "for": ["ocr"]}],
 "answers": [{"what": "reader/text@1", "container": "ocr",
              "method": "POST", "port": 8080, "path": "/v1/ocr",
              "within_ms": 30000}]}"#;

#[test]
fn the_design_s_example_reads() {
    let mut disk = EXAMPLE.as_bytes().to_vec();
    disk.resize(8192, 0);
    let d = Description::read(&disk).unwrap();
    assert_eq!(d.containers[0].user, "1000:1000");
    assert_eq!(d.serials(), ["c0", "v-data"]);
    assert_eq!(d.answers[0].within_ms, 30_000);
}

#[test]
fn a_minimal_one_reads_with_its_defaults() {
    let d = Description::read(
        br#"{"format":1,"containers":[{"name":"pg","disk":"c0","args":["postgres"]}]}"#,
    )
    .unwrap();
    assert_eq!(d.containers[0].dir, "/");
    assert!(d.containers[0].user.is_empty());
    assert!(d.volumes.is_empty());
}

type Change = Box<dyn Fn(&mut serde_json::Value)>;

fn refused(change: &dyn Fn(&mut serde_json::Value)) -> bool {
    let mut v: serde_json::Value = serde_json::from_str(EXAMPLE).unwrap();
    change(&mut v);
    Description::read(serde_json::to_string(&v).unwrap().as_bytes()).is_err()
}

#[test]
fn what_is_refused() {
    let cases: Vec<(&str, Change)> = vec![
        ("format 2", Box::new(|v| v["format"] = 2.into())),
        (
            "an unknown key",
            Box::new(|v| v["privileged"] = true.into()),
        ),
        (
            "an unknown container key",
            Box::new(|v| v["containers"][0]["cap_add"] = "ALL".into()),
        ),
        (
            "no containers",
            Box::new(|v| v["containers"] = serde_json::json!([])),
        ),
        (
            "disk c4",
            Box::new(|v| v["containers"][0]["disk"] = "c4".into()),
        ),
        (
            "no args",
            Box::new(|v| v["containers"][0]["args"] = serde_json::json!([])),
        ),
        (
            "NUL in an arg",
            Box::new(|v| v["containers"][0]["args"][0] = "a\u{0}b".into()),
        ),
        (
            "an env name with =",
            Box::new(|v| v["containers"][0]["env"] = serde_json::json!({"A=B": "x"})),
        ),
        (
            "a relative dir",
            Box::new(|v| v["containers"][0]["dir"] = "srv".into()),
        ),
        (
            "dir with ..",
            Box::new(|v| v["containers"][0]["dir"] = "/srv/../etc".into()),
        ),
        (
            "a volume not the program's",
            Box::new(|v| v["containers"][0]["volumes"] = serde_json::json!({"other": "/x"})),
        ),
        (
            "a volume on /",
            Box::new(|v| v["containers"][0]["volumes"] = serde_json::json!({"data": "/"})),
        ),
        (
            "a user with a space",
            Box::new(|v| v["containers"][0]["user"] = "a b".into()),
        ),
        (
            "a check on port 0",
            Box::new(|v| v["containers"][0]["check"]["http"] = 0.into()),
        ),
        (
            "a check with a query",
            Box::new(|v| v["containers"][0]["check"]["path"] = "/h?x=1".into()),
        ),
        (
            "generate without a volume",
            Box::new(|v| v["volumes"] = serde_json::json!([])),
        ),
        (
            "generate for nobody",
            Box::new(|v| v["generate"][0]["for"] = serde_json::json!(["other"])),
        ),
        (
            "generate 8 bytes",
            Box::new(|v| v["generate"][0]["bytes"] = 8.into()),
        ),
        (
            "an answer's method",
            Box::new(|v| v["answers"][0]["method"] = "CONNECT".into()),
        ),
        (
            "two keys in a path",
            Box::new(|v| v["answers"][0]["path"] = "/{key}/{key}".into()),
        ),
        (
            "a key inside a name",
            Box::new(|v| v["answers"][0]["path"] = "/a{key}".into()),
        ),
        (
            "an answer without a major",
            Box::new(|v| v["answers"][0]["what"] = "reader/text".into()),
        ),
        (
            "a volume name longer than its disk's serial allows",
            Box::new(|v| {
                v["volumes"] = serde_json::json!(["abcdefghijklmnopqrs"]);
                v["containers"][0]["volumes"] = serde_json::json!({"abcdefghijklmnopqrs": "/x"});
                v["generate"] = serde_json::json!([]);
            }),
        ),
        (
            "too many disks",
            Box::new(|v| v["volumes"] = serde_json::json!(["data", "a", "b", "c", "d", "e"])),
        ),
    ];
    for (what, change) in cases {
        assert!(refused(&*change), "{what}");
    }
}

#[test]
fn a_key_that_is_a_whole_name_is_taken() {
    assert!(!refused(
        &|v| v["answers"][0]["path"] = "/v1/ocr/{key}".into()
    ));
}

#[test]
fn empty_or_too_long_is_refused() {
    assert!(Description::read(&[0; 100]).is_err());
    assert!(Description::read(&vec![b' '; MAX_BYTES + 1]).is_err());
}
