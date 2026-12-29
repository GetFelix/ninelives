use serde_json::json;

use super::*;

#[test]
fn as_a_request_writes_them() {
    for json in [
        json!([{"storage": "iscsi", "address": "10.0.0.5:3260"}]),
        json!([{"storage": "ceph", "address": ["10.0.0.11:3300", "10.0.0.12:3300"]}]),
        json!([{"web": "https://models.example/v1/"}, {"web": "https://models.example:8443/"}]),
        json!([{"bucket": "https://s3.example/backups"}]),
        json!([{"cluster": "images-key"}]),
        json!([{"ssh": "vm-web-1"}]),
    ] {
        let targets = Targets::from_json(&json).unwrap();
        assert_eq!(targets.to_json(), json);
        let mut out = crate::codec::Out::new("t");
        targets.write(&mut out);
        let raw = out.done();
        let mut from = crate::codec::In::new(&raw, "t").unwrap();
        assert_eq!(Targets::read(&mut from), Ok(targets));
        from.end().unwrap();
    }
}

#[test]
fn what_is_no_target() {
    let nine: Vec<_> = (1..=9)
        .map(|n| json!({"web": format!("https://{n}.example/")}))
        .collect();
    for json in [
        json!([]),
        json!(nine),
        json!({"cluster": "images-key"}),
        json!(["https://a.example/"]),
        // NFS has no password.
        json!([{"storage": "nfs", "address": "10.0.0.5:2049"}]),
        json!([{"storage": "iscsi", "address": "nas.example:3260"}]),
        json!([{"storage": "iscsi", "address": "10.0.0.5"}]),
        json!([{"storage": "iscsi", "address": "10.0.0.5:3260", "user": "x"}]),
        json!([{"storage": "ceph", "address": []}]),
        json!([{"storage": "ceph", "address": ["10.0.0.1:1", "10.0.0.1:1"]}]),
        json!([{"web": "https://a.example/"}, {"web": "https://a.example/"}]),
        // A key of ours goes nowhere else.
        json!([{"cluster": "images-key"}, {"web": "https://a.example/"}]),
        json!([{"cluster": "Images"}]),
        json!([{"cluster": "a", "web": "https://a.example/"}]),
        json!([{"ssh": ""}]),
        json!([{"ssh": "Web_1"}]),
        json!([{"file": "/etc/shadow"}]),
    ] {
        assert_eq!(Targets::from_json(&json), None, "{json}");
    }
}

/// Two ways to write one address would be two targets, and one that is read in
/// two ways would send the value somewhere else.
#[test]
fn addresses_that_are_read_in_one_way() {
    for url in [
        "http://a.example/",
        "https://A.example/",
        "https://a.example",
        "https://user@a.example/",
        "https://a.example@b.example/",
        "https://a.example:/",
        "https://a.example:0443/",
        "https://a.example:0/",
        "https://a.example:99999/",
        "https://a.example/v1",
        "https://a.example//",
        "https://a.example/../",
        "https://a.example/./",
        "https://a.example/a%2fb/",
        "https://a.example/?q=/",
        "https://a.example/#/",
        "https://a.example\\@b.example/",
        "https://a..example/",
        "https://-a.example/",
        "https:///",
        "https://[::1]/",
        "https://a.example/\u{e9}/",
        &format!("https://a.example/{}/", "x".repeat(1024)),
    ] {
        assert_eq!(Target::web(url), None, "{url}");
    }
    assert_eq!(Target::bucket("https://s3.example/a/"), None);
}
