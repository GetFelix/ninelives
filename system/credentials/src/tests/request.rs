use serde_json::{Value, json};

use super::*;
use crate::cert::Untrusted;
use crate::request::Signed;

fn request(version: u32, does: Does) -> Request {
    Request {
        name: nas(),
        version,
        does,
    }
}

fn all() -> Vec<Request> {
    let web = Target::web("https://models.example/v1/").unwrap();
    vec![
        request(
            3,
            Does::Set {
                targets: targets(&[iscsi(BOX), web]),
                sealed: [7; 32],
                note: "from the box's page".to_owned(),
            },
        ),
        request(3, set(7, &[iscsi(BOX)])),
        request(
            1,
            Does::Make {
                targets: targets(&[Target::cluster("images-key").unwrap()]),
                bytes: 32,
            },
        ),
        request(2, Does::End),
        request(2, Does::Delete),
    ]
}

/// It goes over the log as JSON and is still what the person signed.
#[test]
fn a_person_asks() {
    let cluster = Cluster::new();
    let (alice, root) = (cluster.person("a11ce"), cluster.people_root());
    for request in all() {
        let kind = request.kind();
        let body = request.clone().sign(&alice, NOW).unwrap().to_body();
        let body: Value = serde_json::from_str(&body.to_string()).unwrap();
        let signed = Signed::from_body(kind, nas(), &body).unwrap();
        let checked = signed.check(&root, NOW + 60).unwrap();
        assert_eq!(checked.request(), &request);
        assert_eq!(checked.by(), "a11ce");
    }
}

/// C7: what a storage machine changes on the log is no longer signed.
#[test]
fn a_request_that_was_changed_on_the_log() {
    let cluster = Cluster::new();
    let (alice, root) = (cluster.person("a11ce"), cluster.people_root());
    let body = |request: Request| request.sign(&alice, NOW).unwrap().to_body();
    let check = |kind: &str, name: Name, body: &Value| {
        let signed = Signed::from_body(kind, name, body).unwrap();
        signed.check(&root, NOW).map(|_| ())
    };
    let bad = Err(Untrusted::Signature);
    let set = body(all().remove(0));
    let kind = "ninelives:credential/set@1";
    assert_eq!(check(kind, nas(), &set), Ok(()));
    assert_eq!(check(kind, name("home/other/nas-login"), &set), bad);
    for (key, value) in [
        ("version", json!(4)),
        ("sealed", json!("08".repeat(32))),
        (
            "for",
            json!([{"storage": "iscsi", "address": "10.0.0.6:3260"}]),
        ),
        ("note", json!("call this number")),
    ] {
        let mut other = set.clone();
        other[key] = value;
        assert_eq!(check(kind, nas(), &other), bad, "{key}");
    }
    let end = body(request(2, Does::End));
    assert_eq!(check("ninelives:credential/delete@1", nas(), &end), bad);
}

#[test]
fn who_can_sign() {
    let cluster = Cluster::new();
    let root = cluster.people_root();
    let uri = "felix:principal:a11ce";
    let leaf = |from, to| certs::Leaf::uri(uri, from, to);
    let ask = |by: &Signer, time| {
        let signed = request(2, Does::End).sign(by, time).unwrap();
        signed.check(&root, NOW).map(|checked| checked.by)
    };
    let people = &cluster.people;
    let certificate = Err(Untrusted::Certificate);
    let good = leaf(NOW - HOUR, NOW + HOUR);
    assert_eq!(ask(&people.signer(&good), NOW), Ok("a11ce".to_owned()));
    let ran_out = leaf(NOW - 13 * HOUR, NOW - HOUR);
    assert_eq!(ask(&people.signer(&ran_out), NOW - 2 * HOUR), certificate);
    let early = leaf(NOW + HOUR, NOW + 2 * HOUR);
    assert_eq!(ask(&people.signer(&early), NOW), certificate);
    let elsewhere = cluster.credentials.signer(&good);
    assert_eq!(ask(&elsewhere, NOW), certificate, "another root");
    let server = leaf(NOW - HOUR, NOW + HOUR).for_a_server();
    assert_eq!(ask(&people.signer(&server), NOW), certificate);
    let stolen = people.signer_with_another_key(&good);
    assert_eq!(ask(&stolen, NOW), Err(Untrusted::Signature));

    let named = [
        certs::Leaf::dns("core-1", NOW - HOUR, NOW + HOUR),
        leaf(NOW - HOUR, NOW + HOUR).and_dns("core-1"),
        certs::Leaf::uri("https://a11ce", NOW - HOUR, NOW + HOUR),
    ];
    for leaf in named {
        assert_eq!(ask(&people.signer(&leaf), NOW), Err(Untrusted::Name));
    }
    let alice = people.signer(&good);
    assert!(ask(&alice, NOW + 300).is_ok(), "a clock that is ahead");
    assert_eq!(ask(&alice, NOW + 301), Err(Untrusted::Time));
}

#[test]
fn what_is_no_request() {
    let alice = Cluster::new().person("a11ce");
    let long = Does::Set {
        targets: targets(&[iscsi(BOX)]),
        sealed: [7; 32],
        note: "é".repeat(201),
    };
    let make = |bytes| Does::Make {
        targets: targets(&[iscsi(BOX)]),
        bytes,
    };
    for bad in [
        request(0, Does::End),
        request(1, long),
        request(1, make(15)),
        request(1, make(65)),
        Request {
            name: name("home/default/NAS"),
            ..request(1, Does::End)
        },
    ] {
        assert_eq!(bad.sign(&alice, NOW), None);
    }

    let kind = "ninelives:credential/set@1";
    let good = all().remove(0).sign(&alice, NOW).unwrap().to_body();
    assert!(Signed::from_body(kind, nas(), &good).is_some());
    assert_eq!(
        Signed::from_body("ninelives:vm/create@1", nas(), &good),
        None
    );
    assert_eq!(Signed::from_body(kind, nas(), &json!([])), None);
    for key in ["version", "for", "sealed", "signature"] {
        let mut other = good.clone();
        other.as_object_mut().unwrap().remove(key);
        assert_eq!(Signed::from_body(kind, nas(), &other), None, "{key}");
    }
    for (key, value) in [
        ("value", json!("hunter2")),
        ("version", json!(1.5)),
        ("version", json!(1_u64 << 32)),
        ("sealed", json!("07".repeat(31))),
        ("sealed", json!("0A".repeat(32))),
        ("signature", json!("00")),
        ("signature", json!("zz")),
        ("note", json!("")),
        ("note", json!(7)),
    ] {
        let mut other = good.clone();
        other[key] = value;
        assert_eq!(Signed::from_body(kind, nas(), &other), None, "{key}");
    }
}
