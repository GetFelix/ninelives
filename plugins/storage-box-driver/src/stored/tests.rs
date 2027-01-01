use std::net::SocketAddr;

use nl_machine_felix::credentials::Told;
use serde_json::json;

use super::*;

const BOX: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)),
    3260,
);

fn by() -> By {
    By {
        user: "nl".to_owned(),
        credential: "nas-login".to_owned(),
        volume: "v12".to_owned(),
    }
}

/// What a core machine says: each version's state and the box it is for.
fn told(versions: &[(u32, &str, &str)]) -> Told {
    let record = |&(version, state, at): &(u32, &str, &str)| {
        let of = json!({"format": 1, "type": "credential.version", "state": state,
            "for": [{"storage": "iscsi", "address": at}]});
        (format!("nas-login/{version}/core-1"), of)
    };
    let all: Vec<_> = versions.iter().map(record).collect();
    let all = all
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_string().into_bytes()));
    all.collect()
}

fn told_ceph(versions: &[(u32, &str, &[&str])]) -> Told {
    let record = |&(version, state, mons): &(u32, &str, &[&str])| {
        let of = json!({"format": 1, "type": "credential.version", "state": state,
            "for": [{"storage": "ceph", "address": mons}]});
        (format!("ceph-vms/{version}/core-1"), of)
    };
    let all: Vec<_> = versions.iter().map(record).collect();
    let all = all
        .iter()
        .map(|(k, v)| (k.as_str(), v.to_string().into_bytes()));
    all.collect()
}

#[test]
fn a_password_is_asked_for_once_for_each_version() {
    let at = "10.0.0.5:3260";
    let target = Target::Iscsi(BOX);
    let one = told(&[(1, "in_use", at)]);
    let here = (1, b"once-upon-a".to_vec());
    let used = || Ok(Do::Use(b"once-upon-a".to_vec()));
    assert_eq!(what(Ok(&one), None, &by(), &target), Ok(Do::Ask(1)));
    assert_eq!(what(Ok(&one), Some(&here), &by(), &target), used());
    let two = told(&[(1, "in_use", at), (2, "in_use", at), (3, "waits", at)]);
    assert_eq!(what(Ok(&two), Some(&here), &by(), &target), Ok(Do::Ask(2)));
    // The newest is for another box.
    let other = told(&[(1, "in_use", at), (2, "in_use", "10.0.0.9:3260")]);
    assert_eq!(what(Ok(&other), Some(&here), &by(), &target), used());
    // While the log is away, a box that restarted still gets the one we have.
    assert_eq!(what(Err("no broker"), Some(&here), &by(), &target), used());
    let why = what(Err("no broker"), None, &by(), &target).unwrap_err();
    assert!(why.contains("no broker"), "{why}");
    // One that somebody ended isn't used any more.
    for gone in [told(&[(1, "ended", at)]), Told::default()] {
        let why = what(Ok(&gone), Some(&here), &by(), &target).unwrap_err();
        assert!(
            why.contains("fx credential set nas-login --for iscsi=10.0.0.5:3260"),
            "{why}"
        );
    }
}

#[test]
fn ceph_key_is_bound_to_canonical_monitors_and_rotates() {
    let mons: Vec<SocketAddr> = vec![
        "10.10.0.12:3300".parse().unwrap(),
        "10.10.0.11:3300".parse().unwrap(),
    ];
    let target = Target::ceph(mons).unwrap();
    let ceph_by = By {
        user: "nl-vms".to_owned(),
        credential: "ceph-vms".to_owned(),
        volume: "v12".to_owned(),
    };
    let v1 = told_ceph(&[(1, "in_use", &["10.10.0.11:3300", "10.10.0.12:3300"])]);
    let cached = (1, b"AQABkeyV1==".to_vec());

    assert_eq!(what(Ok(&v1), None, &ceph_by, &target), Ok(Do::Ask(1)));
    assert_eq!(
        what(Ok(&v1), Some(&cached), &ceph_by, &target),
        Ok(Do::Use(b"AQABkeyV1==".to_vec()))
    );

    // Rotating to v2 asks for v2; a v3 bound to a different monitor set is ignored.
    let rotated = told_ceph(&[
        (1, "in_use", &["10.10.0.11:3300", "10.10.0.12:3300"]),
        (2, "in_use", &["10.10.0.11:3300", "10.10.0.12:3300"]),
        (3, "in_use", &["10.20.0.11:3300"]),
    ]);
    assert_eq!(
        what(Ok(&rotated), Some(&cached), &ceph_by, &target),
        Ok(Do::Ask(2))
    );

    // Revoked key produces an actionable `fx credential set ... --for ceph=...` hint.
    let ended = told_ceph(&[(1, "ended", &["10.10.0.11:3300", "10.10.0.12:3300"])]);
    let err = what(Ok(&ended), Some(&cached), &ceph_by, &target).unwrap_err();
    assert!(
        err.contains("fx credential set ceph-vms --for ceph=10.10.0.11:3300,10.10.0.12:3300"),
        "{err}"
    );
}
