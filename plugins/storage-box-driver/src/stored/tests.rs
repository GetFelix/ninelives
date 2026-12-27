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

#[test]
fn a_password_is_asked_for_once_for_each_version() {
    let at = "10.0.0.5:3260";
    let one = told(&[(1, "in_use", at)]);
    let here = (1, b"once-upon-a".to_vec());
    let used = || Ok(Do::Use(b"once-upon-a".to_vec()));
    assert_eq!(what(Ok(&one), None, &by(), BOX), Ok(Do::Ask(1)));
    assert_eq!(what(Ok(&one), Some(&here), &by(), BOX), used());
    let two = told(&[(1, "in_use", at), (2, "in_use", at), (3, "waits", at)]);
    assert_eq!(what(Ok(&two), Some(&here), &by(), BOX), Ok(Do::Ask(2)));
    // The newest is for another box.
    let other = told(&[(1, "in_use", at), (2, "in_use", "10.0.0.9:3260")]);
    assert_eq!(what(Ok(&other), Some(&here), &by(), BOX), used());
    // While the log is away, a box that restarted still gets the one we have.
    assert_eq!(what(Err("no broker"), Some(&here), &by(), BOX), used());
    let why = what(Err("no broker"), None, &by(), BOX).unwrap_err();
    assert!(why.contains("no broker"), "{why}");
    // One that somebody ended isn't used any more.
    for gone in [told(&[(1, "ended", at)]), Told::default()] {
        let why = what(Ok(&gone), Some(&here), &by(), BOX).unwrap_err();
        assert!(
            why.contains("fx credential set nas-login --for iscsi=10.0.0.5:3260"),
            "{why}"
        );
    }
}
