#![allow(clippy::unwrap_used)]

use super::*;

const ENV: &[(&str, &str)] = &[
    ("FELIX_BROKERS", "10.0.0.1:5000, core-3.internal:5000"),
    ("FELIX_SERVER_NAME", "broker.internal"),
    ("FELIX_AUTH_TENANT", "cluster"),
    ("FELIX_AUTH_TOKEN_FILE", "/c/token.jwt"),
    ("FELIX_CA_FILE", "/t/cluster.pem"),
    ("FELIX_CLIENT_CERT_FILE", "/c/client.pem"),
    ("FELIX_CLIENT_KEY_FILE", "/c/client.key"),
    ("FELIX_NAMESPACE", ""),
];

fn without(missing: &[&str]) -> Result<Felix, String> {
    Felix::from(|key| {
        let (_, value) = ENV.iter().find(|(k, _)| *k == key)?;
        (!missing.contains(&key)).then(|| (*value).to_owned())
    })
}

#[test]
fn from_the_environment() {
    let felix = without(&[]).unwrap();
    assert_eq!(felix.brokers.len(), 2);
    assert_eq!(felix.namespace, "system");
    let identity = ("/c/client.pem".into(), "/c/client.key".into());
    assert_eq!(felix.identity, Some(identity));
    let none = without(&["FELIX_CLIENT_CERT_FILE", "FELIX_CLIENT_KEY_FILE"]);
    assert_eq!(none.unwrap().identity, None);
    let why = without(&["FELIX_CLIENT_KEY_FILE"]).unwrap_err();
    assert!(why.contains("need each other"), "{why}");
    for must in ENV.iter().take(5) {
        assert_eq!(
            without(&[must.0]).unwrap_err(),
            format!("{} is not set", must.0)
        );
    }
}

#[test]
fn an_incarnation_is_32_digits() {
    let id = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let read = |id: &str| incarnation(|key| (key == INCARNATION).then(|| id.to_owned()));
    assert_eq!(read(id), Ok(id.to_owned()));
    for bad in ["", &id[1..], &id.to_uppercase()] {
        assert!(read(bad).is_err(), "{bad}");
    }
    assert!(incarnation(|_| None).is_err());
}

#[test]
fn a_log_line_is_printable() {
    assert_eq!(
        log_line("nl-x", "a\u{1b}[1m\u{e9}\nb"),
        "nl-x: a\\u{1b}[1m\\u{e9}\nb\n"
    );
}

#[test]
fn the_token_is_read_anew() {
    let file = std::env::temp_dir().join(format!("nl-token-{}", std::process::id()));
    for (written, token) in [("one\n", "one"), ("two", "two")] {
        std::fs::write(&file, written).unwrap();
        assert_eq!(read_token(&file).unwrap(), token);
    }
    for bad in ["", " \n", &"x".repeat(MAX_TOKEN + 1)] {
        std::fs::write(&file, bad).unwrap();
        let why = read_token(&file).unwrap_err().to_string();
        assert!(why.ends_with("holds no token"), "{why}");
    }
    std::fs::remove_file(&file).unwrap();
}
