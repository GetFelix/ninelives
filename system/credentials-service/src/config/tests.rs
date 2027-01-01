use super::*;

const ENV: &[(&str, &str)] = &[
    ("FELIXD_NODE_ID", "core-1"),
    ("NINELIVES_INCARNATION", "0102030405060708090a0b0c0d0e0f10"),
    ("NINELIVES_ISSUER_NAME", "issuer.home.example"),
    ("FELIX_CONTROLPLANE_URL", "https://10.0.0.1:8443/"),
    ("FELIX_BROKERS", "10.0.0.1:5000"),
    ("FELIX_SERVER_NAME", "broker.internal"),
    ("FELIX_AUTH_TENANT", "cluster"),
    ("FELIX_AUTH_TOKEN_FILE", "/c/token.jwt"),
    ("FELIX_CA_FILE", "/t/cluster.pem"),
];
const ARGS: &[&str] = &["--certificates", "/c", "--trust", "/t", "--state", "/s"];

fn read(args: &[&str], set: Option<(&str, &str)>) -> Result<Config, String> {
    Config::from(args.iter().map(|arg| (*arg).to_owned()), |key| {
        let ours = ENV.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        let set = set.filter(|(k, _)| *k == key).map(|(_, v)| v);
        set.or(ours).map(str::to_owned)
    })
}

#[test]
fn what_it_is_started_with() {
    let config = read(ARGS, None).unwrap();
    let id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    assert_eq!(config.incarnation, id);
    assert_eq!(config.control, "10.0.0.1:8443".parse().unwrap());
    assert_eq!(config.state, PathBuf::from("/s"));
    assert_eq!(config.initial_book, None);
    let with_book = read(
        &[ARGS, &["--initial-book", "/b/book.signed"]].concat(),
        None,
    )
    .unwrap();
    assert_eq!(
        with_book.initial_book,
        Some(PathBuf::from("/b/book.signed"))
    );
    assert!(read(&ARGS[2..], None).is_err());
    assert!(read(&ARGS[..5], None).is_err());
    assert!(read(&[ARGS, &["--help"]].concat(), None).is_err());
    for (key, value) in [
        ("FELIXD_NODE_ID", ""),
        ("NINELIVES_INCARNATION", "1"),
        ("FELIX_CONTROLPLANE_URL", "http://10.0.0.1:8443"),
        ("FELIX_CONTROLPLANE_URL", "https://control.internal:8443"),
    ] {
        assert!(read(ARGS, Some((key, value))).is_err(), "{key}");
    }
}
