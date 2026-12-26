use super::*;

const ENV: &[(&str, &str)] = &[
    ("FELIXD_NODE_ID", "core-2"),
    ("NINELIVES_INCARNATION", ID),
    ("FELIX_BROKERS", "10.0.0.1:5000, core-3.internal:5000"),
    ("FELIX_SERVER_NAME", "broker.internal"),
    ("FELIX_AUTH_TENANT", "cluster"),
    ("FELIX_AUTH_TOKEN_FILE", "/c/token.jwt"),
    ("FELIX_CA_FILE", "/t/cluster.pem"),
    ("FELIX_CLIENT_CERT_FILE", "/c/client.pem"),
    ("FELIX_CLIENT_KEY_FILE", "/c/client.key"),
    ("FELIX_NAMESPACE", ""),
];

const ID: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

fn from(args: &[&str], without: &[&str]) -> Result<Config, String> {
    let env = |key: &str| {
        let (_, value) = ENV.iter().find(|(k, _)| *k == key)?;
        (!without.contains(&key)).then(|| (*value).to_owned())
    };
    Config::from(args.iter().map(|a| (*a).to_owned()), env)
}

#[test]
fn as_the_image_starts_it() {
    let args = [
        "--data",
        "/var/lib/ninelives",
        "--slots",
        "/sys/fs/cgroup/ninelives/vm-driver/children",
        "--port",
        "broker=127.0.0.1:9100",
        "--port",
        "felixd=[::1]:9102",
    ];
    let config = from(&args, &[]).unwrap();
    assert_eq!((&*config.machine, &*config.incarnation), ("core-2", ID));
    assert_eq!(config.places.data, Some("/var/lib/ninelives".into()));
    assert_eq!(
        config.ports.into_iter().collect::<Vec<_>>(),
        [
            (Service::Broker, "127.0.0.1:9100".parse().unwrap()),
            (Service::Felixd, "[::1]:9102".parse().unwrap()),
        ]
    );
    let felix = config.felix.unwrap();
    assert_eq!(felix.brokers.len(), 2);
    assert_eq!(felix.namespace, "system");
    let identity = ("/c/client.pem".into(), "/c/client.key".into());
    assert_eq!(felix.identity, Some(identity));
}

#[test]
fn what_it_does_not_start_with() {
    for (args, why) in [
        (&["--port", "broker=10.0.0.1:9100"][..], "not on loopback"),
        (&["--port", "broker=0.0.0.0:9100"], "not on loopback"),
        (&["--port", "logs=127.0.0.1:1"], "no service is called logs"),
        (&["--port", "broker"], "SERVICE=ADDR"),
        (
            &[
                "--port",
                "felixd=127.0.0.1:1",
                "--port",
                "felixd=127.0.0.1:2",
            ],
            "two ports for felixd",
        ),
        (&["--data"], "--data needs a value"),
        (&["--verbose"], "no argument is called --verbose"),
    ] {
        let got = from(args, &[]).unwrap_err();
        assert!(got.contains(why), "{got}");
    }
    let one = from(&[], &["FELIX_CLIENT_KEY_FILE"]).unwrap_err();
    assert!(one.contains("need each other"), "{one}");
    for missing in ["FELIXD_NODE_ID", "FELIX_CA_FILE", "FELIX_BROKERS"] {
        let got = from(&[], &[missing]).unwrap_err();
        assert_eq!(got, format!("{missing} is not set"));
    }
    let got = from(&[], &["NINELIVES_INCARNATION"]).unwrap_err();
    assert!(got.starts_with("NINELIVES_INCARNATION is not 32"), "{got}");
}

/// To look at a machine's figures there is no need for a cluster.
#[test]
fn printing_needs_no_felix() {
    let config = from(
        &["--print"],
        &["FELIX_BROKERS", "FELIX_CA_FILE", "NINELIVES_INCARNATION"],
    )
    .unwrap();
    assert!(config.felix.is_none());
}

/// A role variant of the image's service gives its ports by the environment,
/// beside or in place of `--port`; a service named twice either way is refused.
#[test]
fn ports_from_the_environment() {
    let with = |ports: &'static str, args: &[&str]| {
        let env = |key: &str| match key {
            "NL_FIGURES_PORTS" => Some(ports.to_owned()),
            _ => ENV
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).to_owned()),
        };
        Config::from(args.iter().map(|a| (*a).to_owned()), env)
    };
    let config = with(
        " broker=127.0.0.1:9100  controlplane=127.0.0.1:9101 ",
        &["--data", "/d"],
    )
    .unwrap();
    let names: Vec<_> = config.ports.keys().map(|s| s.name()).collect();
    assert_eq!(names, ["broker", "controlplane"]);
    let config = with(
        "broker=127.0.0.1:9100",
        &["--port", "vm-driver=127.0.0.1:9102"],
    )
    .unwrap();
    assert_eq!(config.ports.len(), 2);
    assert!(with("", &[]).unwrap().ports.is_empty());
    for (ports, args) in [
        ("broker=127.0.0.1:9100 broker=127.0.0.1:9101", &[][..]),
        (
            "broker=127.0.0.1:9100",
            &["--port", "broker=127.0.0.1:9100"][..],
        ),
        ("broker=10.0.0.1:9100", &[][..]),
        ("broker", &[][..]),
        ("nobody=127.0.0.1:1", &[][..]),
    ] {
        assert!(with(ports, args).is_err(), "{ports}");
    }
}
