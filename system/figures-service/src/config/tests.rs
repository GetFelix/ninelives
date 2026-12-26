use super::*;

const ENV: &[(&str, &str)] = &[
    ("FELIXD_NODE_ID", "core-2"),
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
        "--incarnation",
        ID,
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
        (&[], "--incarnation is not given"),
        (&["--incarnation", &ID[1..]], "32 of 0 to 9"),
        (
            &["--incarnation", "0F1e2d3c4b5a69788796a5b4c3d2e1f0"],
            "32 of 0 to 9",
        ),
        (&["--data"], "--data needs a value"),
        (&["--verbose"], "no argument is called --verbose"),
    ] {
        let got = from(args, &[]).unwrap_err();
        assert!(got.contains(why), "{got}");
    }
    let one = from(&["--incarnation", ID], &["FELIX_CLIENT_KEY_FILE"]).unwrap_err();
    assert!(one.contains("need each other"), "{one}");
    for missing in ["FELIXD_NODE_ID", "FELIX_CA_FILE", "FELIX_BROKERS"] {
        let got = from(&["--incarnation", ID], &[missing]).unwrap_err();
        assert_eq!(got, format!("{missing} is not set"));
    }
}

/// To look at a machine's figures there is no need for a cluster.
#[test]
fn printing_needs_no_felix() {
    let config = from(&["--print"], &["FELIX_BROKERS", "FELIX_CA_FILE"]).unwrap();
    assert!(config.felix.is_none());
}
