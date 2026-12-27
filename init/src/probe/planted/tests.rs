use std::ffi::OsString;

use super::{Planted, parse, values};

fn args(a: &[&str]) -> Vec<OsString> {
    a.iter().map(OsString::from).collect()
}

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn parses_file_names_and_program() {
    assert_eq!(
        parse(&args(&[
            "/var/lib/ninelives/felixd/planted.env",
            "FELIXD_NODE_ID,FELIX_BROKERS",
            "/usr/lib/felixd/felixd",
            "agent",
        ])),
        Some(Planted {
            file: "/var/lib/ninelives/felixd/planted.env".to_owned(),
            names: names(&["FELIXD_NODE_ID", "FELIX_BROKERS"]),
            program: names(&["/usr/lib/felixd/felixd", "agent"]),
        })
    );
}

#[test]
fn refuses_what_join_env_would() {
    let base = ["/f", "FELIXD_NODE_ID", "/bin/x"];
    assert!(parse(&args(&base)).is_some());
    for bad in [
        ["f", "FELIXD_NODE_ID", "/bin/x"],
        ["/f", "FELIXD_NODE_ID", "x"],
        ["/f", "", "/bin/x"],
        ["/f", "lower", "/bin/x"],
        ["/f", "A,A", "/bin/x"],
        ["/f", "LD_PRELOAD", "/bin/x"],
        ["/f", "GLIBC_TUNABLES", "/bin/x"],
        // S10 settings come from the image alone.
        ["/f", "FELIX_RAFT_INSECURE_PEERS", "/bin/x"],
        ["/f", "FELIX_BROKER_METRICS_BIND", "/bin/x"],
        ["/f", "FELIX_INTERNAL_TLS_CA", "/bin/x"],
    ] {
        assert_eq!(parse(&args(&bad)), None, "{bad:?}");
    }
    assert_eq!(parse(&args(&["/f", "A"])), None);
}

#[test]
fn reads_listed_values_once() {
    let allowed = names(&["FELIXD_NODE_ID", "FELIX_NODE_ADVERTISE_ADDR"]);
    let text = "# node 2\n\nFELIXD_NODE_ID=node-2\nFELIX_NODE_ADVERTISE_ADDR=10.77.0.12:5001\n";
    assert_eq!(
        values(text, &allowed, |_| false),
        Ok(vec![
            ("FELIXD_NODE_ID".to_owned(), "node-2".to_owned()),
            (
                "FELIX_NODE_ADVERTISE_ADDR".to_owned(),
                "10.77.0.12:5001".to_owned()
            ),
        ])
    );
    assert_eq!(values("", &allowed, |_| false), Ok(vec![]));
}

#[test]
fn refuses_unlisted_repeated_and_configured_names() {
    let allowed = names(&["FELIXD_NODE_ID"]);
    for (text, why) in [
        ("FELIXD_NODE_ID", "not NAME=VALUE"),
        ("HOME=/", "not listed"),
        ("FELIXD_NODE_ID=a\nFELIXD_NODE_ID=b", "again"),
        ("FELIXD_NODE_ID=a\0b", "NUL"),
    ] {
        let e = values(text, &allowed, |_| false).unwrap_err();
        assert!(e.contains(why), "{text:?}: {e}");
    }
    let e = values("FELIXD_NODE_ID=a", &allowed, |n| n == "FELIXD_NODE_ID").unwrap_err();
    assert!(e.contains("already gives"), "{e}");
    let big = format!("FELIXD_NODE_ID={}", "x".repeat(super::MAX_BYTES));
    assert!(values(&big, &allowed, |_| false).is_err());
}

#[test]
fn the_wait_list_takes_addresses_and_ports_only() {
    let addrs = super::wait_list("10.77.0.11:9444, 10.77.0.12:9444,").expect("a list");
    assert_eq!(addrs.len(), 2);
    assert_eq!(addrs[0].port(), 9444);
    assert_eq!(super::wait_list("").map(|a| a.len()), Some(0));
    assert!(super::wait_list("10.77.0.11").is_none());
    assert!(super::wait_list("broker-1:9444").is_none());
}

/// Every service of the test image that starts through this probe gives it
/// arguments it takes: a rule on settings that refuses one of their names
/// would leave the smoke test's Felix restarting for ever.
#[test]
fn takes_the_test_images_own_arguments() {
    let config: toml::Table = include_str!("../../../../images/test/init.toml")
        .parse()
        .unwrap();
    let started: Vec<Vec<OsString>> = config["service"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s.get("exec")?.as_array())
        .filter(|exec| exec.get(2).and_then(|a| a.as_str()) == Some("planted"))
        .map(|exec| {
            exec.iter()
                .skip(3)
                .map(|a| OsString::from(a.as_str().unwrap()))
                .collect()
        })
        .collect();
    assert_eq!(started.len(), 3);
    for args in started {
        assert!(parse(&args).is_some(), "{args:?}");
    }
}
