//! S10's settings in a service's environment: each rule has a test that
//! seeds one violation into the valid config and expects that problem.

use crate::config::tests::VALID;
use crate::config::{Problems, load};

/// The control plane, set up as S10 lists: accepted.
const CONTROLPLANE: &str = r#"env = { FELIX_RAFT_TLS_CERT = "/c/raft.pem", FELIX_RAFT_TLS_KEY = "/c/raft.key", FELIX_RAFT_TLS_CA = "/t/raft.pem", FELIX_CONTROLPLANE_TLS_CERT = "/c/api.pem", FELIX_CONTROLPLANE_TLS_KEY = "/c/api.key", FELIX_CONTROLPLANE_TLS_CLIENT_CA = "/t/client.pem", FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = "true", FELIX_CONTROLPLANE_METRICS_BIND = "127.0.0.1:9101" }"#;

/// The broker, set up as S10 lists: accepted.
const BROKER: &str = r#"env = { FELIX_INTERNAL_TLS_CERT = "/c/peer.pem", FELIX_INTERNAL_TLS_KEY = "/c/peer.key", FELIX_INTERNAL_TLS_CA = "/t/peer.pem", FELIX_BOOTSTRAP_TLS_CERT = "/c/boot.pem", FELIX_BOOTSTRAP_TLS_KEY = "/c/boot.key", FELIX_BOOTSTRAP_TLS_CLIENT_CA = "/t/boot.pem", FELIX_BROKER_METRICS_BIND = "127.0.0.1:9100" }"#;

/// VALID with each Felix service given `controlplane` and `broker` as its
/// `env` line.
fn config(controlplane: &str, broker: &str) -> String {
    let cp = "exec = [\"/usr/lib/felix/felix-controlplane\"]";
    let b = "exec = [\"/usr/lib/felix/felix-broker\"]";
    assert_eq!(VALID.matches(cp).count(), 1);
    assert_eq!(VALID.matches(b).count(), 1);
    VALID
        .replacen(cp, &format!("{cp}\n{controlplane}"), 1)
        .replacen(b, &format!("{b}\n{broker}"), 1)
}

/// The control plane's settings with `from` changed to `to`.
fn cp(from: &str, to: &str) -> String {
    assert_eq!(CONTROLPLANE.matches(from).count(), 1, "`{from}`");
    config(&CONTROLPLANE.replacen(from, to, 1), BROKER)
}

/// The broker's settings with `from` changed to `to`.
fn broker(from: &str, to: &str) -> String {
    assert_eq!(BROKER.matches(from).count(), 1, "`{from}`");
    config(CONTROLPLANE, &BROKER.replacen(from, to, 1))
}

fn refused(text: &str, want: &str) {
    match load(text.as_bytes()) {
        Ok(_) => panic!("accepted, expected a problem containing `{want}`"),
        Err(Problems(found)) => assert!(
            found.iter().any(|f| f.contains(want)),
            "no problem contains `{want}`; got {found:#?}"
        ),
    }
}

#[test]
fn the_settings_s10_lists_are_accepted() {
    if let Err(Problems(found)) = load(config(CONTROLPLANE, BROKER).as_bytes()) {
        panic!("{found:#?}");
    }
}

#[test]
fn a_never_set_setting_is_refused_at_any_value_in_either_list() {
    for name in super::NEVER_SET {
        refused(
            &broker(
                "FELIX_BROKER_METRICS_BIND",
                &format!("{name} = \"false\", FELIX_BROKER_METRICS_BIND"),
            ),
            &format!("`{name}` is never set"),
        );
    }
    refused(
        &VALID.replacen(
            "\"FELIX_BROKERS\", ",
            "\"FELIX_BROKERS\", \"FELIX_CONTROLPLANE_LEGACY_UNSCOPED_GROUPS\", ",
            1,
        ),
        "`FELIX_CONTROLPLANE_LEGACY_UNSCOPED_GROUPS` is never set",
    );
}

/// S20: the bootstrap listener takes its token on loopback only, wherever
/// in the config it is set.
#[test]
fn the_bootstrap_listener_is_on_loopback_only() {
    let bind = |at: &str| {
        cp(
            "FELIX_CONTROLPLANE_METRICS_BIND",
            &format!("FELIX_BOOTSTRAP_BIND_ADDR = \"{at}\", FELIX_CONTROLPLANE_METRICS_BIND"),
        )
    };
    if let Err(Problems(found)) = load(bind("127.0.0.1:9095").as_bytes()) {
        panic!("{found:#?}");
    }
    for at in [
        "0.0.0.0:9095",
        "10.0.0.5:9095",
        "127.0.0.1:0",
        "localhost:9095",
    ] {
        refused(
            &bind(at),
            &format!("`FELIX_BOOTSTRAP_BIND_ADDR` must be a loopback address and port, not `{at}`"),
        );
    }
    refused(
        &VALID.replacen(
            "\"FELIX_BROKERS\", ",
            "\"FELIX_BROKERS\", \"FELIX_BOOTSTRAP_BIND_ADDR\", ",
            1,
        ),
        "`FELIX_BOOTSTRAP_BIND_ADDR` is an S10 setting and comes from the image",
    );
}

#[test]
fn an_s10_setting_never_comes_from_the_join() {
    for name in [
        "FELIX_BROKER_METRICS_BIND",
        super::BIND_SUBJECT,
        "FELIX_INTERNAL_TLS_CA",
    ] {
        refused(
            &VALID.replacen(
                "\"FELIX_BROKERS\", ",
                &format!("\"FELIX_BROKERS\", \"{name}\", "),
                1,
            ),
            &format!("`{name}` is an S10 setting and comes from the image"),
        );
    }
}

#[test]
fn a_listener_with_a_certificate_needs_its_client_ca() {
    refused(
        &broker("FELIX_INTERNAL_TLS_CA = \"/t/peer.pem\", ", ""),
        "`FELIX_INTERNAL_TLS_CERT` without `FELIX_INTERNAL_TLS_CA`",
    );
    refused(
        &broker("FELIX_BOOTSTRAP_TLS_CLIENT_CA = \"/t/boot.pem\", ", ""),
        "`FELIX_BOOTSTRAP_TLS_CERT` without `FELIX_BOOTSTRAP_TLS_CLIENT_CA`",
    );
    refused(
        &cp("FELIX_RAFT_TLS_CA = \"/t/raft.pem\", ", ""),
        "`FELIX_RAFT_TLS_CERT` without `FELIX_RAFT_TLS_CA`",
    );
    refused(
        &cp(
            "FELIX_CONTROLPLANE_TLS_CLIENT_CA = \"/t/client.pem\", FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = \"true\", ",
            "",
        ),
        "`FELIX_CONTROLPLANE_TLS_CERT` without `FELIX_CONTROLPLANE_TLS_CLIENT_CA`",
    );
}

#[test]
fn only_the_two_client_ca_settings_name_the_people_bundle() {
    let bundle = "/var/lib/ninelives/trust/client-ca.pem";
    // The API's client CA and a broker's client listener's: accepted.
    let ok = config(
        &CONTROLPLANE.replacen("/t/client.pem", bundle, 1),
        &BROKER.replacen(
            "FELIX_BROKER_METRICS_BIND",
            &format!("FELIX_TLS_CLIENT_CA = \"{bundle}\", FELIX_BROKER_METRICS_BIND"),
            1,
        ),
    );
    if let Err(Problems(found)) = load(ok.as_bytes()) {
        panic!("{found:#?}");
    }
    // Anywhere else, a listener or a client would trust a person.
    for (name, at) in [
        ("FELIX_INTERNAL_TLS_CA", "/t/peer.pem"),
        ("FELIX_BOOTSTRAP_TLS_CLIENT_CA", "/t/boot.pem"),
    ] {
        refused(
            &broker(at, bundle),
            &format!("`{name}` names `trust/client-ca.pem`"),
        );
    }
    refused(
        &cp("/t/raft.pem", bundle),
        "`FELIX_RAFT_TLS_CA` names `trust/client-ca.pem`",
    );
    refused(
        &broker(
            "FELIX_BROKER_METRICS_BIND",
            &format!("SSL_CERT_FILE = \"{bundle}\", FELIX_BROKER_METRICS_BIND"),
        ),
        "`SSL_CERT_FILE` names `trust/client-ca.pem`",
    );
}

#[test]
fn a_control_plane_client_ca_binds_the_subject() {
    refused(
        &cp(
            "FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = \"true\", ",
            "",
        ),
        "needs `FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = \"true\"`",
    );
    refused(
        &cp("BIND_SUBJECT = \"true\"", "BIND_SUBJECT = \"1\""),
        "needs `FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = \"true\"`",
    );
    // Without a client CA, a value other than "true" is still refused.
    refused(
        &broker(
            "FELIX_BROKER_METRICS_BIND",
            "FELIX_CONTROLPLANE_TLS_CLIENT_CERT_BIND_SUBJECT = \"false\", FELIX_BROKER_METRICS_BIND",
        ),
        "must be \"true\"",
    );
}

#[test]
fn metrics_listen_on_loopback_only() {
    for bad in [
        "0.0.0.0:9100",
        "10.0.0.5:9100",
        "[::]:9100",
        "127.0.0.1:0",
        "localhost:9100",
        "127.0.0.1",
    ] {
        refused(
            &broker("127.0.0.1:9100", bad),
            &format!(
                "`FELIX_BROKER_METRICS_BIND` must be a loopback address and port, not `{bad}`"
            ),
        );
    }
    for good in ["127.0.0.2:9100", "[::1]:9100"] {
        let text = broker("127.0.0.1:9100", good);
        if let Err(Problems(found)) = load(text.as_bytes()) {
            panic!("{good}: {found:#?}");
        }
    }
}
