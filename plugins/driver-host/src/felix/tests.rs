use std::collections::BTreeMap;

use super::*;

fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: BTreeMap<String, String> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |k| map.get(k).cloned()
}

const ALL: [(&str, &str); 5] = [
    ("FELIX_BROKERS", "10.0.0.1:5000, 10.0.0.2:5000"),
    ("FELIX_SERVER_NAME", "felix.internal"),
    ("FELIX_AUTH_TENANT", "ninelives"),
    (
        "FELIX_AUTH_TOKEN_FILE",
        "/var/lib/ninelives/credentials/guest-dhcp/token.jwt",
    ),
    ("FELIX_CA_FILE", "/var/lib/ninelives/credentials/ca.pem"),
];

#[test]
fn the_five_needed() {
    let f = Felix::from_env(env(&ALL)).unwrap();
    assert_eq!(f.brokers.len(), 2);
    assert_eq!(f.server_name, "felix.internal");
    assert_eq!(f.tenant, "ninelives");
    assert!(f.identity.is_none());
    for (missing, _) in ALL {
        let less: Vec<(&str, &str)> = ALL.iter().copied().filter(|(k, _)| *k != missing).collect();
        assert!(Felix::from_env(env(&less)).is_err(), "{missing}");
        let mut empty = less.clone();
        empty.push((missing, ""));
        assert!(Felix::from_env(env(&empty)).is_err(), "{missing} empty");
    }
}

#[test]
fn the_certificate_and_its_key_go_together() {
    let mut both = ALL.to_vec();
    both.push(("FELIX_CLIENT_CERT_FILE", "/c.pem"));
    both.push(("FELIX_CLIENT_KEY_FILE", "/k.pem"));
    let f = Felix::from_env(env(&both)).unwrap();
    assert_eq!(f.identity, Some(("/c.pem".into(), "/k.pem".into())));
    let mut one = ALL.to_vec();
    one.push(("FELIX_CLIENT_CERT_FILE", "/c.pem"));
    assert!(Felix::from_env(env(&one)).is_err());
}

#[test]
fn brokers_that_are_not_addresses() {
    let mut bad = ALL.to_vec();
    bad[0] = ("FELIX_BROKERS", "not an address");
    assert!(Felix::from_env(env(&bad)).is_err());
}

#[test]
fn a_token_file() {
    let dir = std::env::temp_dir().join(format!("nl-driver-host-token-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("token.jwt");
    std::fs::write(&path, "  abc.def.ghi\n").unwrap();
    assert_eq!(read_token(&path).unwrap(), "abc.def.ghi");
    std::fs::write(&path, "\n").unwrap();
    assert!(read_token(&path).is_err());
    assert!(read_token(&dir.join("none")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_node() {
    let env = |host: &'static str, inc: &'static str| {
        move |k: &str| match k {
            "FELIXD_NODE_ID" => Some(host.to_owned()),
            "NINELIVES_INCARNATION" => Some(inc.to_owned()),
            _ => None,
        }
    };
    let n = Node::from_env(env("m1", "0123456789abcdef0123456789abcdef")).unwrap();
    assert_eq!(n.host, "m1");
    assert!(Node::from_env(env("", "0123456789abcdef0123456789abcdef")).is_err());
    assert!(Node::from_env(env("m1", "0123456789ABCDEF0123456789abcdef")).is_err());
    assert!(Node::from_env(env("m1", "0123")).is_err());
}

#[tokio::test]
async fn the_address_others_reach_it_by() {
    let with = |brokers: &'static str| {
        let mut all = ALL.to_vec();
        all[0] = ("FELIX_BROKERS", brokers);
        Felix::from_env(env(&all)).unwrap()
    };
    // Loopback is nobody else's way here.
    assert!(with("127.0.0.1:5000").own_address().await.is_err());
    // A host with no route at all has none, and one with a route says it.
    if let Ok(own) = with("127.0.0.1:5000,192.0.2.1:5000").own_address().await {
        assert!(!own.is_loopback() && !own.is_unspecified(), "{own}");
    }
}
