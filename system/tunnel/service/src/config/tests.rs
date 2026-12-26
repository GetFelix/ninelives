#![allow(clippy::unwrap_used)]

use super::*;

const ID: &str = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

fn from(args: &[&str], machine: &str) -> Result<Config, String> {
    let env = |key: &str| {
        let value = match key {
            "FELIXD_NODE_ID" => machine,
            "NINELIVES_INCARNATION" => ID,
            "FELIX_BROKERS" => "10.0.0.1:5000",
            "FELIX_SERVER_NAME" => "broker.internal",
            "FELIX_AUTH_TENANT" => "cluster",
            "FELIX_AUTH_TOKEN_FILE" => "/c/token.jwt",
            "FELIX_CA_FILE" => "/t/cluster.pem",
            _ => return None,
        };
        Some(value.to_owned())
    };
    Config::from(args.iter().map(|a| (*a).to_owned()), env)
}

#[test]
fn as_the_image_starts_it() {
    let config = from(&[], "node-2").unwrap();
    assert_eq!((&*config.machine, &*config.incarnation), ("node-2", ID));
    assert_eq!(config.net_bridge, PathBuf::from(SOCKET));
    let config = from(&["--net-bridge", "/x"], "node-2");
    assert_eq!(config.unwrap().net_bridge, PathBuf::from("/x"));
}

#[test]
fn what_it_does_not_start_with() {
    for (args, machine, why) in [
        (&["--net-bridge"][..], "node-2", "needs a value"),
        (&["--port", "1"], "node-2", "no argument is called --port"),
        (&[], "", "not a machine's name"),
        (&[], "a/b", "not a machine's name"),
    ] {
        let said = from(args, machine).unwrap_err();
        assert!(said.contains(why), "{said}");
    }
}
