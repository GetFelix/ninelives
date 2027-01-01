use std::collections::HashMap;

use super::*;

fn base_env() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("NINELIVES_ISSUERS", "10.0.0.10:7443,10.0.0.11:7443"),
        ("NINELIVES_ISSUER_NAME", "issuer.cluster.local"),
        ("FELIX_BROKERS", "10.0.0.1:5000"),
        ("FELIX_SERVER_NAME", "brokers.cluster.local"),
        ("FELIX_AUTH_TENANT", "cluster"),
        (
            "FELIX_AUTH_TOKEN_FILE",
            "/var/lib/ninelives/credentials/security-relay/token.jwt",
        ),
        ("FELIX_CA_FILE", "/var/lib/ninelives/trust/cluster.pem"),
        (
            "FELIX_CLIENT_CERT_FILE",
            "/var/lib/ninelives/credentials/security-relay/client.pem",
        ),
        (
            "FELIX_CLIENT_KEY_FILE",
            "/var/lib/ninelives/credentials/security-relay/client.key",
        ),
    ])
}

#[test]
fn parses_production_args_and_defaults_namespace_to_security() {
    let env = base_env();
    let cfg = Config::from(
        [
            "--credentials".to_owned(),
            "/var/lib/ninelives/credentials/security-relay".to_owned(),
            "--trust".to_owned(),
            "/var/lib/ninelives/trust".to_owned(),
        ],
        |k| env.get(k).map(|v| (*v).to_owned()),
    )
    .unwrap();
    assert_eq!(cfg.felix.namespace, "security");
    assert_eq!(cfg.issuer_name, "issuer.cluster.local");
    assert_eq!(cfg.issuers, ["10.0.0.10:7443", "10.0.0.11:7443"]);
    assert_eq!(cfg.interval, Duration::from_secs(DEFAULT_INTERVAL_SECS));
    assert!(cfg.operator_cert().ends_with("operator.pem"));
    assert!(cfg.operator_key().ends_with("operator.key"));
    assert!(cfg.log_key_path().ends_with("log-key.spki"));
    assert!(cfg.issuer_root_path().ends_with("issuer-root.sha256"));
}

#[test]
fn rejects_missing_flags_and_out_of_range_interval() {
    let env = base_env();
    assert!(Config::from([], |k| env.get(k).map(|v| (*v).to_owned())).is_err());
    assert!(
        Config::from(
            [
                "--credentials".to_owned(),
                "/c".to_owned(),
                "--trust".to_owned(),
                "/t".to_owned(),
                "--interval-secs".to_owned(),
                "0".to_owned(),
            ],
            |k| env.get(k).map(|v| (*v).to_owned()),
        )
        .is_err()
    );
    assert!(
        Config::from(
            [
                "--credentials".to_owned(),
                "/c".to_owned(),
                "--trust".to_owned(),
                "/t".to_owned(),
                "--unknown".to_owned(),
            ],
            |k| env.get(k).map(|v| (*v).to_owned()),
        )
        .is_err()
    );
}

#[test]
fn parse_hex_32_and_read_log_key_round_trip() {
    let hex = "ab".repeat(32);
    assert_eq!(parse_hex_32(&hex).unwrap(), [0xab; 32]);
    assert!(parse_hex_32("short").is_err());
    assert!(parse_hex_32(&"zz".repeat(32)).is_err());

    let dir = std::env::temp_dir().join(format!("nl-sec-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let raw_path = dir.join("raw.spki");
    let raw = [0x42u8; SPKI_LEN];
    std::fs::write(&raw_path, raw).unwrap();
    assert_eq!(read_log_key(&raw_path).unwrap(), raw);

    let hex_path = dir.join("hex.spki");
    let hex_spki: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&hex_path, format!("{hex_spki}\n")).unwrap();
    assert_eq!(read_log_key(&hex_path).unwrap(), raw);

    let _ = std::fs::remove_dir_all(&dir);
}
