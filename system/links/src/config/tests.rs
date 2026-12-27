use std::path::Path;

use super::*;

const FILE: &str = "\
# the cluster's store
endpoint s3.example.net
region us-east-1
bucket ninelives
prefix cluster-a
access-key-file DIR/access
secret-key-file DIR/secret
images-key-file DIR/images
";

fn env(key: &str) -> Option<String> {
    let value = match key {
        "FELIX_BROKERS" => "127.0.0.1:5000",
        "FELIX_SERVER_NAME" => "broker",
        "FELIX_AUTH_TENANT" => "cluster",
        "FELIX_AUTH_TOKEN_FILE" | "FELIX_CA_FILE" => "/run/x",
        "FELIX_CLIENT_CERT_FILE" | "FELIX_CLIENT_KEY_FILE" => "/run/x",
        "FELIXD_NODE_ID" => "storage-1",
        "NINELIVES_INCARNATION" => "00112233445566778899aabbccddeeff",
        _ => return None,
    };
    Some(value.to_owned())
}

fn signer(dir: &Path, file: &str) -> Result<Signer, String> {
    let bucket = dir.join("bucket");
    std::fs::write(&bucket, file.replace("DIR", &dir.display().to_string())).unwrap();
    Keys::from_files(&bucket)
}

#[test]
fn the_keys_come_from_files_and_no_message_has_one() {
    let dir = std::env::temp_dir().join(format!("nl-links-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("access"), "AKIDEXAMPLE\n").unwrap();
    std::fs::write(dir.join("secret"), "not-a-secret\n").unwrap();
    std::fs::write(dir.join("images"), format!("{}\n", "0a".repeat(32))).unwrap();
    let got = signer(&dir, FILE).unwrap();
    assert_eq!(got.images_key, [10; 32]);
    assert_eq!(got.repository_key, None);
    std::fs::write(dir.join("backups"), "0b".repeat(32)).unwrap();
    let more = format!("{FILE}backup-key-file DIR/backups\n");
    assert_eq!(signer(&dir, &more).unwrap().repository_key, Some([11; 32]));
    assert_eq!(got.creds.access_key, "AKIDEXAMPLE");
    assert_eq!(
        (got.endpoint.port, got.prefix.as_str()),
        (None, "cluster-a")
    );

    let wrong = "0123-not-a-key";
    std::fs::write(dir.join("images"), wrong).unwrap();
    let why = signer(&dir, FILE).err().unwrap();
    assert!(
        why.contains("images-key-file") && !why.contains(wrong),
        "{why}"
    );
    for (from, to, what) in [
        ("bucket ninelives", "bucket Nine", "bucket"),
        ("DIR/secret", "secret", "secret-key-file"),
        ("DIR/access", "DIR/none", "none"),
        ("region us-east-1", "ca /x", "line 3"),
    ] {
        let why = signer(&dir, &FILE.replace(from, to)).err().unwrap();
        assert!(why.contains(what), "{why}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn it_has_its_keys_from_one_place() {
    let args = |args: &[&str]| {
        let args: Vec<_> = args.iter().map(|a| (*a).to_owned()).collect();
        args.into_iter()
    };
    let from = |given: &[&str]| Config::from(args(given), env);
    assert!(matches!(
        from(&["--bucket", "x"]).unwrap().keys,
        Keys::Files(_)
    ));
    let Keys::Stored(asks) = from(&["--trust", "/data/trust"]).unwrap().keys else {
        panic!()
    };
    assert_eq!(asks.node, "storage-1");
    assert_eq!(asks.root, Path::new("/data/trust/credentials.pem"));
    for (given, why) in [
        (&[][..], "either"),
        (&["--trust", "x", "--bucket", "x"], "either"),
        (&["--bucket"], "value"),
        (&["--bucket", "x", "--key"], "--key"),
    ] {
        assert!(from(given).unwrap_err().contains(why), "{given:?}");
    }

    // An ask needs a name and a certificate. Files need neither.
    for missing in [
        "FELIXD_NODE_ID",
        "NINELIVES_INCARNATION",
        "FELIX_CLIENT_CERT_FILE",
    ] {
        let env = |key: &str| {
            let gone = key == missing
                || (key == "FELIX_CLIENT_KEY_FILE" && missing.ends_with("CERT_FILE"));
            env(key).filter(|_| !gone)
        };
        let why = Config::from(args(&["--trust", "x"]), env).unwrap_err();
        assert!(why.contains(missing), "{why}");
        assert!(Config::from(args(&["--bucket", "x"]), env).is_ok());
    }
}
