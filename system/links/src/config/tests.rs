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
        _ => return None,
    };
    Some(value.to_owned())
}

fn config(dir: &Path, file: &str) -> Config {
    let bucket = dir.join("bucket");
    std::fs::write(&bucket, file.replace("DIR", &dir.display().to_string())).unwrap();
    let args = ["--bucket".to_owned(), bucket.display().to_string()];
    Config::from(args, env).unwrap()
}

#[test]
fn the_keys_come_from_files_and_no_message_has_one() {
    let dir = std::env::temp_dir().join(format!("nl-links-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("access"), "AKIDEXAMPLE\n").unwrap();
    std::fs::write(dir.join("secret"), "not-a-secret\n").unwrap();
    std::fs::write(dir.join("images"), format!("{}\n", "0a".repeat(32))).unwrap();
    let signer = config(&dir, FILE).signer().unwrap();
    assert_eq!(signer.images_key, [10; 32]);
    assert_eq!(signer.creds.access_key, "AKIDEXAMPLE");
    assert_eq!(
        (signer.endpoint.port, signer.prefix.as_str()),
        (None, "cluster-a")
    );

    let wrong = "0123-not-a-key";
    std::fs::write(dir.join("images"), wrong).unwrap();
    let why = config(&dir, FILE).signer().err().unwrap();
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
        let why = config(&dir, &FILE.replace(from, to))
            .signer()
            .err()
            .unwrap();
        assert!(why.contains(what), "{why}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn it_needs_the_buckets_file_and_nothing_else() {
    let from = |args: &[&str]| Config::from(args.iter().map(|a| (*a).to_owned()), env);
    assert!(from(&[]).unwrap_err().contains("--bucket"));
    assert!(from(&["--bucket"]).unwrap_err().contains("value"));
    assert!(
        from(&["--bucket", "x", "--key"])
            .unwrap_err()
            .contains("--key")
    );
    assert!(from(&["--bucket", "x"]).is_ok());
}
