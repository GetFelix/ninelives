#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use serde_json::json;

use super::*;

struct TempCleanup(PathBuf);

impl Drop for TempCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_dir(parent: &Path, label: &str) -> TempCleanup {
    let mut nonce = [0_u8; 8];
    rustix::rand::getrandom(&mut nonce, rustix::rand::GetRandomFlags::empty()).unwrap();
    let path = parent.join(format!("nl-cred-file-{label}-{}", hex(&nonce)));
    TempCleanup(path)
}

fn tmpfs_base() -> PathBuf {
    let shm = PathBuf::from("/dev/shm");
    assert!(
        shm.is_dir(),
        "/dev/shm must exist on Linux for tmpfs secret-file tests"
    );
    shm
}

fn version_record(state: &str, targets: serde_json::Value) -> Vec<u8> {
    json!({
        "format": 1,
        "type": "credential.version",
        "state": state,
        "for": targets,
    })
    .to_string()
    .into_bytes()
}

#[test]
fn memory_fs_magic_accepts_only_tmpfs_and_ramfs() {
    assert!(is_memory_fs_magic(TMPFS_MAGIC));
    assert!(is_memory_fs_magic(RAMFS_MAGIC));
    // ext4, xfs, btrfs, overlayfs
    for disk_magic in [0xef53_i64, 0x5846_5342, 0x9123_683e, 0x794c_7630] {
        assert!(!is_memory_fs_magic(disk_magic), "0x{disk_magic:x}");
    }
}

#[test]
fn rejects_non_tmpfs_directory_symlink_and_broad_permissions() {
    // A disk-backed directory under the crate's manifest dir (not tmpfs).
    let disk_parent = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let disk_tmp = unique_dir(&disk_parent, "disk");
    let err = MemoryDir::open(&disk_tmp.0).unwrap_err();
    assert!(
        matches!(err, StoreError::NotMemoryFs { .. }),
        "expected NotMemoryFs, got {err:?}"
    );

    // Symlink inside tmpfs pointing to a real directory on tmpfs is rejected.
    let base = unique_dir(&tmpfs_base(), "sym");
    std::fs::create_dir_all(&base.0).unwrap();
    let real = base.0.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = base.0.join("link");
    symlink(&real, &link).unwrap();
    let err = MemoryDir::open(&link).unwrap_err();
    assert!(matches!(err, StoreError::Io { .. }), "{err:?}");

    // Group/world-accessible directory on tmpfs is rejected.
    let wide = unique_dir(&tmpfs_base(), "wide");
    std::fs::create_dir(&wide.0).unwrap();
    std::fs::set_permissions(&wide.0, std::fs::Permissions::from_mode(0o755)).unwrap();
    let err = MemoryDir::open(&wide.0).unwrap_err();
    assert!(
        matches!(err, StoreError::InsecureDirMode { mode: 0o755, .. }),
        "{err:?}"
    );
}

#[test]
fn rejects_invalid_or_traversal_credential_names() {
    let tmp = unique_dir(&tmpfs_base(), "badname");
    let dir = MemoryDir::open(&tmp.0).unwrap();
    let secret = Secret::new(b"top-secret".to_vec()).unwrap();
    let too_long = "a".repeat(65);
    for bad in [
        "",
        "../escape",
        "a/b",
        ".hidden",
        "UPPER",
        "foo_bar",
        &too_long,
    ] {
        assert!(!valid_filename(bad), "{bad}");
        assert!(matches!(
            dir.write_secret(bad, &secret),
            Err(StoreError::BadName)
        ));
        assert!(matches!(dir.remove(bad), Err(StoreError::BadName)));
    }
    assert!(matches!(
        SecretFile::new(dir, "../escape"),
        Err(StoreError::BadName)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn materializes_rotates_and_cleans_up_without_leaking_plaintext() {
    const SECRET_V1: &[u8] = b"NL-FILE-SENTINEL-V1-7b2e91c4";
    const SECRET_V2: &[u8] = b"NL-FILE-SENTINEL-V2-3f8a55d0";

    let tmp = unique_dir(&tmpfs_base(), "lifecycle");
    let target = Target::web("https://models.example/v1/").unwrap();
    let target_json = json!([target.to_json()]);
    let file_path;
    {
        let dir = MemoryDir::open(&tmp.0).unwrap();
        let mut sf = SecretFile::new(dir, "openai-key").unwrap();
        file_path = sf.path();

        // Version 1 enters use: fetched and written with 0600 permissions.
        let told_v1: Told = [(
            "openai-key/1/core-1",
            version_record("in_use", target_json.clone()),
        )]
        .into_iter()
        .collect();
        let mut fetches = 0_u32;
        let action = sf
            .sync(&told_v1, &target, |v| {
                fetches += 1;
                async move {
                    assert_eq!(v, 1);
                    Ok(Secret::new(SECRET_V1.to_vec()).unwrap())
                }
            })
            .await
            .unwrap();
        assert_eq!(action, SyncAction::Materialized(1));
        assert_eq!(fetches, 1);
        assert_eq!(sf.version(), Some(1));
        assert_eq!(std::fs::read(&file_path).unwrap(), SECRET_V1);
        let meta = std::fs::symlink_metadata(&file_path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        let entries: Vec<_> = std::fs::read_dir(&tmp.0).unwrap().collect();
        assert_eq!(entries.len(), 1, "no temporary files left behind");

        // Re-syncing the same version does not re-fetch.
        let action = sf
            .sync(&told_v1, &target, |_| async {
                anyhow::bail!("must not re-fetch unchanged version")
            })
            .await
            .unwrap();
        assert_eq!(action, SyncAction::Unchanged(Some(1)));

        // Version 2 enters use: atomically rotates to new inode & contents.
        let old_ino = meta.ino();
        let told_v2: Told = [
            (
                "openai-key/1/core-1",
                version_record("in_use", target_json.clone()),
            ),
            (
                "openai-key/2/core-1",
                version_record("in_use", target_json.clone()),
            ),
        ]
        .into_iter()
        .collect();
        let action = sf
            .sync(&told_v2, &target, |v| async move {
                assert_eq!(v, 2);
                Ok(Secret::new(SECRET_V2.to_vec()).unwrap())
            })
            .await
            .unwrap();
        assert_eq!(action, SyncAction::Materialized(2));
        assert_eq!(sf.version(), Some(2));
        assert_eq!(std::fs::read(&file_path).unwrap(), SECRET_V2);
        let new_meta = std::fs::symlink_metadata(&file_path).unwrap();
        assert_eq!(new_meta.mode() & 0o777, 0o600);
        assert_ne!(new_meta.ino(), old_ino, "atomic rename replaces inode");

        // Failed fetch for version 3 keeps v2 in place and does not spam fetches.
        let told_v3: Told = [
            (
                "openai-key/2/core-1",
                version_record("in_use", target_json.clone()),
            ),
            (
                "openai-key/3/core-1",
                version_record("in_use", target_json.clone()),
            ),
        ]
        .into_iter()
        .collect();
        assert!(
            sf.sync(&told_v3, &target, |_| async {
                anyhow::bail!("core machines unreachable")
            })
            .await
            .is_err()
        );
        assert_eq!(std::fs::read(&file_path).unwrap(), SECRET_V2);
        let skipped = sf
            .sync(&told_v3, &target, |_| async {
                anyhow::bail!("must not retry same failed version without change")
            })
            .await
            .unwrap();
        assert_eq!(skipped, SyncAction::Unchanged(Some(2)));

        // Debug representations never leak plaintext.
        let debug_text = format!("{sf:?} {action:?}");
        assert!(!debug_text.contains(std::str::from_utf8(SECRET_V1).unwrap()));
        assert!(!debug_text.contains(std::str::from_utf8(SECRET_V2).unwrap()));

        // Ending all versions removes the file from memory immediately.
        let ended: Told = [
            ("openai-key/1/core-1", version_record("ended", json!([]))),
            ("openai-key/2/core-1", version_record("ended", json!([]))),
            ("openai-key/3/core-1", version_record("ended", json!([]))),
        ]
        .into_iter()
        .collect();
        let removed = sf
            .sync(&ended, &target, |_| async {
                anyhow::bail!("must not fetch ended credential")
            })
            .await
            .unwrap();
        assert_eq!(removed, SyncAction::Removed);
        assert!(!file_path.exists());

        // Re-materialize v2, then drop `sf`: Drop must remove the file.
        let again = sf
            .sync(&told_v2, &target, |_| async {
                Ok(Secret::new(SECRET_V2.to_vec()).unwrap())
            })
            .await
            .unwrap();
        assert_eq!(again, SyncAction::Materialized(2));
        assert!(file_path.exists());
    }
    assert!(
        !file_path.exists(),
        "dropping SecretFile must remove the secret from memory"
    );
}

#[test]
fn helper_config_validates_target_service_and_work() {
    let env = |key: &str| -> Option<String> {
        Some(
            match key {
                "FELIXD_NODE_ID" => "worker-1",
                "NINELIVES_INCARNATION" => "0123456789abcdef0123456789abcdef",
                "FELIX_BROKERS" => "10.0.0.1:4222",
                "FELIX_SERVER_NAME" => "broker.home.example",
                "FELIX_AUTH_TENANT" => "home",
                "FELIX_NAMESPACE" => "default",
                "FELIX_AUTH_TOKEN_FILE" => "/run/t/token.jwt",
                "FELIX_CA_FILE" => "/run/t/ca.pem",
                "FELIX_CLIENT_CERT_FILE" => "/run/t/cert.pem",
                "FELIX_CLIENT_KEY_FILE" => "/run/t/key.pem",
                _ => return None,
            }
            .to_owned(),
        )
    };
    let args = |extra: &[&str]| {
        extra
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<Vec<String>>()
    };

    let cfg = HelperConfig::from(
        args(&[
            "--name",
            "openai-key",
            "--target",
            "web=https://models.example/v1/",
            "--service",
            "felixd-http",
            "--trust",
            "/var/lib/ninelives/trust",
            "--work",
            "workload:assistant",
        ]),
        env,
    )
    .unwrap();
    assert_eq!(cfg.name, "openai-key");
    assert_eq!(cfg.dir, PathBuf::from("/run/credentials/felixd-http"));
    assert_eq!(cfg.asks.service, Service::Http);
    assert_eq!(
        cfg.work,
        Some(Work::Workload(
            Name::new("home", "default", "assistant").unwrap()
        ))
    );

    // Mismatched service vs target kind is refused.
    let mismatch = HelperConfig::from(
        args(&[
            "--name",
            "openai-key",
            "--target",
            "bucket=https://s3.example/backups",
            "--service",
            "felixd-http",
            "--trust",
            "/var/lib/ninelives/trust",
        ]),
        env,
    );
    assert!(mismatch.is_err());

    // Invalid credential name is refused.
    let bad_name = HelperConfig::from(
        args(&[
            "--name",
            "../etc/shadow",
            "--target",
            "web=https://models.example/v1/",
            "--service",
            "felixd-http",
            "--trust",
            "/var/lib/ninelives/trust",
        ]),
        env,
    );
    assert!(bad_name.is_err());
}
