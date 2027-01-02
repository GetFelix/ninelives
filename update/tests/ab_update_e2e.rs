//! End-to-end integration tests for `nl-update` A/B root updates, automatic
//! rollback (#8), S22 security rejections (#66), and quorum-safe rollout planning.
#![deny(unsafe_code)]
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use nl_update::manifest::{
    Arch, ArtifactDigest, DEFAULT_MAX_MANIFEST_AGE_SECS, DataFormatCompat, Ed25519Signer,
    ImageVariant, MANIFEST_VERSION, ReleaseSigner, RoleProfile, RootfsFormat,
    S9_HIGH_DEADLINE_SECS, TrustPolicy, UpdateArtifacts, UpdateManifest, hex_encode, sha256_hex,
    sign_update,
};
use nl_update::rollout::{ClusterNode, ClusterSnapshot, RolloutStatus, WaveStage};
use nl_update::slots::{BootStateStore, Slot, SlotState, SlotStatus};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_nl-update")
}

fn temp_dir(name: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nl-update-e2e-{}-{}-{}",
        std::process::id(),
        name,
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn write_release_artifacts(dir: &Path, label: &str, with_initrd: bool) -> UpdateArtifacts {
    fs::create_dir_all(dir).unwrap();
    let rootfs_bytes = format!("erofs-rootfs-image-{label}").into_bytes();
    let kernel_bytes = format!("signed-uki-kernel-{label}").into_bytes();
    let verity_bytes = format!("dm-verity-hash-tree-{label}").into_bytes();
    fs::write(dir.join("rootfs.erofs"), &rootfs_bytes).unwrap();
    fs::write(dir.join("ninelives.efi"), &kernel_bytes).unwrap();
    fs::write(dir.join("verity.img"), &verity_bytes).unwrap();

    let initrd = if with_initrd {
        let initrd_bytes = format!("initrd-cpio-{label}").into_bytes();
        fs::write(dir.join("initrd.img"), &initrd_bytes).unwrap();
        Some(ArtifactDigest {
            filename: "initrd.img".to_owned(),
            sha256_hex: sha256_hex(&initrd_bytes),
            size_bytes: initrd_bytes.len() as u64,
            min_size_bytes: 1,
            max_size_bytes: 65_536,
        })
    } else {
        None
    };

    UpdateArtifacts {
        rootfs_format: RootfsFormat::Erofs,
        rootfs: ArtifactDigest {
            filename: "rootfs.erofs".to_owned(),
            sha256_hex: sha256_hex(&rootfs_bytes),
            size_bytes: rootfs_bytes.len() as u64,
            min_size_bytes: 1,
            max_size_bytes: 65_536,
        },
        kernel: ArtifactDigest {
            filename: "ninelives.efi".to_owned(),
            sha256_hex: sha256_hex(&kernel_bytes),
            size_bytes: kernel_bytes.len() as u64,
            min_size_bytes: 1,
            max_size_bytes: 65_536,
        },
        initrd,
        verity_hash_tree: ArtifactDigest {
            filename: "verity.img".to_owned(),
            sha256_hex: sha256_hex(&verity_bytes),
            size_bytes: verity_bytes.len() as u64,
            min_size_bytes: 1,
            max_size_bytes: 65_536,
        },
        verity_root_hash_hex: sha256_hex(format!("verity-root-{label}").as_bytes()),
        verity_salt_hex: hex_encode(&[0x42; 16]),
    }
}

fn make_manifest(
    artifacts: UpdateArtifacts,
    version: &str,
    epoch: u64,
    issued_at: u64,
    expires_at: u64,
    arch: Arch,
    profile: RoleProfile,
    variant: ImageVariant,
) -> UpdateManifest {
    UpdateManifest {
        format_version: MANIFEST_VERSION,
        release_version: version.to_owned(),
        security_epoch: epoch,
        min_security_epoch: epoch,
        issued_at,
        expires_at,
        patch_deadline_at: Some(issued_at + S9_HIGH_DEADLINE_SECS),
        arch,
        profile,
        variant,
        felix_data_compat: DataFormatCompat {
            min_data_format: 1,
            max_data_format: 2,
        },
        artifacts,
    }
}

#[test]
fn cli_full_ab_lifecycle_and_downgrade_rejection() {
    let root = temp_dir("cli-lifecycle");
    let state_dir = root.join("state");
    let slots_dir = root.join("slots");
    let keys_dir = root.join("keys");
    let art_v2 = root.join("art-v2");
    let art_v1 = root.join("art-v1");
    fs::create_dir_all(&keys_dir).unwrap();

    // 1. Generate 3 release keys via CLI.
    let k1 = keys_dir.join("k1.json");
    let k2 = keys_dir.join("k2.json");
    let k3 = keys_dir.join("k3.json");
    let mut pubkeys = Vec::new();
    for (id, path) in [("rel-1", &k1), ("rel-2", &k2), ("rel-3", &k3)] {
        let (ok, stdout, stderr) =
            run_cli(&["keygen", "--signer-id", id, "--out", path.to_str().unwrap()]);
        assert!(ok, "keygen failed: {stderr}");
        let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        pubkeys.push(ReleaseSigner {
            id: id.to_owned(),
            public_key_hex: v["public_key_hex"].as_str().unwrap().to_owned(),
        });
    }

    // Write 2-of-3 production policy.
    let policy_path = root.join("policy.json");
    let policy = TrustPolicy {
        threshold: 2,
        signers: pubkeys,
        max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
        allow_dev_images: false,
        expected_arch: Arch::X86_64,
        expected_profile: RoleProfile::Core,
    };
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    // 2. Initialize Slot A Good at v1 (epoch 1).
    let (ok, _, stderr) = run_cli(&[
        "init",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--version",
        "0.1.0",
        "--epoch",
        "1",
        "--data-format",
        "1",
        "--min-data-format",
        "1",
        "--max-data-format",
        "1",
        "--now",
        "1800000000",
    ]);
    assert!(ok, "init failed: {stderr}");

    // 3. Create & sign v2 manifest with 2-of-3 keys via CLI.
    let arts2 = write_release_artifacts(&art_v2, "v2", true);
    let m2 = make_manifest(
        arts2,
        "0.2.0",
        2,
        1_800_000_000,
        1_800_086_400,
        Arch::X86_64,
        RoleProfile::Core,
        ImageVariant::Production,
    );
    let m2_path = root.join("v2.manifest.json");
    let b2_path = root.join("v2.bundle.json");
    fs::write(&m2_path, serde_json::to_vec_pretty(&m2).unwrap()).unwrap();
    let (ok, _, stderr) = run_cli(&[
        "sign",
        "--manifest",
        m2_path.to_str().unwrap(),
        "--key",
        k1.to_str().unwrap(),
        "--key",
        k3.to_str().unwrap(),
        "--out",
        b2_path.to_str().unwrap(),
    ]);
    assert!(ok, "sign failed: {stderr}");

    // 4. Verify & stage v2 into inactive Slot B.
    let (ok, stdout, stderr) = run_cli(&[
        "verify",
        "--bundle",
        b2_path.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--artifacts-dir",
        art_v2.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--now",
        "1800000500",
    ]);
    assert!(ok, "verify failed: {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(verified["artifacts_verified"], true);

    let (ok, stdout, stderr) = run_cli(&[
        "stage",
        "--bundle",
        b2_path.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--artifacts-dir",
        art_v2.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--now",
        "1800000500",
    ]);
    assert!(ok, "stage failed: {stderr}");
    let staged: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(staged["target_slot"], "b");
    assert_eq!(staged["trial_attempts"], 3);
    assert!(slots_dir.join("slot-b/rootfs.img").is_file());
    assert!(slots_dir.join("slot-b/kernel.efi").is_file());
    assert!(slots_dir.join("slot-b/verity.img").is_file());
    assert!(slots_dir.join("slot-b/initrd.img").is_file());
    assert!(!slots_dir.join("slot-a").exists());

    // 5. Simulate trial boot into Slot B.
    let (ok, stdout, stderr) = run_cli(&["boot-begin", "--state-dir", state_dir.to_str().unwrap()]);
    assert!(ok, "boot-begin failed: {stderr}");
    let boot_out: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(boot_out["decision"]["decision"], "trial");
    assert_eq!(boot_out["decision"]["booted_slot"], "b");
    assert_eq!(boot_out["decision"]["remaining_attempts"], 2);

    // 6. Confirm with healthy init state.json -> Slot B Good + S13 floor raised to 2.
    let init_state = root.join("init-state.json");
    fs::write(
        &init_state,
        r#"{"v":1,"boot":"abc","mono_ms":1000,"wall_ms":1800000600000,"machine":"up","longest_iteration_us":20,"services":{"network":"running","felix-broker":"running"}}"#,
    )
    .unwrap();
    let (ok, stdout, stderr) = run_cli(&[
        "confirm",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--init-state",
        init_state.to_str().unwrap(),
        "--now",
        "1800000600",
    ]);
    assert!(ok, "confirm failed: {stderr}");
    let conf: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(conf["confirmed_slot"], "b");
    assert_eq!(conf["previous_min_epoch"], 1);
    assert_eq!(conf["new_min_epoch"], 2);

    // 7. Status reports Slot B active and floor = 2.
    let (ok, stdout, stderr) = run_cli(&[
        "status",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--now",
        "1800000700",
    ]);
    assert!(ok, "status failed: {stderr}");
    let st: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(st["booted_slot"], "b");
    assert_eq!(st["slot_b_state"], "active");
    assert_eq!(st["slot_a_state"], "good");
    assert_eq!(st["min_security_epoch"], 2);
    assert_eq!(st["s9_patch_deadline"]["overdue"], false);

    // 8. Attempt downgrade to signed v1 (epoch 1) -> REJECTED!
    let arts1 = write_release_artifacts(&art_v1, "v1", false);
    let m1 = make_manifest(
        arts1,
        "0.1.0",
        1,
        1_800_000_000,
        1_800_086_400,
        Arch::X86_64,
        RoleProfile::Core,
        ImageVariant::Production,
    );
    let m1_path = root.join("v1.manifest.json");
    let b1_path = root.join("v1.bundle.json");
    fs::write(&m1_path, serde_json::to_vec_pretty(&m1).unwrap()).unwrap();
    let (ok, _, _) = run_cli(&[
        "sign",
        "--manifest",
        m1_path.to_str().unwrap(),
        "--key",
        k1.to_str().unwrap(),
        "--key",
        k2.to_str().unwrap(),
        "--out",
        b1_path.to_str().unwrap(),
    ]);
    assert!(ok);

    let (ok, _, stderr) = run_cli(&[
        "stage",
        "--bundle",
        b1_path.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--artifacts-dir",
        art_v1.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--now",
        "1800000800",
    ]);
    assert!(!ok, "downgrade below S13 floor must be rejected");
    assert!(stderr.contains("anti-rollback"), "stderr: {stderr}");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_automatic_rollback_after_three_failed_trial_boots() {
    let root = temp_dir("cli-auto-rollback");
    let state_dir = root.join("state");
    let slots_dir = root.join("slots");
    let art_v2 = root.join("art-v2");

    let s1 = Ed25519Signer::generate("rel-1").unwrap();
    let policy = TrustPolicy {
        threshold: 1,
        signers: vec![s1.release_signer()],
        max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
        allow_dev_images: false,
        expected_arch: Arch::X86_64,
        expected_profile: RoleProfile::Compute,
    };
    let policy_path = root.join("policy.json");
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let (ok, _, stderr) = run_cli(&[
        "init",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--version",
        "0.1.0",
        "--epoch",
        "1",
        "--now",
        "1800000000",
    ]);
    assert!(ok, "{stderr}");

    let arts2 = write_release_artifacts(&art_v2, "bad-v2", false);
    let m2 = make_manifest(
        arts2,
        "0.2.0-broken",
        2,
        1_800_000_000,
        1_800_086_400,
        Arch::X86_64,
        RoleProfile::Compute,
        ImageVariant::Production,
    );
    let signed = sign_update(m2, &[&s1]).unwrap();
    let bundle_path = root.join("v2.bundle.json");
    fs::write(&bundle_path, serde_json::to_vec_pretty(&signed).unwrap()).unwrap();

    let (ok, _, stderr) = run_cli(&[
        "stage",
        "--bundle",
        bundle_path.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--artifacts-dir",
        art_v2.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(ok, "{stderr}");

    // 3 unconfirmed trial boots exhaust the trial counter.
    for expected_rem in [2u64, 1, 0] {
        let (ok, stdout, stderr) =
            run_cli(&["boot-begin", "--state-dir", state_dir.to_str().unwrap()]);
        assert!(ok, "{stderr}");
        let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert_eq!(v["decision"]["decision"], "trial");
        assert_eq!(v["decision"]["remaining_attempts"], expected_rem);
    }

    // 4th boot automatically lands on Slot A Good and marks Slot B Bad.
    let (ok, stdout, stderr) = run_cli(&["boot-begin", "--state-dir", state_dir.to_str().unwrap()]);
    assert!(ok, "{stderr}");
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["decision"]["decision"], "auto_rolled_back");
    assert_eq!(v["decision"]["failed_slot"], "b");
    assert_eq!(v["decision"]["active_slot"], "a");

    let state = BootStateStore::new(&state_dir).load().unwrap();
    assert_eq!(state.booted_slot, Slot::A);
    assert_eq!(state.next_boot_slot, Slot::A);
    assert_eq!(state.slot_a.status, SlotStatus::Good);
    assert!(matches!(state.slot_b.status, SlotStatus::Bad { .. }));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_s22_security_rejections_and_backup_recovery() {
    let root = temp_dir("cli-s22-rejections");
    let state_dir = root.join("state");
    let slots_dir = root.join("slots");
    let art_dir = root.join("artifacts");

    let s1 = Ed25519Signer::generate("rel-1").unwrap();
    let s2 = Ed25519Signer::generate("rel-2").unwrap();
    let rogue = Ed25519Signer::generate("rogue").unwrap();
    let policy = TrustPolicy {
        threshold: 2,
        signers: vec![s1.release_signer(), s2.release_signer()],
        max_manifest_age_secs: DEFAULT_MAX_MANIFEST_AGE_SECS,
        allow_dev_images: false,
        expected_arch: Arch::X86_64,
        expected_profile: RoleProfile::Core,
    };
    let policy_path = root.join("policy.json");
    fs::write(&policy_path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();

    let (ok, _, _) = run_cli(&[
        "init",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--version",
        "0.1.0",
        "--epoch",
        "2",
        "--now",
        "1800000000",
    ]);
    assert!(ok);

    let arts = write_release_artifacts(&art_dir, "good", false);
    let base_manifest = make_manifest(
        arts.clone(),
        "0.3.0",
        3,
        1_800_000_000,
        1_800_086_400,
        Arch::X86_64,
        RoleProfile::Core,
        ImageVariant::Production,
    );

    // 1. Insufficient quorum (1 of 2).
    let b = root.join("insufficient.json");
    fs::write(
        &b,
        serde_json::to_vec(&sign_update(base_manifest.clone(), &[&s1]).unwrap()).unwrap(),
    )
    .unwrap();
    let (ok, _, err) = run_cli(&[
        "verify",
        "--bundle",
        b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(!ok);
    assert!(err.contains("insufficient release signing quorum"), "{err}");

    // 2. Duplicate signer.
    let b = root.join("dup.json");
    fs::write(
        &b,
        serde_json::to_vec(&sign_update(base_manifest.clone(), &[&s1, &s1]).unwrap()).unwrap(),
    )
    .unwrap();
    let (ok, _, err) = run_cli(&[
        "verify",
        "--bundle",
        b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(!ok);
    assert!(err.contains("duplicate release signer"), "{err}");

    // 3. Unknown signer.
    let b = root.join("unknown.json");
    fs::write(
        &b,
        serde_json::to_vec(&sign_update(base_manifest.clone(), &[&s1, &rogue]).unwrap()).unwrap(),
    )
    .unwrap();
    let (ok, _, err) = run_cli(&[
        "verify",
        "--bundle",
        b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(!ok);
    assert!(err.contains("unknown release signer"), "{err}");

    // 4. Expired manifest (replay).
    let b = root.join("valid.json");
    fs::write(
        &b,
        serde_json::to_vec(&sign_update(base_manifest.clone(), &[&s1, &s2]).unwrap()).unwrap(),
    )
    .unwrap();
    let (ok, _, err) = run_cli(&[
        "verify",
        "--bundle",
        b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--now",
        "1800090000",
    ]);
    assert!(!ok);
    assert!(err.contains("manifest expired"), "{err}");

    // 5. Development image refused on production policy (T49).
    let mut dev_m = base_manifest.clone();
    dev_m.variant = ImageVariant::Development;
    let dev_b = root.join("dev.json");
    fs::write(
        &dev_b,
        serde_json::to_vec(&sign_update(dev_m, &[&s1, &s2]).unwrap()).unwrap(),
    )
    .unwrap();
    let (ok, _, err) = run_cli(&[
        "verify",
        "--bundle",
        dev_b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(!ok);
    assert!(err.contains("development image"), "{err}");

    // 6. Tampered rootfs file on disk rejected before staging touches slot-b.
    fs::write(art_dir.join("rootfs.erofs"), b"corrupted-rootfs-bytes!!").unwrap();
    let (ok, _, err) = run_cli(&[
        "stage",
        "--bundle",
        b.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
        "--artifacts-dir",
        art_dir.to_str().unwrap(),
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--slots-dir",
        slots_dir.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(!ok);
    assert!(err.contains("rootfs"), "{err}");
    assert!(!slots_dir.join("slot-b").exists());

    // 7. Corrupt primary boot-state.json recovers transparently from verified backup.
    fs::write(state_dir.join("boot-state.json"), b"{corrupt").unwrap();
    let (ok, stdout, stderr) = run_cli(&[
        "status",
        "--state-dir",
        state_dir.to_str().unwrap(),
        "--now",
        "1800000100",
    ]);
    assert!(ok, "backup recovery failed: {stderr}");
    let st: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(st["booted_slot"], "a");
    assert_eq!(st["min_security_epoch"], 2);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn cli_quorum_safe_rollout_planner_gates() {
    let root = temp_dir("cli-plan");
    let cluster_path = root.join("cluster.json");

    let mk_node =
        |id: &str, role: RoleProfile, epoch: u64, healthy: bool, slot: SlotState, rb: bool| {
            ClusterNode {
                id: id.to_owned(),
                role,
                current_version: format!("0.{epoch}.0"),
                current_epoch: epoch,
                healthy,
                slot_state: slot,
                rolled_back: rb,
                patch_deadline_at: None,
            }
        };

    // Healthy 3-core + 4-compute cluster -> Ready with core-1 canary.
    let healthy_cluster = ClusterSnapshot {
        cluster: "prod".to_owned(),
        nodes: vec![
            mk_node(
                "core-1",
                RoleProfile::Core,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "core-2",
                RoleProfile::Core,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "core-3",
                RoleProfile::Core,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "compute-1",
                RoleProfile::Compute,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "compute-2",
                RoleProfile::Compute,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "compute-3",
                RoleProfile::Compute,
                1,
                true,
                SlotState::Active,
                false,
            ),
            mk_node(
                "compute-4",
                RoleProfile::Compute,
                1,
                true,
                SlotState::Active,
                false,
            ),
        ],
    };
    fs::write(
        &cluster_path,
        serde_json::to_vec_pretty(&healthy_cluster).unwrap(),
    )
    .unwrap();
    let (ok, stdout, stderr) = run_cli(&[
        "plan",
        "--cluster",
        cluster_path.to_str().unwrap(),
        "--target-epoch",
        "2",
        "--now",
        "1800000000",
    ]);
    assert!(ok, "plan failed: {stderr}");
    let plan: nl_update::rollout::RolloutPlan = serde_json::from_str(&stdout).unwrap();
    assert_eq!(plan.status, RolloutStatus::Ready);
    assert_eq!(plan.next_wave.as_ref().unwrap().stage, WaveStage::Canary);
    assert_eq!(plan.next_wave.as_ref().unwrap().node_ids, vec!["core-1"]);

    // Canary rolled back -> Halted with non-zero exit code!
    let mut halted_cluster = healthy_cluster;
    halted_cluster.nodes[0].rolled_back = true;
    halted_cluster.nodes[0].slot_state = SlotState::Bad;
    fs::write(
        &cluster_path,
        serde_json::to_vec_pretty(&halted_cluster).unwrap(),
    )
    .unwrap();
    let (ok, stdout, _) = run_cli(&[
        "plan",
        "--cluster",
        cluster_path.to_str().unwrap(),
        "--target-epoch",
        "2",
        "--now",
        "1800000000",
    ]);
    assert!(!ok, "halted rollout plan must exit non-zero");
    let halted_plan: nl_update::rollout::RolloutPlan = serde_json::from_str(&stdout).unwrap();
    assert_eq!(halted_plan.status, RolloutStatus::Halted);
    assert_eq!(halted_plan.offending_nodes, vec!["core-1"]);

    let _ = fs::remove_dir_all(&root);
}
