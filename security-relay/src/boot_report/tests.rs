use std::path::PathBuf;

use ninelives_join::der::{EKU_CLIENT, EKU_SERVER};
use ninelives_join::keys::SPKI_PREFIX;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

use super::*;

struct TestKey {
    pair: EcdsaKeyPair,
    spki: [u8; SPKI_LEN],
}

fn gen_key() -> TestKey {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    TestKey {
        pair,
        spki: spki.try_into().unwrap(),
    }
}

fn sample_observation(node: &str, incarnation: u8, boot_num: u8, time_ms: u64) -> BootObservation {
    BootObservation {
        node: node.to_owned(),
        incarnation: [incarnation; 16],
        boot_id: [boot_num; 16],
        time_ms,
        image_version: "0.1.0-preview.4".to_owned(),
        uki_sha256: [0x11; 32],
        kernel_config_sha256: [0x22; 32],
        cmdline_sha256: [0x33; 32],
        filters: vec![
            FilterHash {
                kind: FilterKind::Firewall,
                name: "egress".to_owned(),
                sha256: [0x44; 32],
            },
            FilterHash {
                kind: FilterKind::Seccomp,
                name: "security-relay".to_owned(),
                sha256: [0x55; 32],
            },
            FilterHash {
                kind: FilterKind::Seccomp,
                name: "felixd".to_owned(),
                sha256: [0x66; 32],
            },
        ],
        privilege: PrivilegeState {
            no_root_outside_kthreads: true,
            pid1_kept_caps: 0,
            securebits: 0x2f,
            ptrace_scope: 2,
        },
    }
}

#[derive(Default)]
struct MemSink {
    published: Vec<(String, Vec<u8>)>,
    fail_next: bool,
}

impl BootSink for MemSink {
    fn publish_boot(&mut self, node: &str, record: &[u8]) -> Result<(), String> {
        if self.fail_next {
            self.fail_next = false;
            return Err("broker unavailable".to_owned());
        }
        self.published.push((node.to_owned(), record.to_vec()));
        Ok(())
    }
}

fn temp_store_path(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "nl-security-relay-boot-test-{}-{label}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir.join("boot-anchor.bin")
}

#[test]
fn report_cert_kind_requires_report_eku_alone() {
    let k = gen_key();
    assert_eq!(ReportCertKind::from_name("report"), ReportCertKind::Report);
    assert_eq!(ReportCertKind::from_name("felixd"), ReportCertKind::Other);
    assert_eq!(ReportCertKind::Report.name(), "report");
    assert_eq!(
        ReportCertKind::Report.required_ekus(),
        Some(&[EKU_BOOT_REPORT][..])
    );
    assert_eq!(ReportCertKind::Other.required_ekus(), None);

    let good = ReportCert::new_report([1; 16], "core-1".into(), [2; 16], k.spki, 100, 1000);
    assert!(good.is_valid_report_eku());

    // A cert with clientAuth or serverAuth alongside or instead of EKU_BOOT_REPORT is refused.
    let mut with_client = good.clone();
    with_client.ekus.push(EKU_CLIENT.to_vec());
    assert!(!with_client.is_valid_report_eku());

    let mut only_client = good.clone();
    only_client.ekus = vec![EKU_CLIENT.to_vec()];
    assert!(!only_client.is_valid_report_eku());

    let mut only_server = good.clone();
    only_server.ekus = vec![EKU_SERVER.to_vec()];
    assert!(!only_server.is_valid_report_eku());

    let mut wrong_kind = good;
    wrong_kind.kind = ReportCertKind::Other;
    assert!(!wrong_kind.is_valid_report_eku());
}

#[test]
fn multi_boot_hash_chain_continuity_persists_across_restarts() {
    let rng = SystemRandom::new();
    let key = gen_key();
    let serial = [0xA1; 16];
    let mut certs = ReportCertRegistry::default();
    certs.register(ReportCert::new_report(
        serial,
        "core-1".into(),
        [1; 16],
        key.spki,
        1_000,
        10_000,
    ));

    let anchor_path = temp_store_path("continuity");
    let mut sink = MemSink::default();

    // Boot 1: first boot after join starts from GENESIS zeros.
    let mut store1 = FileBootStateStore::new(anchor_path.clone());
    let b1 = report_boot(
        sample_observation("core-1", 1, 1, 2_000),
        serial,
        &key.pair,
        &rng,
        &mut store1,
        &mut sink,
    )
    .unwrap();
    assert_eq!(b1.previous, GENESIS);

    // Boot 2: fresh FileBootStateStore reads persisted anchor and chains to boot 1.
    let mut store2 = FileBootStateStore::new(anchor_path.clone());
    let b2 = report_boot(
        sample_observation("core-1", 1, 2, 3_000),
        serial,
        &key.pair,
        &rng,
        &mut store2,
        &mut sink,
    )
    .unwrap();
    assert_eq!(b2.previous, b1.hash);

    // Boot 3: chains to boot 2, even after report cert renewal!
    let key2 = gen_key();
    let serial2 = [0xA2; 16];
    certs.renew(
        &serial,
        ReportCert::new_report(serial2, "core-1".into(), [1; 16], key2.spki, 3_500, 20_000),
    );
    let mut store3 = FileBootStateStore::new(anchor_path.clone());
    let b3 = report_boot(
        sample_observation("core-1", 1, 3, 4_000),
        serial2,
        &key2.pair,
        &rng,
        &mut store3,
        &mut sink,
    )
    .unwrap();
    assert_eq!(b3.previous, b2.hash);

    // Verify all 3 published records and their hash chain continuity.
    // Note: boot 1 and 2 were signed with serial (now superseded), so verify them
    // against a registry snapshot at their time, OR test active key verification:
    let v1 = verify(&sink.published[0].1, &key.spki).unwrap();
    let v2 = verify(&sink.published[1].1, &key.spki).unwrap();
    let v3 = verify_with_registry(&sink.published[2].1, &certs).unwrap();

    // Filters were canonicalized in strictly ascending (kind, name) order.
    assert_eq!(v1.record.filters[0].kind, FilterKind::Seccomp);
    assert_eq!(v1.record.filters[0].name, "felixd");
    assert_eq!(v1.record.filters[1].name, "security-relay");
    assert_eq!(v1.record.filters[2].kind, FilterKind::Firewall);
    assert_eq!(v1.record.filters[2].name, "egress");
    assert_eq!(v1.record.privilege.ptrace_scope, 2);
    assert!(v1.record.privilege.no_root_outside_kthreads);

    let mut chain = BootChain::default();
    assert_eq!(chain.push(&v1), Ok(BootLink::Genesis));
    assert_eq!(chain.push(&v2), Ok(BootLink::Chained));
    assert_eq!(chain.push(&v3), Ok(BootLink::Chained));
    // At-least-once duplicate delivery is idempotent.
    assert_eq!(chain.push(&v3), Ok(BootLink::Duplicate));
    assert_eq!(chain.node("core-1").unwrap().boots_seen, 3);
    assert_eq!(chain.node("core-1").unwrap().last_hash, b3.hash);

    let _ = fs::remove_dir_all(anchor_path.parent().unwrap());
}

#[test]
fn wiped_and_rejoined_node_resets_to_genesis_with_new_incarnation() {
    let rng = SystemRandom::new();
    let key1 = gen_key();
    let key2 = gen_key();
    let serial1 = [0xB1; 16];
    let serial2 = [0xB2; 16];

    let mut certs = ReportCertRegistry::default();
    certs.register(ReportCert::new_report(
        serial1,
        "worker-4".into(),
        [1; 16],
        key1.spki,
        1_000,
        10_000,
    ));
    certs.register(ReportCert::new_report(
        serial2,
        "worker-4".into(),
        [2; 16],
        key2.spki,
        5_000,
        20_000,
    ));

    let anchor_path = temp_store_path("rejoin");
    let mut store = FileBootStateStore::new(anchor_path.clone());
    let mut sink = MemSink::default();

    let b1 = report_boot(
        sample_observation("worker-4", 1, 1, 2_000),
        serial1,
        &key1.pair,
        &rng,
        &mut store,
        &mut sink,
    )
    .unwrap();
    assert_eq!(b1.previous, GENESIS);

    // Machine wiped & rejoined with incarnation [2; 16]: anchor resets to GENESIS.
    let b2 = report_boot(
        sample_observation("worker-4", 2, 10, 6_000),
        serial2,
        &key2.pair,
        &rng,
        &mut store,
        &mut sink,
    )
    .unwrap();
    assert_eq!(b2.previous, GENESIS);

    let v1 = verify_with_registry(&b1.bytes, &certs).unwrap();
    let v2 = verify_with_registry(&b2.bytes, &certs).unwrap();
    let mut chain = BootChain::default();
    assert_eq!(chain.push(&v1), Ok(BootLink::Genesis));
    assert_eq!(chain.push(&v2), Ok(BootLink::Rejoined));
    assert_eq!(chain.node("worker-4").unwrap().incarnation, [2; 16]);

    let _ = fs::remove_dir_all(anchor_path.parent().unwrap());
}

#[test]
fn broken_boot_chain_and_conflicting_boot_id_are_detected() {
    let rng = SystemRandom::new();
    let key = gen_key();
    let serial = [0xC1; 16];

    let mk = |boot_num: u8, previous: Hash, version: &str| {
        let mut obs = sample_observation("storage-2", 1, boot_num, 2_000 + u64::from(boot_num));
        obs.image_version = version.to_owned();
        let rec = BootRecord {
            node: obs.node,
            incarnation: obs.incarnation,
            boot_id: obs.boot_id,
            time_ms: obs.time_ms,
            image_version: obs.image_version,
            uki_sha256: obs.uki_sha256,
            kernel_config_sha256: obs.kernel_config_sha256,
            cmdline_sha256: obs.cmdline_sha256,
            filters: obs.filters,
            privilege: obs.privilege,
            previous,
        };
        let (bytes, _) = rec.sign(serial, &key.pair, &rng).unwrap();
        verify(&bytes, &key.spki).unwrap()
    };

    // First boot not starting at GENESIS is rejected.
    let bad_first = mk(1, [0x99; 32], "0.1.0");
    let mut c = BootChain::default();
    assert_eq!(
        c.push(&bad_first),
        Err(BootBreak::UnexpectedPrevious {
            node: "storage-2".into(),
            expected: GENESIS,
            found: [0x99; 32],
        })
    );

    // Boot 1 -> Boot 3 (Boot 2 missing) breaks chain.
    let v1 = mk(1, GENESIS, "0.1.0");
    let v2 = mk(2, v1.hash, "0.1.0");
    let v3 = mk(3, v2.hash, "0.1.0");
    let mut c = BootChain::default();
    assert_eq!(c.push(&v1), Ok(BootLink::Genesis));
    assert_eq!(
        c.push(&v3),
        Err(BootBreak::ChainBreak {
            node: "storage-2".into(),
            expected: v1.hash,
            found: v2.hash,
        })
    );

    // Conflicting boot record reusing boot_id 1 with different bytes is detected.
    let v1_forged = mk(1, GENESIS, "0.1.0-tampered");
    assert_eq!(
        c.push(&v1_forged),
        Err(BootBreak::DuplicateBootId {
            node: "storage-2".into(),
            boot_id: [1; 16],
        })
    );
}

#[test]
fn l4_enforces_report_cert_validity_revocation_subject_and_signature() {
    let rng = SystemRandom::new();
    let key = gen_key();
    let other_key = gen_key();
    let serial = [0xD1; 16];

    let obs = sample_observation("core-2", 3, 1, 5_000);
    let rec = BootRecord {
        node: obs.node,
        incarnation: obs.incarnation,
        boot_id: obs.boot_id,
        time_ms: obs.time_ms,
        image_version: obs.image_version,
        uki_sha256: obs.uki_sha256,
        kernel_config_sha256: obs.kernel_config_sha256,
        cmdline_sha256: obs.cmdline_sha256,
        filters: obs.filters,
        privilege: obs.privilege,
        previous: GENESIS,
    };
    let (bytes, _) = rec.sign(serial, &key.pair, &rng).unwrap();

    // Unknown serial -> UnknownCert.
    let empty = ReportCertRegistry::default();
    assert_eq!(
        verify_with_registry(&bytes, &empty),
        Err(BootInvalid::UnknownCert)
    );

    // Non-report cert kind -> WrongCertKind.
    let mut wrong_kind_reg = ReportCertRegistry::default();
    let mut non_report =
        ReportCert::new_report(serial, "core-2".into(), [3; 16], key.spki, 1_000, 9_000);
    non_report.kind = ReportCertKind::Other;
    wrong_kind_reg.register(non_report);
    assert_eq!(
        verify_with_registry(&bytes, &wrong_kind_reg),
        Err(BootInvalid::WrongCertKind)
    );

    // Wrong node id -> CertSubjectMismatch.
    let mut wrong_node_reg = ReportCertRegistry::default();
    wrong_node_reg.register(ReportCert::new_report(
        serial,
        "core-9".into(),
        [3; 16],
        key.spki,
        1_000,
        9_000,
    ));
    assert_eq!(
        verify_with_registry(&bytes, &wrong_node_reg),
        Err(BootInvalid::CertSubjectMismatch)
    );

    // Expired cert -> CertExpired.
    let mut expired_reg = ReportCertRegistry::default();
    expired_reg.register(ReportCert::new_report(
        serial,
        "core-2".into(),
        [3; 16],
        key.spki,
        1_000,
        4_999,
    ));
    assert_eq!(
        verify_with_registry(&bytes, &expired_reg),
        Err(BootInvalid::CertExpired)
    );

    // Valid cert passes, then node revocation and serial refusal both block it.
    let mut reg = ReportCertRegistry::default();
    reg.register(ReportCert::new_report(
        serial,
        "core-2".into(),
        [3; 16],
        key.spki,
        1_000,
        9_000,
    ));
    assert!(verify_with_registry(&bytes, &reg).is_ok());

    // Tampered payload byte fails signature check.
    let mut tampered = bytes.clone();
    tampered[20] ^= 0x01;
    assert!(verify_with_registry(&tampered, &reg).is_err());

    // Signed by wrong key fails signature check.
    let (wrong_sig, _) = rec.sign(serial, &other_key.pair, &rng).unwrap();
    assert_eq!(
        verify_with_registry(&wrong_sig, &reg),
        Err(BootInvalid::Signature)
    );

    // Superseded cert -> CertSuperseded.
    let mut superseded = reg.clone();
    superseded.renew(
        &serial,
        ReportCert::new_report(
            [0xD2; 16],
            "core-2".into(),
            [3; 16],
            other_key.spki,
            4_000,
            12_000,
        ),
    );
    assert_eq!(
        verify_with_registry(&bytes, &superseded),
        Err(BootInvalid::CertSuperseded)
    );

    // Revoked node -> CertRevoked.
    let mut revoked_node = reg.clone();
    revoked_node.revoke_node("core-2");
    assert_eq!(
        verify_with_registry(&bytes, &revoked_node),
        Err(BootInvalid::CertRevoked)
    );

    // Refused serial -> CertRevoked.
    let mut refused = reg;
    refused.refuse_serial(&serial);
    assert_eq!(
        verify_with_registry(&bytes, &refused),
        Err(BootInvalid::CertRevoked)
    );
}

#[test]
fn publish_failure_does_not_advance_persisted_boot_anchor() {
    let rng = SystemRandom::new();
    let key = gen_key();
    let serial = [0xE1; 16];
    let anchor_path = temp_store_path("fail-no-advance");
    let mut store = FileBootStateStore::new(anchor_path.clone());
    let mut sink = MemSink {
        published: Vec::new(),
        fail_next: true,
    };

    // First attempt fails to publish: anchor must remain absent so retry starts from GENESIS.
    let err = report_boot(
        sample_observation("core-3", 1, 1, 1_000),
        serial,
        &key.pair,
        &rng,
        &mut store,
        &mut sink,
    )
    .unwrap_err();
    assert!(err.contains("broker unavailable"));
    assert_eq!(store.load().unwrap(), None);

    // Retry succeeds and persists anchor.
    let ok = report_boot(
        sample_observation("core-3", 1, 1, 1_000),
        serial,
        &key.pair,
        &rng,
        &mut store,
        &mut sink,
    )
    .unwrap();
    assert_eq!(ok.previous, GENESIS);
    assert_eq!(
        store.load().unwrap(),
        Some(PersistedBootAnchor {
            incarnation: [1; 16],
            last_hash: ok.hash,
        })
    );

    let _ = fs::remove_dir_all(anchor_path.parent().unwrap());
}
