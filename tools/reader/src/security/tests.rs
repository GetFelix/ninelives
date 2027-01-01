#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

use ninelives_issuer::entry::{AlertKind, Entry, Roots, Start, TokenMade};
use ninelives_issuer::log::GENESIS;
use ninelives_issuer::mirror::{self, HEAD_MAX_AGE_MS, Head};
use ninelives_join::keys::{SPKI_LEN, SPKI_PREFIX};
use ninelives_join::state::Role;
use nl_security_relay::boot_report::{
    BootRecord, FilterHash, FilterKind, PrivilegeState, ReportCert, ReportCertKind,
    ReportCertRegistry,
};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

use super::*;
use crate::testing::MemLog;

struct Key {
    pair: EcdsaKeyPair,
    spki: [u8; SPKI_LEN],
}

fn gen_key() -> Key {
    let rng = SystemRandom::new();
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
    let mut spki = SPKI_PREFIX.to_vec();
    spki.extend_from_slice(pair.public_key().as_ref());
    Key {
        pair,
        spki: spki.try_into().unwrap(),
    }
}

fn start_entry(log_key: [u8; SPKI_LEN], time: u64) -> Entry {
    Entry::Start(Box::new(Start {
        issuer: "issuer.lab.example".to_owned(),
        broker: "brokers.lab.example".to_owned(),
        control_plane: "cp.lab.example".to_owned(),
        roots: Roots {
            issuer: [1; 32],
            cluster: [2; 32],
            internal: [3; 32],
            raft: [4; 32],
            storage: [5; 32],
            credentials: [6; 32],
        },
        time,
        log_key: Some(log_key),
        people_root: None,
    }))
}

fn sample_entries(log_key: [u8; SPKI_LEN]) -> Vec<Entry> {
    vec![
        start_entry(log_key, 1_700_000_000_000),
        Entry::TokenMade(TokenMade {
            token: [0x11; 16],
            secret_hash: [0xAA; 32],
            role: Role::Worker,
            node: "worker-1".to_owned(),
            expiry: 1_700_003_600_000,
            source: None,
            operator: "gabriel".to_owned(),
            time: 1_700_000_010_000,
            ek: None,
            address: None,
        }),
        Entry::RaftToken {
            node: "core-1".to_owned(),
            incarnation: [0x22; 16],
            ciphertext: vec![0xBB; 32],
            operator: "gabriel".to_owned(),
            time: 1_700_000_020_000,
        },
        Entry::Alert {
            kind: AlertKind::TokenReuse,
            subject: b"worker-1".to_vec(),
            time: 1_700_000_030_000,
        },
    ]
}

fn mirror_entries(key: &Key, entries: &[Entry]) -> (Vec<Vec<u8>>, Vec<Hash>) {
    let rng = SystemRandom::new();
    let mut prev = GENESIS;
    let mut records = Vec::new();
    let mut chains = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let (bytes, chain) =
            mirror::record(u64::try_from(idx).unwrap(), entry, &prev, &key.pair, &rng).unwrap();
        records.push(bytes);
        chains.push(chain);
        prev = chain;
    }
    (records, chains)
}

fn sign_head(key: &Key, index: u64, chain: Hash, time: u64) -> Vec<u8> {
    Head {
        issuer: "issuer.lab.example".to_owned(),
        index,
        chain,
        time,
    }
    .sign(&key.pair, &SystemRandom::new())
    .unwrap()
}

fn make_boot(
    node: &str,
    incarnation: u8,
    boot_id: u8,
    time_ms: u64,
    previous: Hash,
    serial: [u8; 16],
    key: &Key,
) -> (Vec<u8>, Hash) {
    let rec = BootRecord {
        node: node.to_owned(),
        incarnation: [incarnation; 16],
        boot_id: [boot_id; 16],
        time_ms,
        image_version: "0.1.0-preview.4".to_owned(),
        uki_sha256: [0x33; 32],
        kernel_config_sha256: [0x44; 32],
        cmdline_sha256: [0x55; 32],
        filters: vec![FilterHash {
            kind: FilterKind::Seccomp,
            name: "felixd".to_owned(),
            sha256: [0x66; 32],
        }],
        privilege: PrivilegeState {
            no_root_outside_kthreads: true,
            pid1_kept_caps: 0,
            securebits: 0x2f,
            ptrace_scope: 2,
        },
        previous,
    };
    rec.sign(serial, &key.pair, &SystemRandom::new()).unwrap()
}

#[tokio::test]
async fn verifies_full_security_registry_and_current_head() {
    let key = gen_key();
    let entries = sample_entries(key.spki);
    let (records, chains) = mirror_entries(&key, &entries);
    let now = 1_700_000_060_000;

    let mut log = MemLog::default();
    for (i, rec) in records.iter().enumerate() {
        log.put(STREAM_REGISTRY, i as u64, rec.clone());
    }
    log.put(
        STREAM_HEAD,
        0,
        sign_head(&key, 3, *chains.last().unwrap(), now - 5_000),
    );

    let read = read_registry(&log, Some(key.spki), now).await.unwrap();
    assert!(!read.broken);
    assert!(read.alerts.is_empty(), "{:?}", read.alerts);
    assert_eq!(read.key_source, Some(KeySource::Pinned));
    assert_eq!(read.verified_count, 4);
    assert_eq!(read.events.len(), 4);
    assert!(matches!(read.head, HeadStatus::Current { index: 3, .. }));
    assert_eq!(read.events[1].what, "issue join token");
    assert_eq!(read.events[1].who, "gabriel");
    assert!(read.events[1].detail.contains("redacted"));
    assert_eq!(read.events[2].what, "store raft token");
    assert!(read.events[3].refused);

    // Without a pinned key, Start entry's log key is used and marked Unpinned.
    let unpinned = read_registry(&log, None, now).await.unwrap();
    assert!(!unpinned.broken);
    assert_eq!(unpinned.key_source, Some(KeySource::StartEntry));
    assert_eq!(
        unpinned.events[0].verification,
        RecordVerification::Unpinned
    );
}

#[tokio::test]
async fn detects_tampered_record_and_broken_chain_in_registry() {
    let key = gen_key();
    let entries = sample_entries(key.spki);
    let (records, chains) = mirror_entries(&key, &entries);
    let now = 1_700_000_060_000;

    // Case 1: tampered byte in record 2 -> InvalidSignature + stops verification.
    let mut tampered = records[2].clone();
    tampered[20] ^= 0xFF;
    let mut log = MemLog::default();
    log.put(STREAM_REGISTRY, 0, records[0].clone());
    log.put(STREAM_REGISTRY, 1, records[1].clone());
    log.put(STREAM_REGISTRY, 2, tampered);
    log.put(STREAM_REGISTRY, 3, records[3].clone());

    let read = read_registry(&log, Some(key.spki), now).await.unwrap();
    assert!(read.broken);
    assert_eq!(read.verified_count, 2);
    assert_eq!(read.events.len(), 3);
    assert!(matches!(
        read.events[2].verification,
        RecordVerification::InvalidSignature { .. }
    ));
    assert!(!read.alerts.is_empty());

    // Case 2: missing entry 1 (0 followed by 2) -> BrokenChain.
    let mut gap_log = MemLog::default();
    gap_log.put(STREAM_REGISTRY, 0, records[0].clone());
    gap_log.put(STREAM_REGISTRY, 1, records[2].clone());
    let gap = read_registry(&gap_log, Some(key.spki), now).await.unwrap();
    assert!(gap.broken);
    assert_eq!(gap.verified_count, 1);
    assert!(matches!(
        gap.events[1].verification,
        RecordVerification::BrokenChain { .. }
    ));

    // Case 3: head anomalies (stale, missing, forked).
    let mut head_log = MemLog::default();
    for (i, rec) in records.iter().enumerate() {
        head_log.put(STREAM_REGISTRY, i as u64, rec.clone());
    }
    // Stale head
    head_log.put(
        STREAM_HEAD,
        0,
        sign_head(&key, 3, chains[3], now - HEAD_MAX_AGE_MS - 10_000),
    );
    let stale = read_registry(&head_log, Some(key.spki), now).await.unwrap();
    assert!(matches!(stale.head, HeadStatus::Stale { .. }));
    assert!(!stale.alerts.is_empty());

    // Forked head (different chain hash at same index)
    head_log.put(STREAM_HEAD, 1, sign_head(&key, 3, [0x99; 32], now - 1_000));
    let forked = read_registry(&head_log, Some(key.spki), now).await.unwrap();
    assert!(forked.broken);
    assert!(matches!(forked.head, HeadStatus::Forked { .. }));

    // Head naming missing entries
    head_log.put(STREAM_HEAD, 2, sign_head(&key, 6, [0x88; 32], now - 1_000));
    let behind = read_registry(&head_log, Some(key.spki), now).await.unwrap();
    assert!(matches!(
        behind.head,
        HeadStatus::Missing { missing: 3, .. }
    ));
}

#[tokio::test]
async fn verifies_security_boots_l4_and_detects_broken_boot_chains() {
    let key1 = gen_key();
    let serial1 = [0xA1; 16];
    let mut certs = ReportCertRegistry::default();
    certs.register(ReportCert::new_report(
        serial1,
        "core-1".to_owned(),
        [1; 16],
        key1.spki,
        1_000,
        10_000,
    ));

    let (b1, h1) = make_boot("core-1", 1, 1, 2_000, GENESIS, serial1, &key1);
    let (b2, h2) = make_boot("core-1", 1, 2, 3_000, h1, serial1, &key1);
    let (b3_broken, _) = make_boot("core-1", 1, 3, 4_000, [0x77; 32], serial1, &key1);

    let mut good_log = MemLog::default();
    good_log.put(STREAM_BOOTS, 0, b1.clone());
    good_log.put(STREAM_BOOTS, 1, b2.clone());
    let ok = read_boots(&good_log, &certs).await.unwrap();
    assert!(!ok.broken);
    assert!(ok.alerts.is_empty());
    assert_eq!(ok.verified_count, 2);
    assert_eq!(ok.events[0].link, Some(BootLink::Genesis));
    assert_eq!(ok.events[1].link, Some(BootLink::Chained));
    assert_eq!(ok.events[1].verification, RecordVerification::Verified);

    // Adding a boot with mismatched previous hash triggers BrokenChain alert.
    let mut broken_log = MemLog::default();
    broken_log.put(STREAM_BOOTS, 0, b1.clone());
    broken_log.put(STREAM_BOOTS, 1, b2);
    broken_log.put(STREAM_BOOTS, 2, b3_broken);
    let broken = read_boots(&broken_log, &certs).await.unwrap();
    assert!(broken.broken);
    assert_eq!(broken.verified_count, 2);
    assert!(matches!(
        broken.events[2].verification,
        RecordVerification::BrokenChain { .. }
    ));
    assert_eq!(broken.alerts.len(), 1);
    assert_eq!(broken.alerts[0].node.as_deref(), Some("core-1"));

    // Non-report cert fails L4 verification.
    let mut bad_certs = ReportCertRegistry::default();
    let mut non_report = ReportCert::new_report(
        serial1,
        "core-1".to_owned(),
        [1; 16],
        key1.spki,
        1_000,
        10_000,
    );
    non_report.kind = ReportCertKind::Other;
    bad_certs.register(non_report);
    let l4_fail = read_boots(&good_log, &bad_certs).await.unwrap();
    assert!(l4_fail.broken);
    assert_eq!(l4_fail.verified_count, 0);
    assert!(matches!(
        l4_fail.events[0].verification,
        RecordVerification::InvalidSignature { .. }
    ));

    // Even with an empty cert registry (unpinned), broken per-node hash chain is still caught!
    let _ = h2;
    let empty_certs = ReportCertRegistry::default();
    let unpinned_broken = read_boots(&broken_log, &empty_certs).await.unwrap();
    assert!(unpinned_broken.broken);
    assert_eq!(
        unpinned_broken.events[0].verification,
        RecordVerification::Unpinned
    );
    assert!(matches!(
        unpinned_broken.events[2].verification,
        RecordVerification::BrokenChain { .. }
    ));
}
