//! The event log replay against logs whose PCR values tpm2-tools'
//! `tpm2_eventlog` 5.6 computed independently.
//!
//! `vectors/eventlog-one-app.bin` is a crypto-agile log with SHA-1 and
//! SHA-256 banks, as firmware writes one: the Spec ID event, a
//! StartupLocality no-action event, a platform event for PCR 0, an EFI
//! action and the separators, then one EFI application, measured as the
//! SHA-256 of `the UKI image`. `vectors/eventlog-two-apps.bin` is the same
//! with a loader started before the UKI.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;

const ONE: &[u8] = include_bytes!("../vectors/eventlog-one-app.bin");
const TWO: &[u8] = include_bytes!("../vectors/eventlog-two-apps.bin");

fn hex32(s: &str) -> [u8; 32] {
    let v: Vec<u8> = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

/// PCR 4 as `tpm2_eventlog` replays each log.
fn pcr4_one() -> [u8; 32] {
    hex32("f32b3e06719fc7a3791f5a5b618a4ef9bb073d117d13f057e2c02a541f6a4a1e")
}

#[test]
fn a_log_replays_to_the_pcr4_tpm2_tools_computes() {
    let r = replay(ONE).unwrap();
    assert_eq!(r.pcr4, pcr4_one());
    let uki: [u8; 32] = Sha256::digest(b"the UKI image").into();
    assert_eq!(r.applications, [uki]);
    assert_eq!(check(ONE, &pcr4_one()).unwrap(), uki);
}

#[test]
fn a_loader_before_the_uki_is_two_applications() {
    let r = replay(TWO).unwrap();
    assert_eq!(
        r.pcr4,
        hex32("e28140e6995a2d4a02c7ecb99cbd30585cfcfd0d4a7fadfd3d0783cc52400990")
    );
    assert_eq!(check(TWO, &r.pcr4), Err(Invalid::Applications(2)));
}

#[test]
fn a_quote_the_log_does_not_replay_to_is_refused() {
    let mut other = pcr4_one();
    other[0] ^= 1;
    assert_eq!(check(ONE, &other), Err(Invalid::Replay));
}

#[test]
fn a_changed_digest_changes_the_replay() {
    // The application's SHA-256 digest is the log's last 32 + 4 + 32
    // bytes before the event data: changing any byte of it moves PCR 4.
    let mut changed = ONE.to_vec();
    let at = changed.len() - 4 - 32 - 32;
    changed[at] ^= 1;
    assert_ne!(replay(&changed).unwrap().pcr4, pcr4_one());
}

#[test]
fn every_cut_is_refused_or_reads_fewer_events() {
    // A log cut between events is still a log, of fewer events; a cut
    // inside one is refused. Neither panics.
    for n in 0..ONE.len() {
        if let Ok(r) = replay(&ONE[..n]) {
            assert_ne!(r.pcr4, pcr4_one(), "{n}");
        }
    }
    assert_eq!(replay(&[]), Err(Invalid::Short));
}

#[test]
fn a_log_that_is_not_crypto_agile_or_has_no_sha256_is_refused() {
    // The first event's signature changed.
    let mut sig = ONE.to_vec();
    sig[32] ^= 1;
    assert_eq!(replay(&sig), Err(Invalid::NotAgile));
    // The SHA-256 bank renamed SHA-384 in the Spec ID event: every event
    // still carries it as SHA-256, so the banks disagree, and the header
    // lists no SHA-256.
    let mut no256 = ONE.to_vec();
    let spec_banks = 32 + 24 + 4 + 4;
    assert_eq!(no256[spec_banks..spec_banks + 2], [0x0b, 0x00]);
    no256[spec_banks] = 0x0c;
    assert_eq!(replay(&no256), Err(Invalid::NoSha256));
}

#[test]
fn a_trimmed_log_keeps_pcr4_and_replays_the_same() {
    for log in [ONE, TWO] {
        let trimmed = trim(log, MAX_LOG).unwrap();
        assert!(trimmed.len() < log.len(), "other PCRs' events are dropped");
        assert_eq!(replay(&trimmed).unwrap(), replay(log).unwrap());
        // Every event kept is PCR 4's.
        let (_, events) = walk(&trimmed).unwrap();
        assert!(events.iter().all(|e| e.pcr == 4));
        // Trimming again changes nothing.
        assert_eq!(trim(&trimmed, MAX_LOG).unwrap(), trimmed);
    }
    let trimmed = trim(ONE, MAX_LOG).unwrap();
    assert_eq!(trim(ONE, trimmed.len()).unwrap(), trimmed);
    assert_eq!(trim(ONE, trimmed.len() - 1), Err(Invalid::TooLong));
    assert!(trim(&ONE[..ONE.len() - 1], MAX_LOG).is_err());
}
