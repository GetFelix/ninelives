//! The event log replay against logs whose PCR values tpm2-tools'
//! `tpm2_eventlog` 5.6 computed independently.
//!
//! `vectors/eventlog-one-app.bin` is a crypto-agile log with SHA-1 and
//! SHA-256 banks, as firmware writes one: the Spec ID event, a
//! StartupLocality no-action event, a platform event for PCR 0, an EFI
//! action and the separators, then one EFI application, measured as the
//! SHA-256 of `the UKI image`. `vectors/eventlog-two-apps.bin` is the same
//! with a loader started before the UKI.
//!
//! `vectors/eventlog-ovmf-uki.bin` is a real one: what Linux read under
//! swtpm after OVMF (edk2 2024.02) started a UKI made by ukify with
//! systemd 255's stub, with the PCR 4 the TPM held.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;

const ONE: &[u8] = include_bytes!("../vectors/eventlog-one-app.bin");
const TWO: &[u8] = include_bytes!("../vectors/eventlog-two-apps.bin");
const OVMF: &[u8] = include_bytes!("../vectors/eventlog-ovmf-uki.bin");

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
    assert_eq!(check(ONE, &pcr4_one()).unwrap(), [uki]);
}

/// The stub loads the kernel inside the UKI through the firmware, which
/// measures it as a second application.
#[test]
fn a_real_boot_of_a_uki_starts_it_and_its_kernel() {
    let quoted = hex32("30f5a8431e7404aeecc0437116d636fe1b974f31a08d055399db5a23ca6f6467");
    let uki = hex32("1ca768250bede3d168f1dc7bb54ef32e5b534e87c29c8fa171184a049e9d3e1a");
    let kernel = hex32("05629d7739624a1e7263af46a5bdc3f4cc076aa07e3070427b72f87c112d47b8");
    assert_eq!(check(OVMF, &quoted).unwrap(), [uki, kernel]);
}

#[test]
fn a_loader_before_the_uki_comes_first_in_the_list() {
    let r = replay(TWO).unwrap();
    assert_eq!(
        r.pcr4,
        hex32("e28140e6995a2d4a02c7ecb99cbd30585cfcfd0d4a7fadfd3d0783cc52400990")
    );
    let uki: [u8; 32] = Sha256::digest(b"the UKI image").into();
    let started = check(TWO, &r.pcr4).unwrap();
    assert_eq!(started.len(), 2);
    assert_ne!(started[0], uki);
    assert_eq!(started[1], uki);
}

/// Where each event for PCR 4 has its type, and the type.
fn pcr4_types(log: &[u8]) -> Vec<(usize, u32)> {
    let word = |at: usize| u32::from_le_bytes(log[at..at + 4].try_into().unwrap());
    let mut at = 32 + usize::try_from(word(28)).unwrap();
    let mut found = Vec::new();
    while at < log.len() {
        if word(at) == PCR_BOOT {
            found.push((at + 4, word(at + 4)));
        }
        let size_at = at + 12 + (2 + 20) + (2 + 32);
        at = size_at + 4 + usize::try_from(word(size_at)).unwrap();
    }
    found
}

/// The quote covers no event's type, so the machine may call its own
/// loader an action or a separator and PCR 4 still replays.
#[test]
fn a_loader_called_something_else_is_refused() {
    let quoted = replay(TWO).unwrap().pcr4;
    let (at, kind) = pcr4_types(TWO)
        .into_iter()
        .find(|(_, kind)| *kind == EV_EFI_BOOT_SERVICES_APPLICATION)
        .unwrap();
    assert_eq!(kind, EV_EFI_BOOT_SERVICES_APPLICATION);
    for other in [0x8000_0007u32, 4, 0x8000_0004, 0xd] {
        let mut log = TWO.to_vec();
        log[at..at + 4].copy_from_slice(&other.to_le_bytes());
        let r = replay(&log).unwrap();
        assert_eq!((r.pcr4, r.applications.len()), (quoted, 1), "{other:#x}");
        assert_eq!(check(&log, &quoted), Err(Invalid::Unknown), "{other:#x}");
    }
    // Called a no-action event, it is left out of the replay.
    let mut log = TWO.to_vec();
    log[at..at + 4].copy_from_slice(&EV_NO_ACTION.to_le_bytes());
    assert_eq!(check(&log, &quoted), Err(Invalid::Replay));
}

#[test]
fn a_log_with_no_application_or_three_is_refused() {
    let types = pcr4_types(ONE);
    let (at, _) = types[types.len() - 1];
    let none = &ONE[..at - 4];
    let r = replay(none).unwrap();
    assert_eq!(check(none, &r.pcr4), Err(Invalid::Applications(0)));
    let app = &ONE[at - 4..];
    let three = [ONE, app, app].concat();
    let r = replay(&three).unwrap();
    assert_eq!(check(&three, &r.pcr4), Err(Invalid::Applications(3)));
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
