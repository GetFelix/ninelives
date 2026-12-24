//! The attested join's TPM steps: replayed from a transcript of swtpm 0.9,
//! and live against swtpm when `NINELIVES_SWTPM` names its command port.
//!
//! `vectors/attest-transcript.bin` and `vectors/attest-credential.bin` are
//! written by the live test with `NINELIVES_SWTPM_RECORD_ATTEST` set to the
//! transcript's path, on a fresh swtpm, as for the commands' transcript.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::Cell;
use std::net::TcpStream;
use std::rc::Rc;

use super::*;
use crate::testissuer::Disk;
use crate::tpm::testing::{Replay, Swtpm, credential};
use crate::tpm::{Public, check_certify, check_quote};

const TRANSCRIPT: &[u8] = include_bytes!("../tpm/vectors/attest-transcript.bin");
const RECORDED_CREDENTIAL: &[u8] = include_bytes!("../tpm/vectors/attest-credential.bin");
const LOG: &[u8] = include_bytes!("../tpm/vectors/eventlog-one-app.bin");
const SECRET: [u8; 32] = [0x37; 32];

/// Nonces 1, 2, 3, ... so a run's commands are the same each time.
fn counter() -> Box<dyn FnMut() -> Result<[u8; 16], Stop>> {
    let n = Rc::new(Cell::new(0u8));
    Box::new(move || {
        n.set(n.get() + 1);
        Ok([n.get(); 16])
    })
}

fn attester<T: Transport>(tpm: T) -> Tpm<T> {
    Tpm::with(tpm, counter(), Box::new(|| Ok(LOG.to_vec())))
}

/// Two runs, as a core join that waits for approval makes: the first makes
/// and saves the AK and the cluster key, the second loads the same ones.
fn flow<T: Transport>(live: bool, tpm: &mut T) {
    let disk = Disk::default();
    let q = qualifying(&[1; 32], &[2; 32], &[3; 16]);
    let first = {
        let mut a = attester(&mut *tpm);
        let e = a.endorse(&disk).unwrap();
        assert!(disk.file(AK).is_some() && disk.file(CLUSTER_KEY).is_some());
        let ek = Public::parse(&e.ek).unwrap();
        let ak = Public::parse(&e.ak).unwrap();
        assert_eq!(e.ek_certificate, None);
        let (blob, secret) = credential(
            live,
            &ek,
            &ak,
            &SECRET,
            RECORDED_CREDENTIAL,
            "attest-credential.bin",
        );
        assert_eq!(a.activate(&blob, &secret).unwrap(), SECRET);
        let ev = a.attest(&q).unwrap();
        check_quote(&ak, &ev.quote, &ev.quote_signature, &q, &ev.pcrs).unwrap();
        let key = Public::parse(&ev.cluster_key).unwrap();
        check_certify(&ak, &ev.certify, &ev.certify_signature, &q, &key).unwrap();
        assert_eq!(ev.event_log, eventlog::trim(LOG, MAX_EVENT_LOG).unwrap());
        (e, ev.cluster_key)
    };
    let mut a = attester(&mut *tpm);
    let again = a.endorse(&disk).unwrap();
    assert_eq!(again, first.0, "the same EK and AK on a retry");
    let ev = a.attest(&q).unwrap();
    assert_eq!(ev.cluster_key, first.1, "the same cluster key on a retry");
}

impl<T: Transport> Transport for &mut T {
    fn exchange(&mut self, command: &[u8]) -> std::io::Result<Vec<u8>> {
        (**self).exchange(command)
    }
}

#[test]
fn the_attested_steps_replay_byte_for_byte() {
    let mut replay = Replay { rest: TRANSCRIPT };
    flow(false, &mut replay);
    assert!(replay.rest.is_empty(), "commands left in the transcript");
}

#[test]
fn the_attested_steps_run_on_swtpm_when_there_is_one() {
    let Ok(port) = std::env::var("NINELIVES_SWTPM") else {
        return;
    };
    let record = std::env::var("NINELIVES_SWTPM_RECORD_ATTEST").ok();
    // The credential helper keeps its file beside the path in
    // NINELIVES_SWTPM_RECORD, so set that to one in the same directory.
    let mut tpm = Swtpm {
        stream: TcpStream::connect(port).unwrap(),
        record: record.as_ref().map(|_| Vec::new()),
    };
    flow(true, &mut tpm);
    if let (Some(path), Some(bytes)) = (record, tpm.record.take()) {
        std::fs::write(path, bytes).unwrap();
    }
}

#[test]
fn qualifying_data_is_the_design_s() {
    let mut input = b"ninelives-attest-v1".to_vec();
    input.extend_from_slice(&[1; 32]);
    input.extend_from_slice(&[2; 32]);
    input.extend_from_slice(&[3; 16]);
    assert_eq!(input.len(), 99);
    let expected: [u8; 32] = Sha256::digest(&input).into();
    assert_eq!(qualifying(&[1; 32], &[2; 32], &[3; 16]), expected);
}

#[test]
fn a_step_before_the_endorse_or_a_bad_saved_key_ends_the_run() {
    let mut replay = Replay { rest: &[] };
    let mut a = attester(&mut replay);
    assert_eq!(a.activate(&[1], &[1]), Err(Stop::Permanent(Reason::Tpm)));
    assert_eq!(a.attest(&[0; 32]), Err(Stop::Permanent(Reason::Tpm)));
    assert_eq!(decode_key(&[0, 1, 9]), None);
    let key = Created {
        private: vec![1; 3],
        public: vec![2; 4],
    };
    assert_eq!(decode_key(&encode_key(&key).unwrap()), Some(key));
}

#[test]
fn tpm_failures_are_sorted_into_retry_and_permanent() {
    assert_eq!(stop(Error::Tpm(0x922)), Stop::Retry);
    assert_eq!(stop(Error::Tpm(0x902)), Stop::Retry);
    assert_eq!(stop(Error::Tpm(0x185)), Stop::Permanent(Reason::Tpm));
    assert_eq!(stop(Error::TooLong), Stop::Permanent(Reason::Tpm));
    assert_eq!(
        stop(Error::Io(std::io::Error::from(
            std::io::ErrorKind::BrokenPipe
        ))),
        Stop::Retry
    );
}

#[test]
fn an_event_log_over_its_bound_is_not_read() {
    let dir = std::env::temp_dir().join(format!("nl-eventlog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("log");
    std::fs::write(&path, vec![0; eventlog::MAX_LOG + 1]).unwrap();
    assert!(read_event_log(&path).is_err());
    std::fs::write(&path, LOG).unwrap();
    assert_eq!(read_event_log(&path).unwrap(), LOG);
    let _ = std::fs::remove_dir_all(&dir);
}

/// What the issuer's attested-join tests check, recorded from swtpm: a run
/// whose PCR 4 holds the recorded log's events and PCR 11 one extend of
/// [`PCR11_EXTEND`], quoted and certified over [`evidence_qualifying`].
/// With `NINELIVES_SWTPM_RECORD_EVIDENCE` set to a path, the parts are
/// written there, each as a 4-byte length and its bytes: EK, AK, quote,
/// its signature, the four PCRs, the trimmed log, the cluster key, the
/// certify and its signature.
#[test]
fn the_issuer_s_evidence_is_recorded_from_swtpm() {
    let (Ok(port), Ok(path)) = (
        std::env::var("NINELIVES_SWTPM"),
        std::env::var("NINELIVES_SWTPM_RECORD_EVIDENCE"),
    ) else {
        return;
    };
    let mut tpm = Swtpm {
        stream: TcpStream::connect(port).unwrap(),
        record: None,
    };
    for digest in eventlog::pcr4_extends(LOG) {
        command::extend_pcr(&mut tpm, 4, &digest).unwrap();
    }
    command::extend_pcr(&mut tpm, 11, &PCR11_EXTEND).unwrap();
    let disk = Disk::default();
    let mut a = attester(&mut tpm);
    let e = a.endorse(&disk).unwrap();
    let q = evidence_qualifying();
    let ev = a.attest(&q).unwrap();
    // As the issuer will check it.
    let ak = Public::parse(&e.ak).unwrap();
    check_quote(&ak, &ev.quote, &ev.quote_signature, &q, &ev.pcrs).unwrap();
    eventlog::check(&ev.event_log, &ev.pcrs[0]).unwrap();
    let mut out = Vec::new();
    let pcrs = ev.pcrs.concat();
    for part in [
        &e.ek,
        &e.ak,
        &ev.quote,
        &ev.quote_signature,
        &pcrs,
        &ev.event_log,
        &ev.cluster_key,
        &ev.certify,
        &ev.certify_signature,
    ] {
        out.extend_from_slice(&(part.len() as u32).to_be_bytes());
        out.extend_from_slice(part);
    }
    drop(a);
    std::fs::write(path, out).unwrap();
}

/// PCR 11's one extend in the recorded evidence.
const PCR11_EXTEND: [u8; 32] = [0x11; 32];

/// The qualifying data of the recorded evidence: exporter `[5; 32]`, nonce
/// `[6; 32]`, token id `[3; 16]`, the issuer tests' constants.
fn evidence_qualifying() -> [u8; 32] {
    qualifying(&[5; 32], &[6; 32], &[3; 16])
}
