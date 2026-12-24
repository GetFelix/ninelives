//! `nl-tpm`'s gate, answers and arguments, and its TPM steps: replayed from
//! a transcript of swtpm 0.9, and live against swtpm when `NINELIVES_SWTPM`
//! names its command port.
//!
//! `vectors/sign-transcript.bin` is written by the live test below against
//! a fresh swtpm (`swtpm socket --tpm2 --server type=tcp,port=2321 --flags
//! not-need-init,startup-clear`) with `NINELIVES_SWTPM_RECORD` set to it.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io;
use std::net::TcpStream;

use super::*;
use crate::tpm::testing::{Replay, Swtpm};

const TRANSCRIPT: &[u8] = include_bytes!("../tpm/vectors/sign-transcript.bin");
const HELPER: u32 = 1104;
const OTHER_HELPER: u32 = 1105;
const SECOND: Duration = Duration::from_secs(1);

fn gate() -> Gate {
    Gate::new(vec![HELPER, OTHER_HELPER])
}

fn at(ms: u64) -> Duration {
    Duration::from_millis(ms)
}

/// Signs nothing it was not built for: it records the digest and answers
/// a fixed signature, or fails.
struct Fake {
    digests: Vec<[u8; 32]>,
    fails: bool,
    signature: Vec<u8>,
}

impl Fake {
    fn new() -> Self {
        Self {
            digests: Vec::new(),
            fails: false,
            signature: vec![0x5a; 72],
        }
    }
}

impl Signer for Fake {
    fn sign(&mut self, digest: &[u8; 32]) -> Result<Vec<u8>, Error> {
        self.digests.push(*digest);
        if self.fails {
            return Err(Error::Tpm(0x101));
        }
        Ok(self.signature.clone())
    }
}

#[test]
fn only_the_renewal_helpers_are_let_through() {
    let mut g = gate();
    assert_eq!(g.admit(0, at(0)), Err(Refusal::Caller));
    assert_eq!(g.admit(1103, at(0)), Err(Refusal::Caller));
    // A refused caller does not take the second.
    assert_eq!(g.admit(HELPER, at(0)), Ok(()));
}

#[test]
fn at_most_one_signature_a_second_for_each_helper() {
    let mut g = gate();
    assert_eq!(g.admit(HELPER, at(5_000)), Ok(()));
    assert_eq!(g.admit(HELPER, at(5_999)), Err(Refusal::Busy));
    // One that asks all the time keeps no other from its own.
    assert_eq!(g.admit(OTHER_HELPER, at(5_500)), Ok(()));
    assert_eq!(g.admit(OTHER_HELPER, at(6_000)), Err(Refusal::Busy));
    // A clock that went back is busy, never a free signature.
    assert_eq!(g.admit(HELPER, at(1_000)), Err(Refusal::Busy));
    assert_eq!(g.admit(HELPER, at(7_000)), Ok(()));
}

#[test]
fn a_signature_is_its_length_then_the_tpm_s_bytes_over_the_digest_nl_tpm_builds() {
    let mut g = gate();
    let mut key = Fake::new();
    let exporter = [0x3c; 32];
    let (out, why) = answer(&exporter, HELPER, at(0), &mut g, &mut key);
    assert_eq!(why, None);
    assert_eq!(&out[..2], &[0, 72]);
    assert_eq!(&out[2..], &key.signature[..]);
    // SHA-256 of the label and the exporter: the caller's bytes are never
    // signed as they are.
    let mut message = b"ninelives-renew-tpm-v1".to_vec();
    message.extend_from_slice(&exporter);
    assert_eq!(
        key.digests,
        vec![<[u8; 32]>::from(Sha256::digest(&message))]
    );
    assert_ne!(key.digests[0], exporter);
}

#[test]
fn anything_but_32_bytes_is_refused_without_the_tpm_or_the_second() {
    let mut g = gate();
    let mut key = Fake::new();
    for request in [&[][..], &[1; 31], &[1; 33], &[1; 64]] {
        let (out, why) = answer(request, HELPER, at(0), &mut g, &mut key);
        assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Request)));
    }
    assert!(key.digests.is_empty());
    assert_eq!(g.admit(HELPER, at(0)), Ok(()));
}

#[test]
fn a_refused_caller_or_a_busy_second_never_reaches_the_tpm() {
    let mut g = gate();
    let mut key = Fake::new();
    let (out, why) = answer(&[1; 32], 1103, at(0), &mut g, &mut key);
    assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Caller)));
    assert_eq!(answer(&[1; 32], HELPER, at(0), &mut g, &mut key).1, None);
    let (out, why) = answer(&[2; 32], HELPER, at(10), &mut g, &mut key);
    assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Busy)));
    assert_eq!(key.digests.len(), 1);
}

#[test]
fn a_tpm_that_fails_or_answers_too_much_is_a_refusal() {
    let mut g = gate();
    let mut key = Fake::new();
    key.fails = true;
    let (out, why) = answer(&[1; 32], HELPER, at(0), &mut g, &mut key);
    assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Tpm)));
    // The failure still took the second.
    assert_eq!(g.admit(HELPER, at(500)), Err(Refusal::Busy));
    key.fails = false;
    key.signature = vec![1; crate::wire::MAX_TPM_SIGNATURE + 1];
    let (out, why) = answer(&[1; 32], HELPER, at(0) + SECOND, &mut g, &mut key);
    assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Tpm)));
    key.signature = Vec::new();
    let (out, why) = answer(&[1; 32], HELPER, at(0) + SECOND * 2, &mut g, &mut key);
    assert_eq!((out, why), (REFUSED.to_vec(), Some(Refusal::Tpm)));
}

/// A caller that sends so many bytes a read.
struct Drip {
    a_read: usize,
    reads: u32,
}

impl io::Read for Drip {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        let n = self.a_read.min(buf.len());
        buf[..n].fill(7);
        Ok(n)
    }
}

#[test]
fn a_request_takes_no_longer_in_pieces_than_it_may_at_once() {
    let read = |a_read: usize, each: Duration| {
        let mut caller = Drip { a_read, reads: 0 };
        let mut spent = Duration::ZERO;
        let mut waits = Vec::new();
        let got = read_request(
            &mut caller,
            || {
                let left = READ_TIMEOUT.checked_sub(spent);
                spent += each;
                left
            },
            |_, time| {
                waits.push(time);
                Ok(())
            },
        );
        (got, waits, caller.reads)
    };
    let (got, waits, _) = read(32, at(0));
    assert_eq!((got.unwrap(), waits), (vec![7; 32], vec![SECOND]));
    let (got, _, reads) = read(8, at(100));
    assert_eq!((got.unwrap().len(), reads), (32, 4));
    // A byte every 300 ms: out of time after the fourth, not after 32.
    let (got, waits, reads) = read(1, at(300));
    assert_eq!(got.unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!((waits.last(), reads), (Some(&at(100)), 4));
    // One that closes early is short, and refused for it.
    let (got, _, _) = read(0, at(0));
    assert!(got.unwrap().is_empty());
}

fn args(list: &[&str]) -> Result<Args, String> {
    parse_args(list.iter().map(|s| (*s).to_owned()))
}

#[test]
fn the_arguments_are_the_data_directory_and_the_callers() {
    assert_eq!(
        args(&["--data", "/var/lib/ninelives", "--callers", "1104,1105"]),
        Ok(Args {
            data: "/var/lib/ninelives".to_owned(),
            callers: vec![1104, 1105],
        })
    );
    for bad in [
        &["--data", "/d"][..],
        &["--callers", "1104"],
        &["--data", "/d", "--callers"],
        &["--data", "/d", "--callers", ""],
        &["--data", "/d", "--callers", "0"],
        &["--data", "/d", "--callers", "1104,1104"],
        &["--data", "/d", "--callers", "1104,x"],
        &["--data", "/d", "--callers", "-1"],
        &["--data", "/d", "--data", "/e", "--callers", "1104"],
        &["--data", "/d", "--callers", "1104", "--other", "x"],
    ] {
        assert!(args(bad).is_err(), "{bad:?}");
    }
}

/// A TPM that must not be asked anything.
struct Untouched;

impl Transport for Untouched {
    fn exchange(&mut self, _: &[u8]) -> io::Result<Vec<u8>> {
        panic!("the TPM was asked");
    }
}

fn key_file(private: &[u8], public: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in [private, public] {
        out.extend_from_slice(&(part.len() as u16).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

#[test]
fn a_key_file_that_is_not_a_cluster_key_is_refused_before_the_tpm() {
    for bad in [&[][..], &[0, 1], &[0, 0, 0, 0, 0]] {
        assert!(matches!(
            load(Untouched, bad, &[0; 16]),
            Err(LoadError::File)
        ));
    }
    // The AK's template: restricted, so not the cluster key.
    let ak = key_file(&[1; 8], &command::ak_template());
    assert!(matches!(
        load(Untouched, &ak, &[0; 16]),
        Err(LoadError::NotClusterKey)
    ));
    // A template's unique field is empty: no P-256 point.
    let empty = key_file(&[1; 8], &command::cluster_key_template());
    assert!(matches!(
        load(Untouched, &empty, &[0; 16]),
        Err(LoadError::NotClusterKey)
    ));
}

/// What the join leaves and `nl-tpm` does with it: the EK, a cluster key
/// made under it and saved as the join saves it, then, as `nl-tpm`, the EK
/// again, the key loaded from the file, and a renewal signed and checked
/// as the issuer checks it.
fn flow<T: Transport>(tpm: &mut T) {
    let ek = command::create_ek(&mut *tpm).unwrap();
    let made = command::create_cluster_key(&mut *tpm, ek.handle, &[3; 16]).unwrap();
    command::flush(&mut *tpm, ek.handle).unwrap();
    let file = key_file(&made.private, &made.public);
    let mut key = load(&mut *tpm, &file, &[4; 16]).unwrap();
    let cluster_key = Public::parse(&made.public).unwrap();
    assert_eq!(key.public, cluster_key);
    let exporter = [0x77; 32];
    let mut g = gate();
    let (out, why) = answer(&exporter, HELPER, at(0), &mut g, &mut key);
    assert_eq!(why, None);
    let signature = &out[2..];
    assert_eq!(
        usize::from(u16::from_be_bytes([out[0], out[1]])),
        signature.len()
    );
    tpm::check_renew_signature(&cluster_key, &exporter, signature).unwrap();
    assert!(tpm::check_renew_signature(&cluster_key, &[0x78; 32], signature).is_err());
    let handle = key.handle;
    drop(key);
    command::flush(&mut *tpm, handle).unwrap();
}

#[test]
fn nl_tpm_s_commands_replay_byte_for_byte_and_the_issuer_takes_the_signature() {
    let mut replay = Replay { rest: TRANSCRIPT };
    flow(&mut replay);
    assert!(replay.rest.is_empty(), "commands left in the transcript");
}

#[test]
fn nl_tpm_s_commands_run_on_swtpm_when_there_is_one() {
    let Ok(port) = std::env::var("NINELIVES_SWTPM") else {
        return;
    };
    let record = std::env::var("NINELIVES_SWTPM_RECORD").ok();
    let mut tpm = Swtpm {
        stream: TcpStream::connect(port).unwrap(),
        record: record.as_ref().map(|_| Vec::new()),
    };
    flow(&mut tpm);
    if let (Some(path), Some(bytes)) = (record, tpm.record) {
        std::fs::write(path, bytes).unwrap();
    }
}
