//! The commands against a TPM: replayed from a transcript of swtpm 0.9, so
//! the commands are checked byte for byte with no TPM present, and live
//! against swtpm when `NINELIVES_SWTPM` names its command port (such as
//! `127.0.0.1:2321`).
//!
//! `vectors/transcript.bin` is each command and response in order, each as
//! a 4-byte length and the bytes, from the live test below run against a
//! fresh swtpm (`swtpm socket --tpm2 --server type=tcp,port=2321 --flags
//! not-need-init,startup-clear`) with `NINELIVES_SWTPM_RECORD` set to the
//! file to write.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::net::TcpStream;

use super::*;
use crate::tpm::testing::{Replay, Swtpm};
use crate::tpm::{check_ak, check_certify, check_quote};

const TRANSCRIPT: &[u8] = include_bytes!("../vectors/transcript.bin");
const QUALIFYING: [u8; 32] = [0x5a; 32];
/// The secret the credential carries.
const CREDENTIAL: [u8; 32] = [0x42; 32];
/// The credential made for the recorded AK by tpm2-tools' software
/// `tpm2_makecredential`, as its blob and encrypted secret.
const RECORDED_CREDENTIAL: &[u8] = include_bytes!("../vectors/credential.bin");

fn credential(live: bool, ek: &Public, ak: &Public) -> (Vec<u8>, Vec<u8>) {
    crate::tpm::testing::credential(
        live,
        ek,
        ak,
        &CREDENTIAL,
        RECORDED_CREDENTIAL,
        "credential.bin",
    )
}

/// What the join will do: make the EK and an AK under it, load the AK,
/// read and quote the PCRs, and check the quote as the issuer will.
fn flow<T: Transport>(live: bool, tpm: &mut T) {
    let ek = create_ek(tpm).unwrap();
    assert_eq!(ek.public.auth_policy, EK_POLICY);
    assert!(check_ak(&ek.public).is_err(), "an EK is no AK");
    let made = create_ak(tpm, ek.handle, &[1; 16]).unwrap();
    let ak = load_under_ek(tpm, ek.handle, &made, &[2; 16]).unwrap();
    check_ak(&ak.public).unwrap();
    let pcrs = read_quoted_pcrs(tpm).unwrap();
    let quoted = quote(tpm, ak.handle, &QUALIFYING).unwrap();
    check_quote(
        &ak.public,
        &quoted.attest,
        &quoted.signature,
        &QUALIFYING,
        &pcrs,
    )
    .unwrap();
    let (blob, secret) = credential(live, &ek.public, &ak.public);
    let opened = activate_credential(tpm, ak.handle, ek.handle, &blob, &secret, &[5; 16]).unwrap();
    assert_eq!(opened, CREDENTIAL);
    let made = create_cluster_key(tpm, ek.handle, &[3; 16]).unwrap();
    let key = load_under_ek(tpm, ek.handle, &made, &[4; 16]).unwrap();
    let certified = certify(tpm, key.handle, ak.handle, &QUALIFYING).unwrap();
    check_certify(
        &ak.public,
        &certified.attest,
        &certified.signature,
        &QUALIFYING,
        &key.public,
    )
    .unwrap();
    for handle in [key.handle, ak.handle, ek.handle] {
        flush(tpm, handle).unwrap();
    }
}

#[test]
fn the_join_s_commands_replay_byte_for_byte() {
    let mut replay = Replay { rest: TRANSCRIPT };
    flow(false, &mut replay);
    assert!(replay.rest.is_empty(), "commands left in the transcript");
}

#[test]
fn the_join_s_commands_run_on_swtpm_when_there_is_one() {
    let Ok(port) = std::env::var("NINELIVES_SWTPM") else {
        return;
    };
    let record = std::env::var("NINELIVES_SWTPM_RECORD").ok();
    let mut tpm = Swtpm {
        stream: TcpStream::connect(port).unwrap(),
        record: record.as_ref().map(|_| Vec::new()),
    };
    flow(true, &mut tpm);
    if let (Some(path), Some(bytes)) = (record, tpm.record) {
        std::fs::write(path, bytes).unwrap();
    }
}

#[test]
fn the_templates_are_the_keys_the_design_names() {
    // The TCG's L-2: an ECC P-256 storage key with the EK policy, and a
    // unique field of 32 zero bytes for x and for y.
    let ek = Public::parse(&ek_template()).unwrap();
    assert_eq!(ek.attributes, 0x0003_00b2);
    assert_eq!(ek.auth_policy, EK_POLICY);
    match &ek.key {
        crate::tpm::Key::Ecc { curve, x, y, .. } => {
            assert_eq!(*curve, ECC_NIST_P256);
            assert_eq!(
                (x.as_slice(), y.as_slice()),
                (&[0u8; 32][..], &[0u8; 32][..])
            );
        }
        other => panic!("{other:?}"),
    }
    let ak = Public::parse(&ak_template()).unwrap();
    assert_eq!(ak.attributes, 0x0005_0072);
    let key = Public::parse(&cluster_key_template()).unwrap();
    assert_eq!(key.attributes, 0x0004_0072);
}

/// A TPM that answers every command with one response.
struct Answers(Vec<u8>);

impl Transport for Answers {
    fn exchange(&mut self, _: &[u8]) -> io::Result<Vec<u8>> {
        Ok(self.0.clone())
    }
}

#[test]
fn a_tpm_error_or_a_bad_response_is_an_error_not_a_panic() {
    // TPM_RC_HIERARCHY on a create.
    let mut err = Answers(vec![0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x85]);
    assert!(matches!(create_ek(&mut err), Err(Error::Tpm(0x185))));
    // A size that is not the response's.
    let mut short = Answers(vec![0x80, 0x01, 0, 0, 0, 99, 0, 0, 0, 0]);
    assert!(matches!(flush(&mut short, 1), Err(Error::Malformed(_))));
    // Every cut of a real response, with its size field made to agree.
    let mut replay = Replay { rest: TRANSCRIPT };
    let _ = replay.next();
    let primary = replay.next();
    for n in 0..primary.len() {
        let mut cut = primary[..n].to_vec();
        if n >= 6 {
            cut[2..6].copy_from_slice(&(n as u32).to_be_bytes());
        }
        assert!(create_ek(&mut Answers(cut)).is_err(), "{n}");
    }
}

#[test]
fn no_tpm_device_is_an_error() {
    assert!(Device::open(std::path::Path::new("/nonexistent/tpmrm0")).is_err());
}

#[test]
fn the_rsa_ek_template_is_tcg_l1() {
    let ek = Public::parse(&ek_rsa_template()).unwrap();
    assert_eq!(ek.attributes, 0x0003_00b2);
    assert_eq!(ek.auth_policy, EK_POLICY);
    match &ek.key {
        crate::tpm::Key::Rsa {
            bits,
            exponent,
            modulus,
            ..
        } => {
            assert_eq!((*bits, *exponent, modulus.len()), (2048, 0, 256));
            assert!(modulus.iter().all(|&b| b == 0));
        }
        other => panic!("{other:?}"),
    }
}

/// Scripted transport that answers commands with pre-built TPM responses.
struct Script {
    commands: Vec<Vec<u8>>,
    responses: std::collections::VecDeque<Vec<u8>>,
}

impl Transport for Script {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.commands.push(command.to_vec());
        Ok(self.responses.pop_front().expect("unexpected TPM command"))
    }
}

fn tpm_response(tag: u16, rc: u32, body: &[u8]) -> Vec<u8> {
    let size = (10 + body.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(&rc.to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn nv_public_response(index: u32, attributes: u32, data_size: u16) -> Vec<u8> {
    let mut nv_pub = Vec::new();
    nv_pub.extend_from_slice(&index.to_be_bytes());
    nv_pub.extend_from_slice(&ALG_SHA256.to_be_bytes());
    nv_pub.extend_from_slice(&attributes.to_be_bytes());
    nv_pub.extend_from_slice(&0u16.to_be_bytes()); // empty authPolicy
    nv_pub.extend_from_slice(&data_size.to_be_bytes());

    let mut params = Vec::new();
    params.extend_from_slice(&(nv_pub.len() as u16).to_be_bytes());
    params.extend_from_slice(&nv_pub);
    params.extend_from_slice(&0u16.to_be_bytes()); // empty nvName
    tpm_response(ST_NO_SESSIONS, 0, &params)
}

fn nv_read_response(chunk: &[u8]) -> Vec<u8> {
    let mut params = Vec::new();
    params.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
    params.extend_from_slice(chunk);

    let mut body = Vec::new();
    body.extend_from_slice(&(params.len() as u32).to_be_bytes());
    body.extend_from_slice(&params);
    // One empty session ack: nonce(0), attrs(0), hmac(0).
    body.extend_from_slice(&[0, 0, 0, 0, 0]);
    tpm_response(ST_SESSIONS, 0, &body)
}

#[test]
fn ek_certificate_reads_in_chunks_from_nv_and_handles_absence() {
    let fake_cert: Vec<u8> = (0..1100).map(|i| (i % 251) as u8).collect();
    let mut script = Script {
        commands: Vec::new(),
        responses: [
            nv_public_response(
                NV_EK_CERT_ECC_P256,
                TPMA_NV_OWNERREAD,
                fake_cert.len() as u16,
            ),
            nv_read_response(&fake_cert[..512]),
            nv_read_response(&fake_cert[512..1024]),
            nv_read_response(&fake_cert[1024..]),
        ]
        .into(),
    };
    let got = read_ek_certificate(&mut script, NV_EK_CERT_ECC_P256)
        .unwrap()
        .unwrap();
    assert_eq!(got, fake_cert);
    assert_eq!(script.commands.len(), 4);
    // First NV_Read uses RH_OWNER as authHandle.
    assert_eq!(
        u32::from_be_bytes(script.commands[1][10..14].try_into().unwrap()),
        RH_OWNER
    );

    // AUTHREAD-only index uses the NV index itself as authHandle.
    let mut auth_script = Script {
        commands: Vec::new(),
        responses: [
            nv_public_response(NV_EK_CERT_RSA_2048, TPMA_NV_AUTHREAD, 16),
            nv_read_response(&[0x30; 16]),
        ]
        .into(),
    };
    assert_eq!(
        read_ek_certificate(&mut auth_script, NV_EK_CERT_RSA_2048).unwrap(),
        Some(vec![0x30; 16])
    );
    assert_eq!(
        u32::from_be_bytes(auth_script.commands[1][10..14].try_into().unwrap()),
        NV_EK_CERT_RSA_2048
    );

    // Absent index (TPM_RC_HANDLE for handle 1 = 0x18b) returns Ok(None).
    let mut absent = Answers(tpm_response(ST_NO_SESSIONS, 0x018b, &[]));
    assert_eq!(
        read_ek_certificate(&mut absent, NV_EK_CERT_ECC_P256).unwrap(),
        None
    );

    // Oversized NV index is rejected.
    let mut huge = Answers(nv_public_response(
        NV_EK_CERT_ECC_P256,
        TPMA_NV_OWNERREAD,
        (MAX_EK_CERT + 1) as u16,
    ));
    assert!(matches!(
        read_ek_certificate(&mut huge, NV_EK_CERT_ECC_P256),
        Err(Error::Malformed(Malformed::TooLong))
    ));
}
