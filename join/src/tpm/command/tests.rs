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

use std::io::{Read, Write};
use std::net::TcpStream;

use super::*;
use crate::tpm::{check_ak, check_certify, check_quote};

const TRANSCRIPT: &[u8] = include_bytes!("../vectors/transcript.bin");
const QUALIFYING: [u8; 32] = [0x5a; 32];
/// The secret the credential carries.
const CREDENTIAL: [u8; 32] = [0x42; 32];
/// The credential made for the recorded AK by tpm2-tools' software
/// `tpm2_makecredential`, as its blob and encrypted secret.
const RECORDED_CREDENTIAL: &[u8] = include_bytes!("../vectors/credential.bin");

/// A credential for `ak` under `ek`. Live, tpm2-tools makes it in
/// software and it is kept in `vectors/credential.bin` when recording;
/// replayed, the kept one is used, so the command matches the transcript.
fn credential(live: bool, ek: &Public, ak: &Public) -> (Vec<u8>, Vec<u8>) {
    let file = if live {
        let dir = std::env::temp_dir().join(format!("nl-mkcred-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut sized_ek = (ek.encoded.len() as u16).to_be_bytes().to_vec();
        sized_ek.extend_from_slice(&ek.encoded);
        std::fs::write(dir.join("ek.pub"), sized_ek).unwrap();
        std::fs::write(dir.join("secret"), CREDENTIAL).unwrap();
        let name: String = ak.name().iter().map(|b| format!("{b:02x}")).collect();
        let status = std::process::Command::new("tpm2_makecredential")
            .args(["-T", "none", "-e"])
            .arg(dir.join("ek.pub"))
            .arg("-s")
            .arg(dir.join("secret"))
            .args(["-n", &name, "-o"])
            .arg(dir.join("cred"))
            .status()
            .unwrap();
        assert!(status.success());
        let file = std::fs::read(dir.join("cred")).unwrap();
        if let Ok(path) = std::env::var("NINELIVES_SWTPM_RECORD") {
            let kept = std::path::Path::new(&path).with_file_name("credential.bin");
            std::fs::write(kept, &file).unwrap();
        }
        let _ = std::fs::remove_dir_all(&dir);
        file
    } else {
        RECORDED_CREDENTIAL.to_vec()
    };
    // tpm2-tools' file: a magic, a version, then the TPM2B_ID_OBJECT and
    // the TPM2B_ENCRYPTED_SECRET.
    let mut r = crate::tpm::Reader::new(&file[8..]);
    let blob = r.sized(1024).unwrap().to_vec();
    let secret = r.sized(1024).unwrap().to_vec();
    r.end().unwrap();
    (blob, secret)
}

/// swtpm's command port: raw commands, each answered whole.
struct Swtpm {
    stream: TcpStream,
    record: Option<Vec<u8>>,
}

impl Transport for Swtpm {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        self.stream.write_all(command)?;
        let mut header = [0u8; 10];
        self.stream.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; size.saturating_sub(10)];
        self.stream.read_exact(&mut rest)?;
        let mut response = header.to_vec();
        response.extend_from_slice(&rest);
        if let Some(record) = &mut self.record {
            for part in [command, &response] {
                record.extend_from_slice(&(part.len() as u32).to_be_bytes());
                record.extend_from_slice(part);
            }
        }
        Ok(response)
    }
}

/// The transcript, played back: each command must be the recorded one.
struct Replay<'a> {
    rest: &'a [u8],
}

impl Replay<'_> {
    fn next(&mut self) -> Vec<u8> {
        let len = u32::from_be_bytes(self.rest[..4].try_into().unwrap()) as usize;
        let part = self.rest[4..4 + len].to_vec();
        self.rest = &self.rest[4 + len..];
        part
    }
}

impl Transport for Replay<'_> {
    fn exchange(&mut self, command: &[u8]) -> io::Result<Vec<u8>> {
        let expected = self.next();
        assert_eq!(
            command,
            expected.as_slice(),
            "a command differs from the transcript"
        );
        Ok(self.next())
    }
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
