//! MakeCredential: the CFB mode against NIST's vector, the key derivation
//! and protection against a credential of tpm2-tools', the EKs it takes,
//! and, when `NINELIVES_SWTPM` names a swtpm's command port, a credential
//! made here and opened by that TPM's ActivateCredential.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io::{self, Read, Write};
use std::net::TcpStream;

use ninelives_join::tpm::command::{self, Transport};
use ring::rand::SystemRandom;

use super::*;

const EK_ECC: &[u8] = include_bytes!("../../../join/src/tpm/vectors/ek.pub");
const EK_RSA: &[u8] = include_bytes!("../../../join/src/tpm/vectors/ekrsa.pub");

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn cfb_matches_nist_sp800_38a() {
    // F.3.13, CFB128-AES128.Encrypt, its first two blocks and half a third.
    let key = hex("2b7e151628aed2a6abf7158809cf4f3c");
    let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let plain =
        hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411");
    let cipher =
        hex("3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140");
    assert_eq!(cfb_encrypt(&key, &iv, &plain).unwrap(), cipher);
}

#[test]
fn the_protection_is_the_one_tpm2_tools_makes() {
    // Made by tpm2_makecredential 5.6 (`-T none`) for an EK whose private
    // key was known, so that the ECDH secret `z` with its ephemeral key
    // could be worked out: the name 000b then 00 to 1f, the secret 20 to 3f.
    let ek_x = hex("38f612e140941029c57bf3048136c23b0435bb94085327c1fe9053b9d4b13312");
    let ephemeral_x = hex("64070b048f322d897b543642ce534a629ed8d5a4c5680845042e259eab34845a");
    let z = hex("2db2ec75acca4736025a197ff68537442406e70010f744674b14dee3e37de4c1");
    let blob = hex(concat!(
        "002073ef1da9f3b4fdfaee90eba3a9cb61510d4429ba17245f3b1a29201065b2",
        "456b80af722cf2f2399384d3d1cbb4d304cb1bc7cd98fa1248116a374912f5e4",
        "67bb7739"
    ));
    let name: Vec<u8> = [0x00, 0x0b].into_iter().chain(0x00..0x20).collect();
    let secret: Vec<u8> = (0x20..0x40).collect();
    let seed = kdfe(&z, b"IDENTITY", &ephemeral_x, &ek_x, 256);
    assert_eq!(protect(&seed, &name, &secret).unwrap(), blob);
}

#[test]
fn a_credential_has_the_tpm_s_shape_and_is_fresh_each_time() {
    let ek = Public::parse_sized(EK_ECC).unwrap();
    let name = [0x11; 34];
    let rng = SystemRandom::new();
    let a = make(&ek, &name, &[7; 32], &rng).unwrap();
    let b = make(&ek, &name, &[7; 32], &rng).unwrap();
    // A 32-byte HMAC, then the 2-byte size and the secret, encrypted.
    assert_eq!(a.blob.len(), 2 + 32 + 2 + 32);
    assert_eq!(&a.blob[..2], &[0, 32]);
    // The ephemeral point: x and y, each 32 bytes.
    assert_eq!(a.secret.len(), 68);
    assert_ne!(a, b, "a new ephemeral key each time");
}

#[test]
fn only_an_ecc_p256_ek_and_a_short_secret_are_taken() {
    let rng = SystemRandom::new();
    let rsa = Public::parse_sized(EK_RSA).unwrap();
    assert_eq!(make(&rsa, &[0; 34], &[1; 32], &rng), Err(Unmade::Ek));
    let ecc = Public::parse_sized(EK_ECC).unwrap();
    // A key that signs is no EK.
    let mut signer = ecc.clone();
    signer.attributes |= attr::SIGN;
    assert_eq!(make(&signer, &[0; 34], &[1; 32], &rng), Err(Unmade::Ek));
    for bad in [&[][..], &[1; 33][..]] {
        assert_eq!(make(&ecc, &[0; 34], bad, &rng), Err(Unmade::Secret));
    }
}

#[test]
fn the_kdfs_give_the_length_asked_and_depend_on_every_input() {
    assert_eq!(kdfa(b"k", b"STORAGE", b"u", b"", 128).len(), 16);
    assert_eq!(kdfa(b"k", b"INTEGRITY", b"", b"", 256).len(), 32);
    assert_eq!(kdfe(b"z", b"IDENTITY", b"u", b"v", 256).len(), 32);
    assert_ne!(
        kdfa(b"k", b"STORAGE", b"u", b"", 128),
        kdfa(b"k", b"STORAGE", b"w", b"", 128)
    );
    assert_ne!(
        kdfe(b"z", b"IDENTITY", b"u", b"v", 256),
        kdfe(b"z", b"IDENTITY", b"v", b"u", 256)
    );
}

/// swtpm's command port.
struct Swtpm(TcpStream);

impl Transport for Swtpm {
    fn exchange(&mut self, c: &[u8]) -> io::Result<Vec<u8>> {
        self.0.write_all(c)?;
        let mut header = [0u8; 10];
        self.0.read_exact(&mut header)?;
        let size = u32::from_be_bytes(header[2..6].try_into().unwrap()) as usize;
        let mut rest = vec![0u8; size.saturating_sub(10)];
        self.0.read_exact(&mut rest)?;
        let mut out = header.to_vec();
        out.extend_from_slice(&rest);
        Ok(out)
    }
}

#[test]
fn a_tpm_opens_a_credential_made_here_when_there_is_one() {
    let Ok(port) = std::env::var("NINELIVES_SWTPM") else {
        return;
    };
    let tpm = &mut Swtpm(TcpStream::connect(port).unwrap());
    let rng = SystemRandom::new();
    let ek = command::create_ek(tpm).unwrap();
    let made = command::create_ak(tpm, ek.handle, &[1; 16]).unwrap();
    let ak = command::load_under_ek(tpm, ek.handle, &made, &[2; 16]).unwrap();
    let secret = [0x5c; 32];
    let credential = make(&ek.public, &ak.public.name(), &secret, &rng).unwrap();
    let opened = command::activate_credential(
        tpm,
        ak.handle,
        ek.handle,
        &credential.blob,
        &credential.secret,
        &[3; 16],
    )
    .unwrap();
    assert_eq!(opened, secret);
    // Made for another AK's name, the TPM refuses it.
    let other = make(&ek.public, &[0x11; 34], &secret, &rng).unwrap();
    assert!(
        command::activate_credential(
            tpm,
            ak.handle,
            ek.handle,
            &other.blob,
            &other.secret,
            &[4; 16]
        )
        .is_err()
    );
    for h in [ak.handle, ek.handle] {
        command::flush(tpm, h).unwrap();
    }
}
