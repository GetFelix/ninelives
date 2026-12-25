//! Keys, their saved form, their proofs and step 7.
#![allow(clippy::arithmetic_side_effects)]

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

use super::*;

const ALL: [Kind; 7] = Kind::ALL;
const BROKER: [Kind; 2] = [Kind::BrokerTls, Kind::BrokerInternal];

fn verifies(key: &Key, sig: &[u8], exporter: &[u8; 32], nonce: &[u8; 32], id: &[u8; 16]) -> bool {
    let spki = key.spki();
    let point = spki.get(SPKI_PREFIX.len()..).unwrap();
    let message = proof_message(exporter, nonce, id, key.kind(), &spki);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
        .verify(&message, sig)
        .is_ok()
}

#[test]
fn one_key_per_kind_in_order() {
    let set = KeySet::generate(&BROKER).unwrap();
    assert_eq!(set.kinds(), BROKER);
    let all = KeySet::generate(&ALL).unwrap();
    assert_eq!(all.kinds(), ALL);
    // Every key is new.
    let spkis: Vec<_> = all.keys().iter().map(Key::spki).collect();
    for (i, a) in spkis.iter().enumerate() {
        for b in spkis.iter().skip(i + 1) {
            assert_ne!(a, b);
        }
    }
}

#[test]
fn kinds_must_be_one_to_six_and_increasing() {
    for bad in [
        &[][..],
        &[Kind::BrokerInternal, Kind::BrokerTls][..],
        &[Kind::BrokerTls, Kind::BrokerTls][..],
    ] {
        assert_eq!(KeySet::generate(bad).unwrap_err(), KeyError::BadKinds);
    }
}

#[test]
fn public_keys_are_p256_subject_public_key_infos() {
    let set = KeySet::generate(&ALL).unwrap();
    for key in set.keys() {
        let spki = key.spki();
        assert_eq!(spki.len(), SPKI_LEN);
        assert!(spki.starts_with(&SPKI_PREFIX));
        // The uncompressed point marker.
        assert_eq!(spki.get(SPKI_PREFIX.len()), Some(&0x04));
    }
}

#[test]
fn a_proof_verifies_only_for_what_it_signed() {
    let set = KeySet::generate(&BROKER).unwrap();
    let (ex, nonce, id) = ([1u8; 32], [2u8; 32], [3u8; 16]);
    let [a, b] = set.keys() else { panic!() };
    let sig = set.sign(a, &ex, &nonce, &id).unwrap();
    assert!(verifies(a, &sig, &ex, &nonce, &id));
    // Another connection, another challenge, another token or another key.
    assert!(!verifies(a, &sig, &[9u8; 32], &nonce, &id));
    assert!(!verifies(a, &sig, &ex, &[9u8; 32], &id));
    assert!(!verifies(a, &sig, &ex, &nonce, &[9u8; 16]));
    assert!(!verifies(b, &sig, &ex, &nonce, &id));
}

#[test]
fn the_proof_message_is_fixed_length_and_labelled() {
    let set = KeySet::generate(&[Kind::FelixdClient]).unwrap();
    let key = set.keys().first().unwrap();
    let m = proof_message(&[1; 32], &[2; 32], &[3; 16], key.kind(), &key.spki());
    assert_eq!(m.len(), 17 + 32 + 32 + 16 + 1 + SPKI_LEN);
    assert!(m.starts_with(PROOF_LABEL));
    assert_eq!(m.get(17 + 32 + 32 + 16), Some(&1));
}

#[test]
fn the_saved_form_round_trips_the_same_keys() {
    let set = KeySet::generate(&ALL).unwrap();
    let bytes = set.encode().unwrap();
    assert!(bytes.len() <= KEYS_FILE_MAX);
    let back = KeySet::decode(&bytes).unwrap();
    assert_eq!(back.kinds(), set.kinds());
    assert_eq!(back.fingerprint(), set.fingerprint());
    // The keys read back still sign as the originals.
    let key = back.keys().first().unwrap();
    let sig = back.sign(key, &[0; 32], &[0; 32], &[0; 16]).unwrap();
    assert!(verifies(
        set.keys().first().unwrap(),
        &sig,
        &[0; 32],
        &[0; 32],
        &[0; 16]
    ));
}

#[test]
fn damaged_saved_files_are_refused() {
    let set = KeySet::generate(&BROKER).unwrap();
    let good = set.encode().unwrap();
    // Every truncation is refused, or at a record's end reads as fewer
    // keys, which step 7 refuses as other kinds.
    for n in 0..good.len() {
        match KeySet::decode(good.get(..n).unwrap()) {
            Err(e) => assert_eq!(e, KeyError::BadFile, "{n}"),
            Ok(fewer) => assert_ne!(fewer.kinds(), set.kinds(), "{n}"),
        }
    }
    // Trailing bytes.
    let mut long = good.to_vec();
    long.push(0);
    assert!(KeySet::decode(&long).is_err());
    // Another version.
    let mut v2 = Vec::new();
    records::push(&mut v2, TAG_VERSION, &2u16.to_be_bytes()).unwrap();
    v2.extend_from_slice(good.get(v2.len()..).unwrap());
    assert_eq!(KeySet::decode(&v2).unwrap_err(), KeyError::BadFile);
    // A version and no keys.
    let mut empty = Vec::new();
    records::push(&mut empty, TAG_VERSION, &KEYS_VERSION.to_be_bytes()).unwrap();
    assert_eq!(KeySet::decode(&empty).unwrap_err(), KeyError::BadFile);
    // An unknown kind, a repeated kind, a key that is not PKCS#8.
    let first = set.keys().first().unwrap();
    for (kind, body) in [(9u8, None), (2, None), (3, Some(&[0u8; 40][..]))] {
        let mut bytes = Vec::new();
        records::push(&mut bytes, TAG_VERSION, &KEYS_VERSION.to_be_bytes()).unwrap();
        let mut c = vec![first.kind().wire()];
        c.extend_from_slice(&first.pkcs8);
        records::push(&mut bytes, TAG_KEY, &c).unwrap();
        let mut c = vec![kind];
        c.extend_from_slice(body.unwrap_or(&first.pkcs8));
        records::push(&mut bytes, TAG_KEY, &c).unwrap();
        assert_eq!(
            KeySet::decode(&bytes).unwrap_err(),
            KeyError::BadFile,
            "{kind}"
        );
    }
}

#[test]
fn the_fingerprint_covers_every_kind_and_key() {
    let a = KeySet::generate(&BROKER).unwrap();
    let b = KeySet::generate(&BROKER).unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
    let mut h = Sha256::new();
    for key in a.keys() {
        h.update([key.kind().wire()]);
        h.update(key.spki());
    }
    let want: [u8; 32] = h.finalize().into();
    assert_eq!(a.fingerprint(), want);
}

#[test]
fn the_console_shows_eight_groups_of_four() {
    let mut f = [0u8; 32];
    for (i, b) in f.iter_mut().enumerate() {
        *b = u8::try_from(i % 16).unwrap() * 17;
    }
    assert_eq!(
        show_fingerprint(&f),
        "0011 2233 4455 6677 8899 aabb ccdd eeff"
    );
}

#[test]
fn debug_never_shows_a_private_key() {
    let set = KeySet::generate(&[Kind::FelixdClient]).unwrap();
    let shown = format!("{set:?}");
    let pkcs8 = &set.keys().first().unwrap().pkcs8;
    let hex: String = pkcs8.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!shown.contains(&hex));
    assert!(!shown.contains(&format!("{:?}", pkcs8.as_slice())));
}

#[cfg(target_os = "linux")]
mod step_seven {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::data::DataDir;

    struct Tree(PathBuf);

    impl Tree {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::SeqCst);
            let root =
                std::env::temp_dir().join(format!("nl-join-keys-{}-{n}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            fs::create_dir_all(root.join("join")).unwrap();
            Self(root)
        }

        fn data(&self) -> DataDir {
            DataDir::open(&self.0).unwrap()
        }

        fn mode(&self, path: &str) -> u32 {
            fs::metadata(self.0.join(path))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn new_keys_are_saved_owner_only_before_use() {
        let t = Tree::new();
        let set = prepare(&t.data(), &BROKER).unwrap();
        assert_eq!(t.mode(PENDING), 0o700);
        assert_eq!(t.mode(KEYS), 0o600);
        let saved = fs::read(t.0.join(KEYS)).unwrap();
        assert_eq!(
            KeySet::decode(&saved).unwrap().fingerprint(),
            set.fingerprint()
        );
    }

    #[test]
    fn a_retry_proves_the_same_keys() {
        let t = Tree::new();
        let first = prepare(&t.data(), &BROKER).unwrap();
        let again = prepare(&t.data(), &BROKER).unwrap();
        assert_eq!(first.fingerprint(), again.fingerprint());
    }

    #[test]
    fn saved_keys_for_other_kinds_stop_the_join() {
        let t = Tree::new();
        prepare(&t.data(), &BROKER).unwrap();
        for other in [&[Kind::BrokerTls][..], &ALL[..]] {
            assert_eq!(
                prepare(&t.data(), other).unwrap_err(),
                Stop::Permanent(Reason::SavedKeys)
            );
        }
        // And they are left as they were.
        let saved = fs::read(t.0.join(KEYS)).unwrap();
        assert_eq!(KeySet::decode(&saved).unwrap().kinds(), BROKER);
    }

    #[test]
    fn a_damaged_keys_file_stops_the_join() {
        let t = Tree::new();
        prepare(&t.data(), &BROKER).unwrap();
        fs::write(t.0.join(KEYS), b"not keys").unwrap();
        assert_eq!(
            prepare(&t.data(), &BROKER).unwrap_err(),
            Stop::Permanent(Reason::SavedKeys)
        );
    }

    #[test]
    fn an_oversized_keys_file_is_not_read_whole() {
        let t = Tree::new();
        prepare(&t.data(), &BROKER).unwrap();
        fs::write(t.0.join(KEYS), vec![0u8; KEYS_FILE_MAX + 1]).unwrap();
        assert!(prepare(&t.data(), &BROKER).is_err());
    }

    #[test]
    fn kinds_out_of_order_break_the_protocol() {
        let t = Tree::new();
        assert_eq!(
            prepare(&t.data(), &[Kind::BrokerInternal, Kind::BrokerTls]).unwrap_err(),
            Stop::Permanent(Reason::Protocol)
        );
        assert!(!t.0.join(KEYS).exists());
    }
}

#[test]
fn a_renew_message_is_its_parts_in_order() {
    let keys = KeySet::generate(&[Kind::BrokerTls]).unwrap();
    let spki = keys.keys()[0].spki();
    let exporter = [0x11; 32];
    let serial = [0x22; 16];
    let m = renew_message(&exporter, Kind::BrokerTls, &serial, &spki);
    assert_eq!(m.len(), 158);
    let mut expected = Vec::new();
    expected.extend_from_slice(b"ninelives-renew-v1");
    expected.extend_from_slice(&exporter);
    expected.push(2);
    expected.extend_from_slice(&serial);
    expected.extend_from_slice(&spki);
    assert_eq!(m.as_slice(), expected.as_slice());
    // Every part counts: another kind, serial or exporter is another message.
    assert_ne!(
        m,
        renew_message(&exporter, Kind::BrokerInternal, &serial, &spki)
    );
    assert_ne!(
        m,
        renew_message(&exporter, Kind::BrokerTls, &[0x23; 16], &spki)
    );
    assert_ne!(
        m,
        renew_message(&[0x12; 32], Kind::BrokerTls, &serial, &spki)
    );
}

#[test]
fn both_keys_of_a_renewal_sign_the_same_bytes() {
    let current = KeySet::generate(&[Kind::FelixdClient]).unwrap();
    let new = KeySet::generate(&[Kind::FelixdClient]).unwrap();
    let (old_key, new_key) = (&current.keys()[0], &new.keys()[0]);
    let exporter = [0x31; 32];
    let serial = [0x32; 16];
    let spki = new_key.spki();
    let message = renew_message(&exporter, Kind::FelixdClient, &serial, &spki);
    let verify = |key: &Key, sig: &[u8]| {
        let k = key.spki();
        UnparsedPublicKey::new(
            &ECDSA_P256_SHA256_FIXED,
            k.get(SPKI_PREFIX.len()..).unwrap(),
        )
        .verify(&message, sig)
        .is_ok()
    };
    let by_new = new.sign_renew(new_key, &exporter, &serial, &spki).unwrap();
    let by_old = current
        .sign_renew(old_key, &exporter, &serial, &spki)
        .unwrap();
    assert!(verify(new_key, &by_new));
    assert!(verify(old_key, &by_old));
    // Each is its own key's, and only over this connection's bytes.
    assert!(!verify(old_key, &by_new));
    let other = new
        .sign_renew(new_key, &[0x33; 32], &serial, &spki)
        .unwrap();
    assert!(!verify(new_key, &other));
}
