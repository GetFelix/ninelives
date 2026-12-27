//! The helper's steps on a fake disk, with certificates made here as the
//! issuer makes them: 16-byte serials, under an intermediate per CA.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::io;

use super::*;
use crate::answer::ekus_for;
use crate::keys::renew_message;
use crate::testcert::{self, NOW, Signer, Spec};
use crate::testissuer::Disk;

/// A CA: its root and an intermediate under it.
struct TestCa {
    root: Vec<u8>,
    inter: Signer,
    inter_der: Vec<u8>,
}

impl TestCa {
    fn new(name: &str) -> Self {
        let root = Signer::new(&format!("{name} root"));
        let root_der = testcert::sign(&Spec::ca(&root.name, root.spki()), &root);
        let inter = Signer::new(&format!("{name} intermediate"));
        let inter_der = testcert::sign(&Spec::ca(&inter.name, inter.spki()), &root);
        Self {
            root: root_der,
            inter,
            inter_der,
        }
    }
}

struct World {
    cluster: TestCa,
    internal: TestCa,
    raft: TestCa,
    storage: TestCa,
    credentials: TestCa,
    keys: KeySet,
}

impl World {
    fn new(service: Service) -> (Self, Disk) {
        let w = Self {
            cluster: TestCa::new("cluster"),
            internal: TestCa::new("internal"),
            raft: TestCa::new("raft"),
            storage: TestCa::new("storage"),
            credentials: TestCa::new("credentials"),
            keys: KeySet::generate(service.kinds()).unwrap(),
        };
        let disk = Disk::default();
        for (name, ca) in [
            ("cluster", &w.cluster),
            ("internal", &w.internal),
            ("raft", &w.raft),
        ] {
            let mut text = Vec::new();
            pem::push(&mut text, pem::CERTIFICATE, &ca.root);
            disk.write(&format!("trust/{name}.pem"), &text, 0o644)
                .unwrap();
        }
        let certs = w.certs(&w.keys, 0x10, "node-7");
        for (cert, key) in certs.iter().zip(w.keys.keys()) {
            let mut chain = Vec::new();
            pem::push(&mut chain, pem::CERTIFICATE, &cert.leaf);
            pem::push(&mut chain, pem::CERTIFICATE, &cert.intermediate);
            disk.write(&path(cert.kind, "pem"), &chain, 0o640).unwrap();
            let mut text = Vec::new();
            pem::push(&mut text, pem::PRIVATE_KEY, key.pkcs8());
            disk.write(&path(cert.kind, "key"), &text, 0o640).unwrap();
        }
        (w, disk)
    }

    fn ca(&self, kind: Kind) -> &TestCa {
        match answer::ca_for(kind) {
            Ca::Cluster => &self.cluster,
            Ca::Internal => &self.internal,
            Ca::Raft => &self.raft,
            Ca::Storage => &self.storage,
            Ca::Credentials => &self.credentials,
        }
    }

    /// One leaf per key, as the issuer signs them.
    fn certs(&self, keys: &KeySet, serial: u8, subject: &str) -> Vec<IssuedCert> {
        keys.keys()
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let mut spec = Spec::leaf(subject, k.spki().to_vec(), ekus_for(k.kind()));
                spec.long_serial = Some([serial + i as u8; 16]);
                let ca = self.ca(k.kind());
                IssuedCert {
                    kind: k.kind(),
                    leaf: testcert::sign(&spec, &ca.inter),
                    intermediate: ca.inter_der.clone(),
                }
            })
            .collect()
    }
}

fn now() -> Duration {
    Duration::from_secs(NOW)
}

#[test]
fn each_service_renews_its_own_kinds_and_connects_with_a_client_certificate() {
    for (name, service, kinds, connects) in [
        ("felixd", Service::Felixd, 1, Kind::FelixdClient),
        ("broker", Service::Broker, 3, Kind::BrokerInternal),
        (
            "control-plane",
            Service::ControlPlane,
            2,
            Kind::ControlPlaneRaft,
        ),
    ] {
        assert_eq!(Service::from_name(name), Some(service));
        assert_eq!(service.name(), name);
        assert_eq!(service.kinds().len(), kinds);
        assert_eq!(service.connects_with(), connects);
        assert!(service.kinds().contains(&connects));
        assert!(ekus_for(connects).contains(&crate::der::EKU_CLIENT));
        // Each kind's files are in this service's directory.
        for &k in service.kinds() {
            assert!(path(k, "pem").starts_with(&format!("credentials/{name}/")));
        }
    }
    for bad in ["", "Felixd", "controlplane", "join", "felixd/"] {
        assert_eq!(Service::from_name(bad), None, "{bad}");
    }
}

#[test]
fn the_installed_certificates_and_keys_read_with_their_serials() {
    let (w, disk) = World::new(Service::Broker);
    let (current, keys) = read_current(&disk, Service::Broker).unwrap();
    assert_eq!(keys.kinds(), Service::Broker.kinds());
    for (i, c) in current.iter().enumerate() {
        assert_eq!(c.serial, [0x10 + i as u8; 16]);
        assert_eq!(c.spki, w.keys.keys()[i].spki());
        assert_eq!(keys.keys()[i].spki(), c.spki);
    }
}

#[test]
fn a_chain_or_key_that_is_not_the_leaf_s_does_not_read() {
    let (w, disk) = World::new(Service::Felixd);
    let kind = Kind::FelixdClient;
    // Another key in the key file.
    let other = KeySet::generate(&[kind]).unwrap();
    let mut text = Vec::new();
    pem::push(&mut text, pem::PRIVATE_KEY, other.keys()[0].pkcs8());
    disk.write(&path(kind, "key"), &text, 0o640).unwrap();
    assert_eq!(
        read_current(&disk, Service::Felixd).unwrap_err(),
        Error::Installed(kind)
    );
    // A chain of one certificate.
    let (_, disk) = World::new(Service::Felixd);
    let certs = w.certs(&w.keys, 0x10, "node-7");
    let mut chain = Vec::new();
    pem::push(&mut chain, pem::CERTIFICATE, &certs[0].leaf);
    disk.write(&path(kind, "pem"), &chain, 0o640).unwrap();
    assert_eq!(
        read_current(&disk, Service::Felixd).unwrap_err(),
        Error::Installed(kind)
    );
}

/// The image had no such service when the machine joined, so there is nothing
/// to renew, and an operator is told which service and what to do.
#[test]
fn a_service_the_machine_never_joined_with_is_named() {
    let (_, disk) = World::new(Service::Felixd);
    let e = read_current(&disk, Service::Tunnel).unwrap_err();
    assert_eq!(e, Error::NeverJoined(Service::Tunnel));
    let said = e.to_string();
    assert!(
        said.contains("had tunnel,") && said.contains("join again"),
        "{said}"
    );
}

/// DER drops a serial's leading zero bytes.
#[test]
fn a_serial_reads_as_16_bytes_however_many_der_left() {
    let mut short = [0x11; 16];
    short[0] = 0;
    assert_eq!(serial16(&short[1..]), Some(short));
    short[1] = 0;
    assert_eq!(serial16(&short[2..]), Some(short));
    // One zero stays before a set top bit.
    let mut high = [0x81; 16];
    high[0] = 0;
    assert_eq!(serial16(&high), Some(high));
    assert_eq!(serial16(&[0x11; 16]), Some([0x11; 16]));
    assert_eq!(serial16(&[0x11; 17]), None);
}

/// While a CA's root is rotated, its file holds the old and the new one,
/// and a certificate may chain to either.
#[test]
fn two_roots_in_a_file_are_both_trusted() {
    let (w, disk) = World::new(Service::Felixd);
    let (current, _) = read_current(&disk, Service::Felixd).unwrap();
    let new = pending(&disk, Service::Felixd).unwrap();
    let certs = w.certs(&new, 0x20, "node-7");
    let other = TestCa::new("next cluster");
    let third = TestCa::new("third");
    let check = |roots: &[&TestCa]| {
        let mut text = Vec::new();
        for ca in roots {
            pem::push(&mut text, pem::CERTIFICATE, &ca.root);
        }
        for name in ["cluster", "issuer"] {
            disk.write(&format!("trust/{name}.pem"), &text, 0o644)
                .unwrap();
        }
        check_renewed(&disk, Service::Felixd, &certs, now(), &current, &new)
    };
    assert_eq!(check(&[&w.cluster, &other]), Ok(()));
    assert_eq!(check(&[&other, &w.cluster]), Ok(()));
    let pins = issuer_pins(&disk).unwrap();
    assert_eq!(pins.len(), 2);
    assert_ne!(pins[0], pins[1]);
    assert_eq!(
        check(&[&other]),
        Err(Error::Renewed(Kind::FelixdClient)),
        "neither"
    );
    assert_eq!(
        check(&[&other, &w.cluster, &third]),
        Err(Error::Root(Kind::FelixdClient)),
        "more than a set holds"
    );
}

#[test]
fn a_renewal_is_due_at_half_life_of_the_first_kind_plus_the_jitter() {
    let (_, disk) = World::new(Service::Felixd);
    let (current, _) = read_current(&disk, Service::Felixd).unwrap();
    let c = &current[0];
    let half = (c.not_after - c.not_before) / 2;
    assert_eq!(due(&current, Duration::ZERO), c.not_before + half);
    assert_eq!(
        due(&current, Duration::from_secs(1800)),
        c.not_before + half + 1800
    );
    // Never later than three quarters of its life, whatever the jitter.
    let (mut short, _) = read_current(&disk, Service::Felixd).unwrap();
    for c in &mut short {
        c.not_after = c.not_before + 900;
    }
    assert_eq!(
        due(&short, Duration::from_secs(3599)),
        short[0].not_before + 450 + 225
    );
    assert!(!expired(&current, Service::Felixd, c.not_after));
    assert!(expired(&current, Service::Felixd, c.not_after + 1));
}

#[test]
fn the_pending_keys_are_made_once_and_kept_until_installed() {
    let disk = Disk::default();
    let first = pending(&disk, Service::Broker).unwrap();
    assert_eq!(first.kinds(), Service::Broker.kinds());
    let again = pending(&disk, Service::Broker).unwrap();
    let spkis = |s: &KeySet| s.keys().iter().map(Key::spki).collect::<Vec<_>>();
    assert_eq!(spkis(&again), spkis(&first));
    // Another service's set in the file is not used.
    let felixd = KeySet::generate(Service::Felixd.kinds()).unwrap();
    disk.write(
        &Service::Broker.pending_path(),
        &felixd.encode().unwrap(),
        0o600,
    )
    .unwrap();
    assert_eq!(pending(&disk, Service::Broker).unwrap_err(), Error::Pending);
    disk.write(&Service::Broker.pending_path(), b"garbage", 0o600)
        .unwrap();
    assert_eq!(pending(&disk, Service::Broker).unwrap_err(), Error::Pending);
}

#[test]
fn each_entry_is_signed_by_the_new_key_and_the_current_one_over_the_same_bytes() {
    let (_, disk) = World::new(Service::ControlPlane);
    let (current, keys) = read_current(&disk, Service::ControlPlane).unwrap();
    let new = pending(&disk, Service::ControlPlane).unwrap();
    let exporter = [0x42; 32];
    let entries = entries(&current, &keys, &new, &exporter).unwrap();
    assert_eq!(entries.len(), 2);
    for ((e, c), n) in entries.iter().zip(&current).zip(new.keys()) {
        assert_eq!(
            (e.kind, e.serial, e.current_spki),
            (c.kind, c.serial, c.spki)
        );
        assert_eq!(e.spki, n.spki());
        let message = renew_message(&exporter, e.kind, &e.serial, &e.spki);
        for (spki, sig) in [
            (&e.spki, &e.new_signature),
            (&e.current_spki, &e.current_signature),
        ] {
            let point = spki.strip_prefix(&crate::keys::SPKI_PREFIX).unwrap();
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P256_SHA256_FIXED,
                point,
            )
            .verify(&message, sig)
            .unwrap();
        }
    }
    let other = KeySet::generate(Service::Felixd.kinds()).unwrap();
    assert_eq!(entries_err(&current, &keys, &other), Error::Pending);
}

fn entries_err(current: &[Current], keys: &KeySet, new: &KeySet) -> Error {
    entries(current, keys, new, &[0; 32]).unwrap_err()
}

#[test]
fn renewed_is_checked_against_the_pending_keys_the_names_and_the_roots() {
    let (w, disk) = World::new(Service::Broker);
    let (current, _) = read_current(&disk, Service::Broker).unwrap();
    let new = pending(&disk, Service::Broker).unwrap();
    let good = w.certs(&new, 0x20, "node-7");
    check_renewed(&disk, Service::Broker, &good, now(), &current, &new).unwrap();

    // The old keys, another subject, one kind missing, not started yet.
    let old = w.certs(&w.keys, 0x20, "node-7");
    assert_eq!(
        check_renewed(&disk, Service::Broker, &old, now(), &current, &new).unwrap_err(),
        Error::Renewed(Kind::BrokerTls)
    );
    let renamed = w.certs(&new, 0x20, "node-8");
    assert!(matches!(
        check_renewed(&disk, Service::Broker, &renamed, now(), &current, &new),
        Err(Error::Renewed(_))
    ));
    assert_eq!(
        check_renewed(&disk, Service::Broker, &good[..2], now(), &current, &new).unwrap_err(),
        Error::RenewedKinds
    );
    let early = now() - Duration::from_secs(3600);
    assert!(matches!(
        check_renewed(&disk, Service::Broker, &good, early, &current, &new),
        Err(Error::Renewed(_))
    ));
    // A leaf under another CA's intermediate than its kind's.
    let mut crossed = good.clone();
    crossed[1].intermediate = w.cluster.inter_der.clone();
    assert!(matches!(
        check_renewed(&disk, Service::Broker, &crossed, now(), &current, &new),
        Err(Error::Renewed(Kind::BrokerInternal))
    ));
    // A missing root.
    disk.remove("trust/internal.pem").unwrap();
    assert_eq!(
        check_renewed(&disk, Service::Broker, &good, now(), &current, &new).unwrap_err(),
        Error::Root(Kind::BrokerInternal)
    );
}

#[test]
fn renewed_is_saved_then_installed_and_the_pending_state_removed() {
    let (w, disk) = World::new(Service::Broker);
    let new = pending(&disk, Service::Broker).unwrap();
    let certs = w.certs(&new, 0x20, "node-7");
    save_renewed(&disk, Service::Broker, &certs).unwrap();
    let saved = saved_renewed(&disk, Service::Broker).unwrap().unwrap();
    assert_eq!(saved, certs);
    install(&disk, Service::Broker, &saved, &new).unwrap();
    assert!(disk.file(&Service::Broker.renewed_path()).is_none());
    assert!(disk.file(&Service::Broker.pending_path()).is_none());
    // What is installed now reads as current, with the new serials.
    let (current, keys) = read_current(&disk, Service::Broker).unwrap();
    for (i, c) in current.iter().enumerate() {
        assert_eq!(c.serial, [0x20 + i as u8; 16]);
        assert_eq!(keys.keys()[i].spki(), new.keys()[i].spki());
    }
    assert_eq!(saved_renewed(&disk, Service::Broker), Ok(None));
}

/// A disk that fails every write after a number of them: a stop in the
/// middle of the install.
struct Stopping<'a> {
    disk: &'a Disk,
    left: std::cell::Cell<usize>,
}

impl Data for Stopping<'_> {
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.disk.exists(path)
    }
    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        self.disk.read(path, limit)
    }
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        let left = self.left.get();
        if left == 0 {
            return Err(io::Error::other("stopped"));
        }
        self.left.set(left - 1);
        self.disk.write(path, bytes, mode)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        let left = self.left.get();
        if left == 0 {
            return Err(io::Error::other("stopped"));
        }
        self.left.set(left - 1);
        self.disk.remove(path)
    }
    fn make_dir(&self, path: &str, mode: u32) -> io::Result<()> {
        self.disk.make_dir(path, mode)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.disk.remove_dir(path)
    }
    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.disk.list(path)
    }
    fn sync(&self) -> io::Result<()> {
        self.disk.sync()
    }
}

/// Stopped after any number of the install's six writes and two removals,
/// the next start finishes it from the saved certificates, without the
/// issuer, and ends as an uninterrupted install does.
#[test]
fn a_stop_while_installing_is_finished_at_the_next_start() {
    for changes in 0..8 {
        let (w, disk) = World::new(Service::Broker);
        let new = pending(&disk, Service::Broker).unwrap();
        let certs = w.certs(&new, 0x20, "node-7");
        save_renewed(&disk, Service::Broker, &certs).unwrap();
        let stopping = Stopping {
            disk: &disk,
            left: std::cell::Cell::new(changes),
        };
        assert!(install(&stopping, Service::Broker, &certs, &new).is_err());
        assert_eq!(
            resume(&disk, Service::Broker, now()),
            Ok(true),
            "after {changes}"
        );
        let (current, keys) = read_current(&disk, Service::Broker).unwrap();
        for (i, c) in current.iter().enumerate() {
            assert_eq!(c.serial, [0x20 + i as u8; 16], "after {changes}");
            assert_eq!(keys.keys()[i].spki(), new.keys()[i].spki());
        }
        assert!(disk.file(&Service::Broker.pending_path()).is_none());
        assert!(disk.file(&Service::Broker.renewed_path()).is_none());
        assert_eq!(resume(&disk, Service::Broker, now()), Ok(false));
    }
}

/// A machine off from an install cut short until the new certificates
/// expired still ends with them, whole: the issuer knows no older ones.
#[test]
fn saved_certificates_that_expired_since_are_installed() {
    let (w, disk) = World::new(Service::Broker);
    let new = pending(&disk, Service::Broker).unwrap();
    let certs = w.certs(&new, 0x20, "node-7");
    save_renewed(&disk, Service::Broker, &certs).unwrap();
    let later = now() + Duration::from_secs(3 * 24 * 3600);
    assert_eq!(resume(&disk, Service::Broker, later), Ok(true));
    let (current, _) = read_current(&disk, Service::Broker).unwrap();
    assert_eq!(current[0].serial, [0x20; 16]);
    assert!(expired(&current, Service::Broker, later.as_secs()));
}

/// The saved certificates are checked again at the next start: one that
/// does not hold its pending key is not installed.
#[test]
fn saved_certificates_are_checked_again_before_they_are_installed() {
    let (w, disk) = World::new(Service::Felixd);
    let _new = pending(&disk, Service::Felixd).unwrap();
    let old = w.certs(&w.keys, 0x20, "node-7");
    save_renewed(&disk, Service::Felixd, &old).unwrap();
    assert_eq!(
        resume(&disk, Service::Felixd, now()),
        Err(Error::Renewed(Kind::FelixdClient))
    );
    let (current, _) = read_current(&disk, Service::Felixd).unwrap();
    assert_eq!(current[0].serial, [0x10; 16]);
}

#[test]
fn saved_certificates_that_are_not_the_service_s_kinds_are_refused() {
    let disk = Disk::default();
    disk.write(&Service::Felixd.renewed_path(), b"garbage", 0o600)
        .unwrap();
    assert_eq!(
        saved_renewed(&disk, Service::Felixd),
        Err(Error::RenewedKinds)
    );
}

/// What `nl-tpm` answers, fixed.
struct FixedTpm(TpmAnswer, usize);

impl Tpm for FixedTpm {
    fn sign(&mut self, _: &[u8; 32]) -> TpmAnswer {
        self.1 += 1;
        self.0.clone()
    }
}

fn issuer_with(answer: Option<Message>) -> crate::testissuer::Issuer {
    use crate::testissuer::{Issuer, Step};
    Issuer::new(answer.map_or_else(|| vec![Step::Drop], |m| vec![Step::Give(m)]))
}

#[test]
fn an_attempt_sends_renew_and_installs_what_comes_back() {
    let (w, disk) = World::new(Service::Felixd);
    let new = pending(&disk, Service::Felixd).unwrap();
    let certs = w.certs(&new, 0x20, "node-7");
    let mut issuer = issuer_with(Some(Message::Renewed { certs, time: now() }));
    // Joined without attestation: nl-tpm is never asked.
    assert_eq!(
        attempt(&disk, Service::Felixd, &mut issuer, None),
        Ok(Attempt::Renewed)
    );
    let Ok(Message::Renew {
        entries,
        tpm_signature,
    }) = Message::decode(&issuer.sent[0][4..])
    else {
        panic!("not a Renew");
    };
    assert_eq!(tpm_signature, None);
    assert_eq!(entries[0].spki, new.keys()[0].spki());
    let (current, _) = read_current(&disk, Service::Felixd).unwrap();
    assert_eq!(current[0].serial, [0x20; 16]);
    assert!(disk.file(&Service::Felixd.pending_path()).is_none());
}

/// An attested machine sends no Renew without the signature: not on a
/// refusal, and not while nl-tpm's socket is not there yet.
#[test]
fn a_tpm_that_does_not_sign_holds_the_renew_back() {
    for answer in [TpmAnswer::Refused, TpmAnswer::NoSocket] {
        let (_, disk) = World::new(Service::Felixd);
        let mut issuer = issuer_with(None);
        let mut tpm = FixedTpm(answer, 0);
        assert_eq!(
            attempt(&disk, Service::Felixd, &mut issuer, Some(&mut tpm)),
            Ok(Attempt::Retry(RETRY_SOON))
        );
        assert!(issuer.sent.is_empty());
        assert_eq!(tpm.1, 1);
    }
}

#[test]
fn refusals_and_silence_wait_and_keep_the_pending_keys() {
    for (answer, want) in [
        (
            Some(Message::Refused(wire::Refusal::Retry(Duration::from_secs(
                30,
            )))),
            Attempt::Retry(Duration::from_secs(30)),
        ),
        (
            Some(Message::Refused(wire::Refusal::Retry(Duration::from_secs(
                3600,
            )))),
            Attempt::Retry(RETRY_SLOW),
        ),
        (
            Some(Message::Refused(wire::Refusal::TokenRefused)),
            Attempt::Refused("token_refused"),
        ),
        (
            Some(Message::Refused(wire::Refusal::BadRequest)),
            Attempt::Refused("bad_request"),
        ),
        (
            Some(Message::Assert),
            Attempt::Refused("a message out of turn"),
        ),
        (None, Attempt::Retry(RETRY_SOON)),
    ] {
        let (_, disk) = World::new(Service::Felixd);
        let mut issuer = issuer_with(answer);
        assert_eq!(attempt(&disk, Service::Felixd, &mut issuer, None), Ok(want));
        assert!(disk.file(&Service::Felixd.pending_path()).is_some());
        let (current, _) = read_current(&disk, Service::Felixd).unwrap();
        assert_eq!(current[0].serial, [0x10; 16]);
    }
}

#[test]
fn an_answer_that_is_not_what_was_asked_installs_nothing() {
    let (w, disk) = World::new(Service::Felixd);
    // Certificates for the old keys, not the pending ones.
    let certs = w.certs(&w.keys, 0x20, "node-7");
    let mut issuer = issuer_with(Some(Message::Renewed { certs, time: now() }));
    assert_eq!(
        attempt(&disk, Service::Felixd, &mut issuer, None),
        Ok(Attempt::Refused("the answer is not what was asked"))
    );
    assert!(disk.file(&Service::Felixd.renewed_path()).is_none());
    let (current, _) = read_current(&disk, Service::Felixd).unwrap();
    assert_eq!(current[0].serial, [0x10; 16]);
}

#[test]
fn a_saved_answer_is_installed_at_start_without_the_issuer() {
    let (w, disk) = World::new(Service::ControlPlane);
    assert_eq!(resume(&disk, Service::ControlPlane, now()), Ok(false));
    let new = pending(&disk, Service::ControlPlane).unwrap();
    let certs = w.certs(&new, 0x30, "node-7");
    save_renewed(&disk, Service::ControlPlane, &certs).unwrap();
    assert_eq!(resume(&disk, Service::ControlPlane, now()), Ok(true));
    let (current, _) = read_current(&disk, Service::ControlPlane).unwrap();
    assert!(current.iter().all(|c| c.serial[0] >= 0x30));
    assert_eq!(resume(&disk, Service::ControlPlane, now()), Ok(false));
}

#[test]
fn nl_tpm_s_answer_is_a_length_and_a_signature_or_a_refusal() {
    assert_eq!(
        parse_tpm_answer(&[0, 2, 7, 8]),
        TpmAnswer::Signature(vec![7, 8])
    );
    let mut long = vec![1, 0];
    long.extend_from_slice(&[9; 256]);
    assert!(matches!(parse_tpm_answer(&long), TpmAnswer::Signature(_)));
    for bad in [&[][..], &[0], &[0, 0], &[0, 2, 7], &[0, 2, 7, 8, 9]] {
        assert_eq!(parse_tpm_answer(bad), TpmAnswer::Refused, "{bad:?}");
    }
    let mut over = vec![1, 1];
    over.extend_from_slice(&[9; 257]);
    assert_eq!(parse_tpm_answer(&over), TpmAnswer::Refused);
}

#[test]
fn the_socket_is_asked_with_the_exporter_alone() {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    let dir = std::env::temp_dir().join(format!("nl-renew-tpm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sign");
    let _ = std::fs::remove_file(&path);
    let mut tpm = TpmSocket { path: path.clone() };
    assert_eq!(tpm.sign(&[1; 32]), TpmAnswer::NoSocket);
    let listener = UnixListener::bind(&path).unwrap();
    let server = std::thread::spawn(move || {
        let mut seen = Vec::new();
        for answer in [vec![0, 3, 4, 5, 6], vec![0]] {
            let (mut s, _) = listener.accept().unwrap();
            let mut request = [0u8; 32];
            s.read_exact(&mut request).unwrap();
            seen.push(request);
            s.write_all(&answer).unwrap();
        }
        seen
    });
    assert_eq!(tpm.sign(&[2; 32]), TpmAnswer::Signature(vec![4, 5, 6]));
    assert_eq!(tpm.sign(&[3; 32]), TpmAnswer::Refused);
    assert_eq!(server.join().unwrap(), vec![[2; 32], [3; 32]]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With nl-tpm's socket there, its signature goes out as Renew's tag 4.
#[test]
fn nl_tpm_s_signature_is_sent_with_the_renew() {
    let (w, disk) = World::new(Service::Felixd);
    let new = pending(&disk, Service::Felixd).unwrap();
    let certs = w.certs(&new, 0x20, "node-7");
    let mut issuer = issuer_with(Some(Message::Renewed { certs, time: now() }));
    let mut tpm = FixedTpm(TpmAnswer::Signature(vec![7; 72]), 0);
    assert_eq!(
        attempt(&disk, Service::Felixd, &mut issuer, Some(&mut tpm)),
        Ok(Attempt::Renewed)
    );
    let Ok(Message::Renew { tpm_signature, .. }) = Message::decode(&issuer.sent[0][4..]) else {
        panic!("not a Renew");
    };
    assert_eq!(tpm_signature, Some(vec![7; 72]));
}
