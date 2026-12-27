//! Replacing an intermediate: the command's steps in 0008's order, the
//! registry's fold of them, a renewal across an activation, and loading
//! what a rotation left.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::sync::{Mutex, RwLock};

use ninelives_join::wire::Message;
use ninelives_join::wire::admin::Command;
use ring::rand::SystemRandom;

use super::*;
use crate::admin::{self, Maker, Note};
use crate::assertion::{Assertions, Key as AssertionKey, Names};
use crate::cert::tests::{CaSpec, DAY, Key, NOW as NOW_S, TestCa, World, ca_cert};
use crate::entry::OperatorChange;
use crate::install::tests::MemData;
use crate::renew::tests::{HOUR_MS, Lab, NOW};
use crate::service::Service;

/// The renewal lab with an operator, ana, and the issuer's tools.
struct Rig {
    lab: Lab,
    cas: RwLock<Cas>,
    keys: DataKeys<MemData>,
    maker: Maker,
    assertions: Mutex<Assertions>,
    ana: Vec<u8>,
}

impl Rig {
    fn new() -> Self {
        let mut lab = Lab::new();
        let ana = TestCa::new("ana").root;
        let hash = key_hash(join_der::parse(&ana).unwrap().spki);
        let list = lab
            .w
            .issuer_root
            .list(1, NOW + 300 * DAY * 1000, &[("ana", hash)]);
        lab.reg
            .commit(&Entry::Operators {
                change: OperatorChange::List(list),
                operator: "ceremony".into(),
                time: NOW,
            })
            .unwrap();
        let keys = DataKeys(MemData::default());
        for (ca, test) in [
            (Ca::Cluster, &lab.w.cluster),
            (Ca::Internal, &lab.w.internal),
            (Ca::Raft, &lab.w.raft),
            (Ca::Storage, &lab.w.storage),
            (Ca::Credentials, &lab.w.credentials),
        ] {
            keys.write(&provisioned_name(ca), &test.key.pkcs8).unwrap();
        }
        // The lab's CAs move under the lock; the lab gets them back to
        // join and renew.
        let cas = std::mem::replace(&mut lab.w.cas, World::new().cas);
        let rng = SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .unwrap();
        let names = Names::new("issuer.lab.example", "cp.lab.example").unwrap();
        Self {
            lab,
            cas: RwLock::new(cas),
            keys,
            maker: Maker::new(vec!["192.0.2.1:7443".parse().unwrap()]).unwrap(),
            assertions: Mutex::new(Assertions::new(
                names,
                AssertionKey::from_pkcs8(pkcs8.as_ref(), &rng).unwrap(),
                None,
            )),
            ana,
        }
    }

    fn step(&mut self, ca: Ca, step: IntermediateStep, now: u64) -> Answer {
        let rng = SystemRandom::new();
        let tools = admin::Tools {
            maker: &self.maker,
            rng: &rng,
            cas: &self.cas,
            keys: &self.keys,
            assertions: &self.assertions,
            log: None,
            env: &[],
        };
        let command = Command::Intermediate { ca, step };
        match admin::admin(&mut self.lab.reg, tools, &self.ana, &command, now).unwrap() {
            (Message::AdminAnswer(answer), Note::Answered { command: 11, .. }) => answer,
            other => panic!("not answered: {other:?}"),
        }
    }

    fn outcome(&mut self, ca: Ca, step: IntermediateStep, now: u64) -> Outcome {
        self.step(ca, step, now).outcome
    }

    /// The CA's next key, from the key step.
    fn next_key(&mut self, ca: Ca) -> [u8; SPKI_LEN] {
        let answer = self.step(ca, IntermediateStep::Key, NOW);
        assert_eq!(answer.outcome, Outcome::Done);
        match answer.page.unwrap().rows.as_slice() {
            [Row::NextKey { ca: c, spki }] if *c == ca => *spki,
            other => panic!("not a next key: {other:?}"),
        }
    }

    fn test_ca(&self, ca: Ca) -> &TestCa {
        match ca {
            Ca::Cluster => &self.lab.w.cluster,
            Ca::Internal => &self.lab.w.internal,
            Ca::Raft => &self.lab.w.raft,
            Ca::Storage => &self.lab.w.storage,
            Ca::Credentials => &self.lab.w.credentials,
        }
    }

    /// A certificate for `spki` signed by `signer` as the CA's root, valid
    /// from a day ago for a year.
    fn certificate(&self, ca: Ca, spki: &[u8], signer: &Key) -> Vec<u8> {
        dated(ca, spki, signer, NOW_S - DAY, NOW_S + 365 * DAY)
    }

    /// Makes, prepares and activates a new intermediate for `ca` at `now`.
    fn rotate(&mut self, ca: Ca, now: u64) -> Vec<u8> {
        let spki = self.next_key(ca);
        let cert = self.certificate(ca, &spki, &self.test_ca(ca).root_key);
        let prepare = IntermediateStep::Prepare {
            certificate: cert.clone(),
        };
        assert_eq!(self.outcome(ca, prepare, now), Outcome::Done);
        assert_eq!(
            self.outcome(ca, IntermediateStep::Activate, now),
            Outcome::Done
        );
        cert
    }

    fn rotation(&self, ca: Ca) -> Rotation {
        self.lab.reg.state().rotations().get(ca).clone()
    }

    fn provisioned(&self) -> [Provisioned; 5] {
        let p = |t: &TestCa| Provisioned {
            intermediate: t.intermediate.clone(),
            root: t.root.clone(),
        };
        let w = &self.lab.w;
        [
            p(&w.cluster),
            p(&w.internal),
            p(&w.raft),
            p(&w.storage),
            p(&w.credentials),
        ]
    }
}

fn dated(ca: Ca, spki: &[u8], signer: &Key, not_before: u64, not_after: u64) -> Vec<u8> {
    ca_cert(&CaSpec {
        subject: &format!("{} intermediate 2", ca_name(ca)),
        key: &Key {
            pkcs8: Vec::new(),
            spki: spki.to_vec(),
        },
        issuer: &format!("{} root", ca_name(ca)),
        signer,
        not_before,
        not_after,
        ski: Some(&[0x43; 20]),
        ca: true,
    })
}

#[test]
fn the_key_step_makes_one_key_and_shows_it_until_it_is_used() {
    let mut rig = Rig::new();
    let first = rig.next_key(Ca::Cluster);
    assert_eq!(rig.next_key(Ca::Cluster), first);
    assert_ne!(rig.next_key(Ca::Raft), first);
    // Kept under its hash beside the provisioned keys, and nothing written
    // to the registry.
    let name = key_name(Ca::Cluster, &key_hash(&first));
    assert!(rig.keys.read(&name).unwrap().is_some());
    assert_eq!(rig.rotation(Ca::Cluster), Rotation::default());
    // Once prepared, the next key step makes a new one.
    let cert = rig.certificate(Ca::Cluster, &first, &rig.lab.w.cluster.root_key);
    let prepare = IntermediateStep::Prepare { certificate: cert };
    assert_eq!(rig.outcome(Ca::Cluster, prepare, NOW), Outcome::Done);
    assert_ne!(rig.next_key(Ca::Cluster), first);
}

#[test]
fn the_steps_run_only_in_order() {
    let mut rig = Rig::new();
    for step in [IntermediateStep::Activate, IntermediateStep::Retire] {
        assert_eq!(rig.outcome(Ca::Internal, step, NOW), Outcome::Refused);
    }
    // Prepare needs the key step first.
    let stranger = Key::new();
    let cert = rig.certificate(Ca::Internal, &stranger.spki, &rig.lab.w.internal.root_key);
    let prepare = IntermediateStep::Prepare { certificate: cert };
    assert_eq!(rig.outcome(Ca::Internal, prepare, NOW), Outcome::Refused);

    let spki = rig.next_key(Ca::Internal);
    let cert = rig.certificate(Ca::Internal, &spki, &rig.lab.w.internal.root_key);
    let prepare = IntermediateStep::Prepare {
        certificate: cert.clone(),
    };
    assert_eq!(
        rig.outcome(Ca::Internal, prepare.clone(), NOW),
        Outcome::Done
    );
    assert_eq!(rig.outcome(Ca::Internal, prepare, NOW), Outcome::Refused);
    assert_eq!(
        rig.outcome(Ca::Internal, IntermediateStep::Retire, NOW),
        Outcome::Refused
    );
    // Prepared is unused: the provisioned one still signs.
    {
        let cas = rig.cas.read().unwrap();
        assert_eq!(
            cas.internal.intermediate(),
            rig.lab.w.internal.intermediate.as_slice()
        );
        assert_eq!(cas.prepared(Ca::Internal).unwrap().intermediate(), cert);
    }

    let at = NOW + HOUR_MS;
    assert_eq!(
        rig.outcome(Ca::Internal, IntermediateStep::Activate, at),
        Outcome::Done
    );
    {
        let cas = rig.cas.read().unwrap();
        assert_eq!(cas.internal.intermediate(), cert.as_slice());
        assert!(cas.prepared(Ca::Internal).is_none());
        assert_eq!(
            cas.superseded(Ca::Internal).unwrap().intermediate(),
            rig.lab.w.internal.intermediate.as_slice()
        );
    }
    // A new prepare waits for the retire, and the retire for the old
    // intermediate's last leaves to expire.
    let spki = rig.next_key(Ca::Internal);
    let next = rig.certificate(Ca::Internal, &spki, &rig.lab.w.internal.root_key);
    let prepare = IntermediateStep::Prepare { certificate: next };
    assert_eq!(rig.outcome(Ca::Internal, prepare, at), Outcome::Refused);
    let retire = |rig: &mut Rig, now| rig.outcome(Ca::Internal, IntermediateStep::Retire, now);
    assert_eq!(retire(&mut rig, at + TAINT - 1), Outcome::Refused);
    assert_eq!(retire(&mut rig, at + TAINT), Outcome::Done);
    assert_eq!(retire(&mut rig, at + TAINT), Outcome::Refused);
    assert!(rig.cas.read().unwrap().superseded(Ca::Internal).is_none());
    // The provisioned key is gone; the active one is kept.
    assert!(rig.keys.read("internal.key").unwrap().is_none());
    let active = key_name(Ca::Internal, &cert_key_hash(&cert).unwrap());
    assert!(rig.keys.read(&active).unwrap().is_some());
    // The other CAs never moved.
    assert_eq!(rig.rotation(Ca::Cluster), Rotation::default());
}

#[test]
fn a_prepare_must_be_for_the_next_key_under_the_pinned_root_and_valid_now() {
    let mut rig = Rig::new();
    let spki = rig.next_key(Ca::Raft);
    let other_root = TestCa::new("raft").root_key;
    let prepare = |rig: &mut Rig, certificate: Vec<u8>| {
        rig.outcome(Ca::Raft, IntermediateStep::Prepare { certificate }, NOW)
    };
    // Another root, another CA's root, not a certificate, another key.
    let cert = rig.certificate(Ca::Raft, &spki, &other_root);
    assert_eq!(prepare(&mut rig, cert), Outcome::Refused);
    let cert = rig.certificate(Ca::Raft, &spki, &rig.lab.w.cluster.root_key);
    assert_eq!(prepare(&mut rig, cert), Outcome::Refused);
    assert_eq!(prepare(&mut rig, vec![0x30; 40]), Outcome::Refused);
    let cert = rig.certificate(Ca::Raft, &Key::new().spki, &rig.lab.w.raft.root_key);
    assert_eq!(prepare(&mut rig, cert), Outcome::Refused);
    // Not valid yet, and longer than 400 days.
    let root = &rig.lab.w.raft.root_key;
    let early = dated(Ca::Raft, &spki, root, NOW_S + DAY, NOW_S + 300 * DAY);
    let long = dated(Ca::Raft, &spki, root, NOW_S - DAY, NOW_S + 400 * DAY);
    for cert in [early, long] {
        assert_eq!(prepare(&mut rig, cert), Outcome::Refused);
    }
    assert_eq!(rig.rotation(Ca::Raft), Rotation::default());
    // The right one goes in.
    let cert = rig.certificate(Ca::Raft, &spki, &rig.lab.w.raft.root_key);
    assert_eq!(prepare(&mut rig, cert.clone()), Outcome::Done);
    assert_eq!(rig.rotation(Ca::Raft).prepared, Some(cert));
}

#[test]
fn a_leaf_under_the_superseded_intermediate_renews_under_the_new_one() {
    let mut rig = Rig::new();
    // Join while the provisioned intermediates sign.
    std::mem::swap(&mut rig.lab.w.cas, rig.cas.get_mut().unwrap());
    let m = rig.lab.join(1, "core-1", NOW);
    std::mem::swap(&mut rig.lab.w.cas, rig.cas.get_mut().unwrap());
    let at = NOW + HOUR_MS;
    let new: Vec<Vec<u8>> = [Ca::Cluster, Ca::Internal, Ca::Raft, Ca::Credentials]
        .into_iter()
        .map(|ca| rig.rotate(ca, at))
        .collect();
    std::mem::swap(&mut rig.lab.w.cas, rig.cas.get_mut().unwrap());
    // A core machine's services.
    let kinds = ninelives_join::answer::kinds_for(ninelives_join::state::Role::Core);
    for service in Service::ALL
        .into_iter()
        .filter(|s| kinds.contains(&s.kinds()[0]))
    {
        let (_, answer) = rig.lab.renew_service(&m, service, at + HOUR_MS);
        let certs = match answer {
            (Message::Renewed { certs, .. }, _) => certs,
            other => panic!("not renewed: {other:?}"),
        };
        for c in certs {
            let ca = wire_ca(ninelives_join::answer::ca_for(c.kind));
            let key = rig.lab.w.cas.get(ca);
            assert!(key.signed(&c.leaf), "{:?}", c.kind);
            assert_eq!(c.intermediate, key.intermediate());
            assert!(new.contains(&c.intermediate));
        }
    }
}

#[test]
fn loading_rebuilds_what_the_registry_says_and_drops_retired_keys() {
    let mut rig = Rig::new();
    let at = NOW + HOUR_MS;
    let cluster = rig.rotate(Ca::Cluster, at);
    let raft = rig.rotate(Ca::Raft, at);
    assert_eq!(
        rig.outcome(Ca::Raft, IntermediateStep::Retire, at + TAINT),
        Outcome::Done
    );
    let spki = rig.next_key(Ca::Internal);
    let internal = rig.certificate(Ca::Internal, &spki, &rig.lab.w.internal.root_key);
    let prepare = IntermediateStep::Prepare {
        certificate: internal.clone(),
    };
    assert_eq!(rig.outcome(Ca::Internal, prepare, at), Outcome::Done);
    // A retire that could not delete its key, as after a crash.
    rig.keys
        .write("raft.key", &rig.lab.w.raft.key.pkcs8)
        .unwrap();

    let w = &rig.lab.w;
    let rotations = rig.lab.reg.state().rotations();
    let cas = load(&rig.keys, &w.start, rotations, rig.provisioned()).unwrap();
    assert_eq!(cas.cluster.intermediate(), cluster.as_slice());
    assert_eq!(
        cas.superseded(Ca::Cluster).unwrap().intermediate(),
        w.cluster.intermediate.as_slice()
    );
    assert_eq!(
        cas.internal.intermediate(),
        w.internal.intermediate.as_slice()
    );
    assert_eq!(cas.prepared(Ca::Internal).unwrap().intermediate(), internal);
    assert_eq!(cas.raft.intermediate(), raft.as_slice());
    assert!(cas.superseded(Ca::Raft).is_none());
    assert!(rig.keys.read("raft.key").unwrap().is_none());
    assert!(rig.keys.read("cluster.key").unwrap().is_some());

    // A key the registry needs and the store lacks does not load.
    rig.keys.remove("cluster.key").unwrap();
    let rotations = rig.lab.reg.state().rotations();
    let missing = load(&rig.keys, &rig.lab.w.start, rotations, rig.provisioned());
    assert!(matches!(missing, Err(LoadError::Key(Ca::Cluster))));
}

#[test]
fn the_fold_holds_the_order_and_never_reuses_a_key() {
    let w = World::new();
    let key = Key::new();
    let cert = |key: &Key| {
        dated(
            Ca::Cluster,
            &key.spki,
            &w.cluster.root_key,
            NOW_S,
            NOW_S + DAY,
        )
    };
    let (a, b) = (cert(&key), cert(&Key::new()));
    let mut r = Rotations::default();
    let order = Err(OrderError::Order);
    assert_eq!(r.apply(Ca::Cluster, &a, Stage::Active, NOW), order);
    assert_eq!(r.apply(Ca::Cluster, &a, Stage::Retired, NOW), order);
    assert_eq!(
        r.apply(Ca::Cluster, b"junk", Stage::Prepared, NOW),
        Err(OrderError::Certificate)
    );
    r.apply(Ca::Cluster, &a, Stage::Prepared, NOW).unwrap();
    assert_eq!(r.apply(Ca::Cluster, &b, Stage::Active, NOW), order);
    r.apply(Ca::Cluster, &a, Stage::Active, NOW).unwrap();
    assert_eq!(r.get(Ca::Cluster).active, Slot::Installed(a.clone()));
    // The provisioned one retires with the certificate the issuer names
    // for it, once its leaves are gone.
    assert_eq!(
        r.apply(Ca::Cluster, &b, Stage::Retired, NOW + TAINT - 1),
        order
    );
    r.apply(Ca::Cluster, &b, Stage::Retired, NOW + TAINT)
        .unwrap();
    // The same key never comes back, even under a new certificate.
    let again = cert(&key);
    assert_eq!(
        r.apply(Ca::Cluster, &again, Stage::Prepared, NOW + TAINT),
        Err(OrderError::Certificate)
    );
    r.apply(Ca::Cluster, &b, Stage::Prepared, NOW + TAINT)
        .unwrap();
    r.apply(Ca::Cluster, &b, Stage::Active, NOW + TAINT)
        .unwrap();
    // An installed one retires only by its own certificate.
    let later = NOW + 3 * TAINT;
    assert_eq!(r.apply(Ca::Cluster, &b, Stage::Retired, later), order);
    r.apply(Ca::Cluster, &a, Stage::Retired, later).unwrap();
    assert_eq!(r.get(Ca::Internal), &Rotation::default());
}
