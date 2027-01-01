#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;

use ninelives_join::answer::kinds_for;
use ninelives_join::keys::KeySet;
use ninelives_join::state::Role;
use ninelives_join::wire::{Issued, ProofEntry};
use ring::rand::SystemRandom;
use sha2::{Digest, Sha256};

use super::*;
use crate::cert::tests::{NOW as NOW_S, World};
use crate::entry::TokenMade;
use crate::join::{self, Answer, Joins, Policy};
use crate::log;
use crate::testutil::{CLUSTER, cluster_env, form_alone, machine_address, seed_key};

pub(crate) const NOW: u64 = NOW_S * 1000;
pub(crate) const HOUR_MS: u64 = 3_600_000;
const HALF_LIFE: u64 = 12 * HOUR_MS;
pub(crate) const EXPORTER: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [8; 32];

/// The registry's file in memory; appends fail while `fail` is set.
#[derive(Clone, Default)]
pub(crate) struct MemDisk {
    pub(crate) bytes: Rc<RefCell<Vec<u8>>>,
    fail: Rc<Cell<bool>>,
}

impl Disk for MemDisk {
    fn read_all(&mut self) -> io::Result<Vec<u8>> {
        Ok(self.bytes.borrow().clone())
    }

    fn truncate(&mut self, len: u64) -> io::Result<()> {
        self.bytes.borrow_mut().truncate(len as usize);
        Ok(())
    }

    fn append(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.fail.get() {
            return Err(io::Error::other("full"));
        }
        self.bytes.borrow_mut().extend_from_slice(bytes);
        Ok(())
    }

    fn keep(&mut self, _tail: &[u8]) -> io::Result<()> {
        Ok(())
    }
}

/// One machine as `nl-renew` sees it: a key and a certificate per kind.
pub(crate) struct Machine {
    keys: BTreeMap<Kind, (Rc<KeySet>, usize)>,
    leaves: BTreeMap<Kind, Vec<u8>>,
}

impl Machine {
    pub(crate) fn leaf(&self, kind: Kind) -> &[u8] {
        &self.leaves[&kind]
    }

    pub(crate) fn serial(&self, kind: Kind) -> Id {
        cert::presented(self.leaf(kind)).unwrap().serial
    }

    /// The certificate `nl-renew` connects with for `service`.
    pub(crate) fn client(&self, service: Service) -> &[u8] {
        self.leaf(match service {
            Service::Felixd => Kind::FelixdClient,
            Service::Broker => Kind::BrokerInternal,
            Service::ControlPlane => Kind::ControlPlaneRaft,
            Service::StorageReplicated => Kind::StorageReplicatedClient,
            Service::StorageBox => Kind::StorageBoxClient,
            Service::Credentials => Kind::CredentialsClient,
            Service::Figures => Kind::FiguresClient,
            Service::Tunnel => Kind::TunnelClient,
            Service::VmQemu => Kind::VmQemuClient,
            Service::StorageLocal => Kind::StorageLocalClient,
            Service::GuestDhcp => Kind::GuestDhcpClient,
            Service::FelixdSystem => Kind::FelixdSystemClient,
            Service::VmConsole => Kind::VmConsoleClient,
            Service::Links => Kind::LinksClient,
            Service::Apps => Kind::AppsClient,
            Service::VmGuest => Kind::VmGuestClient,
        })
    }

    /// The entries renewing to `new`, signed over `exporter`.
    pub(crate) fn entries(&self, new: &KeySet, exporter: &[u8; 32]) -> Vec<RenewEntry> {
        new.keys()
            .iter()
            .map(|k| {
                let serial = self.serial(k.kind());
                let spki = k.spki();
                let (current, i) = &self.keys[&k.kind()];
                let current_key = &current.keys()[*i];
                RenewEntry {
                    kind: k.kind(),
                    serial,
                    current_spki: current_key.spki(),
                    spki,
                    new_signature: new.sign_renew(k, exporter, &serial, &spki).unwrap(),
                    current_signature: current
                        .sign_renew(current_key, exporter, &serial, &spki)
                        .unwrap(),
                }
            })
            .collect()
    }

    /// Takes the new keys and certificates, as `nl-renew` does.
    pub(crate) fn adopt(&mut self, new: &Rc<KeySet>, certs: &[IssuedCert]) {
        for (i, k) in new.keys().iter().enumerate() {
            self.keys.insert(k.kind(), (new.clone(), i));
        }
        for c in certs {
            self.leaves.insert(c.kind, c.leaf.clone());
        }
    }
}

pub(crate) struct Lab {
    pub(crate) w: World,
    pub(crate) disk: MemDisk,
    pub(crate) reg: Registry<MemDisk>,
    pub(crate) rng: SystemRandom,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let w = World::new();
        let disk = MemDisk::default();
        let reg = Registry::create(disk.clone(), w.start.clone()).unwrap();
        Self {
            w,
            disk,
            reg,
            rng: SystemRandom::new(),
        }
    }

    /// Joins `node` as a core machine, which holds all three services,
    /// with token `n` at `now`.
    pub(crate) fn join(&mut self, n: u8, node: &str, now: u64) -> Machine {
        self.join_as(Role::Core, n, node, now)
    }

    pub(crate) fn join_as(&mut self, role: Role, n: u8, node: &str, now: u64) -> Machine {
        self.reg
            .commit(&Entry::TokenMade(TokenMade {
                token: [n; 16],
                secret_hash: Sha256::digest([n; 32]).into(),
                role,
                node: node.into(),
                expiry: now + HOUR_MS,
                source: None,
                operator: "ana".into(),
                time: now,
                ek: None,
                address: (role != Role::Worker).then(|| machine_address(node)),
            }))
            .unwrap();
        form_alone(&mut self.reg, role, node);
        let policy = Policy::new(false, 7000, cluster_env())
            .unwrap()
            .with_lease_keys(crate::testutil::lease_keys());
        let req = join::Request {
            now,
            peer: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            exporter: EXPORTER,
        };
        let keys = [seed_key(1)];
        let mut joins = Joins {
            registry: &mut self.reg,
            cas: &self.w.cas,
            policy: &policy,
            keys: &keys,
            rng: &self.rng,
        };
        let Answer::Challenge(ch, Message::Challenge { nonce, .. }) =
            joins.join(&[n; 16], &[n; 32], &req, 1).unwrap()
        else {
            panic!("no challenge")
        };
        let keys = Rc::new(KeySet::generate(kinds_for(role)).unwrap());
        let entries: Vec<ProofEntry> = keys
            .keys()
            .iter()
            .map(|k| ProofEntry {
                kind: k.kind(),
                spki: k.spki(),
                signature: keys.sign(k, &EXPORTER, &nonce, &[n; 16]).unwrap(),
            })
            .collect();
        let (Message::Issued(issued), _) = joins.proof(&ch, &entries, None, &req).unwrap() else {
            panic!("not issued")
        };
        let issued: Issued = *issued;
        let mut m = Machine {
            keys: BTreeMap::new(),
            leaves: BTreeMap::new(),
        };
        m.adopt(&keys, &issued.certs);
        m
    }

    fn renewals(&mut self) -> Renewals<'_, MemDisk> {
        Renewals {
            registry: &mut self.reg,
            cas: &self.w.cas,
            cluster: Some(CLUSTER),
            rng: &self.rng,
        }
    }

    fn renew_over(
        &mut self,
        client: &[u8],
        entries: &[RenewEntry],
        now: u64,
        exporter: [u8; 32],
    ) -> (Message, Note) {
        let req = Request { now, exporter };
        self.renewals().renew(client, entries, None, &req).unwrap()
    }

    fn renew(&mut self, client: &[u8], entries: &[RenewEntry], now: u64) -> (Message, Note) {
        self.renew_over(client, entries, now, EXPORTER)
    }

    /// Renews `service` with fresh keys at `now`.
    pub(crate) fn renew_service(
        &mut self,
        m: &Machine,
        service: Service,
        now: u64,
    ) -> (Rc<KeySet>, (Message, Note)) {
        let new = Rc::new(KeySet::generate(service.kinds()).unwrap());
        let answer = self.renew(m.client(service), &m.entries(&new, &EXPORTER), now);
        (new, answer)
    }

    pub(crate) fn alerts(&self) -> Vec<(AlertKind, Vec<u8>)> {
        log::read(&self.disk.bytes.borrow())
            .unwrap()
            .entries
            .into_iter()
            .filter_map(|(e, _)| match e {
                Entry::Alert { kind, subject, .. } => Some((kind, subject)),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn written(&self) -> usize {
        log::read(&self.disk.bytes.borrow()).unwrap().entries.len()
    }
}

fn renewed(answer: (Message, Note), note: Note) -> Vec<IssuedCert> {
    match answer {
        (Message::Renewed { certs, .. }, n) if n == note => certs,
        other => panic!("not {note:?}: {other:?}"),
    }
}

fn refused(answer: (Message, Note)) -> (Refusal, Why) {
    match answer {
        (Message::Refused(r), Note::Refused(why)) => (r, why),
        other => panic!("not refused: {other:?}"),
    }
}

fn token_refused(why: Why) -> (Refusal, Why) {
    (Refusal::TokenRefused, why)
}

#[test]
fn a_service_renews_together_under_the_same_names() {
    let mut lab = Lab::new();
    let mut m = lab.join(1, "core-1", NOW);
    let old = m.serial(Kind::BrokerTls);
    let at = NOW + HALF_LIFE;
    let (new, answer) = lab.renew_service(&m, Service::Broker, at);
    let certs = renewed(answer, Note::Renewed);
    assert_eq!(
        certs.iter().map(|c| c.kind).collect::<Vec<_>>(),
        Service::Broker.kinds()
    );
    let state = lab.reg.state();
    let node = state.node("core-1").unwrap();
    for (c, k) in certs.iter().zip(new.keys()) {
        let p = cert::presented(&c.leaf).unwrap();
        // The same node and incarnation; the new key under a new serial.
        assert_eq!(p.node, "core-1");
        assert_eq!(p.incarnation, node.incarnation);
        assert_eq!(p.spki, k.spki());
        assert_eq!(p.not_after, at / 1000 + cert::LIFETIME);
        assert!(lab.w.cas.for_kind(c.kind).signed(&c.leaf));
        assert_eq!(c.intermediate, lab.w.cas.for_kind(c.kind).intermediate());
        assert_eq!(node.certs[&c.kind].serial, p.serial);
        assert_eq!(node.certs[&c.kind].signed, at);
        assert!(state.is_current(&p.serial));
    }
    assert_eq!(
        state.serial(&old),
        Some((
            "core-1",
            Serial::Superseded {
                kind: Kind::BrokerTls,
                by: cert::presented(&certs[0].leaf).unwrap().serial,
            }
        ))
    );
    // The other services are untouched.
    assert!(state.is_current(&m.serial(Kind::FelixdClient)));
    assert!(state.is_current(&m.serial(Kind::ControlPlaneApi)));
    assert!(lab.alerts().is_empty());
    // The renewed certificates renew in turn.
    m.adopt(&new, &certs);
    let (_, answer) = lab.renew_service(&m, Service::Broker, at + HALF_LIFE);
    renewed(answer, Note::Renewed);
}

#[test]
fn a_lost_renewed_is_delivered_again_with_the_same_keys() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    let (new, answer) = lab.renew_service(&m, Service::ControlPlane, at);
    let first = renewed(answer, Note::Renewed);
    let written = lab.written();
    // The answer was lost: nl-renew tries again from the old certificate,
    // with the saved keys, on a new connection.
    let again = lab.renew_over(
        m.client(Service::ControlPlane),
        &m.entries(&new, &OTHER),
        at + HOUR_MS,
        OTHER,
    );
    let again = renewed(again, Note::Redelivered);
    assert_eq!(first.len(), again.len());
    for (a, b) in first.iter().zip(&again) {
        assert_eq!(
            cert::presented(&a.leaf).unwrap(),
            cert::presented(&b.leaf).unwrap()
        );
    }
    assert_eq!(lab.written(), written);
    assert!(lab.alerts().is_empty());
}

#[test]
fn a_superseded_serial_is_refused_and_alerted_outside_redelivery() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    // Early, so the old certificate outlives the new one's half life.
    let at = NOW + HOUR_MS;
    let (new, answer) = lab.renew_service(&m, Service::Felixd, at);
    renewed(answer, Note::Renewed);
    let old = m.serial(Kind::FelixdClient);
    // Other keys: a second holder of the old certificate.
    let (_, answer) = lab.renew_service(&m, Service::Felixd, at + HOUR_MS);
    assert_eq!(refused(answer), token_refused(Why::Superseded));
    assert_eq!(lab.alerts(), [(AlertKind::SerialSuperseded, old.to_vec())]);
    // The same keys, once the new certificate is at its half life.
    let answer = lab.renew(
        m.client(Service::Felixd),
        &m.entries(&new, &EXPORTER),
        at + HALF_LIFE,
    );
    assert_eq!(refused(answer), token_refused(Why::Superseded));
    assert_eq!(lab.alerts().len(), 2);
}

#[test]
fn a_refused_serial_or_revoked_node_is_refused_and_alerted() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let serial = m.serial(Kind::FelixdClient);
    lab.reg
        .commit(&Entry::SerialRefused {
            serial,
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let (_, answer) = lab.renew_service(&m, Service::Felixd, NOW + HALF_LIFE);
    assert_eq!(refused(answer), token_refused(Why::Refused));
    assert_eq!(lab.alerts(), [(AlertKind::SerialRefused, serial.to_vec())]);

    // A refused serial among the entries, under a current certificate.
    let raft = m.serial(Kind::ControlPlaneApi);
    lab.reg
        .commit(&Entry::SerialRefused {
            serial: raft,
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let (_, answer) = lab.renew_service(&m, Service::ControlPlane, NOW + HALF_LIFE);
    assert_eq!(refused(answer), token_refused(Why::Refused));
    assert_eq!(lab.alerts()[1], (AlertKind::SerialRefused, raft.to_vec()));

    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-1".into(),
            operator: "ana".into(),
            time: NOW,
        })
        .unwrap();
    let (_, answer) = lab.renew_service(&m, Service::Broker, NOW + HALF_LIFE);
    assert_eq!(refused(answer), token_refused(Why::Refused));
    assert_eq!(lab.alerts().len(), 3);
}

#[test]
fn an_expired_or_retired_certificate_is_not_current() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let (_, answer) = lab.renew_service(&m, Service::Felixd, NOW + 24 * HOUR_MS);
    assert_eq!(refused(answer), token_refused(Why::Expired));
    // Every certificate has run out, so the node joins again as a new
    // incarnation, and the old serials are retired.
    let later = NOW + 25 * HOUR_MS;
    lab.join(2, "core-1", later);
    let (_, answer) = lab.renew_service(&m, Service::Felixd, later);
    assert_eq!(refused(answer), token_refused(Why::NotCurrent));
    assert!(lab.alerts().is_empty());
}

#[test]
fn the_entries_are_exactly_the_client_s_service() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    let broker = KeySet::generate(Service::Broker.kinds()).unwrap();
    let entries = m.entries(&broker, &EXPORTER);
    // A kind left out.
    let answer = lab.renew(m.client(Service::Broker), &entries[..2], at);
    assert_eq!(refused(answer), token_refused(Why::Kinds));
    // Another service's kinds, under felixd's certificate.
    let answer = lab.renew(m.client(Service::Felixd), &entries, at);
    assert_eq!(refused(answer), token_refused(Why::Kinds));
    renewed(
        lab.renew(m.client(Service::Broker), &entries, at),
        Note::Renewed,
    );
}

#[test]
fn each_serial_and_current_key_is_the_recorded_one() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let other = lab.join(2, "core-2", NOW);
    let at = NOW + HALF_LIFE;
    let new = KeySet::generate(Service::Broker.kinds()).unwrap();
    // Another node's serial and key, signed properly.
    let mut entries = m.entries(&new, &EXPORTER);
    entries[0] = other.entries(&new, &EXPORTER)[0];
    let answer = lab.renew(m.client(Service::Broker), &entries, at);
    assert_eq!(refused(answer), token_refused(Why::Serial));
    // The client's own entry naming another machine's certificate.
    let felixd = KeySet::generate(Service::Felixd.kinds()).unwrap();
    let answer = lab.renew(
        m.client(Service::Felixd),
        &other.entries(&felixd, &EXPORTER),
        at,
    );
    assert_eq!(refused(answer), token_refused(Why::Serial));
    assert!(lab.alerts().is_empty());
}

#[test]
fn both_signatures_verify_over_this_connection() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    let new = KeySet::generate(Service::Broker.kinds()).unwrap();
    let client = m.client(Service::Broker);
    // Signed for another connection.
    let answer = lab.renew(client, &m.entries(&new, &OTHER), at);
    assert_eq!(refused(answer), token_refused(Why::BadSignature));
    // Each signature by the other key.
    let good = m.entries(&new, &EXPORTER);
    let mut swapped = good.clone();
    swapped[1].current_signature = swapped[1].new_signature;
    let answer = lab.renew(client, &swapped, at);
    assert_eq!(refused(answer), token_refused(Why::BadSignature));
    let mut swapped = good.clone();
    swapped[2].new_signature = swapped[2].current_signature;
    let answer = lab.renew(client, &swapped, at);
    assert_eq!(refused(answer), token_refused(Why::BadSignature));
    renewed(lab.renew(client, &good, at), Note::Renewed);
}

#[test]
fn a_new_key_is_one_never_seen() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    // Keeping the current key.
    let (current, i) = &m.keys[&Kind::FelixdClient];
    let serial = m.serial(Kind::FelixdClient);
    let key = &current.keys()[*i];
    let spki = key.spki();
    let sig = current.sign_renew(key, &EXPORTER, &serial, &spki).unwrap();
    let kept = RenewEntry {
        kind: Kind::FelixdClient,
        serial,
        current_spki: spki,
        spki,
        new_signature: sig,
        current_signature: sig,
    };
    let answer = lab.renew(m.client(Service::Felixd), &[kept], at);
    assert_eq!(refused(answer), token_refused(Why::KeySeen));
    // A key another machine already holds.
    let other = lab.join(2, "core-2", NOW);
    let (theirs, j) = &other.keys[&Kind::FelixdClient];
    let theirs = &theirs.keys()[*j];
    let (current, i) = &m.keys[&Kind::FelixdClient];
    let spki = theirs.spki();
    let entry = RenewEntry {
        kind: Kind::FelixdClient,
        serial,
        current_spki: current.keys()[*i].spki(),
        spki,
        new_signature: other.keys[&Kind::FelixdClient]
            .0
            .sign_renew(theirs, &EXPORTER, &serial, &spki)
            .unwrap(),
        current_signature: current
            .sign_renew(&current.keys()[*i], &EXPORTER, &serial, &spki)
            .unwrap(),
    };
    let answer = lab.renew(m.client(Service::Felixd), &[entry], at);
    assert_eq!(refused(answer), token_refused(Why::KeySeen));
}

#[test]
fn a_certificate_from_elsewhere_is_not_the_issuer_s() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    let new = KeySet::generate(Service::Felixd.kinds()).unwrap();
    let entries = m.entries(&new, &EXPORTER);
    // Another issuer's certificate for the same node id.
    let mut elsewhere = Lab::new();
    let theirs = elsewhere.join(1, "core-1", NOW);
    for client in [
        b"not a certificate".as_slice(),
        theirs.client(Service::Felixd),
    ] {
        let answer = lab.renew(client, &entries, at);
        assert_eq!(refused(answer), token_refused(Why::Certificate));
    }
    assert!(lab.alerts().is_empty());
}

#[test]
fn a_full_disk_is_a_retry_and_signs_nothing() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    lab.disk.fail.set(true);
    let (_, answer) = lab.renew_service(&m, Service::Felixd, NOW + HALF_LIFE);
    assert_eq!(refused(answer), (Refusal::Retry(RETRY), Why::Disk));
    lab.disk.fail.set(false);
    assert!(lab.reg.state().is_current(&m.serial(Kind::FelixdClient)));
    let (_, answer) = lab.renew_service(&m, Service::Felixd, NOW + HALF_LIFE);
    renewed(answer, Note::Renewed);
}

#[test]
fn refusals_are_retry_only_for_what_clears() {
    assert_eq!(refusal(Why::Disk), Refusal::Retry(RETRY));
    assert_eq!(refusal(Why::Intermediate), Refusal::Retry(RETRY));
    for why in [Why::Certificate, Why::Superseded, Why::Kinds, Why::KeySeen] {
        assert_eq!(refusal(why), Refusal::TokenRefused);
    }
}

impl Lab {
    /// Opens a break-glass window from `opens` to `closes`, as an
    /// operator's Admin would.
    pub(crate) fn break_glass(&mut self, opens: u64, closes: u64, at: u64) {
        let authorization = self
            .w
            .issuer_root
            .break_glass(&crate::break_glass::Unsigned {
                issuer: self.w.start.issuer.clone(),
                window: crate::break_glass::Window { opens, closes },
            })
            .unwrap();
        self.reg
            .commit(&Entry::BreakGlass {
                authorization,
                operator: "ana".into(),
                time: at,
            })
            .unwrap();
    }
}

#[test]
fn break_glass_renews_an_expired_current_certificate_and_alerts() {
    let mut lab = Lab::new();
    let mut m = lab.join(1, "core-1", NOW);
    // Every issuer was down: the certificates ran out an hour ago.
    let late = NOW + 25 * HOUR_MS;
    lab.break_glass(late - HOUR_MS, late + 48 * HOUR_MS, late);
    let (new, answer) = lab.renew_service(&m, Service::Felixd, late);
    let certs = renewed(answer, Note::Renewed);
    assert_eq!(
        lab.alerts(),
        vec![(AlertKind::BreakGlass, b"core-1".to_vec())]
    );
    // The new certificate is an ordinary one: it renews as usual, and
    // inside the window still alerts only when one had run out.
    m.adopt(&new, &certs);
    let (_, answer) = lab.renew_service(&m, Service::Felixd, late + 13 * HOUR_MS);
    renewed(answer, Note::Renewed);
    assert_eq!(lab.alerts().len(), 1);
}

#[test]
fn outside_its_window_an_expired_certificate_is_still_refused() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let late = NOW + 25 * HOUR_MS;
    // Not yet open, then closed.
    lab.break_glass(late + HOUR_MS, late + 2 * HOUR_MS, late);
    let (_, answer) = lab.renew_service(&m, Service::Felixd, late);
    assert_eq!(refused(answer), token_refused(Why::Expired));
    let (_, answer) = lab.renew_service(&m, Service::Felixd, late + 2 * HOUR_MS);
    assert_eq!(refused(answer), token_refused(Why::Expired));
    assert!(lab.alerts().is_empty());
}

#[test]
fn break_glass_renews_only_current_serials_of_members() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let (new, answer) = lab.renew_service(&m, Service::Felixd, NOW + HALF_LIFE);
    let certs = renewed(answer, Note::Renewed);
    let late = NOW + 50 * HOUR_MS;
    lab.break_glass(late - HOUR_MS, late + HOUR_MS, late);
    // The superseded certificate, long expired, is not renewed again.
    let (_, answer) = lab.renew_service(&m, Service::Felixd, late);
    assert_eq!(refused(answer), token_refused(Why::Expired));
    // A revoked node's current certificate is refused, and alerted as a
    // refused serial, not a break-glass renewal.
    let mut m2 = Machine {
        keys: m.keys.clone(),
        leaves: m.leaves.clone(),
    };
    m2.adopt(&new, &certs);
    lab.reg
        .commit(&Entry::NodeRevoked {
            node: "core-1".into(),
            operator: "ana".into(),
            time: late,
        })
        .unwrap();
    let (_, answer) = lab.renew_service(&m2, Service::Felixd, late);
    assert_eq!(refused(answer), token_refused(Why::Refused));
    assert!(
        lab.alerts()
            .iter()
            .all(|(k, _)| *k == AlertKind::SerialRefused)
    );
}

/// A cluster key in software, as a TPM would show it: its `TPMT_PUBLIC`,
/// and `TPMT_SIGNATURE`s over what it is given.
struct ClusterKey {
    pair: ring::signature::EcdsaKeyPair,
    public: Vec<u8>,
}

impl ClusterKey {
    fn new() -> Self {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, doc.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        // The template the join makes it from, with its point in `unique`.
        let mut public = ninelives_join::tpm::command::cluster_key_template();
        public.truncate(public.len() - 4);
        for half in [&point[1..33], &point[33..]] {
            public.extend_from_slice(&32u16.to_be_bytes());
            public.extend_from_slice(half);
        }
        Self { pair, public }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        use ninelives_join::tpm::{ALG_ECDSA, ALG_SHA256};
        let sig = self.pair.sign(&SystemRandom::new(), message).unwrap();
        let sig = sig.as_ref();
        let mut s = Vec::new();
        s.extend_from_slice(&ALG_ECDSA.to_be_bytes());
        s.extend_from_slice(&ALG_SHA256.to_be_bytes());
        for half in [&sig[..32], &sig[32..]] {
            s.extend_from_slice(&32u16.to_be_bytes());
            s.extend_from_slice(half);
        }
        s
    }

    /// What `nl-tpm` gives a renewal helper for this connection.
    fn renewal(&self, exporter: &[u8; 32]) -> Vec<u8> {
        self.sign(&ninelives_join::tpm::renew_tpm_message(exporter))
    }
}

impl Lab {
    /// Joins `node` as `join` does, then writes the same registry again with
    /// the token pinned to an EK and the Joined attested with `key`, as an
    /// attested join leaves it.
    fn join_attested(&mut self, n: u8, node: &str, now: u64, key: &ClusterKey) -> Machine {
        let m = self.join(n, node, now);
        let pin = [0xe4; 32];
        let entries = log::read(&self.disk.bytes.borrow()).unwrap().entries;
        let disk = MemDisk::default();
        let mut reg = Registry::create(disk.clone(), self.w.start.clone()).unwrap();
        for (entry, _) in entries.into_iter().skip(1) {
            let entry = match entry {
                Entry::TokenMade(t) => Entry::TokenMade(TokenMade { ek: Some(pin), ..t }),
                Entry::Joined(j) => Entry::Joined(crate::entry::Joined {
                    attested: Some(crate::entry::AttestedJoin {
                        ek: pin,
                        cluster_key: key.public.clone(),
                    }),
                    ..j
                }),
                other => other,
            };
            reg.commit(&entry).unwrap();
        }
        self.disk = disk;
        self.reg = reg;
        m
    }

    fn renew_tpm(
        &mut self,
        client: &[u8],
        entries: &[RenewEntry],
        signature: Option<&[u8]>,
        now: u64,
    ) -> (Message, Note) {
        let req = Request {
            now,
            exporter: EXPORTER,
        };
        self.renewals()
            .renew(client, entries, signature, &req)
            .unwrap()
    }
}

#[test]
fn an_attested_node_renews_only_with_its_cluster_key_over_this_connection() {
    let mut lab = Lab::new();
    let key = ClusterKey::new();
    let m = lab.join_attested(1, "core-1", NOW, &key);
    let at = NOW + HALF_LIFE;
    let client = m.client(Service::Felixd);
    let new = KeySet::generate(Service::Felixd.kinds()).unwrap();
    let entries = m.entries(&new, &EXPORTER);
    let alerts = |lab: &Lab| {
        lab.alerts()
            .into_iter()
            .filter(|(k, _)| *k == AlertKind::Attestation)
            .count()
    };
    // No signature; one over another connection's exporter; one by another
    // key; one that does not read: refused, alerted, nothing renewed.
    let other_key = ClusterKey::new();
    let wrong: [Option<Vec<u8>>; 4] = [
        None,
        Some(key.renewal(&OTHER)),
        Some(other_key.renewal(&EXPORTER)),
        Some(vec![0; 8]),
    ];
    for (i, signature) in wrong.iter().enumerate() {
        let written = lab.written();
        assert_eq!(
            refused(lab.renew_tpm(client, &entries, signature.as_deref(), at)),
            token_refused(Why::Tpm),
            "{i}"
        );
        assert_eq!(alerts(&lab), i + 1);
        assert_eq!(lab.written(), written + 1, "only the alert");
    }
    let alert = lab.alerts().pop().unwrap();
    assert_eq!(alert, (AlertKind::Attestation, b"core-1".to_vec()));
    // The cluster key over this connection's exporter: renewed.
    renewed(
        lab.renew_tpm(client, &entries, Some(&key.renewal(&EXPORTER)), at),
        Note::Renewed,
    );
}

#[test]
fn a_node_that_joined_without_attestation_sends_no_tpm_signature() {
    let mut lab = Lab::new();
    let key = ClusterKey::new();
    let m = lab.join(1, "worker-1", NOW);
    let at = NOW + HALF_LIFE;
    let new = KeySet::generate(Service::Felixd.kinds()).unwrap();
    let entries = m.entries(&new, &EXPORTER);
    let client = m.client(Service::Felixd);
    assert_eq!(
        refused(lab.renew_tpm(client, &entries, Some(&key.renewal(&EXPORTER)), at)),
        (Refusal::BadRequest, Why::NotAttested)
    );
    assert!(lab.alerts().is_empty());
    renewed(lab.renew_tpm(client, &entries, None, at), Note::Renewed);
}

/// A Raft member's renewed control-plane certificates name it as its
/// join's did: its member number on the Raft one, its address on both.
#[test]
fn a_raft_member_s_renewal_keeps_its_member_name_and_address() {
    use ninelives_join::der::{self as join_der, San};
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let at = NOW + HALF_LIFE;
    let (_, answer) = lab.renew_service(&m, Service::ControlPlane, at);
    let certs = renewed(answer, Note::Renewed);
    let address = machine_address("core-1");
    let names = |kind: Kind| {
        let c = certs.iter().find(|c| c.kind == kind).unwrap();
        join_der::sans(&join_der::parse(&c.leaf).unwrap())
            .unwrap()
            .into_iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
    };
    let uri = format!("felix:principal:raft-member:{CLUSTER}:1");
    assert_eq!(
        names(Kind::ControlPlaneRaft),
        [
            format!("{:?}", San::Dns(b"core-1")),
            format!("{:?}", San::Uri(uri.as_bytes())),
            format!("{:?}", San::Ip(address)),
        ]
    );
    assert_eq!(
        names(Kind::ControlPlaneApi),
        [
            format!("{:?}", San::Dns(b"cp.lab.example")),
            format!("{:?}", San::Dns(b"core-1")),
            format!("{:?}", San::Ip(address)),
        ]
    );
    // Its broker's internal certificate keeps the address its peers dial
    // (formation.md, "A broker's own address"); the client listener of a
    // core broker never has it.
    let (_, answer) = lab.renew_service(&m, Service::Broker, at);
    let certs = renewed(answer, Note::Renewed);
    let names = |kind: Kind| {
        let c = certs.iter().find(|c| c.kind == kind).unwrap();
        join_der::sans(&join_der::parse(&c.leaf).unwrap())
            .unwrap()
            .into_iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        names(Kind::BrokerInternal),
        [
            format!("{:?}", San::Dns(b"core-1")),
            format!("{:?}", San::Ip(address)),
        ]
    );
    assert_eq!(
        names(Kind::BrokerTls),
        [format!("{:?}", San::Dns(b"core-1"))]
    );
}

/// Without the cluster id a member's certificates cannot be signed: a
/// retry, and nothing written.
#[test]
fn a_raft_member_s_renewal_needs_the_cluster_id() {
    let mut lab = Lab::new();
    let m = lab.join(1, "core-1", NOW);
    let written = lab.written();
    let new = KeySet::generate(Service::ControlPlane.kinds()).unwrap();
    let entries = m.entries(&new, &EXPORTER);
    let req = Request {
        now: NOW + HALF_LIFE,
        exporter: EXPORTER,
    };
    let answer = Renewals {
        registry: &mut lab.reg,
        cas: &lab.w.cas,
        cluster: None,
        rng: &lab.rng,
    }
    .renew(m.client(Service::ControlPlane), &entries, None, &req)
    .unwrap();
    assert_eq!(refused(answer), (Refusal::Retry(RETRY), Why::NoClusterId));
    assert_eq!(lab.written(), written);
    // Other services of the same node do not name the group.
    let (_, answer) = lab.renew_service(&m, Service::Felixd, NOW + HALF_LIFE);
    renewed(answer, Note::Renewed);
}
