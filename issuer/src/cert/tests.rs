#![allow(clippy::arithmetic_side_effects)]

use std::time::Duration;

use ninelives_join::answer::{self, Expected, kinds_for};
use ninelives_join::config;
use ninelives_join::der::{EKU_CLIENT, EKU_SERVER};
use ninelives_join::keys::KeySet;
use ninelives_join::wire::{Issued, IssuedCert};
use ring::rand::SystemRandom;

use super::*;
use crate::der::tlv;
use crate::entry::Roots;

/// 2027-01-15T08:00:00Z, in seconds.
pub(crate) const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3600;
pub(crate) const DAY: u64 = 24 * HOUR;

/// A P-256 key, kept as PKCS#8 so the issuer can load it.
pub(crate) struct Key {
    pub(crate) pkcs8: Vec<u8>,
    pub(crate) spki: Vec<u8>,
}

impl Key {
    pub(crate) fn new() -> Self {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref(), &rng).unwrap();
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        Self {
            pkcs8: doc.as_ref().to_vec(),
            spki,
        }
    }

    pub(crate) fn pair(&self) -> EcdsaKeyPair {
        EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &self.pkcs8,
            &SystemRandom::new(),
        )
        .unwrap()
    }

    pub(crate) fn fingerprint(&self) -> Hash {
        Sha256::digest(&self.spki).into()
    }
}

fn name(cn: &str) -> Vec<u8> {
    let atv = der::seq(&[
        &tlv(OID, OID_CN).unwrap(),
        &tlv(UTF8_STRING, cn.as_bytes()).unwrap(),
    ])
    .unwrap();
    der::seq(&[&tlv(SET, &atv).unwrap()]).unwrap()
}

/// A CA certificate for `key`, signed by `signer`.
pub(crate) struct CaSpec<'a> {
    pub(crate) subject: &'a str,
    pub(crate) key: &'a Key,
    pub(crate) issuer: &'a str,
    pub(crate) signer: &'a Key,
    pub(crate) not_before: u64,
    pub(crate) not_after: u64,
    pub(crate) ski: Option<&'a [u8]>,
    pub(crate) ca: bool,
}

pub(crate) fn ca_cert(spec: &CaSpec<'_>) -> Vec<u8> {
    let bc = if spec.ca {
        der::seq(&[&tlv(BOOLEAN, &[0xff]).unwrap()]).unwrap()
    } else {
        der::seq(&[]).unwrap()
    };
    let mut exts = vec![
        extension(OID_BASIC_CONSTRAINTS, true, &bc).unwrap(),
        extension(
            OID_KEY_USAGE,
            true,
            &tlv(BIT_STRING, &[0x01, 0x06]).unwrap(),
        )
        .unwrap(),
    ];
    if let Some(ski) = spec.ski {
        exts.push(extension(OID_SKI, false, &tlv(OCTET_STRING, ski).unwrap()).unwrap());
    }
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &tlv(VERSION, &tlv(INTEGER, &[2]).unwrap()).unwrap(),
        &der::unsigned(&[1]).unwrap(),
        &tlv(SEQUENCE, ECDSA_WITH_SHA256).unwrap(),
        &name(spec.issuer),
        &der::seq(&[
            &der::time(spec.not_before).unwrap(),
            &der::time(spec.not_after).unwrap(),
        ])
        .unwrap(),
        &name(spec.subject),
        &spec.key.spki,
        &tlv(EXTENSIONS, &der::seq(&exts).unwrap()).unwrap(),
    ])
    .unwrap();
    signed_by(spec.signer, &tbs)
}

/// The certificate for `tbs`, signed by `signer`.
fn signed_by(signer: &Key, tbs: &[u8]) -> Vec<u8> {
    let sig = signer.pair().sign(&SystemRandom::new(), tbs).unwrap();
    let mut bits = vec![0];
    bits.extend_from_slice(sig.as_ref());
    der::seq(&[
        tbs,
        &tlv(SEQUENCE, ECDSA_WITH_SHA256).unwrap(),
        &tlv(BIT_STRING, &bits).unwrap(),
    ])
    .unwrap()
}

/// The issuer's TLS leaf, `server.pem`'s first certificate: `key`'s for
/// `dns`, signed by the issuer root `root` (named `root_name`).
pub(crate) fn server_leaf(
    root_name: &str,
    root: &Key,
    key: &Key,
    dns: &str,
    not_before: u64,
    not_after: u64,
) -> Vec<u8> {
    let san = der::seq(&[&tlv(DNS_NAME, dns.as_bytes()).unwrap()]).unwrap();
    let eku = der::seq(&[&tlv(OID, EKU_SERVER).unwrap()]).unwrap();
    let exts = [
        extension(OID_BASIC_CONSTRAINTS, true, BASIC_CONSTRAINTS_LEAF).unwrap(),
        extension(OID_KEY_USAGE, true, KEY_USAGE_DIGITAL_SIGNATURE).unwrap(),
        extension(OID_EKU, false, &eku).unwrap(),
        extension(OID_SAN, false, &san).unwrap(),
    ];
    let exts: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
    let tbs = der::seq(&[
        &tlv(VERSION, &tlv(INTEGER, &[2]).unwrap()).unwrap(),
        &der::unsigned(&[7]).unwrap(),
        &tlv(SEQUENCE, ECDSA_WITH_SHA256).unwrap(),
        &name(root_name),
        &der::seq(&[
            &der::time(not_before).unwrap(),
            &der::time(not_after).unwrap(),
        ])
        .unwrap(),
        &name(dns),
        &key.spki,
        &tlv(EXTENSIONS, &der::seq(&exts).unwrap()).unwrap(),
    ])
    .unwrap();
    signed_by(root, &tbs)
}

/// One CA: its root, its intermediate and the intermediate's key.
pub(crate) struct TestCa {
    pub(crate) root_key: Key,
    pub(crate) root: Vec<u8>,
    pub(crate) key: Key,
    pub(crate) intermediate: Vec<u8>,
}

impl TestCa {
    pub(crate) fn new(label: &str) -> Self {
        Self::until(label, NOW + 365 * DAY)
    }

    /// With the intermediate valid until `not_after`.
    pub(crate) fn until(label: &str, not_after: u64) -> Self {
        let root_key = Key::new();
        let root_name = format!("{label} root");
        let root = ca_cert(&CaSpec {
            subject: &root_name,
            key: &root_key,
            issuer: &root_name,
            signer: &root_key,
            not_before: NOW - 30 * DAY,
            not_after: NOW + 3650 * DAY,
            ski: Some(&[1; 20]),
            ca: true,
        });
        let key = Key::new();
        let intermediate = ca_cert(&CaSpec {
            subject: &format!("{label} intermediate"),
            key: &key,
            issuer: &root_name,
            signer: &root_key,
            not_before: NOW - 30 * DAY,
            not_after,
            ski: Some(&[0x42; 20]),
            ca: true,
        });
        Self {
            root_key,
            root,
            key,
            intermediate,
        }
    }

    pub(crate) fn ca_key(&self) -> CaKey {
        CaKey::new(
            &self.root_key.fingerprint(),
            &self.root,
            &self.intermediate,
            &self.key.pkcs8,
        )
        .unwrap()
    }
}

pub(crate) struct World {
    pub(crate) cluster: TestCa,
    pub(crate) internal: TestCa,
    pub(crate) raft: TestCa,
    pub(crate) storage: TestCa,
    pub(crate) credentials: TestCa,
    /// Only its root is used: Issued carries it, nothing chains to it.
    pub(crate) people: TestCa,
    pub(crate) start: Start,
    pub(crate) cas: Cas,
    /// The issuer root, which signs operator lists and break-glass
    /// authorizations.
    pub(crate) issuer_root: crate::operators::tests::Root,
}

impl World {
    pub(crate) fn new() -> Self {
        Self::with(TestCa::new("cluster"))
    }

    pub(crate) fn with(cluster: TestCa) -> Self {
        let internal = TestCa::new("internal");
        let raft = TestCa::new("raft");
        let storage = TestCa::new("storage");
        let credentials = TestCa::new("credentials");
        let people = TestCa::new("people");
        let issuer_root = crate::operators::tests::Root::new();
        let start = Start {
            issuer: "issuer.lab.example".into(),
            broker: "broker.lab.example".into(),
            control_plane: "cp.lab.example".into(),
            roots: Roots {
                issuer: issuer_root.hash(),
                cluster: cluster.root_key.fingerprint(),
                internal: internal.root_key.fingerprint(),
                raft: raft.root_key.fingerprint(),
                storage: storage.root_key.fingerprint(),
                credentials: credentials.root_key.fingerprint(),
            },
            time: NOW * 1000,
            log_key: None,
            people_root: Some(people.root_key.fingerprint()),
        };
        let cas = Cas::new(
            cluster.ca_key(),
            internal.ca_key(),
            raft.ca_key(),
            storage.ca_key(),
            credentials.ca_key(),
        )
        .with_people_root(people.root.clone());
        Self {
            cluster,
            internal,
            raft,
            storage,
            credentials,
            people,
            start,
            cas,
            issuer_root,
        }
    }
}

const INCARNATION: Id = [0xab; 16];

fn leaf(kind: Kind, role: Role, spki: [u8; SPKI_LEN]) -> Leaf<'static> {
    Leaf {
        kind,
        role,
        node: "node-7",
        incarnation: INCARNATION,
        serial: fresh_serial(&SystemRandom::new()).unwrap(),
        spki,
        now: NOW,
        member: None,
        address: None,
    }
}

fn any_spki() -> [u8; SPKI_LEN] {
    Key::new().spki.try_into().unwrap()
}

fn signed(w: &World, kind: Kind, role: Role) -> Vec<u8> {
    sign(
        &leaf(kind, role, any_spki()),
        &w.start,
        &w.cas,
        &SystemRandom::new(),
    )
    .unwrap()
}

#[test]
fn every_role_s_answer_passes_the_join_s_own_checks() {
    let w = World::new();
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let keys = KeySet::generate(kinds_for(role)).unwrap();
        let certs = keys
            .keys()
            .iter()
            .map(|k| IssuedCert {
                kind: k.kind(),
                leaf: sign(
                    &leaf(k.kind(), role, k.spki()),
                    &w.start,
                    &w.cas,
                    &SystemRandom::new(),
                )
                .unwrap(),
                intermediate: w.cas.for_kind(k.kind()).intermediate().to_vec(),
            })
            .collect();
        let issued = Issued {
            node_id: "node-7".into(),
            role,
            incarnation: INCARNATION,
            time: Duration::from_secs(NOW),
            cluster_root: w.cluster.root.clone(),
            internal_root: w.internal.root.clone(),
            raft_root: w.raft.root.clone(),
            storage_root: w.storage.root.clone(),
            credentials_root: w.credentials.root.clone(),
            certs,
            env: vec![("FELIXD_NODE_ID".into(), "node-7".into())],
            seed: None,
            people_root: Some(w.people.root.clone()),
            lease_keys: (role != Role::Worker).then(crate::testutil::lease_keys),
        };
        let roots = config::Roots {
            issuer: [1; 32],
            cluster: w.start.roots.cluster,
            internal: w.start.roots.internal,
            raft: w.start.roots.raft,
            storage: w.start.roots.storage,
            credentials: w.start.roots.credentials,
            people: w.start.people_root,
        };
        let expected = Expected {
            roots: &roots,
            keys: &keys,
            join_env: &["FELIXD_NODE_ID"],
            own_env: 0,
            now: Duration::from_secs(NOW),
        };
        answer::check(&issued, &expected).unwrap();
    }
}

fn sans(cert: &[u8]) -> Vec<Name> {
    let c = join_der::parse(cert).unwrap();
    let t = Tbs::read(c.tbs).unwrap();
    let san = t.extensions.iter().find(|e| e.oid == OID_SAN).unwrap();
    der::all(der::only(san.value, SEQUENCE).unwrap())
        .unwrap()
        .into_iter()
        .map(|t| {
            if t.tag == IP_ADDRESS {
                return Name::Ip(match t.content.len() {
                    4 => IpAddr::from(<[u8; 4]>::try_from(t.content).unwrap()),
                    _ => IpAddr::from(<[u8; 16]>::try_from(t.content).unwrap()),
                });
            }
            let s = std::str::from_utf8(t.content).unwrap().to_owned();
            match t.tag {
                DNS_NAME => Name::Dns(s),
                URI => Name::Uri(s),
                other => panic!("tag {other}"),
            }
        })
        .collect()
}

/// A Raft member's Raft certificate names its member number and address,
/// its API certificate its address; IPv4 and IPv6 alike, and each reads
/// back and checks as an IP name.
#[test]
fn a_raft_member_s_certificates_name_it_and_its_address() {
    let w = World::new();
    for address in ["10.0.0.11", "fd00::12"] {
        let address: IpAddr = address.parse().unwrap();
        let member = Member {
            cluster: "lab",
            number: 3,
            address,
        };
        let sign_as = |kind| {
            let mut l = leaf(kind, Role::Core, any_spki());
            l.member = Some(member);
            sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap()
        };
        assert_eq!(
            sans(&sign_as(Kind::ControlPlaneRaft)),
            [
                Name::Dns("node-7".into()),
                Name::Uri("felix:principal:raft-member:lab:3".into()),
                Name::Ip(address),
            ]
        );
        assert_eq!(
            sans(&sign_as(Kind::ControlPlaneApi)),
            [
                Name::Dns("cp.lab.example".into()),
                Name::Dns("node-7".into()),
                Name::Ip(address),
            ]
        );
        // The other kinds are as for any core node.
        for kind in [Kind::BrokerTls, Kind::BrokerControlPlaneClient] {
            let mut l = leaf(kind, Role::Core, any_spki());
            let plain = names(
                kind,
                Role::Core,
                "node-7",
                &INCARNATION,
                &w.start,
                None,
                None,
            );
            l.member = Some(member);
            let cert = sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap();
            assert_eq!(sans(&cert), plain);
        }
    }
}

/// A core or storage machine's fixed address is on its broker's internal
/// certificate, which peers dial, and a storage machine's also on the
/// client listener's, which clients dial; never on a core broker's client
/// listener, a principal's certificate or a worker's storage peer one.
#[test]
fn a_broker_s_certificates_name_its_fixed_address() {
    let w = World::new();
    let dns = |s: &str| Name::Dns(s.into());
    for address in ["10.0.0.21", "fd00::21"] {
        let address: IpAddr = address.parse().unwrap();
        let sign_as = |kind, role| {
            let mut l = leaf(kind, role, any_spki());
            l.address = Some(address);
            sans(&sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap())
        };
        assert_eq!(
            sign_as(Kind::BrokerTls, Role::Storage),
            [dns("node-7"), dns("broker.lab.example"), Name::Ip(address)]
        );
        for role in [Role::Core, Role::Storage] {
            assert_eq!(
                sign_as(Kind::BrokerInternal, role),
                [dns("node-7"), Name::Ip(address)]
            );
        }
        assert_eq!(sign_as(Kind::BrokerTls, Role::Core), [dns("node-7")]);
        assert_eq!(sign_as(Kind::StoragePeer, Role::Worker), [dns("node-7")]);
        for kind in [Kind::FelixdClient, Kind::BrokerControlPlaneClient] {
            let plain = names(
                kind,
                Role::Storage,
                "node-7",
                &INCARNATION,
                &w.start,
                None,
                None,
            );
            assert_eq!(sign_as(kind, Role::Storage), plain);
        }
    }
}

#[test]
fn each_kind_carries_its_names() {
    let w = World::new();
    let dns = |s: &str| Name::Dns(s.into());
    let principal = |service: &str| {
        let sub = format!("nl/node-7/{}/{service}", "ab".repeat(16));
        let id = hex(&Sha256::digest(format!("issuer.lab.example|{sub}")));
        Name::Uri(format!("felix:principal:{id}"))
    };
    assert_eq!(
        sans(&signed(&w, Kind::FelixdClient, Role::Worker)),
        [principal("felixd")]
    );
    assert_eq!(
        sans(&signed(&w, Kind::BrokerControlPlaneClient, Role::Core)),
        [principal("broker")]
    );
    assert_eq!(
        sans(&signed(&w, Kind::BrokerTls, Role::Storage)),
        [dns("node-7"), dns("broker.lab.example")]
    );
    // A core broker is internal-only: no cluster broker name.
    assert_eq!(
        sans(&signed(&w, Kind::BrokerTls, Role::Core)),
        [dns("node-7")]
    );
    assert_eq!(
        sans(&signed(&w, Kind::BrokerInternal, Role::Storage)),
        [dns("node-7")]
    );
    assert_eq!(
        sans(&signed(&w, Kind::ControlPlaneApi, Role::Core)),
        [dns("cp.lab.example"), dns("node-7")]
    );
    assert_eq!(
        sans(&signed(&w, Kind::ControlPlaneRaft, Role::Core)),
        [dns("node-7")]
    );
}

#[test]
fn the_principal_id_is_felix_s() {
    assert_eq!(
        principal_id("a", "b"),
        "0eab8a0a3380abf4c7d1fb0b43b66aafbb64a4b953e4eb2dccca579461912d0c"
    );
    assert_eq!(
        subject("n", &[0; 16], Service::ControlPlane),
        format!("nl/n/{}/control-plane", "0".repeat(32))
    );
}

#[test]
fn the_profile_is_the_one_issuer_md_fixes() {
    let w = World::new();
    let spki = any_spki();
    let mut l = leaf(Kind::BrokerInternal, Role::Storage, spki);
    l.serial = [0; 16];
    l.serial[15] = 7;
    let cert = sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap();
    let c = join_der::parse(&cert).unwrap();
    let t = Tbs::read(c.tbs).unwrap();

    assert_eq!(t.version, [2]);
    // The shortest INTEGER: leading zero bytes are dropped.
    assert_eq!(t.serial, [7]);
    assert_eq!(c.not_before, NOW - 5 * 60);
    assert_eq!(c.not_after, NOW + DAY);
    assert_eq!(c.spki, spki.as_slice());
    assert_eq!(c.ca, Some(false));
    assert_eq!(c.ekus.as_deref(), Some([EKU_SERVER, EKU_CLIENT].as_slice()));
    // Issued by the internal intermediate, byte for byte.
    let i = join_der::parse(&w.internal.intermediate).unwrap();
    assert_eq!(c.issuer, i.subject);

    let oids: Vec<(&[u8], bool)> = t.extensions.iter().map(|e| (e.oid, e.critical)).collect();
    assert_eq!(
        oids,
        [
            (OID_BASIC_CONSTRAINTS, true),
            (OID_KEY_USAGE, true),
            (OID_EKU, false),
            (OID_SAN, false),
            (OID_AKI, false),
        ]
    );
    assert_eq!(t.extensions[0].value, [0x30, 0x00]);
    assert_eq!(t.extensions[1].value, [0x03, 0x02, 0x07, 0x80]);
    let mut aki = vec![0x30, 22, 0x80, 20];
    aki.extend_from_slice(&[0x42; 20]);
    assert_eq!(t.extensions[4].value, aki);

    let cn = rdn(t.subject).unwrap();
    assert_eq!(
        (cn.oid, cn.tag, cn.value),
        (OID_CN, UTF8_STRING, b"node-7".as_slice())
    );
    let sn = rdn(cn.rest).unwrap();
    let incarnation = "ab".repeat(16);
    assert_eq!(
        (sn.oid, sn.tag, sn.value),
        (OID_SERIAL_NUMBER, PRINTABLE_STRING, incarnation.as_bytes())
    );
    assert!(sn.rest.is_empty());
}

#[test]
fn a_full_width_serial_reads_back() {
    let w = World::new();
    let mut l = leaf(Kind::FelixdClient, Role::Worker, any_spki());
    l.serial = [0x7f; 16];
    let cert = sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap();
    let t = Tbs::read(join_der::parse(&cert).unwrap().tbs).unwrap();
    assert_eq!(t.serial, [0x7f; 16]);
}

#[test]
fn bad_serials_are_refused() {
    let w = World::new();
    for serial in [[0; 16], [0x80; 16]] {
        let mut l = leaf(Kind::FelixdClient, Role::Worker, any_spki());
        l.serial = serial;
        assert_eq!(
            sign(&l, &w.start, &w.cas, &SystemRandom::new()),
            Err(SignError::Values)
        );
    }
}

#[test]
fn fresh_serials_are_positive_and_differ() {
    let rng = SystemRandom::new();
    let a = fresh_serial(&rng).unwrap();
    let b = fresh_serial(&rng).unwrap();
    assert_ne!(a, b);
    assert!(a[0] & 0x80 == 0 && b[0] & 0x80 == 0);
}

#[test]
fn not_after_stops_at_the_intermediate_s() {
    let w = World::with(TestCa::until("cluster", NOW + 3 * HOUR));
    let cert = signed(&w, Kind::FelixdClient, Role::Worker);
    assert_eq!(join_der::parse(&cert).unwrap().not_after, NOW + 3 * HOUR);
}

/// renew.md, slice 5: a development issuer's shorter leaves, the same in
/// what renewal reads (`validity`) and what it signs; never under ten minutes
/// or past a day.
#[test]
fn a_shorter_leaf_lifetime_is_signed_and_reported() {
    let mut w = World::with(TestCa::new("cluster"));
    w.cas = w.cas.with_leaf_lifetime(900);
    let cert = signed(&w, Kind::FelixdClient, Role::Worker);
    assert_eq!(join_der::parse(&cert).unwrap().not_after, NOW + 900);
    assert_eq!(
        validity(Kind::FelixdClient, NOW, &w.cas).unwrap().1,
        NOW + 900
    );
    let cas = |s| {
        World::with(TestCa::new("cluster"))
            .cas
            .with_leaf_lifetime(s)
            .leaf_lifetime()
    };
    assert_eq!(cas(60), MIN_TEST_LIFETIME);
    assert_eq!(cas(7 * 24 * 3600), LIFETIME);
}

#[test]
fn an_intermediate_that_is_not_valid_now_signs_nothing() {
    let w = World::with(TestCa::until("cluster", NOW));
    assert_eq!(
        sign(
            &leaf(Kind::FelixdClient, Role::Worker, any_spki()),
            &w.start,
            &w.cas,
            &SystemRandom::new()
        ),
        Err(SignError::Expired)
    );
    let w = World::new();
    let mut l = leaf(Kind::FelixdClient, Role::Worker, any_spki());
    l.now = NOW - 60 * DAY;
    assert_eq!(
        sign(&l, &w.start, &w.cas, &SystemRandom::new()),
        Err(SignError::Expired)
    );
}

#[test]
fn a_name_tls_cannot_match_is_caught_before_it_is_sent() {
    let mut w = World::new();
    w.start.broker = "Not A Name".into();
    assert_eq!(
        sign(
            &leaf(Kind::BrokerTls, Role::Storage, any_spki()),
            &w.start,
            &w.cas,
            &SystemRandom::new()
        ),
        Err(SignError::Check)
    );
}

#[test]
fn the_ca_must_hang_together() {
    let a = TestCa::new("a");
    let b = TestCa::new("b");
    let pin = a.root_key.fingerprint();
    assert_eq!(
        CaKey::new(
            &b.root_key.fingerprint(),
            &a.root,
            &a.intermediate,
            &a.key.pkcs8
        )
        .unwrap_err(),
        CaError::Root
    );
    assert_eq!(
        CaKey::new(&pin, &a.root, &b.intermediate, &b.key.pkcs8).unwrap_err(),
        CaError::Intermediate
    );
    assert_eq!(
        CaKey::new(&pin, &a.root, &a.intermediate, &b.key.pkcs8).unwrap_err(),
        CaError::Key
    );
    assert_eq!(
        CaKey::new(&pin, &a.root, &a.intermediate, b"not a key").unwrap_err(),
        CaError::Key
    );
    // No key id, or not a CA.
    for (ski, ca) in [(None, true), (Some([1u8; 20].as_slice()), false)] {
        let intermediate = ca_cert(&CaSpec {
            subject: "a intermediate",
            key: &a.key,
            issuer: "a root",
            signer: &a.root_key,
            not_before: NOW - 30 * DAY,
            not_after: NOW + DAY,
            ski,
            ca,
        });
        assert_eq!(
            CaKey::new(&pin, &a.root, &intermediate, &a.key.pkcs8).unwrap_err(),
            CaError::Intermediate
        );
    }
}

#[test]
fn the_read_back_catches_any_field_that_differs() {
    let w = World::new();
    let l = leaf(Kind::FelixdClient, Role::Worker, any_spki());
    let ca = w.cas.for_kind(l.kind);
    let p = || plan(&l, &w.start, ca, LIFETIME).unwrap();
    let cert = sign(&l, &w.start, &w.cas, &SystemRandom::new()).unwrap();
    assert_eq!(check(&cert, &p(), ca), Ok(()));

    // The last byte is the signature's.
    let mut bad = cert.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert_eq!(check(&bad, &p(), ca), Err(()));

    let mut other = p();
    other.serial[15] ^= 1;
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.node = "node-8".into();
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.incarnation = "cd".repeat(16);
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.names = vec![Name::Dns("node-7".into())];
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.not_after -= 1;
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.spki = any_spki();
    assert_eq!(check(&cert, &other, ca), Err(()));
    let mut other = p();
    other.kind = Kind::BrokerControlPlaneClient;
    assert_eq!(check(&cert, &other, ca), Ok(()), "same EKUs and CA");
    other.kind = Kind::BrokerInternal;
    assert_eq!(check(&cert, &other, ca), Err(()));
    // Checked against another CA.
    assert_eq!(check(&cert, &p(), &w.cas.internal), Err(()));
}

/// A signed certificate's serial, as the issuer's own reader finds it.
pub(crate) fn serial_of(cert: &[u8]) -> Id {
    let c = join_der::parse(cert).unwrap();
    der::read_unsigned::<16>(Tbs::read(c.tbs).unwrap().serial).unwrap()
}
