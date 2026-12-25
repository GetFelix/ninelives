//! Step 8's checks on answers built here: good ones for each role, and one
//! answer for each way an issuer could answer wrongly.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::testcert::{self, HOUR, NOW, Signer, Spec};
use crate::wire::IssuedCert;

const JOIN_ENV: &[&str] = &[
    "FELIX_AUTH_TENANT",
    "FELIX_BROKERS",
    "FELIX_CONTROLPLANE_URL",
    "FELIX_SERVER_NAME",
    "FELIXD_NODE_ID",
    "LD_PRELOAD",
    "NINELIVES_ISSUERS",
];

/// A root and an intermediate under it.
struct TestCa {
    root: Signer,
    root_der: Vec<u8>,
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
            root,
            root_der,
            inter,
            inter_der,
        }
    }

    fn pin(&self) -> [u8; 32] {
        Sha256::digest(self.root.spki()).into()
    }
}

struct World {
    cluster: TestCa,
    internal: TestCa,
    raft: TestCa,
    storage: TestCa,
    keys: KeySet,
    issued: Issued,
    own_env: usize,
}

impl World {
    fn new(role: Role) -> Self {
        let mut w = Self {
            cluster: TestCa::new("cluster"),
            internal: TestCa::new("internal"),
            raft: TestCa::new("raft"),
            storage: TestCa::new("storage"),
            keys: KeySet::generate(kinds_for(role)).unwrap(),
            issued: Issued {
                node_id: "node-7".to_owned(),
                role,
                incarnation: [9; 16],
                time: Duration::from_secs(NOW),
                cluster_root: Vec::new(),
                internal_root: Vec::new(),
                raft_root: Vec::new(),
                storage_root: Vec::new(),
                certs: Vec::new(),
                env: vec![
                    ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
                    ("FELIX_BROKERS".to_owned(), "10.0.0.1:7000".to_owned()),
                ],
            },
            own_env: 0,
        };
        w.issued.cluster_root = w.cluster.root_der.clone();
        w.issued.internal_root = w.internal.root_der.clone();
        w.issued.raft_root = w.raft.root_der.clone();
        w.issued.storage_root = w.storage.root_der.clone();
        w.issued.certs = w
            .keys
            .kinds()
            .into_iter()
            .map(|kind| w.cert(kind, &w.leaf_spec(kind)))
            .collect();
        w
    }

    fn ca(&self, kind: Kind) -> &TestCa {
        match ca_for(kind) {
            Ca::Cluster => &self.cluster,
            Ca::Internal => &self.internal,
            Ca::Raft => &self.raft,
            Ca::Storage => &self.storage,
        }
    }

    fn leaf_spec(&self, kind: Kind) -> Spec {
        let key = self.keys.keys().iter().find(|k| k.kind() == kind).unwrap();
        Spec::leaf("node-7", key.spki().to_vec(), ekus_for(kind))
    }

    fn cert(&self, kind: Kind, spec: &Spec) -> IssuedCert {
        let ca = self.ca(kind);
        IssuedCert {
            kind,
            leaf: testcert::sign(spec, &ca.inter),
            intermediate: ca.inter_der.clone(),
        }
    }

    fn check_at(&self, now: u64) -> Result<(), Stop> {
        let roots = Roots {
            issuer: [0; 32],
            cluster: self.cluster.pin(),
            internal: self.internal.pin(),
            raft: self.raft.pin(),
            storage: self.storage.pin(),
        };
        check(
            &self.issued,
            &Expected {
                roots: &roots,
                keys: &self.keys,
                join_env: JOIN_ENV,
                own_env: self.own_env,
                now: Duration::from_secs(now),
            },
        )
    }

    fn check(&self) -> Result<(), Stop> {
        self.check_at(NOW)
    }

    fn fails(&self, reason: Reason) {
        assert_eq!(self.check(), Err(Stop::Permanent(reason)));
    }

    /// Replaces one kind's leaf, signed by that kind's intermediate.
    fn set_leaf(&mut self, kind: Kind, spec: &Spec) {
        let cert = self.cert(kind, spec);
        let slot = self
            .issued
            .certs
            .iter_mut()
            .find(|c| c.kind == kind)
            .unwrap();
        *slot = cert;
    }
}

#[test]
fn a_good_answer_passes_for_every_role() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let w = World::new(role);
        assert_eq!(w.check(), Ok(()), "{role:?}");
        assert_eq!(w.issued.certs.len(), kinds_for(role).len());
    }
}

#[test]
fn the_issuer_clock_must_be_within_a_minute() {
    let w = World::new(Role::Worker);
    assert_eq!(w.check_at(NOW + 60), Ok(()));
    assert_eq!(w.check_at(NOW - 60), Ok(()));
    for now in [NOW + 61, NOW - 61] {
        assert_eq!(w.check_at(now), Err(Stop::Permanent(Reason::IssuerClock)));
    }
}

type Edit = Box<dyn Fn(&mut Issued)>;

#[test]
fn values_are_checked() {
    let edits: Vec<Edit> = vec![
        Box::new(|i| i.node_id = "Node".to_owned()),
        // A role that needs other kinds than were proven.
        Box::new(|i| i.role = Role::Storage),
        // A name no service lists.
        Box::new(|i| i.env.push(("HOME".to_owned(), "/".to_owned()))),
        // One the join fills itself, even where an image lists it.
        Box::new(|i| {
            i.env
                .push(("NINELIVES_ISSUERS".to_owned(), "10.0.0.9:7443".to_owned()))
        }),
        // One glibc trusts, even where an image lists it.
        Box::new(|i| i.env.push(("LD_PRELOAD".to_owned(), "x".to_owned()))),
        // No node id, or another one.
        Box::new(|i| {
            i.env.remove(0);
        }),
        Box::new(|i| i.env[0].1 = "node-8".to_owned()),
        // Not in order; a value the init would refuse.
        Box::new(|i| i.env.swap(0, 1)),
        Box::new(|i| i.env[1].1 = "a\nb".to_owned()),
        // A file over what the init reads.
        Box::new(|i| {
            for name in [
                "FELIX_AUTH_TENANT",
                "FELIX_CONTROLPLANE_URL",
                "FELIX_SERVER_NAME",
            ] {
                i.env.push((name.to_owned(), "x".repeat(1023)));
            }
            i.env[1].1 = "y".repeat(1023);
            i.env.sort();
        }),
    ];
    for (n, edit) in edits.iter().enumerate() {
        let mut w = World::new(Role::Worker);
        edit(&mut w.issued);
        assert_eq!(w.check(), Err(Stop::Permanent(Reason::Values)), "edit {n}");
    }
    // Four names at the longest value still fit.
    let mut w = World::new(Role::Worker);
    w.issued.env = vec![
        ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
        ("FELIX_AUTH_TENANT".to_owned(), "t".repeat(1023)),
        ("FELIX_BROKERS".to_owned(), "b".repeat(1023)),
        ("FELIX_CONTROLPLANE_URL".to_owned(), "c".repeat(1023)),
    ];
    w.issued.env.sort();
    assert_eq!(w.check(), Ok(()));
}

#[test]
fn roots_must_be_the_pinned_self_signed_cas() {
    // Another root than the pin.
    let mut w = World::new(Role::Core);
    w.issued.cluster_root = TestCa::new("other").root_der;
    w.fails(Reason::Roots);

    // Roots swapped between CAs.
    let mut w = World::new(Role::Core);
    std::mem::swap(&mut w.issued.cluster_root, &mut w.issued.internal_root);
    w.fails(Reason::Roots);

    // The pinned key, but signed by another.
    let mut w = World::new(Role::Core);
    let forger = Signer::new("cluster root");
    w.issued.cluster_root =
        testcert::sign(&Spec::ca("cluster root", w.cluster.root.spki()), &forger);
    w.fails(Reason::Roots);

    // The pinned key, self-signed, but not a CA.
    let mut w = World::new(Role::Core);
    let mut spec = Spec::ca("cluster root", w.cluster.root.spki());
    spec.ca = false;
    w.issued.cluster_root = testcert::sign(&spec, &w.cluster.root);
    w.fails(Reason::Roots);

    // Expired, or not yet valid.
    for (nb, na) in [(NOW - 10 * HOUR, NOW - HOUR), (NOW + HOUR, NOW + 10 * HOUR)] {
        let mut w = World::new(Role::Core);
        let mut spec = Spec::ca("raft root", w.raft.root.spki());
        spec.not_before = nb;
        spec.not_after = na;
        w.issued.raft_root = testcert::sign(&spec, &w.raft.root);
        w.issued.storage_root = testcert::sign(&spec, &w.storage.root);
        w.fails(Reason::Roots);
    }

    // Not a certificate.
    let mut w = World::new(Role::Core);
    w.issued.internal_root = vec![0x30, 0];
    w.fails(Reason::Roots);
}

#[test]
fn a_leaf_must_hold_the_join_s_own_key() {
    let mut w = World::new(Role::Storage);
    let mut spec = w.leaf_spec(Kind::BrokerTls);
    spec.spki = Signer::new("thief").spki();
    w.set_leaf(Kind::BrokerTls, &spec);
    w.fails(Reason::Certificates);

    // Two kinds' leaves swapped (both cluster CA, both client).
    let mut w = World::new(Role::Storage);
    let a = w.issued.certs[0].leaf.clone();
    let b = w.issued.certs[3].leaf.clone();
    w.issued.certs[0].leaf = b;
    w.issued.certs[3].leaf = a;
    w.fails(Reason::Certificates);
}

#[test]
fn a_leaf_must_have_exactly_its_kind_s_ekus() {
    let cases: [(Kind, Option<Vec<&'static [u8]>>); 6] = [
        (Kind::BrokerInternal, Some(vec![EKU_SERVER])),
        (Kind::BrokerInternal, Some(vec![EKU_CLIENT, EKU_SERVER])),
        (Kind::ControlPlaneApi, Some(vec![EKU_SERVER, EKU_CLIENT])),
        (Kind::FelixdClient, Some(vec![EKU_SERVER])),
        (Kind::FelixdClient, None),
        (
            Kind::ControlPlaneRaft,
            Some(vec![EKU_SERVER, EKU_CLIENT, EKU_CLIENT]),
        ),
    ];
    for (kind, ekus) in cases {
        let mut w = World::new(Role::Core);
        let mut spec = w.leaf_spec(kind);
        spec.ekus = ekus.clone();
        w.set_leaf(kind, &spec);
        assert_eq!(
            w.check(),
            Err(Stop::Permanent(Reason::Certificates)),
            "{kind:?} {ekus:?}"
        );
    }
}

#[test]
fn a_leaf_lives_at_most_a_day_and_five_minutes_and_is_valid_now() {
    for (nb, na) in [
        (NOW - 5 * 60, NOW + 24 * HOUR + 1),
        (NOW - 10 * HOUR, NOW - 1),
        (NOW + 1, NOW + 10 * HOUR),
    ] {
        let mut w = World::new(Role::Worker);
        let mut spec = w.leaf_spec(Kind::FelixdClient);
        spec.not_before = nb;
        spec.not_after = na;
        w.set_leaf(Kind::FelixdClient, &spec);
        w.fails(Reason::Certificates);
    }
    // Exactly the longest lifetime passes.
    let mut w = World::new(Role::Worker);
    let mut spec = w.leaf_spec(Kind::FelixdClient);
    spec.not_before = NOW - 5 * 60;
    spec.not_after = spec.not_before + MAX_LEAF_LIFETIME;
    w.set_leaf(Kind::FelixdClient, &spec);
    assert_eq!(w.check(), Ok(()));
}

#[test]
fn a_leaf_chains_through_its_intermediate_to_its_own_root() {
    // Signed by the root itself, skipping the intermediate.
    let mut w = World::new(Role::Worker);
    let spec = w.leaf_spec(Kind::FelixdClient);
    w.issued.certs[0].leaf = testcert::sign(&spec, &w.cluster.root);
    w.fails(Reason::Certificates);

    // A worker's certificate under the internal CA, which must never be.
    let mut w = World::new(Role::Worker);
    let spec = w.leaf_spec(Kind::FelixdClient);
    w.issued.certs[0] = IssuedCert {
        kind: Kind::FelixdClient,
        leaf: testcert::sign(&spec, &w.internal.inter),
        intermediate: w.internal.inter_der.clone(),
    };
    w.fails(Reason::Certificates);

    // The right leaf with another CA's intermediate.
    let mut w = World::new(Role::Core);
    w.issued.certs[5].intermediate = w.cluster.inter_der.clone();
    w.fails(Reason::Certificates);

    // An intermediate that is not a CA.
    let mut w = World::new(Role::Worker);
    let mut spec = Spec::ca(&w.cluster.inter.name, w.cluster.inter.spki());
    spec.ca = false;
    w.issued.certs[0].intermediate = testcert::sign(&spec, &w.cluster.root);
    w.fails(Reason::Certificates);

    // A leaf that says it is a CA.
    let mut w = World::new(Role::Worker);
    let mut spec = w.leaf_spec(Kind::FelixdClient);
    spec.ca = true;
    w.set_leaf(Kind::FelixdClient, &spec);
    w.fails(Reason::Certificates);
}

#[test]
fn a_broken_signature_fails() {
    let mut w = World::new(Role::Worker);
    let leaf = &mut w.issued.certs[0].leaf;
    let last = leaf.len() - 2;
    leaf[last] ^= 1;
    w.fails(Reason::Certificates);
}

#[test]
fn the_certificates_must_be_the_kinds_proven() {
    let mut w = World::new(Role::Core);
    w.issued.certs.pop();
    w.fails(Reason::Certificates);
}

#[test]
fn a_certificate_that_does_not_read_fails() {
    let mut w = World::new(Role::Worker);
    w.issued.certs[0].leaf = vec![0x30];
    w.fails(Reason::Certificates);
}

#[test]
fn an_intermediate_restricted_to_other_purposes_is_refused() {
    // A cluster intermediate limited to server use cannot vouch for a
    // client certificate.
    let mut w = World::new(Role::Worker);
    let mut spec = Spec::ca(&w.cluster.inter.name, w.cluster.inter.spki());
    spec.ekus = Some(vec![EKU_SERVER]);
    w.issued.certs[0].intermediate = testcert::sign(&spec, &w.cluster.root);
    w.fails(Reason::Certificates);

    // One that lists the purpose is fine.
    let mut w = World::new(Role::Worker);
    let mut spec = Spec::ca(&w.cluster.inter.name, w.cluster.inter.spki());
    spec.ekus = Some(vec![EKU_SERVER, EKU_CLIENT]);
    w.issued.certs[0].intermediate = testcert::sign(&spec, &w.cluster.root);
    assert_eq!(w.check(), Ok(()));
}

/// The init reads at most `ENV_FILE_MAX` bytes of `join/env`, which holds
/// the join's own lines after the answer's.
#[test]
fn the_join_s_own_lines_count_toward_the_env_file() {
    let mut w = World::new(Role::Worker);
    let answer: usize = w
        .issued
        .env
        .iter()
        .map(|(name, value)| name.len() + value.len() + 2)
        .sum();
    w.own_env = ENV_FILE_MAX - answer;
    assert_eq!(w.check(), Ok(()));
    w.own_env += 1;
    w.fails(Reason::Values);
}
