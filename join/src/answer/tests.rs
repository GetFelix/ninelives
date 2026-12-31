//! Step 8's checks on answers built here: good ones for each role, and one
//! answer for each way an issuer could answer wrongly.
#![allow(clippy::arithmetic_side_effects)]

use super::*;
use crate::testcert::{self, HOUR, NOW, Signer, Spec};
use crate::wire::IssuedCert;

const JOIN_ENV: &[&str] = &[
    "FELIXD_CLAIMS",
    "FELIXD_NODE_ID",
    "FELIX_AUTH_TENANT",
    "FELIX_BOOTSTRAP_TOKEN",
    "FELIX_BROKERS",
    "FELIX_CLIENT_ADVERTISE_ADDR",
    "FELIX_CONTROLPLANE_URL",
    "FELIX_NODE_ADVERTISE_ADDR",
    "FELIX_NODE_ID",
    "FELIX_RAFT_CLUSTER_ID",
    "FELIX_RAFT_INITIAL_CLUSTER_STATE",
    "FELIX_RAFT_NODE_ID",
    "FELIX_RAFT_PEERS",
    "FELIX_SERVER_NAME",
    "LD_PRELOAD",
    "NINELIVES_BOOTSTRAP_LISTENER",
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
    credentials: TestCa,
    people: TestCa,
    /// The People root's pin in the config, as a new issuer's token has it.
    people_pin: Option<[u8; 32]>,
    keys: KeySet,
    issued: Issued,
    own_env: usize,
}

impl World {
    fn new(role: Role) -> Self {
        let mut env = vec![
            ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
            ("FELIX_BROKERS".to_owned(), "10.0.0.1:7000".to_owned()),
        ];
        if role == Role::Core {
            env.insert(0, ("FELIXD_CLAIMS".to_owned(), "system".to_owned()));
        }
        let mut w = Self {
            cluster: TestCa::new("cluster"),
            internal: TestCa::new("internal"),
            raft: TestCa::new("raft"),
            storage: TestCa::new("storage"),
            credentials: TestCa::new("credentials"),
            people: TestCa::new("people"),
            people_pin: None,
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
                credentials_root: Vec::new(),
                certs: Vec::new(),
                env,
                seed: None,
                people_root: None,
                lease_keys: (role != Role::Worker).then(crate::testissuer::lease_keys),
            },
            own_env: 0,
        };
        w.issued.cluster_root = w.cluster.root_der.clone();
        w.issued.internal_root = w.internal.root_der.clone();
        w.issued.raft_root = w.raft.root_der.clone();
        w.issued.storage_root = w.storage.root_der.clone();
        w.issued.credentials_root = w.credentials.root_der.clone();
        w.issued.people_root = Some(w.people.root_der.clone());
        w.people_pin = Some(w.people.pin());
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
            Ca::Credentials => &self.credentials,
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
            credentials: self.credentials.pin(),
            people: self.people_pin,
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
        // The bootstrap listener's choice is `on` or `off` and nothing
        // else.
        Box::new(|i| {
            i.env
                .push(("NINELIVES_BOOTSTRAP_LISTENER".to_owned(), "yes".to_owned()));
            i.env.sort();
        }),
        Box::new(|i| {
            i.env
                .push(("NINELIVES_BOOTSTRAP_LISTENER".to_owned(), "OFF".to_owned()));
            i.env.sort();
        }),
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
    for value in ["on", "off"] {
        let mut w = World::new(Role::Worker);
        w.issued
            .env
            .push(("NINELIVES_BOOTSTRAP_LISTENER".to_owned(), value.to_owned()));
        w.issued.env.sort();
        assert_eq!(w.check(), Ok(()), "{value}");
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
fn the_people_root_comes_exactly_when_the_config_pins_it() {
    // An issuer provisioned before the People root: neither pin nor root.
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let mut w = World::new(role);
        w.issued.people_root = None;
        w.people_pin = None;
        assert_eq!(w.check(), Ok(()), "{role:?}");
    }

    // The config pins it and the answer leaves it out.
    let mut w = World::new(Role::Storage);
    w.issued.people_root = None;
    w.fails(Reason::Roots);

    // The answer carries one the config does not pin: never installed.
    let mut w = World::new(Role::Storage);
    w.people_pin = None;
    w.fails(Reason::Roots);

    // Another root than the pin, or the cluster root in its place.
    let mut w = World::new(Role::Core);
    w.issued.people_root = Some(TestCa::new("other").root_der);
    w.fails(Reason::Roots);
    let mut w = World::new(Role::Core);
    w.issued.people_root = Some(w.cluster.root_der.clone());
    w.fails(Reason::Roots);

    // The pinned key, but not a CA, or expired.
    let mut w = World::new(Role::Worker);
    let mut spec = Spec::ca("people root", w.people.root.spki());
    spec.ca = false;
    w.issued.people_root = Some(testcert::sign(&spec, &w.people.root));
    w.fails(Reason::Roots);
    let mut w = World::new(Role::Worker);
    let mut spec = Spec::ca("people root", w.people.root.spki());
    spec.not_before = NOW - 10 * HOUR;
    spec.not_after = NOW - HOUR;
    w.issued.people_root = Some(testcert::sign(&spec, &w.people.root));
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

/// The peer list the Raft tests give: this node is member 2, at an IPv6
/// address.
const PEERS: &str = "1=10.0.0.11:9444,2=[fd00::12]:9444,3=10.0.0.13:9444";

fn own_address() -> IpAddr {
    "fd00::12".parse().unwrap()
}

/// A GeneralName: a URI or an address.
fn uri(text: &str) -> Vec<u8> {
    testcert::der(0x86, text.as_bytes())
}

fn ip(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(a) => testcert::der(0x87, &a.octets()),
        IpAddr::V6(a) => testcert::der(0x87, &a.octets()),
    }
}

impl World {
    /// A core answer from an issuer that formed the cluster: member 2 of
    /// three, founding with the seed or joining an existing group, with
    /// the Raft and API certificates naming it.
    fn member(founding: bool) -> Self {
        let mut w = Self::new(Role::Core);
        let state = if founding { "new" } else { "existing" };
        for (name, value) in [
            ("FELIX_NODE_ID", "node-7"),
            ("FELIX_RAFT_CLUSTER_ID", "lab"),
            ("FELIX_RAFT_INITIAL_CLUSTER_STATE", state),
            ("FELIX_RAFT_NODE_ID", "2"),
            ("FELIX_RAFT_PEERS", PEERS),
        ] {
            w.issued.env.push((name.to_owned(), value.to_owned()));
        }
        w.issued.env.sort();
        w.issued.seed = founding.then(|| br#"{"display_name":"lab"}"#.to_vec());
        w.raft_names(vec![
            uri("felix:principal:raft-member:lab:2"),
            ip(own_address()),
        ]);
        w.api_names(vec![ip(own_address())]);
        w
    }

    /// The Raft leaf, with the node id and then `sans`.
    fn raft_names(&mut self, sans: Vec<Vec<u8>>) {
        let mut spec = self.leaf_spec(Kind::ControlPlaneRaft);
        spec.dns = Some("node-7".to_owned());
        spec.sans = sans;
        self.set_leaf(Kind::ControlPlaneRaft, &spec);
    }

    /// The API leaf, with the control plane's name, the node id and `sans`.
    fn api_names(&mut self, sans: Vec<Vec<u8>>) {
        let mut spec = self.leaf_spec(Kind::ControlPlaneApi);
        spec.dns = Some("cp.lab.example".to_owned());
        spec.sans = [vec![testcert::der(0x82, b"node-7")], sans].concat();
        self.set_leaf(Kind::ControlPlaneApi, &spec);
    }

    fn set_env(&mut self, name: &str, value: Option<&str>) {
        self.issued.env.retain(|(n, _)| n != name);
        if let Some(v) = value {
            self.issued.env.push((name.to_owned(), v.to_owned()));
            self.issued.env.sort();
        }
    }
}

#[test]
fn a_formed_core_answer_passes_founding_or_not() {
    assert_eq!(World::member(true).check(), Ok(()));
    assert_eq!(World::member(false).check(), Ok(()));
    // The broker's node id on a storage machine too.
    let mut w = World::new(Role::Storage);
    w.set_env("FELIX_NODE_ID", Some("node-7"));
    assert_eq!(w.check(), Ok(()));
}

#[test]
fn raft_values_come_together_on_a_core_machine_only() {
    type Change = Box<dyn Fn(&mut World)>;
    let changes: Vec<Change> = vec![
        // Each one missing.
        Box::new(|w| w.set_env("FELIX_RAFT_NODE_ID", None)),
        Box::new(|w| w.set_env("FELIX_RAFT_PEERS", None)),
        Box::new(|w| w.set_env("FELIX_RAFT_INITIAL_CLUSTER_STATE", None)),
        Box::new(|w| w.set_env("FELIX_RAFT_CLUSTER_ID", None)),
        // A number not written as the issuer writes it, or not listed.
        Box::new(|w| w.set_env("FELIX_RAFT_NODE_ID", Some("02"))),
        Box::new(|w| w.set_env("FELIX_RAFT_NODE_ID", Some("0"))),
        Box::new(|w| w.set_env("FELIX_RAFT_NODE_ID", Some("4"))),
        // A state Felix does not take.
        Box::new(|w| w.set_env("FELIX_RAFT_INITIAL_CLUSTER_STATE", Some("New"))),
        // Peers out of order, on another port, an address twice.
        Box::new(|w| {
            w.set_env(
                "FELIX_RAFT_PEERS",
                Some("2=[fd00::12]:9444,1=10.0.0.11:9444"),
            );
        }),
        Box::new(|w| w.set_env("FELIX_RAFT_PEERS", Some("2=[fd00::12]:9445"))),
        Box::new(|w| {
            w.set_env(
                "FELIX_RAFT_PEERS",
                Some("1=[fd00::12]:9444,2=[fd00::12]:9444"),
            );
        }),
        // A cluster id that cannot go in the URI.
        Box::new(|w| w.set_env("FELIX_RAFT_CLUSTER_ID", Some("a:b"))),
        // A founding member without its seed; a seed for a member that is
        // not founding.
        Box::new(|w| w.issued.seed = None),
        Box::new(|w| w.set_env("FELIX_RAFT_INITIAL_CLUSTER_STATE", Some("existing"))),
        // The broker's node id naming another node.
        Box::new(|w| w.set_env("FELIX_NODE_ID", Some("node-8"))),
        // The bootstrap token is the join's own.
        Box::new(|w| w.set_env("FELIX_BOOTSTRAP_TOKEN", Some("ab"))),
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut w = World::member(true);
        change(&mut w);
        assert_eq!(
            w.check(),
            Err(Stop::Permanent(Reason::Values)),
            "change {n}"
        );
    }
    // A core answer without them, from an issuer before formation, still
    // passes, but not with a seed.
    let mut w = World::new(Role::Core);
    w.issued.seed = Some(b"{}".to_vec());
    w.fails(Reason::Values);
    // Not on a storage machine; no broker node id on a worker.
    let mut w = World::new(Role::Storage);
    for (name, value) in [
        ("FELIX_RAFT_CLUSTER_ID", "lab"),
        ("FELIX_RAFT_INITIAL_CLUSTER_STATE", "existing"),
        ("FELIX_RAFT_NODE_ID", "2"),
        ("FELIX_RAFT_PEERS", PEERS),
    ] {
        w.set_env(name, Some(value));
    }
    w.fails(Reason::Values);
    let mut w = World::new(Role::Worker);
    w.set_env("FELIX_NODE_ID", Some("node-7"));
    w.fails(Reason::Values);
}

#[test]
fn the_raft_certificate_names_this_member_at_its_address() {
    let own = ip(own_address());
    let other = ip("10.0.0.11".parse().unwrap());
    let bad_raft = [
        // Another member, another cluster, two member names, none.
        vec![uri("felix:principal:raft-member:lab:3"), own.clone()],
        vec![uri("felix:principal:raft-member:other:2"), own.clone()],
        vec![
            uri("felix:principal:raft-member:lab:2"),
            uri("felix:principal:raft-member:lab:3"),
            own.clone(),
        ],
        vec![own.clone()],
        // Not at its address.
        vec![uri("felix:principal:raft-member:lab:2")],
        vec![uri("felix:principal:raft-member:lab:2"), other.clone()],
    ];
    for (n, sans) in bad_raft.into_iter().enumerate() {
        let mut w = World::member(true);
        w.raft_names(sans);
        assert_eq!(
            w.check(),
            Err(Stop::Permanent(Reason::Certificates)),
            "raft {n}"
        );
    }
    for sans in [vec![], vec![other]] {
        let mut w = World::member(false);
        w.api_names(sans);
        w.fails(Reason::Certificates);
    }
}

#[test]
fn a_broker_s_advertised_addresses_are_checked() {
    // A storage broker at its fixed address, for peers and for clients; a
    // core broker at its member address, for peers only.
    let storage = || {
        let mut w = World::new(Role::Storage);
        w.set_env("FELIX_NODE_ID", Some("node-7"));
        w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.21:5001"));
        w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("10.0.0.21:5000"));
        w
    };
    assert_eq!(storage().check(), Ok(()));
    let mut w = World::member(true);
    w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("[fd00::12]:5001"));
    assert_eq!(w.check(), Ok(()));
    // Any client port the issuer's config gives, and an IPv6 address.
    let mut w = storage();
    w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("[fd00::21]:5001"));
    w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("[fd00::21]:7000"));
    assert_eq!(w.check(), Ok(()));

    type Change = Box<dyn Fn(&mut World)>;
    let changes: Vec<Change> = vec![
        // Not the internal port, port 0, an address nothing can reach, a
        // second spelling, a name.
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.21:5000"))),
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.21:0"))),
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("0.0.0.0:5001"))),
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.021:5001"))),
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("node-7:5001"))),
        // The client address without the peer one, at another address, at
        // port 0, or broadcast.
        Box::new(|w| w.set_env("FELIX_NODE_ADVERTISE_ADDR", None)),
        Box::new(|w| w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("10.0.0.22:5000"))),
        Box::new(|w| w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("10.0.0.21:0"))),
        Box::new(|w| {
            w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("255.255.255.255:5000"));
        }),
    ];
    for (n, change) in changes.iter().enumerate() {
        let mut w = storage();
        change(&mut w);
        assert_eq!(
            w.check(),
            Err(Stop::Permanent(Reason::Values)),
            "change {n}"
        );
    }
    // A core broker takes no client address, and is at its member's.
    let mut w = World::member(false);
    w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("[fd00::12]:5001"));
    w.set_env("FELIX_CLIENT_ADVERTISE_ADDR", Some("[fd00::12]:5000"));
    w.fails(Reason::Values);
    let mut w = World::member(false);
    w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.11:5001"));
    w.fails(Reason::Values);
    // A worker runs no broker.
    let mut w = World::new(Role::Worker);
    w.set_env("FELIX_NODE_ADVERTISE_ADDR", Some("10.0.0.31:5001"));
    w.fails(Reason::Values);
    assert_eq!(
        socket_address("fd00::21".parse().unwrap(), BROKER_INTERNAL_PORT),
        "[fd00::21]:5001"
    );
    assert_eq!(
        socket_address("10.0.0.21".parse().unwrap(), 5000),
        "10.0.0.21:5000"
    );
}

#[test]
fn peer_lists_read_as_the_issuer_writes_them() {
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let v4: IpAddr = "10.0.0.11".parse().unwrap();
    assert_eq!(raft_peer(1, v4), "1=10.0.0.11:9444");
    assert_eq!(raft_peer(12, v6), "12=[2001:db8::1]:9444");
    assert_eq!(
        parse_raft_peers("1=10.0.0.11:9444,12=[2001:db8::1]:9444"),
        Some(vec![(1, v4), (12, v6)])
    );
    for bad in [
        "",
        "1=10.0.0.11:9444,",
        "1=10.0.0.11",
        "1=10.0.0.11:09444",
        "01=10.0.0.11:9444",
        "1=2001:db8::1:9444",
        "1=[10.0.0.11]:9444",
        "1=[2001:DB8::1]:9444",
        "1=[2001:db8:0::1]:9444",
        "2=10.0.0.11:9444,1=10.0.0.12:9444",
        "1=10.0.0.11:9444,1=10.0.0.12:9444",
        "1=10.0.0.11:9444,2=10.0.0.11:9444",
        "1=10.0.0.11:9444 ",
    ] {
        assert_eq!(parse_raft_peers(bad), None, "{bad}");
    }
    assert!(valid_cluster_id("prod-metadata_1.x"));
    for bad in ["", "a:b", "a/b", "a b", &"x".repeat(64)] {
        assert!(!valid_cluster_id(bad), "{bad}");
    }
    assert_eq!(
        raft_member_uri("lab", 3),
        "felix:principal:raft-member:lab:3"
    );
}

#[test]
fn the_lease_keys_come_exactly_to_a_role_with_a_broker() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let mut w = World::new(role);
        assert_eq!(w.check(), Ok(()), "{role:?}");
        w.issued.lease_keys = match w.issued.lease_keys {
            Some(_) => None,
            None => Some(crate::testissuer::lease_keys()),
        };
        w.fails(Reason::Values);
    }
}

#[test]
fn felixd_claims_comes_only_to_core_and_fails_closed() {
    for value in ["system", "all"] {
        let mut w = World::new(Role::Core);
        w.issued.env.retain(|(n, _)| n != FELIXD_CLAIMS_ENV);
        w.issued
            .env
            .push((FELIXD_CLAIMS_ENV.to_owned(), value.to_owned()));
        w.issued.env.sort();
        assert_eq!(w.check(), Ok(()), "{value}");
    }
    // Missing on a core machine when the image's join_env expects it:
    // fail closed (0018).
    let mut w = World::new(Role::Core);
    w.issued.env.retain(|(n, _)| n != FELIXD_CLAIMS_ENV);
    w.fails(Reason::Values);

    // Unknown or unexpected values are refused on core.
    for bad in ["", "labelled", "System", "ALL", "deny", "allow", "system "] {
        let mut w = World::new(Role::Core);
        w.issued.env.retain(|(n, _)| n != FELIXD_CLAIMS_ENV);
        w.issued
            .env
            .push((FELIXD_CLAIMS_ENV.to_owned(), bad.to_owned()));
        w.issued.env.sort();
        assert_eq!(w.check(), Err(Stop::Permanent(Reason::Values)), "{bad:?}");
    }

    // Storage and worker machines are unaffected and must not receive it.
    for role in [Role::Storage, Role::Worker] {
        let w = World::new(role);
        assert_eq!(w.check(), Ok(()), "{role:?}");
        for value in ["system", "all"] {
            let mut w = World::new(role);
            w.issued
                .env
                .push((FELIXD_CLAIMS_ENV.to_owned(), value.to_owned()));
            w.issued.env.sort();
            assert_eq!(
                w.check(),
                Err(Stop::Permanent(Reason::Values)),
                "{role:?} {value}"
            );
        }
    }
}
