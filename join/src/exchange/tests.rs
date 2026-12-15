//! The exchange against a scripted issuer: each message in turn, and each
//! way the issuer could answer out of turn or wrongly.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::rc::Rc;

use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::answer::{Ca, ca_for, ekus_for};
use crate::config::Roots;
use crate::keys::SPKI_PREFIX;
use crate::state::{ISSUER_ROOT, KEYS};
use crate::testcert::{self, NOW, Signer, Spec};
use crate::wire::{Issued, IssuedCert};

const TOKEN_ID: [u8; 16] = [3; 16];
const SECRET: [u8; 32] = [4; 32];
const EXPORTER: [u8; EXPORTER_LEN] = [5; EXPORTER_LEN];
const NONCE: [u8; 32] = [6; 32];
const ISSUER_ROOT_DER: &[u8] = b"the issuer root";
const JOIN_ENV: &[&str] = &["FELIXD_NODE_ID", "FELIX_BROKERS"];

/// `$DATA` in memory.
#[derive(Default)]
struct Disk {
    files: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl Disk {
    fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.borrow().get(path).cloned()
    }
}

impl Data for Disk {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.files.borrow().contains_key(path))
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.file(path) {
            Some(b) if b.len() <= limit => Ok(Zeroizing::new(b)),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], _mode: u32) -> io::Result<()> {
        self.files
            .borrow_mut()
            .insert(path.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.files.borrow_mut().remove(path);
        Ok(())
    }

    fn make_dir(&self, _path: &str, _mode: u32) -> io::Result<()> {
        Ok(())
    }

    fn remove_dir(&self, _path: &str) -> io::Result<()> {
        Ok(())
    }

    fn list(&self, _path: &str) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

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

/// The issuer's three CAs, able to answer a Proof.
struct Cas {
    cluster: TestCa,
    internal: TestCa,
    raft: TestCa,
}

impl Cas {
    fn new() -> Rc<Self> {
        Rc::new(Self {
            cluster: TestCa::new("cluster"),
            internal: TestCa::new("internal"),
            raft: TestCa::new("raft"),
        })
    }

    fn roots(&self) -> Roots {
        Roots {
            issuer: [9; 32],
            cluster: self.cluster.pin(),
            internal: self.internal.pin(),
            raft: self.raft.pin(),
        }
    }

    /// Issued for the keys a Proof proved, naming `node` as the node id.
    fn issue(&self, role: Role, entries: &[ProofEntry], node: &str) -> Message {
        let certs = entries
            .iter()
            .map(|e| {
                let ca = match ca_for(e.kind) {
                    Ca::Cluster => &self.cluster,
                    Ca::Internal => &self.internal,
                    Ca::Raft => &self.raft,
                };
                let spec = Spec::leaf("node-7", e.spki.to_vec(), ekus_for(e.kind));
                IssuedCert {
                    kind: e.kind,
                    leaf: testcert::sign(&spec, &ca.inter),
                    intermediate: ca.inter_der.clone(),
                }
            })
            .collect();
        Message::Issued(Box::new(Issued {
            node_id: node.to_owned(),
            role,
            incarnation: [1; 16],
            time: Duration::from_secs(NOW),
            cluster_root: self.cluster.root_der.clone(),
            internal_root: self.internal.root_der.clone(),
            raft_root: self.raft.root_der.clone(),
            certs,
            env: vec![
                ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
                ("FELIX_BROKERS".to_owned(), "10.0.0.1:7000".to_owned()),
            ],
        }))
    }
}

type Answer = Box<dyn Fn(&[ProofEntry]) -> Message>;

/// One turn of the scripted issuer: a message, one built from the Proof,
/// or a dropped connection.
enum Step {
    Give(Message),
    Answer(Answer),
    Drop,
}

/// A scripted issuer: what it sends, in order, and what it got.
struct Issuer {
    script: VecDeque<Step>,
    /// Each message the join sent, encoded.
    sent: Vec<Vec<u8>>,
    proof: Vec<ProofEntry>,
    /// The last message given, encoded.
    given: Vec<u8>,
}

impl Issuer {
    fn new(script: Vec<Step>) -> Self {
        Self {
            script: script.into(),
            sent: Vec::new(),
            proof: Vec::new(),
            given: Vec::new(),
        }
    }
}

impl Channel for Issuer {
    fn exporter(&self) -> Result<[u8; EXPORTER_LEN], Stop> {
        Ok(EXPORTER)
    }

    fn issuer_root(&self) -> Result<Vec<u8>, Stop> {
        Ok(ISSUER_ROOT_DER.to_vec())
    }

    fn send(&mut self, message: &Message) -> Result<(), Stop> {
        if let Message::Proof { entries } = message {
            self.proof.clone_from(entries);
        }
        self.sent.push(message.encode().unwrap().to_vec());
        Ok(())
    }

    fn receive(&mut self) -> Result<Message, Stop> {
        let message = match self.script.pop_front() {
            Some(Step::Give(m)) => m,
            Some(Step::Answer(f)) => f(&self.proof),
            Some(Step::Drop) | None => return Err(Stop::Retry),
        };
        self.given = message.encode().unwrap().to_vec();
        Ok(message)
    }
}

fn now() -> Duration {
    Duration::from_secs(NOW)
}

fn hello() -> Step {
    Step::Give(Message::Hello { time: now() })
}

fn challenge(role: Role) -> Step {
    Step::Give(Message::Challenge {
        nonce: NONCE,
        time: now(),
        kinds: kinds_for(role).to_vec(),
    })
}

fn retry(seconds: u64) -> Step {
    Step::Give(Message::Refused(Refusal::Retry(Duration::from_secs(
        seconds,
    ))))
}

/// The issuer's answer to a Proof: Issued for `role`, naming `node`.
fn issued(cas: &Rc<Cas>, role: Role, node: &'static str) -> Step {
    let cas = Rc::clone(cas);
    Step::Answer(Box::new(move |p| cas.issue(role, p, node)))
}

fn run(issuer: &mut Issuer, disk: &Disk, roots: Roots) -> Result<Outcome, Stop> {
    let address: SocketAddr = "192.0.2.1:7443".parse().unwrap();
    let config = JoinConfig::new(
        TOKEN_ID,
        TokenSecret::new(SECRET),
        vec![address],
        "issuer.cluster.example".to_owned(),
        roots,
    )
    .unwrap();
    let local = Local {
        join_env: JOIN_ENV,
        now: &now,
    };
    exchange(issuer, disk, &config, &local)
}

#[test]
fn a_worker_join_ends_with_the_answer_saved() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    assert_eq!(run(&mut issuer, &disk, cas.roots()), Ok(Outcome::Saved));

    // A Join with the token, then the Proof, and nothing else.
    assert_eq!(issuer.sent.len(), 2);
    let join = Message::Join {
        token_id: TOKEN_ID,
        secret: TokenSecret::new(SECRET),
    };
    assert_eq!(issuer.sent[0], join.encode().unwrap().to_vec());

    // One proof for the one kind, verifying over the exporter, the nonce
    // and the token id.
    assert_eq!(issuer.proof.len(), 1);
    for e in &issuer.proof {
        let message = keys::proof_message(&EXPORTER, &NONCE, &TOKEN_ID, e.kind, &e.spki);
        let point = e.spki.strip_prefix(&SPKI_PREFIX).unwrap();
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
            .verify(&message, &e.signature)
            .unwrap();
    }

    // The answer is saved as the issuer sent it, with the root the
    // connection was pinned to; the keys stay for step 9.
    assert_eq!(disk.file(ISSUED), Some(issuer.given.clone()));
    assert_eq!(disk.file(ISSUER_ROOT), Some(ISSUER_ROOT_DER.to_vec()));
    let keys = KeySet::decode(&disk.file(KEYS).unwrap()).unwrap();
    assert_eq!(keys.keys()[0].spki(), issuer.proof[0].spki);
}

#[test]
fn every_role_s_join_is_saved() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let cas = Cas::new();
        let disk = Disk::default();
        let mut issuer = Issuer::new(vec![hello(), challenge(role), issued(&cas, role, "node-7")]);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Ok(Outcome::Saved),
            "{role:?}"
        );
        let kinds: Vec<Kind> = issuer.proof.iter().map(|e| e.kind).collect();
        assert_eq!(kinds, kinds_for(role));
    }
}

#[test]
fn a_refusal_to_retry_ends_the_run_at_any_point() {
    let cas = Cas::new();
    let scripts: [Vec<Step>; 3] = [
        vec![retry(30)],
        vec![hello(), retry(30)],
        vec![hello(), challenge(Role::Worker), retry(30)],
    ];
    for (n, script) in scripts.into_iter().enumerate() {
        let disk = Disk::default();
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Ok(Outcome::RetryAfter(Duration::from_secs(30))),
            "script {n}"
        );
        assert_eq!(disk.file(ISSUED), None);
    }
}

#[test]
fn token_refused_and_bad_request_are_permanent() {
    let cas = Cas::new();
    for (refusal, reason) in [
        (Refusal::TokenRefused, Reason::TokenRefused),
        (Refusal::BadRequest, Reason::BadRequest),
    ] {
        for script in [
            vec![Step::Give(Message::Refused(refusal))],
            vec![hello(), Step::Give(Message::Refused(refusal))],
            vec![
                hello(),
                challenge(Role::Worker),
                Step::Give(Message::Refused(refusal)),
            ],
        ] {
            let mut issuer = Issuer::new(script);
            assert_eq!(
                run(&mut issuer, &Disk::default(), cas.roots()),
                Err(Stop::Permanent(reason))
            );
        }
    }
}

#[test]
fn a_message_out_of_turn_breaks_the_protocol() {
    let cas = Cas::new();
    let scripts: [Vec<Step>; 5] = [
        vec![challenge(Role::Worker)],
        vec![hello(), hello()],
        vec![
            hello(),
            Step::Give(Message::AwaitingApproval {
                fingerprint: [0; 32],
            }),
        ],
        vec![hello(), challenge(Role::Worker), challenge(Role::Worker)],
        vec![hello(), challenge(Role::Worker), hello()],
    ];
    for (n, script) in scripts.into_iter().enumerate() {
        let disk = Disk::default();
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Err(Stop::Permanent(Reason::Protocol)),
            "script {n}"
        );
        assert_eq!(disk.file(ISSUED), None);
    }
}

#[test]
fn the_issuer_clock_is_checked_before_the_token_is_sent() {
    let cas = Cas::new();
    let mut issuer = Issuer::new(vec![Step::Give(Message::Hello {
        time: now() + Duration::from_secs(61),
    })]);
    assert_eq!(
        run(&mut issuer, &Disk::default(), cas.roots()),
        Err(Stop::Permanent(Reason::IssuerClock))
    );
    assert!(issuer.sent.is_empty());
}

#[test]
fn the_challenge_s_clock_is_checked_before_any_key_is_made() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        Step::Give(Message::Challenge {
            nonce: NONCE,
            time: now() - Duration::from_secs(61),
            kinds: kinds_for(Role::Worker).to_vec(),
        }),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(Reason::IssuerClock))
    );
    assert_eq!(disk.file(KEYS), None);
}

#[test]
fn a_challenge_for_no_role_s_kinds_makes_no_keys() {
    let cas = Cas::new();
    for kinds in [
        vec![Kind::FelixdClient, Kind::BrokerTls],
        vec![Kind::BrokerTls],
    ] {
        let disk = Disk::default();
        let mut issuer = Issuer::new(vec![
            hello(),
            Step::Give(Message::Challenge {
                nonce: NONCE,
                time: now(),
                kinds,
            }),
        ]);
        assert_eq!(
            run(&mut issuer, &disk, cas.roots()),
            Err(Stop::Permanent(Reason::Protocol))
        );
        assert_eq!(disk.file(KEYS), None);
    }
}

/// The fingerprint an honest issuer computes from a Proof.
fn fingerprint_of(entries: &[ProofEntry]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for e in entries {
        hash.update([e.kind.wire()]);
        hash.update(e.spki);
    }
    hash.finalize().into()
}

#[test]
fn a_core_join_awaits_approval_and_proves_the_same_keys_next_time() {
    let cas = Cas::new();
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        Step::Answer(Box::new(|p| Message::AwaitingApproval {
            fingerprint: fingerprint_of(p),
        })),
    ]);
    let outcome = run(&mut issuer, &disk, cas.roots()).unwrap();
    let keys = KeySet::decode(&disk.file(KEYS).unwrap()).unwrap();
    assert_eq!(
        outcome,
        Outcome::AwaitingApproval {
            fingerprint: keys::show_fingerprint(&keys.fingerprint())
        }
    );
    assert_eq!(disk.file(ISSUED), None);

    // Approved: the next run proves the saved keys and is issued.
    let mut again = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        issued(&cas, Role::Core, "node-7"),
    ]);
    assert_eq!(run(&mut again, &disk, cas.roots()), Ok(Outcome::Saved));
    let spkis = |p: &[ProofEntry]| p.iter().map(|e| e.spki).collect::<Vec<_>>();
    assert_eq!(spkis(&again.proof), spkis(&issuer.proof));
}

#[test]
fn another_fingerprint_is_permanent() {
    let cas = Cas::new();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Core),
        Step::Give(Message::AwaitingApproval {
            fingerprint: [1; 32],
        }),
    ]);
    assert_eq!(
        run(&mut issuer, &Disk::default(), cas.roots()),
        Err(Stop::Permanent(Reason::Fingerprint))
    );
}

#[test]
fn only_a_core_join_awaits_approval() {
    let cas = Cas::new();
    for role in [Role::Storage, Role::Worker] {
        let mut issuer = Issuer::new(vec![
            hello(),
            challenge(role),
            Step::Answer(Box::new(|p| Message::AwaitingApproval {
                fingerprint: fingerprint_of(p),
            })),
        ]);
        assert_eq!(
            run(&mut issuer, &Disk::default(), cas.roots()),
            Err(Stop::Permanent(Reason::Protocol)),
            "{role:?}"
        );
    }
}

#[test]
fn an_answer_that_fails_its_checks_is_not_saved() {
    let cas = Cas::new();

    // A node id that is not the env's.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-8"),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(Reason::Values))
    );
    assert_eq!(disk.file(ISSUED), None);
    assert_eq!(disk.file(ISSUER_ROOT), None);

    // Roots the config does not pin.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Worker, "node-7"),
    ]);
    assert_eq!(
        run(&mut issuer, &disk, Cas::new().roots()),
        Err(Stop::Permanent(Reason::Roots))
    );
    assert_eq!(disk.file(ISSUED), None);

    // Certificates for another role's kinds.
    let disk = Disk::default();
    let mut issuer = Issuer::new(vec![
        hello(),
        challenge(Role::Worker),
        issued(&cas, Role::Storage, "node-7"),
    ]);
    assert!(matches!(
        run(&mut issuer, &disk, cas.roots()),
        Err(Stop::Permanent(_))
    ));
    assert_eq!(disk.file(ISSUED), None);
}

#[test]
fn a_dropped_connection_is_retried() {
    let cas = Cas::new();
    for script in [
        vec![Step::Drop],
        vec![hello(), Step::Drop],
        vec![hello(), challenge(Role::Worker), Step::Drop],
    ] {
        let mut issuer = Issuer::new(script);
        assert_eq!(
            run(&mut issuer, &Disk::default(), cas.roots()),
            Err(Stop::Retry)
        );
    }
}
