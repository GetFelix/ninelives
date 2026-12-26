//! A scripted issuer and `$DATA` in memory, for the tests of the exchange
//! and of a whole run.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::rc::Rc;
use std::time::Duration;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::answer::{Ca, ca_for, ekus_for, kinds_for};
use crate::config::Roots;
use crate::exchange::Channel;
use crate::state::{Data, Role, Stop};
use crate::testcert::{self, NOW, Signer, Spec};
use crate::tls::EXPORTER_LEN;
use crate::wire::{Issued, IssuedCert, Message, ProofEntry, Refusal};

pub(crate) const TOKEN_ID: [u8; 16] = [3; 16];
pub(crate) const SECRET: [u8; 32] = [4; 32];
pub(crate) const EXPORTER: [u8; EXPORTER_LEN] = [5; EXPORTER_LEN];
pub(crate) const NONCE: [u8; 32] = [6; 32];
pub(crate) const ISSUER_ROOT_DER: &[u8] = b"the issuer root";
pub(crate) const JOIN_ENV: &[&str] = &["FELIXD_NODE_ID", "FELIX_BROKERS"];

/// `$DATA` in memory.
#[derive(Default)]
pub(crate) struct Disk {
    pub(crate) files: RefCell<BTreeMap<String, Vec<u8>>>,
}

impl Disk {
    pub(crate) fn file(&self, path: &str) -> Option<Vec<u8>> {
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
pub(crate) struct TestCa {
    pub(crate) root: Signer,
    pub(crate) root_der: Vec<u8>,
    pub(crate) inter: Signer,
    pub(crate) inter_der: Vec<u8>,
}

impl TestCa {
    pub(crate) fn new(name: &str) -> Self {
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

    pub(crate) fn pin(&self) -> [u8; 32] {
        Sha256::digest(self.root.spki()).into()
    }
}

/// The issuer's five CAs, able to answer a Proof.
pub(crate) struct Cas {
    pub(crate) cluster: TestCa,
    pub(crate) internal: TestCa,
    pub(crate) raft: TestCa,
    pub(crate) storage: TestCa,
    pub(crate) credentials: TestCa,
    /// The People CA: its root goes in Issued, nothing chains to it here.
    pub(crate) people: TestCa,
}

impl Cas {
    pub(crate) fn new() -> Rc<Self> {
        Rc::new(Self {
            cluster: TestCa::new("cluster"),
            internal: TestCa::new("internal"),
            raft: TestCa::new("raft"),
            storage: TestCa::new("storage"),
            credentials: TestCa::new("credentials"),
            people: TestCa::new("people"),
        })
    }

    pub(crate) fn roots(&self) -> Roots {
        Roots {
            issuer: [9; 32],
            cluster: self.cluster.pin(),
            internal: self.internal.pin(),
            raft: self.raft.pin(),
            storage: self.storage.pin(),
            credentials: self.credentials.pin(),
            people: Some(self.people.pin()),
        }
    }

    /// Issued for the keys a Proof proved, naming `node` as the node id.
    pub(crate) fn issue(&self, role: Role, entries: &[ProofEntry], node: &str) -> Message {
        let certs = entries
            .iter()
            .map(|e| {
                let ca = match ca_for(e.kind) {
                    Ca::Cluster => &self.cluster,
                    Ca::Internal => &self.internal,
                    Ca::Raft => &self.raft,
                    Ca::Storage => &self.storage,
                    Ca::Credentials => &self.credentials,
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
            storage_root: self.storage.root_der.clone(),
            credentials_root: self.credentials.root_der.clone(),
            certs,
            env: vec![
                ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
                ("FELIX_BROKERS".to_owned(), "10.0.0.1:7000".to_owned()),
            ],
            seed: None,
            people_root: Some(self.people.root_der.clone()),
            lease_keys: (role != Role::Worker).then(lease_keys),
        }))
    }
}

/// A cluster's lease key.
pub(crate) fn lease_keys() -> crate::leasekeys::LeaseKeys {
    crate::leasekeys::LeaseKeys::new(&[0x1e; 32]).unwrap()
}

pub(crate) type Answer = Box<dyn Fn(&[ProofEntry]) -> Message>;

/// One turn of the scripted issuer: a message, one built from the Proof,
/// or a dropped connection.
pub(crate) enum Step {
    Give(Message),
    Answer(Answer),
    Drop,
}

/// A scripted issuer: what it sends, in order, and what it got.
pub(crate) struct Issuer {
    pub(crate) script: VecDeque<Step>,
    /// Each message the join sent, encoded.
    pub(crate) sent: Vec<Vec<u8>>,
    pub(crate) proof: Vec<ProofEntry>,
    /// The last message given, encoded.
    pub(crate) given: Vec<u8>,
}

impl Issuer {
    pub(crate) fn new(script: Vec<Step>) -> Self {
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
        if let Message::Proof {
            entries,
            attested: _,
        } = message
        {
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

pub(crate) fn now() -> Duration {
    Duration::from_secs(NOW)
}

pub(crate) fn hello() -> Step {
    Step::Give(Message::Hello { time: now() })
}

pub(crate) fn challenge(role: Role) -> Step {
    Step::Give(Message::Challenge {
        nonce: NONCE,
        time: now(),
        kinds: kinds_for(role).to_vec(),
        attest: false,
    })
}

pub(crate) fn retry(seconds: u64) -> Step {
    Step::Give(Message::Refused(Refusal::Retry(Duration::from_secs(
        seconds,
    ))))
}

/// The issuer's answer to a Proof: Issued for `role`, naming `node`.
pub(crate) fn issued(cas: &Rc<Cas>, role: Role, node: &'static str) -> Step {
    let cas = Rc::clone(cas);
    Step::Answer(Box::new(move |p| cas.issue(role, p, node)))
}

/// The fingerprint an honest issuer computes from a Proof.
pub(crate) fn fingerprint_of(entries: &[ProofEntry]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for e in entries {
        hash.update([e.kind.wire()]);
        hash.update(e.spki);
    }
    hash.finalize().into()
}
