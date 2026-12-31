//! Provisioning over a partition and a `$DATA` in memory, and loading what
//! it wrote.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use ring::rand::SystemRandom;

use super::*;
use crate::cert::tests::NOW;
use crate::provision::tests::Ceremony;
use crate::renew::tests::MemDisk;

/// The config partition in memory.
pub(crate) struct MemDevice(RefCell<Vec<u8>>);

impl MemDevice {
    pub(crate) fn holding(bytes: Vec<u8>) -> Self {
        assert_eq!(bytes.len(), PARTITION);
        Self(RefCell::new(bytes))
    }

    pub(crate) fn zeroed(&self) -> bool {
        self.0.borrow().iter().all(|&b| b == 0)
    }

    pub(crate) fn put(&self, bytes: Vec<u8>) {
        *self.0.borrow_mut() = bytes;
    }
}

impl Device for MemDevice {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let d = self.0.borrow();
        let at = (offset as usize).min(d.len());
        let n = buf.len().min(d.len() - at);
        buf[..n].copy_from_slice(&d[at..at + n]);
        Ok(n)
    }

    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        let mut d = self.0.borrow_mut();
        let at = offset as usize;
        let n = buf.len().min(d.len().saturating_sub(at));
        d[at..at + n].copy_from_slice(&buf[..n]);
        Ok(n)
    }

    fn sync_data(&self) -> io::Result<()> {
        Ok(())
    }
}

/// `$DATA` in memory, its files and its directories with their modes;
/// clones share it.
#[derive(Clone, Default)]
pub(crate) struct MemData(
    pub(crate) Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    Arc<Mutex<BTreeMap<String, u32>>>,
);

impl MemData {
    pub(crate) fn files(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<u8>>> {
        self.0.lock().unwrap()
    }

    fn dirs(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, u32>> {
        self.1.lock().unwrap()
    }

    /// The mode a directory was last made with.
    pub(crate) fn mode(&self, path: &str) -> Option<u32> {
        self.dirs().get(path).copied()
    }
}

impl Data for MemData {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.files().contains_key(path) || self.dirs().contains_key(path))
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.files().get(path) {
            Some(b) if b.len() <= limit => Ok(Zeroizing::new(b.clone())),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], _mode: u32) -> io::Result<()> {
        self.files().insert(path.into(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.files().remove(path);
        Ok(())
    }

    // Sets the mode of a directory that is already there, as the real one
    // does.
    fn make_dir(&self, path: &str, mode: u32) -> io::Result<()> {
        self.dirs().insert(path.into(), mode);
        Ok(())
    }

    fn remove_dir(&self, _path: &str) -> io::Result<()> {
        Ok(())
    }

    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        let prefix = format!("{path}/");
        Ok(self
            .files()
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix))
            .filter(|k| !k.contains('/'))
            .map(str::to_owned)
            .collect())
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

struct Issuer {
    device: MemDevice,
    data: MemData,
    disk: MemDisk,
}

impl Issuer {
    fn with(partition: Vec<u8>) -> Self {
        Self {
            device: MemDevice::holding(partition),
            data: MemData::default(),
            disk: MemDisk::default(),
        }
    }

    fn step(&self) -> Result<Step, InstallError> {
        let disk = self.disk.clone();
        step(
            &self.device,
            &self.data,
            &SystemRandom::new(),
            NOW,
            || Ok(disk),
            // Stands for the rename into place.
            || self.data.write(REGISTRY, b"", FILE_MODE),
        )
    }

    fn block(&self) -> Block {
        match self.step().unwrap() {
            Step::Waiting(b) => *b,
            other => panic!("not waiting: {other:?}"),
        }
    }
}

#[test]
fn a_request_then_its_answer_provision_the_issuer() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    let block = issuer.block();
    assert_eq!(block.code, c.request.code);
    // The console's copy is the block's exact text, within the init's bound.
    assert!(block.text().len() <= MAX_BLOCK);
    assert_eq!(
        *issuer.data.read(BLOCK, 4096).unwrap(),
        block.text().into_bytes()
    );
    // Seen again, the same keys and block: nothing is made twice.
    let keys = issuer.data.files().clone();
    assert_eq!(issuer.block(), block);
    assert_eq!(*issuer.data.files(), keys);
    // A zeroed partition, before the answer is written, waits the same.
    issuer.device.put(vec![0; PARTITION]);
    assert_eq!(issuer.block(), block);

    issuer.device.put(c.answer(&block).write().unwrap());
    assert!(matches!(issuer.step().unwrap(), Step::Provisioned));
    assert!(issuer.device.zeroed());
    assert!(!issuer.data.exists("issuer/request").unwrap());
    assert!(!issuer.data.exists(BLOCK).unwrap());
    // The keys stay in the issuer's own directory, never under the init's
    // and the join's `credentials/`.
    assert!(issuer.data.exists("issuer/keys/server.key").unwrap());
    assert!(
        issuer
            .data
            .files()
            .keys()
            .all(|p| !p.starts_with("credentials"))
    );

    let (registry, _) = Registry::open(issuer.disk.clone(), NOW * 1000).unwrap();
    let start = registry.state().start().unwrap().clone();
    assert!(start.log_key.is_some());
    assert_eq!(start, c.request.start(NOW * 1000, start.log_key.unwrap()));
    assert_eq!(
        registry.state().operators().unwrap().list.contents.sequence,
        1
    );
    let keys = crate::rotation::DataKeys(issuer.data.clone());
    let loaded = load(&issuer.data, &keys, registry.state()).unwrap();
    assert_eq!(loaded.server_chain.len(), 2);
    assert_eq!(loaded.client_roots.len(), 4);
    assert_eq!(loaded.config.broker_port, c.request.broker_port);
    assert_eq!(loaded.config.addresses, c.request.addresses);
    assert_eq!(loaded.assertion_keys.len(), 1);
    // The log key is the one Start names.
    let log_key = loaded.log_key.unwrap();
    assert_eq!(
        crate::provision::spki(&log_key, &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING),
        start.log_key
    );
    // Another key in its file is refused, rather than signing records no
    // reader can check.
    let other = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
        &ring::rand::SystemRandom::new(),
    )
    .unwrap();
    let mut text = Vec::new();
    ninelives_join::pem::push(&mut text, "PRIVATE KEY", other.as_ref());
    issuer
        .data
        .write("issuer/keys/log.key", &text, 0o600)
        .unwrap();
    assert!(matches!(
        load(&issuer.data, &keys, registry.state()),
        Err(InstallError::Config)
    ));
}

#[test]
fn the_brokers_lease_key_is_made_once_and_a_lost_one_is_an_error() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    let block = issuer.block();
    let made = pending(&issuer.data).unwrap().unwrap().1.lease;
    issuer.device.put(c.answer(&block).write().unwrap());
    assert!(matches!(issuer.step().unwrap(), Step::Provisioned));

    let (registry, _) = Registry::open(issuer.disk.clone(), NOW * 1000).unwrap();
    let keys = crate::rotation::DataKeys(issuer.data.clone());
    let loaded = load(&issuer.data, &keys, registry.state()).unwrap();
    assert_eq!(loaded.lease_keys, made);
    assert_ne!(made.seeds(), [0; 32]);
    issuer.data.remove(LEASE_KEYS).unwrap();
    assert!(load(&issuer.data, &keys, registry.state()).is_err());
}

#[test]
fn the_people_root_is_kept_alone_for_issued_and_never_trusted_for_a_client() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    let block = issuer.block();
    let answer = c.answer(&block);
    issuer.device.put(answer.write().unwrap());
    assert!(matches!(issuer.step().unwrap(), Step::Provisioned));
    let mut want = Vec::new();
    ninelives_join::pem::push(&mut want, "CERTIFICATE", &answer.people_root);
    assert_eq!(*issuer.data.read(PEOPLE_PEM, 4096).unwrap(), want);
    // Not in ca.pem, which holds the four CAs' pairs.
    let ca = issuer.data.read(CA_PEM, MAX_FILE).unwrap();
    assert!(!ca.windows(want.len()).any(|w| w == want.as_slice()));

    let (registry, _) = Registry::open(issuer.disk.clone(), NOW * 1000).unwrap();
    let start = registry.state().start().unwrap().clone();
    assert_eq!(start.people_root, Some(c.request.people_root));
    let keys = crate::rotation::DataKeys(issuer.data.clone());
    let loaded = load(&issuer.data, &keys, registry.state()).unwrap();
    assert_eq!(
        loaded.cas.people_root(),
        Some(answer.people_root.as_slice())
    );
    // The issuer's own client roots, which Join, Renew, Assert, Fetch and
    // Admin take certificates under, are the four CAs' and never it.
    assert_eq!(
        loaded.client_roots,
        [
            answer.cluster.1.clone(),
            answer.internal.1.clone(),
            answer.raft.1.clone(),
            answer.storage.1.clone()
        ]
    );
    assert!(!loaded.client_roots.contains(&answer.people_root));

    // Another root in its file is refused, as is none at all.
    let mut other = Vec::new();
    ninelives_join::pem::push(&mut other, "CERTIFICATE", &answer.cluster.1);
    issuer.data.write(PEOPLE_PEM, &other, 0o600).unwrap();
    assert!(matches!(
        load(&issuer.data, &keys, registry.state()),
        Err(InstallError::Config)
    ));
    issuer.data.remove(PEOPLE_PEM).unwrap();
    assert!(load(&issuer.data, &keys, registry.state()).is_err());

    // A registry whose Start pins none, as one provisioned before it,
    // loads with none and never reads the file.
    let mut old = start;
    old.people_root = None;
    let older = Registry::create(MemDisk::default(), old).unwrap();
    let loaded = load(&issuer.data, &keys, older.state()).unwrap();
    assert_eq!(loaded.cas.people_root(), None);
    assert_eq!(loaded.client_roots.len(), 4);
}

#[test]
fn once_provisioned_a_left_answer_is_zeroed_and_nothing_else_happens() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    let block = issuer.block();
    let answer = c.answer(&block).write().unwrap();
    issuer.device.put(answer.clone());
    issuer.step().unwrap();
    let files = issuer.data.files().clone();
    // A power cut before the zeroing left the answer in place.
    issuer.device.put(answer);
    assert!(matches!(issuer.step().unwrap(), Step::Provisioned));
    assert!(issuer.device.zeroed());
    assert_eq!(*issuer.data.files(), files);
}

#[test]
fn another_request_or_an_answer_with_nothing_under_way_is_refused() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    issuer.block();
    let other = Ceremony::new();
    issuer.device.put(other.request.write().unwrap());
    assert!(matches!(issuer.step(), Err(InstallError::OtherRequest)));

    let fresh = Issuer::with(vec![0; PARTITION]);
    assert!(matches!(fresh.step(), Err(InstallError::NoRequest)));
    let block = Issuer::with(c.request.write().unwrap()).block();
    fresh.device.put(c.answer(&block).write().unwrap());
    assert!(matches!(fresh.step(), Err(InstallError::NoPending)));
}

#[test]
fn an_answer_for_other_keys_installs_nothing() {
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    issuer.block();
    let elsewhere = Issuer::with(c.request.write().unwrap()).block();
    issuer.device.put(c.answer(&elsewhere).write().unwrap());
    assert!(matches!(
        issuer.step(),
        Err(InstallError::Provision(ProvisionError::Certificate(_)))
    ));
    assert!(!issuer.data.exists(REGISTRY).unwrap());
    assert!(!issuer.device.zeroed());
    assert!(issuer.data.exists("issuer/request").unwrap());
}

#[test]
fn the_config_reads_back_and_refuses_what_it_did_not_write() {
    let config = Config {
        broker_port: 7000,
        development: true,
        env: vec![("FELIX_TENANT".into(), "lab".into())],
        addresses: vec!["10.0.0.2:7443".parse().unwrap()],
        assertion_keys: vec![[3; 16], [4; 16]],
        leaf_lifetime: None,
        core_workloads: CoreWorkloads::Deny,
    };
    let encoded_deny = config.encode().unwrap();
    assert_eq!(Config::decode(&encoded_deny).unwrap(), config);
    // An explicit 0 byte for core_workloads decodes as Deny; Allow round-trips;
    // any other value is refused.
    let mut explicit_deny = encoded_deny.clone();
    records::push(&mut explicit_deny, config_tag::CORE_WORKLOADS, &[0]).unwrap();
    assert_eq!(Config::decode(&explicit_deny).unwrap(), config);
    let allow = Config {
        core_workloads: CoreWorkloads::Allow,
        ..config.clone()
    };
    assert_eq!(Config::decode(&allow.encode().unwrap()).unwrap(), allow);
    for bad_bytes in [&[2u8][..], &[], &[1, 0]] {
        let mut bad = encoded_deny.clone();
        records::push(&mut bad, config_tag::CORE_WORKLOADS, bad_bytes).unwrap();
        assert!(
            matches!(Config::decode(&bad), Err(InstallError::Config)),
            "{bad_bytes:?}"
        );
    }
    // A development issuer's shorter leaves read back; out of range, or on a
    // production issuer, the file is refused.
    let short = Config {
        leaf_lifetime: Some(900),
        ..config.clone()
    };
    assert_eq!(Config::decode(&short.encode().unwrap()).unwrap(), short);
    for bad in [
        Config {
            leaf_lifetime: Some(599),
            ..config.clone()
        },
        Config {
            leaf_lifetime: Some(86_401),
            ..config.clone()
        },
        Config {
            development: false,
            ..short.clone()
        },
    ] {
        assert!(matches!(
            Config::decode(&bad.encode().unwrap()),
            Err(InstallError::Config)
        ));
    }
    let mut none = config.clone();
    none.assertion_keys.clear();
    assert!(matches!(
        Config::decode(&none.encode().unwrap()),
        Err(InstallError::Config)
    ));
    assert!(matches!(Config::decode(b"junk"), Err(InstallError::Config)));
}

#[test]
fn only_the_block_is_for_the_inits_group_to_read() {
    // Group read and nothing else for the console's copy; the keys, the
    // request and the registry stay the issuer's alone.
    assert_eq!(BLOCK_MODE, 0o640);
    assert_eq!(FILE_MODE & 0o077, 0);
    assert_eq!(DIR_MODE & 0o077, 0);
}

#[test]
fn the_inits_state_directory_keeps_its_mode() {
    // Under the init, `issuer/` is there before the first run, 2750 with
    // group init; provisioning leaves its mode alone and makes only the
    // keys' directory.
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    issuer.data.dirs().insert(ISSUER.into(), 0o2750);
    issuer.block();
    assert_eq!(issuer.data.dirs().get(ISSUER), Some(&0o2750));
    assert_eq!(issuer.data.dirs().get(CREDENTIALS), Some(&DIR_MODE));

    // Without the init it makes `issuer/` itself, the issuer's alone.
    let alone = Issuer::with(c.request.write().unwrap());
    alone.block();
    assert_eq!(alone.data.dirs().get(ISSUER), Some(&DIR_MODE));
}

#[test]
fn nl_people_s_partition_is_refused_by_name_and_left_alone() {
    // The ceremony's two partitions the wrong way round: nl-people's
    // request, or its answer, on the issuer's config partition.
    for magic in [
        crate::people::provision::REQUEST_MAGIC,
        crate::people::provision::ANSWER_MAGIC,
    ] {
        let mut partition = vec![0u8; PARTITION];
        partition[..8].copy_from_slice(&magic);
        partition[8] = 0x5a;
        let issuer = Issuer::with(partition.clone());
        assert!(matches!(issuer.step(), Err(InstallError::Swapped)));
        assert!(
            issuer
                .step()
                .unwrap_err()
                .to_string()
                .contains("nl-people's provisioning")
        );
        // Nothing made, nothing zeroed.
        assert!(issuer.data.files().is_empty());
        let mut read = vec![0u8; PARTITION];
        ninelives_join::partition::Device::read_at(&issuer.device, &mut read, 0).unwrap();
        assert_eq!(read, partition);
    }
    // Under way, a swapped answer is refused too, not waited past.
    let c = Ceremony::new();
    let issuer = Issuer::with(c.request.write().unwrap());
    issuer.block();
    let mut partition = vec![0u8; PARTITION];
    partition[..8].copy_from_slice(&crate::people::provision::ANSWER_MAGIC);
    issuer.device.put(partition);
    assert!(matches!(issuer.step(), Err(InstallError::Swapped)));
}

/// The request scripts/boot_image.py --issuer writes onto the issuer
/// image's config partition, so `nl-issuer provision` shows its block in
/// qemu: the test ceremony's, kept without its zero padding. It must stay a
/// request this crate reads and waits on.
#[test]
fn the_boot_test_s_request_is_one_this_issuer_waits_on() {
    let mut partition = include_bytes!("../vectors/boot-request.bin").to_vec();
    partition.resize(PARTITION, 0);
    let request = Request::read(&partition).unwrap();
    assert_eq!(request.issuer, "issuer.boot.test");
    assert_eq!(request.core_workloads, CoreWorkloads::Deny);
    let issuer = Issuer::with(partition);
    let block = issuer.block();
    assert_eq!(block.code, request.code);
}

#[test]
fn provisioning_persists_core_workloads_into_config() {
    for choice in [CoreWorkloads::Deny, CoreWorkloads::Allow] {
        let mut c = Ceremony::new();
        c.request.core_workloads = choice;
        let issuer = Issuer::with(c.request.write().unwrap());
        let block = issuer.block();
        issuer.device.put(c.answer(&block).write().unwrap());
        assert!(matches!(issuer.step().unwrap(), Step::Provisioned));
        let (registry, _) = Registry::open(issuer.disk.clone(), NOW * 1000).unwrap();
        let keys = crate::rotation::DataKeys(issuer.data.clone());
        let loaded = load(&issuer.data, &keys, registry.state()).unwrap();
        assert_eq!(loaded.config.core_workloads, choice);
    }
}
