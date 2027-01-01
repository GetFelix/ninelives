//! Step 9 on `$DATA` in memory: the files for each role, a resumed run
//! with and without the saved keys, and each way the saved state could be
//! wrong.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use zeroize::Zeroizing;

use super::*;
use crate::answer::ekus_for;
use crate::state::MODE_PENDING;
use crate::testcert::{self, NOW, Signer, Spec};
use crate::wire::IssuedCert;

/// `$DATA` in memory, with each file's mode and how often it was written.
#[derive(Default)]
struct Disk {
    files: RefCell<BTreeMap<String, (Vec<u8>, u32)>>,
    writes: RefCell<Vec<String>>,
    /// The services that the image is without.
    without: &'static [&'static str],
}

impl Disk {
    fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.files.borrow().get(path).map(|f| f.0.clone())
    }

    fn mode(&self, path: &str) -> Option<u32> {
        self.files.borrow().get(path).map(|f| f.1)
    }

    fn paths(&self) -> Vec<String> {
        self.files.borrow().keys().cloned().collect()
    }
}

impl Data for Disk {
    fn exists(&self, path: &str) -> io::Result<bool> {
        match path.strip_prefix("credentials/") {
            Some(service) if !service.contains('/') => Ok(!self.without.contains(&service)),
            _ => Ok(self.files.borrow().contains_key(path)),
        }
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.file(path) {
            Some(b) if b.len() <= limit => Ok(Zeroizing::new(b)),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        crate::state::check_path(path).unwrap();
        self.writes.borrow_mut().push(path.to_owned());
        self.files
            .borrow_mut()
            .insert(path.to_owned(), (bytes.to_vec(), mode));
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

/// A CA certificate's DER, named for what it stands for.
fn ca(name: &str) -> Vec<u8> {
    let s = Signer::new(name);
    testcert::sign(&Spec::ca(&s.name, s.spki()), &s)
}

/// An answer for `keys`, and the issuer root, as step 8 would leave them.
struct World {
    keys: KeySet,
    issued: Issued,
    issuer_root: Vec<u8>,
}

impl World {
    fn new(role: Role) -> Self {
        let keys = KeySet::generate(kinds_for(role)).unwrap();
        let signer = Signer::new("intermediate");
        let intermediate = testcert::sign(&Spec::ca(&signer.name, signer.spki()), &signer);
        let certs = keys
            .keys()
            .iter()
            .map(|k| IssuedCert {
                kind: k.kind(),
                leaf: testcert::sign(
                    &Spec::leaf("node-7", k.spki().to_vec(), ekus_for(k.kind())),
                    &signer,
                ),
                intermediate: intermediate.clone(),
            })
            .collect();
        let issued = Issued {
            node_id: "node-7".to_owned(),
            role,
            incarnation: [1; 16],
            time: Duration::from_secs(NOW),
            cluster_root: ca("cluster"),
            internal_root: ca("internal"),
            raft_root: ca("raft"),
            storage_root: ca("storage"),
            credentials_root: ca("credentials"),
            certs,
            env: vec![
                ("FELIXD_NODE_ID".to_owned(), "node-7".to_owned()),
                ("FELIX_BROKERS".to_owned(), "10.0.0.1:7000".to_owned()),
            ],
            seed: None,
            people_root: Some(ca("people")),
            lease_keys: (role != Role::Worker).then(crate::testissuer::lease_keys),
        };
        Self {
            keys,
            issued,
            issuer_root: ca("issuer"),
        }
    }

    /// What step 8 writes under `join/pending/`.
    fn save(&self, disk: &Disk) {
        let frame = Message::Issued(Box::new(self.issued.clone()))
            .encode()
            .unwrap();
        disk.write(ISSUER_ROOT, &self.issuer_root, MODE_PENDING)
            .unwrap();
        disk.write(ISSUED, &frame, MODE_PENDING).unwrap();
        disk.write(KEYS, &self.keys.encode().unwrap(), MODE_PENDING)
            .unwrap();
    }

    fn saved(&self, disk: &Disk) -> Saved {
        self.save(disk);
        load(disk).unwrap()
    }
}

fn pem_of(label: &str, ders: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for der in ders {
        pem::push(&mut out, label, der);
    }
    out
}

#[test]
fn a_worker_s_files_are_written_with_their_modes() {
    let w = World::new(Role::Worker);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Worker));

    let key = &w.keys.keys()[0];
    let cert = &w.issued.certs[0];
    assert_eq!(
        disk.file("credentials/felixd/client.key").unwrap(),
        pem_of(pem::PRIVATE_KEY, &[key.pkcs8()])
    );
    assert_eq!(
        disk.file("credentials/felixd/client.pem").unwrap(),
        pem_of(pem::CERTIFICATE, &[&cert.leaf, &cert.intermediate])
    );
    for (name, der) in [
        ("issuer", &w.issuer_root),
        ("cluster", &w.issued.cluster_root),
        ("internal", &w.issued.internal_root),
        ("raft", &w.issued.raft_root),
    ] {
        let path = format!("trust/{name}.pem");
        assert_eq!(disk.file(&path).unwrap(), pem_of(pem::CERTIFICATE, &[der]));
        assert_eq!(disk.mode(&path), Some(0o644));
    }
    assert_eq!(
        disk.file(ENV).unwrap(),
        b"FELIXD_NODE_ID=node-7\nFELIX_BROKERS=10.0.0.1:7000\n"
    );
    assert_eq!(disk.mode(ENV), Some(0o640));
    assert_eq!(disk.mode("credentials/felixd/client.key"), Some(0o640));
    assert_eq!(disk.mode("credentials/felixd/client.pem"), Some(0o640));

    // The key file reads back to the key in the certificate.
    let text = disk.file("credentials/felixd/client.key").unwrap();
    let pkcs8 = pem::decode(pem::PRIVATE_KEY, &text).unwrap();
    assert_eq!(keys::spki_of_pkcs8(&pkcs8).unwrap(), key.spki());

    // The pending state is left for steps 10 and 12; env comes last.
    assert_eq!(disk.writes.borrow().last().map(String::as_str), Some(ENV));
    assert!(disk.file(KEYS).is_some());
}

#[test]
fn every_kind_goes_to_its_service_s_directory() {
    let w = World::new(Role::Core);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Core));
    let mut want = vec![
        "credentials/apps/client",
        "credentials/broker/cp-client",
        "credentials/broker/internal",
        "credentials/broker/tls",
        "credentials/control-plane/api",
        "credentials/control-plane/raft",
        "credentials/credentials/client",
        "credentials/credentials/core",
        "credentials/felixd/client",
        "credentials/felixd-system/client",
        "credentials/figures/client",
    ]
    .into_iter()
    .flat_map(|p| [format!("{p}.key"), format!("{p}.pem")])
    .collect::<Vec<_>>();
    want.extend(
        [ENV, ISSUED, ISSUER_ROOT, KEYS]
            .into_iter()
            .map(str::to_owned),
    );
    want.extend(
        [
            "issuer",
            "cluster",
            "internal",
            "raft",
            "storage",
            "credentials",
        ]
        .into_iter()
        .map(|n| format!("trust/{n}.pem")),
    );
    want.push(CLIENT_CA.to_owned());
    want.push(LEASE_KEYS.to_owned());
    want.sort();
    assert_eq!(disk.paths(), want);
}

#[test]
fn the_lease_keys_land_where_a_broker_runs_and_nowhere_else() {
    for role in [Role::Core, Role::Storage] {
        let w = World::new(role);
        let disk = Disk::default();
        let saved = w.saved(&disk);
        assert_eq!(install(&disk, &saved), Ok(role));
        assert_eq!(
            disk.file(LEASE_KEYS).unwrap(),
            *crate::testissuer::lease_keys().file()
        );
        assert_eq!(disk.mode(LEASE_KEYS), Some(MODE_CREDENTIAL));

        let mut w = World::new(role);
        w.issued.lease_keys = None;
        let disk = Disk::default();
        let saved = w.saved(&disk);
        assert_eq!(install(&disk, &saved), Err(saved_answer()), "{role:?}");
        assert_eq!(disk.file(ENV), None);
    }
    let mut w = World::new(Role::Worker);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Worker));
    assert_eq!(disk.file(LEASE_KEYS), None);
    w.issued.lease_keys = Some(crate::testissuer::lease_keys());
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Err(saved_answer()));
}

#[test]
fn the_client_ca_bundle_is_the_cluster_root_then_the_people_root() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let w = World::new(role);
        let disk = Disk::default();
        let saved = w.saved(&disk);
        assert_eq!(install(&disk, &saved), Ok(role));
        let people = w.issued.people_root.as_deref().unwrap();
        assert_eq!(
            disk.file(CLIENT_CA).unwrap(),
            pem_of(pem::CERTIFICATE, &[&w.issued.cluster_root, people]),
            "{role:?}"
        );
        assert_eq!(disk.mode(CLIENT_CA), Some(0o644));
    }
}

#[test]
fn an_answer_without_the_people_root_gives_the_cluster_root_alone() {
    // An issuer provisioned before the People root.
    let mut w = World::new(Role::Storage);
    w.issued.people_root = None;
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Storage));
    assert_eq!(
        disk.file(CLIENT_CA).unwrap(),
        pem_of(pem::CERTIFICATE, &[&w.issued.cluster_root])
    );
}

#[test]
fn the_people_root_lands_in_the_client_ca_bundle_and_no_other_file() {
    for role in [Role::Core, Role::Storage, Role::Worker] {
        let w = World::new(role);
        let disk = Disk::default();
        let saved = w.saved(&disk);
        install(&disk, &saved).unwrap();
        let people = w.issued.people_root.as_deref().unwrap();
        // As DER in the saved answer, as PEM in the bundle; in no other
        // file in either form.
        let block = pem_of(pem::CERTIFICATE, &[people]);
        let holding: Vec<String> = disk
            .files
            .borrow()
            .iter()
            .filter(|(_, (bytes, _))| {
                bytes.windows(people.len()).any(|x| x == people)
                    || bytes.windows(block.len()).any(|x| x == block.as_slice())
            })
            .map(|(path, _)| path.clone())
            .collect();
        assert_eq!(holding, [ISSUED, CLIENT_CA], "{role:?}");
    }
}

/// A worker's image has the VMs' services, or it doesn't.
#[test]
fn a_service_that_the_image_is_without_gets_no_files() {
    let w = World::new(Role::Worker);
    let disk = Disk {
        without: &[
            "storage-replicated",
            "storage-box",
            "tunnel",
            "vm-qemu",
            "storage-local",
            "guest-dhcp",
            "vm-console",
            "vm-guest",
        ],
        ..Disk::default()
    };
    let saved = w.saved(&disk);
    let written = || {
        let paths = disk.paths().into_iter();
        let certs = paths.filter(|p| p.starts_with("credentials/"));
        certs.collect::<Vec<_>>()
    };
    let want = [
        "credentials/felixd/client.key",
        "credentials/felixd/client.pem",
        "credentials/figures/client.key",
        "credentials/figures/client.pem",
    ];
    assert_eq!(install(&disk, &saved), Ok(Role::Worker));
    assert_eq!(written(), want);
    // And again, once the keys are gone.
    disk.remove(KEYS).unwrap();
    assert_eq!(install(&disk, &load(&disk).unwrap()), Ok(Role::Worker));
    assert_eq!(written(), want);
}

#[test]
fn a_storage_join_writes_the_files_of_its_own_services_only() {
    let w = World::new(Role::Storage);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Storage));
    let services: Vec<String> = disk
        .paths()
        .into_iter()
        .filter_map(|p| p.strip_prefix("credentials/").map(str::to_owned))
        .filter_map(|p| p.split('/').next().map(str::to_owned))
        .collect();
    let known = ["felixd", "broker", "figures", "links"];
    assert!(services.iter().all(|s| known.contains(&s.as_str())));
    // A key and a chain for each of six kinds, and the lease keys.
    assert_eq!(services.len(), 13);
}

#[test]
fn running_it_again_gives_the_same_files() {
    let w = World::new(Role::Storage);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    install(&disk, &saved).unwrap();
    let first = disk.files.borrow().clone();
    install(&disk, &load(&disk).unwrap()).unwrap();
    assert_eq!(*disk.files.borrow(), first);
}

#[test]
fn once_the_keys_are_gone_the_installed_ones_are_kept_and_checked() {
    let w = World::new(Role::Storage);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    install(&disk, &saved).unwrap();
    // Step 10 ran, then the run stopped before `role`.
    disk.remove(KEYS).unwrap();
    disk.remove(ENV).unwrap();
    disk.writes.borrow_mut().clear();

    let resumed = load(&disk).unwrap();
    assert!(resumed.keys.is_none());
    assert_eq!(install(&disk, &resumed), Ok(Role::Storage));
    assert!(disk.file(ENV).is_some());
    assert!(!disk.writes.borrow().iter().any(|p| p.ends_with(".key")));

    // A key that is not the one in its certificate.
    let other = KeySet::generate(&[Kind::BrokerTls]).unwrap();
    let tls_key = "credentials/broker/tls.key";
    let real = disk.file(tls_key).unwrap();
    disk.write(
        tls_key,
        &pem_of(pem::PRIVATE_KEY, &[other.keys()[0].pkcs8()]),
        0o640,
    )
    .unwrap();
    disk.remove(ENV).unwrap();
    assert_eq!(
        install(&disk, &resumed),
        Err(Stop::Permanent(Reason::InstalledKeys))
    );
    assert_eq!(disk.file(ENV), None);

    // One that does not read, and one that is missing.
    disk.write(tls_key, b"not a key", 0o640).unwrap();
    assert_eq!(
        install(&disk, &resumed),
        Err(Stop::Permanent(Reason::InstalledKeys))
    );
    disk.remove(tls_key).unwrap();
    assert_eq!(
        install(&disk, &resumed),
        Err(Stop::Permanent(Reason::InstalledKeys))
    );
    disk.write(tls_key, &real, 0o640).unwrap();
    assert_eq!(install(&disk, &resumed), Ok(Role::Storage));
}

#[test]
fn saved_keys_that_are_not_the_certificates_write_nothing() {
    let w = World::new(Role::Worker);
    let disk = Disk::default();
    w.save(&disk);
    let other = KeySet::generate(kinds_for(Role::Worker)).unwrap();
    disk.write(KEYS, &other.encode().unwrap(), MODE_PENDING)
        .unwrap();
    let saved = load(&disk).unwrap();
    disk.writes.borrow_mut().clear();
    assert_eq!(
        install(&disk, &saved),
        Err(Stop::Permanent(Reason::SavedKeys))
    );
    assert!(disk.writes.borrow().is_empty());

    // Keys for other kinds.
    let storage = KeySet::generate(kinds_for(Role::Storage)).unwrap();
    disk.write(KEYS, &storage.encode().unwrap(), MODE_PENDING)
        .unwrap();
    assert_eq!(
        install(&disk, &load(&disk).unwrap()),
        Err(Stop::Permanent(Reason::SavedKeys))
    );
}

#[test]
fn an_answer_that_is_not_the_role_s_or_not_well_formed_writes_nothing() {
    let edits: [fn(&mut Issued); 4] = [
        |i| i.role = Role::Storage,
        |i| {
            i.certs.pop();
        },
        |i| i.certs[0].leaf = b"not a certificate".to_vec(),
        |i| i.env[1].1 = "a\nLD_PRELOAD=/x".to_owned(),
    ];
    for (n, edit) in edits.into_iter().enumerate() {
        let w = World::new(Role::Worker);
        let disk = Disk::default();
        let mut saved = w.saved(&disk);
        edit(&mut saved.issued);
        // Keys for the edited role, so only the answer is at fault.
        if saved.issued.role != Role::Worker {
            saved.keys = None;
        }
        disk.writes.borrow_mut().clear();
        assert_eq!(
            install(&disk, &saved),
            Err(Stop::Permanent(Reason::SavedAnswer)),
            "edit {n}"
        );
        assert!(disk.writes.borrow().is_empty(), "edit {n}");
    }
}

#[test]
fn what_step_8_saved_must_read() {
    let w = World::new(Role::Worker);

    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(*saved.issued, w.issued);
    assert_eq!(saved.issuer_root, w.issuer_root);
    assert_eq!(saved.keys.unwrap().kinds(), w.keys.kinds());

    let frame = disk.file(ISSUED).unwrap();
    let mut trailing = frame.clone();
    trailing.push(0);
    let other = Message::Hello {
        time: Duration::from_secs(NOW),
    }
    .encode()
    .unwrap()
    .to_vec();
    for bad in [
        b"garbage".to_vec(),
        frame[..frame.len() - 1].to_vec(),
        trailing,
        other,
    ] {
        let disk = Disk::default();
        w.save(&disk);
        disk.write(ISSUED, &bad, MODE_PENDING).unwrap();
        assert_eq!(
            load(&disk).unwrap_err(),
            Stop::Permanent(Reason::SavedAnswer)
        );
    }

    let disk = Disk::default();
    w.save(&disk);
    disk.remove(ISSUER_ROOT).unwrap();
    assert_eq!(
        load(&disk).unwrap_err(),
        Stop::Permanent(Reason::SavedAnswer)
    );

    let disk = Disk::default();
    w.save(&disk);
    disk.write(KEYS, b"not keys", MODE_PENDING).unwrap();
    assert_eq!(load(&disk).unwrap_err(), Stop::Permanent(Reason::SavedKeys));

    let disk = Disk::default();
    w.save(&disk);
    disk.remove(KEYS).unwrap();
    assert!(load(&disk).unwrap().keys.is_none());
}

/// The join's own lines, saved at step 8, follow the issuer's in
/// `join/env`; a run saved before there were any writes none.
#[test]
fn the_issuer_lines_saved_at_step_8_end_join_env() {
    let w = World::new(Role::Worker);
    let disk = Disk::default();
    w.save(&disk);
    disk.write(
        ISSUERS,
        b"NINELIVES_ISSUERS=192.0.2.1:7443,192.0.2.2:7443\nNINELIVES_ISSUER_NAME=issuer.example\n",
        MODE_PENDING,
    )
    .unwrap();
    let saved = load(&disk).unwrap();
    assert_eq!(install(&disk, &saved), Ok(Role::Worker));
    assert_eq!(
        disk.file(ENV).unwrap(),
        b"FELIXD_NODE_ID=node-7\nFELIX_BROKERS=10.0.0.1:7000\n\
NINELIVES_ISSUERS=192.0.2.1:7443,192.0.2.2:7443\nNINELIVES_ISSUER_NAME=issuer.example\n"
            .to_vec()
    );
}

#[test]
fn saved_issuer_lines_must_be_the_join_s_own() {
    let w = World::new(Role::Worker);
    for bad in [
        &b"FELIX_BROKERS=10.0.0.9:7000\n"[..],
        b"NINELIVES_ISSUERS=a\nNINELIVES_ISSUERS=b\n",
        b"NINELIVES_ISSUERS\n",
        b"NINELIVES_ISSUERS=no newline",
        b"NINELIVES_ISSUERS=\xff\n",
        // The bootstrap listener's default is `on` and nothing else.
        b"NINELIVES_BOOTSTRAP_LISTENER=off\n",
    ] {
        let disk = Disk::default();
        w.save(&disk);
        disk.write(ISSUERS, bad, MODE_PENDING).unwrap();
        assert_eq!(
            load(&disk).unwrap_err(),
            Stop::Permanent(Reason::SavedAnswer),
            "{bad:?}"
        );
    }
    // An empty file: the image takes neither name.
    let disk = Disk::default();
    w.save(&disk);
    disk.write(ISSUERS, b"", MODE_PENDING).unwrap();
    assert!(load(&disk).unwrap().issuers.is_empty());
    // The default the join writes when the answer has no choice ends
    // `join/env` with the other lines.
    let disk = Disk::default();
    w.save(&disk);
    disk.write(
        ISSUERS,
        b"NINELIVES_ATTESTED=0\nNINELIVES_BOOTSTRAP_LISTENER=on\n",
        MODE_PENDING,
    )
    .unwrap();
    let saved = load(&disk).unwrap();
    assert_eq!(install(&disk, &saved), Ok(Role::Worker));
    assert!(
        disk.file(ENV)
            .unwrap()
            .ends_with(b"NINELIVES_ATTESTED=0\nNINELIVES_BOOTSTRAP_LISTENER=on\n")
    );
}

/// A founding core member's seed goes to `nl-form`'s credential
/// directory, at the certificates' mode; the bootstrap token from step 8 ends
/// `join/env` with the join's other lines.
#[test]
fn a_founding_member_s_seed_and_bootstrap_token_are_installed() {
    let mut w = World::new(Role::Core);
    w.issued.seed = Some(br#"{"display_name":"lab"}"#.to_vec());
    let disk = Disk::default();
    w.save(&disk);
    let token = format!("FELIX_BOOTSTRAP_TOKEN={}\n", "ab".repeat(32));
    disk.write(ISSUERS, token.as_bytes(), MODE_PENDING).unwrap();
    let saved = load(&disk).unwrap();
    assert_eq!(install(&disk, &saved), Ok(Role::Core));
    assert_eq!(
        disk.file("credentials/form/seed.json").unwrap(),
        br#"{"display_name":"lab"}"#
    );
    assert_eq!(disk.mode("credentials/form/seed.json"), Some(0o640));
    let env = String::from_utf8(disk.file(ENV).unwrap()).unwrap();
    assert!(env.ends_with(&token), "{env}");
    // No seed, no file.
    let w = World::new(Role::Core);
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(install(&disk, &saved), Ok(Role::Core));
    assert_eq!(disk.file("credentials/form/seed.json"), None);
}

#[test]
fn only_a_core_machine_installs_a_seed() {
    let mut w = World::new(Role::Storage);
    w.issued.seed = Some(b"{}".to_vec());
    let disk = Disk::default();
    let saved = w.saved(&disk);
    assert_eq!(
        install(&disk, &saved),
        Err(Stop::Permanent(Reason::SavedAnswer))
    );
    assert!(disk.paths().iter().all(|p| p.starts_with("join/")));
}
