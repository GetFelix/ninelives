//! The trust directory on a real `$DATA` in the temporary directory: the
//! first set, each later step, sets that change nothing, a write that fails
//! partway, and the inboxes.
#![allow(clippy::arithmetic_side_effects)]

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use zeroize::Zeroizing;

use super::*;
use crate::data::DataDir;
use crate::trustset::tests::{Cluster, ca, cluster, now};
use crate::trustset::{Unsigned, encode};

struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("nl-trust-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in [
            "trust",
            "trust-inbox/renew-broker",
            "trust-inbox/renew-felixd",
        ] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Self(root)
    }

    fn data(&self) -> DataDir {
        DataDir::open(&self.0).unwrap()
    }

    fn current(&self) -> String {
        fs::read_link(self.0.join(CURRENT))
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    fn generations(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.0.join(TRUST))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('g'))
            .collect();
        names.sort();
        names
    }

    fn put(&self, service: &str, name: &str, bytes: &[u8]) {
        fs::write(self.0.join(INBOX).join(service).join(name), bytes).unwrap();
    }

    fn inbox(&self, service: &str) -> Vec<String> {
        fs::read_dir(self.0.join(INBOX).join(service))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Generation 2 adds a second cluster root; generation 3 removes the first.
struct Steps {
    c: Cluster,
    second: Vec<u8>,
    third: Vec<u8>,
    new_cluster: Vec<u8>,
}

fn steps() -> Steps {
    let c = cluster();
    let new_cluster = ca("cluster-2");
    let second = c.issuer.sign(
        encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 2,
            roots: [
                std::slice::from_ref(&c.issuer.cert),
                &[c.cluster.clone(), new_cluster.clone()],
                std::slice::from_ref(&c.internal),
                std::slice::from_ref(&c.raft),
                std::slice::from_ref(&c.storage),
                std::slice::from_ref(&c.credentials),
            ],
            next_signer: &c.issuer.spki,
        })
        .unwrap(),
    );
    let third = c.issuer.sign(
        encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 3,
            roots: [
                std::slice::from_ref(&c.issuer.cert),
                std::slice::from_ref(&new_cluster),
                std::slice::from_ref(&c.internal),
                std::slice::from_ref(&c.raft),
                std::slice::from_ref(&c.storage),
                std::slice::from_ref(&c.credentials),
            ],
            next_signer: &c.issuer.spki,
        })
        .unwrap(),
    );
    Steps {
        c,
        second,
        third,
        new_cluster,
    }
}

fn certs(bytes: &[u8]) -> usize {
    String::from_utf8_lossy(bytes)
        .matches("-----BEGIN CERTIFICATE-----")
        .count()
}

#[test]
fn each_step_gets_its_own_directory_and_current_moves_last() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();

    install_first(&data, &s.c.first).unwrap();
    assert_eq!(t.current(), "g1");
    assert_eq!(current(&data).unwrap(), (1, s.c.first.clone()));
    let cluster_pem = fs::read(t.0.join("trust/g1/cluster.pem")).unwrap();
    assert_eq!(certs(&cluster_pem), 1);
    assert_eq!(
        pem::decode(pem::CERTIFICATE, &cluster_pem)
            .unwrap()
            .to_vec(),
        s.c.cluster
    );

    assert_eq!(install(&data, &s.second, now()).unwrap(), Installed::New(2));
    assert_eq!(t.current(), "g2");
    assert_eq!(
        certs(&fs::read(t.0.join("trust/g2/cluster.pem")).unwrap()),
        2
    );
    // The previous generation stays until the next install.
    assert_eq!(t.generations(), ["g1", "g2"]);

    assert_eq!(install(&data, &s.third, now()).unwrap(), Installed::New(3));
    assert_eq!(t.current(), "g3");
    assert_eq!(t.generations(), ["g2", "g3"]);
    let third_cluster = fs::read(t.0.join("trust/g3/cluster.pem")).unwrap();
    assert_eq!(
        pem::decode(pem::CERTIFICATE, &third_cluster)
            .unwrap()
            .to_vec(),
        s.new_cluster
    );
    // Each root file is readable by every service; the directory too.
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &str| fs::metadata(t.0.join(p)).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode("trust/g3"), MODE_GENERATION);
    assert_eq!(mode("trust/g3/raft.pem"), MODE_TRUST);
}

#[test]
fn the_installed_set_again_or_a_refused_one_writes_nothing() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();

    assert_eq!(
        install(&data, &s.c.first, now()).unwrap(),
        Installed::Same(1)
    );
    // Generation 3 skips a step.
    match install(&data, &s.third, now()) {
        Err(Error::Refused(Refused::Generation {
            installed: 1,
            candidate: 3,
        })) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(t.generations(), ["g1"]);
    assert_eq!(t.current(), "g1");
}

#[test]
fn the_first_set_is_written_once() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    // Before any set: no current, and an install has nothing to check
    // against.
    assert!(matches!(
        install(&data, &s.second, now()),
        Err(Error::Layout(_))
    ));
    install_first(&data, &s.c.first).unwrap();
    assert!(matches!(
        install_first(&data, &s.c.first),
        Err(Error::Layout(_))
    ));
}

#[test]
fn a_current_that_disagrees_with_its_set_is_refused() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();
    fs::rename(t.0.join("trust/g1"), t.0.join("trust/g2")).unwrap();
    data.point(CURRENT, "g2").unwrap();
    assert!(matches!(current(&data), Err(Error::Layout(_))));
    assert!(matches!(
        install(&data, &s.second, now()),
        Err(Error::Layout(_))
    ));

    // And one that is not a link, or names no generation.
    fs::remove_file(t.0.join(CURRENT)).unwrap();
    symlink("elsewhere", t.0.join(CURRENT)).unwrap();
    assert!(matches!(current(&data), Err(Error::Layout(_))));
    fs::remove_file(t.0.join(CURRENT)).unwrap();
    fs::create_dir(t.0.join(CURRENT)).unwrap();
    assert!(matches!(current(&data), Err(Error::Io(_))));
}

#[test]
fn a_machine_that_joins_after_a_rotation_starts_at_the_issuers_generation() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    // Past generation 1 a set has a signature, and there is no generation 0.
    let unsigned = |generation: u64| {
        encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation,
            roots: [
                std::slice::from_ref(&s.c.issuer.cert),
                std::slice::from_ref(&s.c.cluster),
                std::slice::from_ref(&s.c.internal),
                std::slice::from_ref(&s.c.raft),
                std::slice::from_ref(&s.c.storage),
                std::slice::from_ref(&s.c.credentials),
            ],
            next_signer: &s.c.issuer.spki,
        })
        .unwrap()
    };
    assert!(matches!(
        install_first(&data, &unsigned(2)),
        Err(Error::Refused(Refused::Signature))
    ));
    assert!(matches!(
        install_first(&data, &unsigned(0)),
        Err(Error::Refused(Refused::Generation { candidate: 0, .. }))
    ));
    assert!(t.generations().is_empty());

    install_first(&data, &s.second).unwrap();
    assert_eq!(t.current(), "g2");
    assert_eq!(current(&data).unwrap(), (2, s.second.clone()));
    assert_eq!(install(&data, &s.third, now()).unwrap(), Installed::New(3));
}

/// `$DATA` whose writes and removals of one name fail.
struct Failing<'a> {
    inner: &'a DataDir,
    name: &'static str,
}

impl Data for Failing<'_> {
    fn exists(&self, path: &str) -> io::Result<bool> {
        self.inner.exists(path)
    }
    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        self.inner.read(path, limit)
    }
    fn write(&self, path: &str, bytes: &[u8], mode: u32) -> io::Result<()> {
        if path.ends_with(self.name) {
            return Err(io::Error::from(io::ErrorKind::StorageFull));
        }
        self.inner.write(path, bytes, mode)
    }
    fn remove(&self, path: &str) -> io::Result<()> {
        if path.ends_with(self.name) {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        self.inner.remove(path)
    }
    fn make_dir(&self, path: &str, mode: u32) -> io::Result<()> {
        self.inner.make_dir(path, mode)
    }
    fn remove_dir(&self, path: &str) -> io::Result<()> {
        self.inner.remove_dir(path)
    }
    fn list(&self, path: &str) -> io::Result<Vec<String>> {
        self.inner.list(path)
    }
    fn sync(&self) -> io::Result<()> {
        self.inner.sync()
    }
    fn point(&self, path: &str, target: &str) -> io::Result<()> {
        self.inner.point(path, target)
    }
    fn pointed(&self, path: &str) -> io::Result<Option<String>> {
        self.inner.pointed(path)
    }
}

#[test]
fn a_write_that_fails_partway_leaves_the_installed_set_current() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();
    for name in ["raft.pem", "set"] {
        let failing = Failing { inner: &data, name };
        assert!(matches!(
            install(&failing, &s.second, now()),
            Err(Error::Io(_))
        ));
        assert_eq!(t.current(), "g1");
        assert_eq!(current(&data).unwrap().0, 1);
    }
    // The half-written directory is written over by the next try.
    assert_eq!(install(&data, &s.second, now()).unwrap(), Installed::New(2));
    assert_eq!(current(&data).unwrap(), (2, s.second.clone()));
}

#[test]
fn a_clean_up_that_fails_does_not_unsay_the_install() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();
    assert_eq!(install(&data, &s.second, now()).unwrap(), Installed::New(2));
    // The third install removes g1, whose removal fails.
    let failing = Failing {
        inner: &data,
        name: "g1/raft.pem",
    };
    assert_eq!(
        install(&failing, &s.third, now()).unwrap(),
        Installed::New(3)
    );
    assert_eq!(t.current(), "g3");
    assert_eq!(t.generations(), ["g1", "g2", "g3"]);
}

#[test]
fn inboxes_are_taken_in_generation_order_and_emptied() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();
    // The machine missed two steps; two helpers fetched them, the later
    // one into the inbox that sorts first.
    t.put("renew-broker", "set", &s.third);
    t.put("renew-felixd", "set", &s.second);
    // A helper still writing.
    t.put("renew-felixd", ".set.tmp", &s.second);

    let taken = take_inboxes(&data, now()).unwrap();
    let results: Vec<(&str, Installed)> = taken
        .iter()
        .map(|t| (t.service.as_str(), *t.result.as_ref().unwrap()))
        .collect();
    assert_eq!(
        results,
        [
            ("renew-felixd", Installed::New(2)),
            ("renew-broker", Installed::New(3))
        ]
    );
    assert!(taken.iter().all(|t| t.removed.is_ok()));
    assert_eq!(t.current(), "g3");
    assert!(t.inbox("renew-broker").is_empty());
    assert_eq!(t.inbox("renew-felixd"), [".set.tmp"]);
}

#[test]
fn a_link_or_an_oversized_file_in_an_inbox_is_refused_and_removed() {
    let t = Tree::new();
    let data = t.data();
    let s = steps();
    install_first(&data, &s.c.first).unwrap();
    // A link to the installed set: following it would read a file the
    // helper cannot write.
    symlink(
        t.0.join("trust/g1/set"),
        t.0.join("trust-inbox/renew-broker/set"),
    )
    .unwrap();
    t.put("renew-felixd", "set", &vec![0u8; trustset::MAX_LEN + 1]);
    t.put("renew-felixd", "zzz", b"not a set");

    let taken = take_inboxes(&data, now()).unwrap();
    assert_eq!(taken.len(), 3);
    assert!(taken.iter().all(|t| t.result.is_err() && t.removed.is_ok()));
    assert!(t.inbox("renew-broker").is_empty());
    assert!(t.inbox("renew-felixd").is_empty());
    assert_eq!(t.current(), "g1");
    // The installed set is still there, unharmed.
    assert_eq!(current(&data).unwrap(), (1, s.c.first.clone()));
}

#[test]
fn no_inbox_directory_is_nothing_to_take() {
    let t = Tree::new();
    fs::remove_dir_all(t.0.join(INBOX)).unwrap();
    assert!(take_inboxes(&t.data(), now()).unwrap().is_empty());
}

#[test]
fn generation_names_are_exact() {
    assert_eq!(parse_generation_dir("g1"), Some(1));
    assert_eq!(
        parse_generation_dir("g18446744073709551615"),
        Some(u64::MAX)
    );
    for bad in [
        "g",
        "g01",
        "g-1",
        "g1a",
        "1",
        "current",
        "g18446744073709551616",
    ] {
        assert_eq!(parse_generation_dir(bad), None, "{bad}");
    }
    assert_eq!(generation_dir(12), "g12");
}

#[test]
fn verify_and_status_are_read_only_and_rotate_signers() {
    let t = Tree::new();
    let data = t.data();
    let c = cluster();
    install_first(&data, &c.first).unwrap();

    let st = status(&data).unwrap();
    assert_eq!(st.generation, 1);
    assert_eq!(st.set.next_signer, c.issuer.spki);
    assert_eq!(st.fingerprint, trustset::fingerprint(&c.first));

    // Generation 2 rotates the issuer root and names the new key as next_signer.
    let next_issuer = crate::trustset::tests::Root::new("issuer-root-2");
    let gen2 = c.issuer.sign(
        encode(&Unsigned {
            issuer_name: b"issuer.lab",
            generation: 2,
            roots: [
                &[c.issuer.cert.clone(), next_issuer.cert.clone()],
                std::slice::from_ref(&c.cluster),
                std::slice::from_ref(&c.internal),
                std::slice::from_ref(&c.raft),
                std::slice::from_ref(&c.storage),
                std::slice::from_ref(&c.credentials),
            ],
            next_signer: &next_issuer.spki,
        })
        .unwrap(),
    );

    // Dry-run verify accepts gen2 without modifying disk.
    let (outcome, parsed) = verify(&data, &gen2, now()).unwrap();
    assert_eq!(outcome, Outcome::Install);
    assert_eq!(parsed.generation, 2);
    assert_eq!(t.current(), "g1");
    assert_eq!(t.generations(), ["g1"]);

    // Install gen2.
    assert_eq!(install(&data, &gen2, now()).unwrap(), Installed::New(2));
    assert_eq!(t.current(), "g2");
    let st2 = status(&data).unwrap();
    assert_eq!(st2.generation, 2);
    assert_eq!(st2.set.next_signer, next_issuer.spki);

    // Generation 3 drops old issuer root; must be signed by next_issuer, not old issuer.
    let gen3_unsigned = encode(&Unsigned {
        issuer_name: b"issuer.lab",
        generation: 3,
        roots: [
            std::slice::from_ref(&next_issuer.cert),
            std::slice::from_ref(&c.cluster),
            std::slice::from_ref(&c.internal),
            std::slice::from_ref(&c.raft),
            std::slice::from_ref(&c.storage),
            std::slice::from_ref(&c.credentials),
        ],
        next_signer: &next_issuer.spki,
    })
    .unwrap();
    let gen3_old_signer = c.issuer.sign(gen3_unsigned.clone());
    assert!(matches!(
        verify(&data, &gen3_old_signer, now()),
        Err(Error::Refused(Refused::Signature))
    ));
    assert!(matches!(
        install(&data, &gen3_old_signer, now()),
        Err(Error::Refused(Refused::Signature))
    ));
    assert_eq!(t.current(), "g2");

    let gen3_new_signer = next_issuer.sign(gen3_unsigned);
    assert_eq!(
        install(&data, &gen3_new_signer, now()).unwrap(),
        Installed::New(3)
    );
    assert_eq!(t.current(), "g3");
    assert_eq!(t.generations(), ["g2", "g3"]);
}
