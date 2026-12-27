#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::PathBuf;

use super::*;
use crate::format::CHUNK;
use crate::repo::{Listing, StoreError};
use crate::s3::Listed;

const CONFIG: &str = "\
# the test bucket
endpoint minio.internal
port 9000
region us-east-1
bucket nl-backups
prefix cluster-a/vms
ca /var/lib/ninelives/trust/backup-ca.pem
access-key-file /var/lib/ninelives/credentials/nl-backup/access-key
secret-key-file /var/lib/ninelives/credentials/nl-backup/secret-key
repository-key-file /var/lib/ninelives/credentials/nl-backup/repository-key
";

#[test]
fn a_config() {
    let c = Config::parse(CONFIG).unwrap();
    assert_eq!(c.endpoint.host, "minio.internal");
    assert_eq!(c.endpoint.port, Some(9000));
    assert_eq!(c.endpoint.bucket, "nl-backups");
    assert_eq!(c.prefix, "cluster-a/vms");
    assert_eq!(c.ca, "/var/lib/ninelives/trust/backup-ca.pem");
    let without_port = CONFIG.replace("port 9000\n", "");
    assert_eq!(Config::parse(&without_port).unwrap().endpoint.port, None);
}

/// A repository on a share: its lines, and the key files the bucket alone
/// needs.
#[test]
fn a_config_with_a_share() {
    let keys = |text: &str| {
        text.replace(
            "access-key-file /var/lib/ninelives/credentials/nl-backup/access-key\n",
            "",
        )
        .replace(
            "secret-key-file /var/lib/ninelives/credentials/nl-backup/secret-key\n",
            "",
        )
    };
    let share = format!("{CONFIG}nfs-address 10.0.0.5\nnfs-path /volume1/backups\nnfs-user 1109\n");
    let c = Config::parse(&keys(&share)).unwrap();
    let target = c.share.unwrap();
    assert_eq!(target.address.to_string(), "10.0.0.5");
    assert_eq!(
        (target.path.as_str(), target.user, target.group),
        ("/volume1/backups", 1109, 0)
    );
    assert_eq!(c.access_key_file, None);
    assert_eq!(Config::parse(CONFIG).unwrap().share, None);
    assert_eq!(
        Config::parse(&keys(CONFIG)).unwrap_err(),
        UsageError::Missing("absolute access-key-file path")
    );
    for (bad, want) in [
        ("nfs-address 10.0.0.5\n", "both nfs-address and nfs-path"),
        (
            "nfs-path /v\nnfs-group 2\n",
            "both nfs-address and nfs-path",
        ),
        (
            "nfs-address nas.local\nnfs-path /v\n",
            "valid nfs-address, an IP address",
        ),
        ("nfs-address 10.0.0.5\nnfs-path v\n", "absolute nfs-path"),
        (
            "nfs-address 10.0.0.5\nnfs-path /v\nnfs-user root\n",
            "valid nfs-user, a number",
        ),
    ] {
        let text = format!("{CONFIG}{bad}");
        assert_eq!(
            Config::parse(&text).unwrap_err(),
            UsageError::Missing(want),
            "{bad}"
        );
    }
}

#[test]
fn configs_refused() {
    let cases: &[(&str, &str, UsageError)] = &[
        (
            "port 9000\n",
            "port 9000\nport 9001\n",
            UsageError::Config(4, "name given twice"),
        ),
        (
            "region us-east-1\n",
            "regoin us-east-1\n",
            UsageError::Config(4, "unknown name"),
        ),
        (
            "region us-east-1\n",
            "region\n",
            UsageError::Config(4, "no value"),
        ),
        (
            "region us-east-1\n",
            "region us east\n",
            UsageError::Config(4, "one value, no spaces"),
        ),
        ("region us-east-1\n", "", UsageError::Missing("region")),
        (
            "bucket nl-backups\n",
            "bucket NL_backups\n",
            UsageError::Missing("valid endpoint, port, region and bucket"),
        ),
        (
            "port 9000\n",
            "port 99999\n",
            UsageError::Missing("valid port"),
        ),
        (
            "prefix cluster-a/vms\n",
            "prefix cluster-a/../x\n",
            UsageError::Missing("valid prefix"),
        ),
        (
            "prefix cluster-a/vms\n",
            "prefix /lead\n",
            UsageError::Missing("valid prefix"),
        ),
        (
            "ca /var/lib/ninelives/trust/backup-ca.pem\n",
            "ca trust/backup-ca.pem\n",
            UsageError::Missing("absolute ca path"),
        ),
    ];
    for (from, to, want) in cases {
        let text = CONFIG.replace(from, to);
        assert_eq!(Config::parse(&text).unwrap_err(), *want, "{to:?}");
    }
}

#[test]
fn secrets() {
    assert!(Config::credentials(b"AKIA1\n", b"s3cr3t/+=\n").is_ok());
    assert_eq!(
        Config::credentials(b"", b"x").unwrap_err(),
        UsageError::Secret("access-key-file")
    );
    assert_eq!(
        Config::credentials(b"a", b"two words").unwrap_err(),
        UsageError::Secret("secret-key-file")
    );
    let hex = "07".repeat(32);
    let key = repository_key(format!("{hex}\n").as_bytes()).unwrap();
    assert_eq!(
        key.fingerprint_hex(),
        crate::format::RepoKey::new(&[7; 32])
            .unwrap()
            .fingerprint_hex()
    );
    for bad in [
        "07".repeat(31),
        "zz".repeat(32),
        format!("{hex}\n\n"),
        format!(" {hex}"),
    ] {
        assert!(repository_key(bad.as_bytes()).is_err(), "{bad:?}");
    }
}

fn args(s: &str) -> Vec<String> {
    s.split_whitespace().map(String::from).collect()
}

#[test]
fn command_lines() {
    let c = Command::parse(args(
        "--config /etc/nl-backup.conf --timeout 600 back-up --vm web-1 --backup b7 \
         --time 1797984000 --spec-fd 3 --disk vda=4 --disk vdb=5",
    ))
    .unwrap();
    assert_eq!(c.timeout, Duration::from_secs(600));
    assert_eq!(
        c.step,
        Step::BackUp {
            vm: "web-1".into(),
            backup: "b7".into(),
            time: 1_797_984_000,
            spec_fd: 3,
            disks: vec![("vda".into(), 4), ("vdb".into(), 5)],
        }
    );
    assert_eq!(c.descriptors(), [3, 4, 5]);
    let c = Command::parse(args("list --config /etc/nl-backup.conf")).unwrap();
    assert_eq!((c.step, c.timeout), (Step::List, DEFAULT_TIMEOUT));
    let c = Command::parse(args(
        "--config /c restore --vm web-1 --backup b7 --disk vda=9",
    ))
    .unwrap();
    assert_eq!(c.descriptors(), [9]);
    let c = Command::parse(args(
        "--config /c restore --vm web-1 --backup b7 --into 1=3",
    ))
    .unwrap();
    assert_eq!(
        c.step,
        Step::RestoreOne {
            vm: "web-1".into(),
            backup: "b7".into(),
            disk: 1,
            fd: 3,
        }
    );
    assert_eq!(c.descriptors(), [3]);
}

#[test]
fn command_lines_refused() {
    let base = "--config /c";
    for bad in [
        "list",
        "--config c list",
        base,
        &format!("{base} list collect"),
        &format!("{base} forget"),
        &format!("{base} --force list"),
        &format!("{base} --timeout 0 list"),
        &format!("{base} --timeout 86401 list"),
        &format!("{base} list --vm a"),
        &format!("{base} has --vm a"),
        &format!("{base} has --vm ../x --backup b"),
        &format!("{base} delete --vm a --backup b --disk vda=4"),
        &format!("{base} restore --vm a --backup b"),
        &format!("{base} restore --vm a --backup b --disk vda=4 --disk vda=5"),
        &format!("{base} restore --vm a --backup b --disk vda=4 --disk vdb=4"),
        &format!("{base} restore --vm a --backup b --disk vda=2"),
        &format!("{base} restore --vm a --backup b --disk vda"),
        &format!("{base} restore --vm a --backup b --time 5 --disk vda=4"),
        &format!("{base} restore --vm a --backup b --into 0=3 --disk vda=4"),
        &format!("{base} restore --vm a --backup b --into 0=3 --into 1=4"),
        &format!("{base} restore --vm a --backup b --into 8=3"),
        &format!("{base} restore --vm a --backup b --into x=3"),
        &format!("{base} restore --vm a --backup b --into 0=2"),
        &format!("{base} restore --vm a --backup b --into 0"),
        &format!("{base} has --vm a --backup b --into 0=3"),
        &format!("{base} back-up --vm a --backup b --time 5 --disk vda=4"),
        &format!("{base} back-up --vm a --backup b --time 5 --spec-fd 4 --disk vda=4"),
        &format!("{base} back-up --vm a --backup b --time -5 --spec-fd 3 --disk vda=4"),
        &format!("{base} --config /d list"),
    ] {
        assert!(Command::parse(args(bad)).is_err(), "{bad}");
    }
}

#[test]
fn spec_texts() {
    assert_eq!(
        spec_text(b"{\"vcpus\":2}\n".to_vec()).unwrap(),
        "{\"vcpus\":2}"
    );
    assert!(spec_text(b"\n".to_vec()).is_err());
    assert!(spec_text(b"a\nb".to_vec()).is_err());
    assert!(spec_text(vec![b'a'; MAX_SPEC + 1]).is_err());
}

/// A bucket in memory; every object written at time 0.
#[derive(Default)]
struct Memory(RefCell<BTreeMap<String, Vec<u8>>>);

impl Store for Memory {
    fn put(&self, key: &str, body: &[u8]) -> Result<(), StoreError> {
        self.0.borrow_mut().insert(key.to_owned(), body.to_vec());
        Ok(())
    }
    fn put_new(&self, key: &str, body: &[u8]) -> Result<bool, StoreError> {
        if self.0.borrow().contains_key(key) {
            return Ok(false);
        }
        self.put(key, body).map(|()| true)
    }
    fn get(&self, key: &str, _max: usize) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.0.borrow().get(key).cloned())
    }
    fn exists(&self, key: &str) -> Result<bool, StoreError> {
        Ok(self.0.borrow().contains_key(key))
    }
    fn delete(&self, key: &str) -> Result<(), StoreError> {
        self.0.borrow_mut().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str) -> Result<Listing, StoreError> {
        Ok(Listing {
            objects: self
                .0
                .borrow()
                .keys()
                .filter(|k| k.starts_with(prefix))
                .map(|k| Listed {
                    key: k.clone(),
                    modified: 0,
                })
                .collect(),
            // Three days on: chunks no manifest names are old enough.
            now: Some(3 * 86_400),
        })
    }
}

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn temp(name: &str) -> Temp {
    Temp(std::env::temp_dir().join(format!(
        "nl-vm-backup-service-{}-{name}",
        std::process::id()
    )))
}

fn step(store: &Memory, line: &str, taken: Taken<File>) -> Result<Vec<String>, StepError> {
    let key = RepoKey::new(&[9; 32]).unwrap();
    let command = Command::parse(args(&format!("--config /c {line}"))).unwrap();
    run(store, "cluster-a", &key, &command, taken)
}

fn none() -> Taken<File> {
    Taken {
        spec: None,
        disks: Vec::new(),
    }
}

#[test]
fn steps_through_a_bucket() {
    let store = Memory::default();
    let lines = step(&store, "check", none()).unwrap();
    let fingerprint = RepoKey::new(&[9; 32]).unwrap().fingerprint_hex();
    assert_eq!(lines, [format!("fingerprint={fingerprint}")]);

    let src = temp("src");
    let mut f = File::create(&src.0).unwrap();
    f.set_len(3 * CHUNK).unwrap();
    f.seek(SeekFrom::Start(CHUNK + 5)).unwrap();
    f.write_all(b"data").unwrap();
    f.sync_all().unwrap();
    let taken = Taken {
        spec: Some("{\"vcpus\":1}".into()),
        disks: vec![("vda".into(), File::open(&src.0).unwrap())],
    };
    let lines = step(
        &store,
        "back-up --vm web-1 --backup b1 --time 100 --spec-fd 3 --disk vda=4",
        taken,
    )
    .unwrap();
    assert_eq!(
        lines[..3],
        [
            "manifest=cluster-a/backups/web-1/b1".to_owned(),
            "chunks=1".into(),
            "uploaded=1".into()
        ]
    );

    assert_eq!(
        step(&store, "has --vm web-1 --backup b1", none()).unwrap(),
        ["present=yes", "time=100"]
    );
    assert_eq!(
        step(&store, "has --vm web-1 --backup b2", none()).unwrap(),
        ["present=no"]
    );
    assert_eq!(step(&store, "list", none()).unwrap(), ["backup=web-1 b1"]);

    let dst = temp("dst");
    let out = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&dst.0)
        .unwrap();
    out.set_len(3 * CHUNK).unwrap();
    let lines = step(
        &store,
        "restore --vm web-1 --backup b1 --disk vda=4",
        Taken {
            spec: None,
            disks: vec![("vda".into(), out)],
        },
    )
    .unwrap();
    assert_eq!(
        lines,
        ["time=100".to_owned(), format!("disk=vda {} 1", 3 * CHUNK)]
    );
    let (mut a, mut b) = (Vec::new(), Vec::new());
    File::open(&src.0).unwrap().read_to_end(&mut a).unwrap();
    File::open(&dst.0).unwrap().read_to_end(&mut b).unwrap();
    assert!(a == b);

    assert_eq!(
        step(&store, "delete --vm web-1 --backup b1", none()).unwrap(),
        ["deleted=yes"]
    );
    assert_eq!(
        step(&store, "collect", none()).unwrap(),
        ["named=0", "young=0", "deleted=1"]
    );
    assert!(matches!(
        step(
            &store,
            "restore --vm web-1 --backup b1 --disk vda=4",
            Taken {
                spec: None,
                disks: vec![("vda".into(), File::open(&src.0).unwrap())],
            }
        ),
        Err(StepError::Repo(RepoError::NoBackup))
    ));
}

#[test]
fn a_device_or_directory_is_not_a_snapshot() {
    let store = Memory::default();
    let taken = Taken {
        spec: Some("{}".into()),
        disks: vec![("vda".into(), File::open("/dev/null").unwrap())],
    };
    let err = step(
        &store,
        "back-up --vm web-1 --backup b1 --time 1 --spec-fd 3 --disk vda=4",
        taken,
    )
    .unwrap_err();
    assert!(
        matches!(err, StepError::Repo(RepoError::Targets(_))),
        "{err}"
    );
    assert!(store.0.borrow().keys().all(|k| k.ends_with("/config")));
}

#[test]
fn a_step_that_only_reads_makes_no_repository() {
    let store = Memory::default();
    assert_eq!(
        step(&store, "has --vm v --backup b", none()).unwrap(),
        ["present=no"]
    );
    assert!(step(&store, "list", none()).unwrap().is_empty());
    assert_eq!(
        step(&store, "collect", none()).unwrap(),
        ["named=0", "young=0", "deleted=0"]
    );
    assert!(step(&store, "delete --vm v --backup b", none()).is_err());
    assert!(store.0.borrow().is_empty());
}

#[test]
fn a_name_the_bucket_made_up_prints_no_line() {
    let store = Memory::default();
    step(&store, "check", none()).unwrap();
    for key in [
        "cluster-a/backups/web-1/b1\npresent=yes",
        "cluster-a/backups/a b/c",
        "cluster-a/backups/web-1/b2",
    ] {
        store.put(key, b"x").unwrap();
    }
    assert_eq!(step(&store, "list", none()).unwrap(), ["backup=web-1 b2"]);
}

#[test]
fn a_repository_key_is_hex_digits_only() {
    assert!(repository_key(&[b'a'; 64]).is_ok());
    assert!(repository_key("+a".repeat(32).as_bytes()).is_err());
}

#[test]
fn image_fetch_takes_three_descriptors_and_nothing_else() {
    let c = Command::parse(args(
        "--config /c --timeout 600 image-fetch --record-fd 3 --link-fd 4 --out-fd 5",
    ))
    .unwrap();
    assert_eq!(
        c.step,
        Step::ImageFetch {
            record_fd: 3,
            link_fd: 4,
            out_fd: 5
        }
    );
    assert_eq!(c.descriptors(), [3, 4, 5]);
    for bad in [
        "--config /c image-fetch --record-fd 3 --link-fd 4",
        "--config /c image-fetch --record-fd 3 --link-fd 3 --out-fd 5",
        "--config /c image-fetch --record-fd 3 --link-fd 4 --out-fd 5 --vm a",
        "--config /c image-fetch --record-fd 2 --link-fd 4 --out-fd 5",
        "--config /c list --out-fd 5",
    ] {
        assert!(Command::parse(args(bad)).is_err(), "{bad}");
    }
}
