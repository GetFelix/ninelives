//! The real `$DATA` against a directory in the temporary directory: links
//! are refused, writes replace whole files with exact modes, and a whole
//! finish runs on it.
#![allow(clippy::arithmetic_side_effects)]

use std::fs;
use std::os::unix::fs::{FileExt, PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use crate::config::PARTITION_SIZE;
use crate::partition::Device;
use crate::state::{
    CREDENTIALS, ENV, FAILED, ISSUED, KEYS, MODE_PENDING, MODE_PENDING_DIR, MODE_SHARED, PENDING,
    ROLE, Role, Start, Stop, TRUST,
};

/// Linux's `ELOOP`: what a link refused by `O_NOFOLLOW` or
/// `RESOLVE_NO_SYMLINKS` gives. `std` has no stable kind for it.
const ELOOP: i32 = 40;
/// Linux's `ENOTDIR`.
const ENOTDIR: i32 = 20;

/// A fresh `$DATA` with the directories the init makes.
struct Tree(PathBuf);

impl Tree {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("nl-join-data-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["join", "credentials/felixd", "credentials/broker", "trust"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        Self(root)
    }

    fn data(&self) -> DataDir {
        DataDir::open(&self.0).unwrap()
    }

    fn at(&self, path: &str) -> PathBuf {
        self.0.join(path)
    }

    fn mode(&self, path: &str) -> u32 {
        fs::symlink_metadata(self.at(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn names(&self, dir: &str) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.at(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_write_replaces_the_whole_file_with_an_exact_mode_and_no_temporary_left() {
    let t = Tree::new();
    let d = t.data();
    d.write(ENV, b"A=1\n", MODE_SHARED).unwrap();
    assert_eq!(fs::read(t.at(ENV)).unwrap(), b"A=1\n");
    assert_eq!(t.mode(ENV), 0o640);
    d.write(ENV, b"B=2\n", 0o600).unwrap();
    assert_eq!(fs::read(t.at(ENV)).unwrap(), b"B=2\n");
    assert_eq!(t.mode(ENV), 0o600);
    assert_eq!(t.names("join"), ["env"]);
    assert_eq!(d.read(ENV, 4).unwrap().as_slice(), b"B=2\n");
    assert_eq!(
        d.read(ENV, 3).unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
}

#[test]
fn a_torn_temporary_file_is_overwritten() {
    let t = Tree::new();
    fs::write(t.at("join/.role.tmp"), b"half a ro").unwrap();
    t.data().write(ROLE, b"core\n", MODE_SHARED).unwrap();
    assert_eq!(fs::read(t.at(ROLE)).unwrap(), b"core\n");
    assert_eq!(t.names("join"), ["role"]);
}

#[test]
fn a_link_on_the_way_is_refused_and_not_followed() {
    let t = Tree::new();
    let elsewhere = t.at("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    fs::remove_dir(t.at("trust")).unwrap();
    symlink(&elsewhere, t.at("trust")).unwrap();
    let d = t.data();
    for e in [
        d.write("trust/cluster.pem", b"x", 0o644).unwrap_err(),
        d.list(TRUST).unwrap_err(),
        d.make_dir("trust/sub", 0o700).unwrap_err(),
    ] {
        // The last name a link: `O_NOFOLLOW` with `O_DIRECTORY` gives ENOTDIR.
        assert!(matches!(e.raw_os_error(), Some(ELOOP | ENOTDIR)), "{e}");
    }
    assert!(fs::read_dir(&elsewhere).unwrap().next().is_none());
}

#[test]
fn a_link_in_place_of_a_file_is_replaced_not_written_through() {
    let t = Tree::new();
    let target = t.at("target");
    fs::write(&target, b"keep me").unwrap();
    symlink(&target, t.at(ROLE)).unwrap();
    let d = t.data();
    assert!(d.exists(ROLE).unwrap());
    assert_eq!(d.read(ROLE, 100).unwrap_err().raw_os_error(), Some(ELOOP));
    d.write(ROLE, b"core\n", MODE_SHARED).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"keep me");
    assert!(fs::symlink_metadata(t.at(ROLE)).unwrap().is_file());
}

#[test]
fn a_link_as_the_temporary_name_is_refused() {
    let t = Tree::new();
    symlink("/dev/null", t.at("join/.env.tmp")).unwrap();
    let e = t.data().write(ENV, b"x", MODE_SHARED).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(ELOOP));
}

#[test]
fn paths_outside_the_join_s_names_are_refused() {
    let t = Tree::new();
    let d = t.data();
    for bad in ["../x", "/etc/passwd", "join/.role.tmp", "join//role", ""] {
        assert_eq!(
            d.write(bad, b"x", 0o600).unwrap_err().kind(),
            io::ErrorKind::InvalidInput,
            "{bad:?}"
        );
        assert_eq!(
            d.exists(bad).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        d.write(ENV, b"x", 0o4755).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
}

#[test]
fn absent_entries_are_not_errors_where_the_run_expects_them() {
    let t = Tree::new();
    let d = t.data();
    assert!(!d.exists(ISSUED).unwrap());
    assert!(!d.exists(FAILED).unwrap());
    d.remove(KEYS).unwrap();
    d.remove(ENV).unwrap();
    d.remove_dir(PENDING).unwrap();
    d.make_dir(PENDING, MODE_PENDING_DIR).unwrap();
    d.make_dir(PENDING, MODE_PENDING_DIR).unwrap();
    assert_eq!(t.mode(PENDING), 0o700);
    d.write(KEYS, b"k", MODE_PENDING).unwrap();
    assert_eq!(
        d.remove_dir(PENDING).unwrap_err().kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    d.remove(KEYS).unwrap();
    d.remove_dir(PENDING).unwrap();
    assert!(!t.at(PENDING).exists());
}

#[test]
fn a_file_where_a_directory_belongs_is_an_error() {
    let t = Tree::new();
    fs::write(t.at(PENDING), b"").unwrap();
    let d = t.data();
    assert!(d.make_dir(PENDING, MODE_PENDING_DIR).is_err());
    assert!(d.list(PENDING).is_err());
}

#[test]
fn listings_hold_every_name_but_dot_and_dot_dot() {
    let t = Tree::new();
    fs::write(t.at("credentials/felixd/.hidden"), b"").unwrap();
    let d = t.data();
    let mut names = d.list(CREDENTIALS).unwrap();
    names.sort();
    assert_eq!(names, ["broker", "felixd"]);
    assert_eq!(d.list("credentials/felixd").unwrap(), [".hidden"]);
    assert!(d.list("credentials/broker").unwrap().is_empty());
}

struct File(fs::File);

impl Device for File {
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        self.0.read_at(buf, offset)
    }
    fn write_at(&self, buf: &[u8], offset: u64) -> io::Result<usize> {
        self.0.write_at(buf, offset)
    }
    fn sync_data(&self) -> io::Result<()> {
        self.0.sync_data()
    }
}

#[test]
fn steps_one_to_three_and_ten_to_twelve_on_a_real_directory() {
    let t = Tree::new();
    let d = t.data();
    assert_eq!(state::start(&d), Ok(Start::Fresh { keys: false }));

    // What steps 7 to 9 leave, by hand until they are built.
    d.make_dir(PENDING, MODE_PENDING_DIR).unwrap();
    d.write(KEYS, b"keys", MODE_PENDING).unwrap();
    assert_eq!(state::start(&d), Ok(Start::Fresh { keys: true }));
    d.write(ISSUED, b"answer", MODE_PENDING).unwrap();
    d.write("credentials/felixd/client.pem", b"cert", 0o640)
        .unwrap();
    d.write(ENV, b"A=1\n", MODE_SHARED).unwrap();
    assert_eq!(state::start(&d), Ok(Start::Resume));

    let part = t.at("partition");
    fs::write(&part, vec![0x5a; PARTITION_SIZE]).unwrap();
    let dev = File(
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&part)
            .unwrap(),
    );
    state::finish(&d, Some(&dev), Role::Storage).unwrap();
    assert_eq!(fs::read(t.at(ROLE)).unwrap(), b"storage\n");
    assert_eq!(t.mode(ROLE), 0o640);
    assert_eq!(t.names("join"), ["env", "role"]);
    assert!(fs::read(&part).unwrap().iter().all(|&b| b == 0));
}

#[test]
fn a_permanent_failure_on_a_real_directory() {
    let t = Tree::new();
    fs::write(t.at("trust/issuer.pem"), b"not ours").unwrap();
    let d = t.data();
    let s = state::start(&d).unwrap_err();
    assert_eq!(s, Stop::Permanent(state::Reason::ForeignFiles));
    assert_eq!(state::stop(&d, s), state::Exit::Permanent);
    assert_eq!(t.mode(FAILED), 0o640);
    assert_eq!(state::start(&d), Err(Stop::Failed));
}

#[test]
fn data_itself_must_be_a_directory_and_not_a_link() {
    let t = Tree::new();
    symlink(&t.0, t.at("link")).unwrap();
    assert!(DataDir::open(&t.at("link")).is_err());
    assert!(DataDir::open(&t.at("trust/none")).is_err());
}

/// What Landlock leaves a service of the image: `$DATA` itself cannot be
/// opened to read, only the service's own directories beneath it. Here file
/// modes say so, which is the same refusal (`EACCES`) for anyone but root.
#[test]
fn a_service_that_may_not_read_data_itself_reads_writes_and_syncs_beneath_it() {
    let tree = Tree::new();
    fs::write(tree.at("trust/issuer.pem"), b"root").unwrap();
    let mode = |m| fs::set_permissions(&tree.0, fs::Permissions::from_mode(m)).unwrap();
    mode(0o111);
    let data = tree.data();
    // Asked of `$DATA` itself: the issuer's and nl-people's `make_dirs`.
    assert!(data.exists("trust").unwrap());
    assert!(!data.exists("people").unwrap());
    assert!(!data.exists("credentials/broker/tls.pem").unwrap());
    data.write("credentials/broker/tls.pem", b"cert", 0o600)
        .unwrap();
    data.sync().unwrap();
    assert_eq!(&data.read("trust/issuer.pem", 16).unwrap()[..], b"root");
    data.remove("credentials/broker/tls.pem").unwrap();
    data.sync().unwrap();
    mode(0o700);
}

#[test]
fn a_link_is_there_as_a_last_name_and_refused_on_the_way() {
    let tree = Tree::new();
    symlink("nowhere", tree.at("trust/issuer.pem")).unwrap();
    symlink("credentials", tree.at("join/keys")).unwrap();
    let data = tree.data();
    assert!(data.exists("trust/issuer.pem").unwrap());
    assert_eq!(
        data.exists("join/keys/tls.pem").unwrap_err().raw_os_error(),
        Some(ELOOP)
    );
    fs::write(tree.at("join/role"), b"core").unwrap();
    assert_eq!(
        data.exists("join/role/x").unwrap_err().raw_os_error(),
        Some(ENOTDIR)
    );
    assert!(!data.exists("credentials/form/key").unwrap());
}

#[test]
fn a_sync_after_the_last_directory_went_still_works() {
    let tree = Tree::new();
    let data = tree.data();
    data.sync().unwrap();
    data.make_dir("join/pending", 0o700).unwrap();
    assert!(data.list("join/pending").unwrap().is_empty());
    fs::remove_dir(tree.at("join/pending")).unwrap();
    data.sync().unwrap();
}
