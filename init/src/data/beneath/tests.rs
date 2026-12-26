//! The reads of files that services write beneath `$DATA`, on a real
//! directory: the gate that opens the config partition and the
//! provisioning block.

use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use super::*;

/// A fresh directory standing in for `$DATA`, removed when dropped.
struct Data {
    path: PathBuf,
    fd: OwnedFd,
}

impl Data {
    fn new(name: &str) -> Data {
        let path =
            std::env::temp_dir().join(format!("ninelives-data-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("issuer")).unwrap();
        let fd = OwnedFd::from(fs::File::open(&path).unwrap());
        Data { path, fd }
    }

    fn at(&self, file: &str) -> PathBuf {
        self.path.join(file)
    }
}

impl Drop for Data {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const FP: &str = "0a1b-2c3d-4e5f-6789-abcd-ef01-2345-6789";

fn block_text() -> String {
    let mut out = String::from("nl-issuer provisioning block v1\n");
    out.push_str(&"A".repeat(64));
    out.push('\n');
    out.push_str("AAAA\n");
    out.push_str(&format!("fingerprint {FP}\n"));
    out
}

#[test]
fn only_no_such_file_is_absent() {
    let data = Data::new("absent");
    assert!(absent(&data.fd, "issuer/registry"));
    // A missing directory on the way is no file either.
    assert!(absent(&data.fd, "nowhere/registry"));
    fs::write(data.at("issuer/registry"), b"x").unwrap();
    assert!(!absent(&data.fd, "issuer/registry"));
    // A link is not followed, so it is not absent, even to nothing.
    symlink("missing", data.at("issuer/link")).unwrap();
    assert!(!absent(&data.fd, "issuer/link"));
    symlink(data.at("issuer"), data.at("dir-link")).unwrap();
    assert!(!absent(&data.fd, "dir-link/missing"));
    // Out of `$DATA` is refused, not absent.
    assert!(!absent(&data.fd, "../missing"));
    assert!(!absent(&data.fd, "/missing"));
    // A directory or a socket there is present.
    fs::create_dir(data.at("issuer/dir")).unwrap();
    assert!(!absent(&data.fd, "issuer/dir"));
    let _socket = UnixListener::bind(data.at("issuer/sock")).unwrap();
    assert!(!absent(&data.fd, "issuer/sock"));
}

#[test]
fn the_block_is_read_from_the_services_state_dir() {
    let data = Data::new("block");
    assert_eq!(read_block(&data.fd, issuer_block("issuer")), Ok(None));
    fs::write(data.at("issuer/block"), block_text()).unwrap();
    let block = read_block(&data.fd, issuer_block("issuer"))
        .unwrap()
        .unwrap();
    assert_eq!(block.lines().len(), 4);
    assert_eq!(
        block.lines()[3].as_bytes(),
        format!("fingerprint {FP}").as_bytes()
    );
    // Another directory's block is not this one's.
    assert_eq!(read_block(&data.fd, issuer_block("other")), Ok(None));
}

#[test]
fn a_block_that_is_not_its_form_is_malformed() {
    let data = Data::new("malformed");
    fs::write(data.at("issuer/block"), block_text().replace("v1", "v2")).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block malformed")
    );
    // Past 1 KiB is malformed, though each line is in form.
    let mut long = String::from("nl-issuer provisioning block v1\n");
    for _ in 0..16 {
        long.push_str(&"A".repeat(64));
        long.push('\n');
    }
    long.push_str(&format!("fingerprint {FP}\n"));
    assert!(long.len() > provisioning::FILE_MAX);
    fs::write(data.at("issuer/block"), long).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block malformed")
    );
}

#[test]
fn a_block_that_is_no_regular_file_is_not_read() {
    let data = Data::new("irregular");
    fs::create_dir(data.at("issuer/block")).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block not a regular file")
    );
    fs::remove_dir(data.at("issuer/block")).unwrap();
    let _socket = UnixListener::bind(data.at("issuer/block")).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block unreadable"),
        "a socket cannot be opened for reading"
    );
}

#[test]
fn a_link_is_never_followed() {
    let data = Data::new("link");
    let target: &Path = &data.at("issuer/real");
    fs::write(target, block_text()).unwrap();
    symlink(target, data.at("issuer/block")).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block unreadable")
    );
    // Nor is a linked directory on the way.
    fs::remove_file(data.at("issuer/block")).unwrap();
    fs::rename(target, data.at("issuer/block")).unwrap();
    symlink(data.at("issuer"), data.at("linked")).unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("linked")),
        Err("block unreadable")
    );
    assert!(
        read_block(&data.fd, issuer_block("issuer"))
            .unwrap()
            .is_some()
    );
}

/// `nl-issuer`'s block in `dir`.
fn issuer_block(dir: &'static str) -> provisioning::Provisions {
    provisioning::Provisions {
        dir,
        header: provisioning::header(crate::config_partition::LABEL).unwrap(),
    }
}

#[test]
fn a_block_is_read_under_its_own_service_s_header() {
    let data = Data::new("headers");
    fs::create_dir(data.at("people")).unwrap();
    let people = provisioning::Provisions {
        dir: "people",
        header: provisioning::header(crate::config_partition::PEOPLE_LABEL).unwrap(),
    };
    // `nl-people`'s block in its own directory, under its own header.
    fs::write(
        data.at("people/block"),
        block_text().replacen("nl-issuer", "nl-people", 1),
    )
    .unwrap();
    assert_eq!(
        read_block(&data.fd, people).unwrap().unwrap().lines().len(),
        4
    );
    // The issuer's header in nl-people's directory is not shown.
    fs::write(data.at("people/block"), block_text()).unwrap();
    assert_eq!(read_block(&data.fd, people), Err("block malformed"));
    // Nor nl-people's in the issuer's.
    fs::write(
        data.at("issuer/block"),
        block_text().replacen("nl-issuer", "nl-people", 1),
    )
    .unwrap();
    assert_eq!(
        read_block(&data.fd, issuer_block("issuer")),
        Err("block malformed")
    );
}
