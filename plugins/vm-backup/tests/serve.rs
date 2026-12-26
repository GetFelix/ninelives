//! An image's whole way through a bucket: sent by links, and read back by
//! `nl-backup serve`, the program itself, for a service that has only its
//! socket.

#![cfg(all(feature = "standin", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::{self, File};
use std::io::{Seek as _, Write as _};
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use nl_vm_backup::call::{Outcome, call};
use nl_vm_backup::links::State;
use nl_vm_backup::standin::Bucket;
use nl_vm_backup::upload;
use nl_vm_images::blocks::BLOCK;
use nl_vm_images::links::{Answer, Granted, What};
use nl_vm_images::record::Record;

/// The program, on a socket of its own, and its files.
struct Serving {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Serves `peer`. There is no key on this machine, and the paths of the keys
/// lead nowhere.
fn serving(name: &str, bucket: &Bucket, peer: u32) -> Serving {
    served(name, peer, |dir| {
        let config = dir.join("config");
        fs::write(&config, bucket.config()).unwrap();
        vec!["--config".into(), config.display().to_string()]
    })
}

/// Serves with what `more` gives of the command line.
fn served(name: &str, peer: u32, more: impl FnOnce(&Path) -> Vec<String>) -> Serving {
    let dir = std::env::temp_dir().join(format!("nl-backup-serve-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let more = more(&dir);
    let socket = dir.join("socket");
    let child = Command::new(env!("CARGO_BIN_EXE_nl-backup"))
        .arg("serve")
        .args(more)
        .args(["--socket".as_ref(), socket.as_os_str()])
        .args(["--peer", &peer.to_string()])
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !socket.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Bound, and then anybody may write to it.
    std::thread::sleep(Duration::from_millis(50));
    Serving { child, dir, socket }
}

fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata("/proc/self").unwrap().uid()
}

/// An image of 40 MiB and a bit, with blocks, holes and an end that is no
/// whole block.
fn image(dir: &Path) -> File {
    let mut file = File::options()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(dir.join("image.raw"))
        .unwrap();
    for i in 0..41u64 {
        let block: Vec<u8> = match i % 3 {
            0 => (0..BLOCK).map(|n| ((n ^ i) % 251) as u8 | 1).collect(),
            _ => vec![0; BLOCK as usize],
        };
        file.write_all(&block).unwrap();
    }
    file.write_all(&[9; 4096]).unwrap();
    file.rewind().unwrap();
    file
}

/// A file with `bytes`, read from its start.
fn holding(dir: &Path, name: &str, bytes: &[u8]) -> File {
    fs::write(dir.join(name), bytes).unwrap();
    File::open(dir.join(name)).unwrap()
}

fn fetch(serving: &Serving, record: &Record, answer: &Granted, out: &File) -> Outcome {
    let record = holding(&serving.dir, "record", record.to_text().as_bytes());
    let answer = Answer::Granted(answer.clone()).encode();
    let link = holding(&serving.dir, "link", &answer);
    let step = ["image-fetch", "--timeout", "60"];
    let fds = ["--record-fd", "3", "--link-fd", "4", "--out-fd", "5"];
    let args: Vec<&str> = step.into_iter().chain(fds).collect();
    let fds = [record.as_fd(), link.as_fd(), out.as_fd()];
    call(&serving.socket, &args, &fds).unwrap()
}

#[test]
fn an_image_goes_up_by_links_and_comes_down_on_a_machine_without_a_key() {
    let bucket = Bucket::start("serve").unwrap();
    let links = bucket.links();
    let serving = serving("whole", &bucket, uid());
    let raw = image(&serving.dir);
    let entry = bucket.upload("team", "debian-13", &raw).unwrap();
    let object = format!("c/images/team/{}", entry.id);
    assert_eq!(bucket.objects(), std::slice::from_ref(&object));
    assert_eq!(bucket.uploads(), 0);
    let raw = fs::read(serving.dir.join("image.raw")).unwrap();
    // Nothing of the image is there to read.
    let kept = bucket.object(&object).unwrap();
    assert!(!kept.windows(64).step_by(64).any(|w| w == &raw[..64]));

    let record = entry.record();
    let read = {
        let uploaded = Some((&entry, State::Uploaded));
        links
            .granted("team", entry.id, What::Read, uploaded)
            .unwrap()
    };
    let out = File::create(serving.dir.join("out")).unwrap();
    out.set_len(entry.length).unwrap();
    let done = fetch(&serving, &record, &read, &out);
    assert_eq!(done.status, 0, "{}", done.text);
    assert!(done.text.contains("again=0\n"), "{}", done.text);
    assert!(fs::read(serving.dir.join("out")).unwrap() == raw);

    // One GET, however many blocks.
    let gets = bucket.log().iter().filter(|l| *l == "GET 206").count();
    assert_eq!(gets, 1);

    // The connection breaks halfway, and the rest comes over another.
    bucket.cut_after(9 << 20);
    let out = File::create(serving.dir.join("out")).unwrap();
    out.set_len(entry.length).unwrap();
    let done = fetch(&serving, &record, &read, &out);
    assert_eq!(done.status, 0, "{}", done.text);
    assert!(fs::read(serving.dir.join("out")).unwrap() == raw);
    let gets = bucket.log().iter().filter(|l| *l == "GET 206").count();
    assert_eq!(gets, 3);

    // A bucket that changed a byte is found out.
    bucket.change(&object, |bytes| bytes[70] ^= 1);
    let failed = fetch(&serving, &record, &read, &out);
    assert_eq!(failed.status, 1, "{}", failed.text);

    let gone = links.granted("team", entry.id, What::Delete, None).unwrap();
    let tls = bucket.tls().unwrap();
    upload::delete(&tls, &bucket.endpoint, &gone.links[0], soon()).unwrap();
    assert!(bucket.objects().is_empty());
    // As a link that was good a moment ago.
    let failed = fetch(&serving, &record, &read, &out);
    assert_eq!(failed.status, 1, "{}", failed.text);
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

/// As on a machine of the cluster: it's told which bucket by the link, and
/// trusts it by the public authorities, or by the CA that it's given.
#[test]
fn with_no_config_an_image_comes_from_where_its_link_says() {
    let bucket = Bucket::start("linked").unwrap();
    let told = bucket.config();
    let ca = told.lines().find_map(|line| line.strip_prefix("ca "));
    let ca = ca.unwrap().trim().to_owned();
    let given = served("given", uid(), |_| vec!["--ca".to_owned(), ca]);
    let raw = image(&given.dir);
    let entry = bucket.upload("team", "debian-13", &raw).unwrap();
    let uploaded = Some((&entry, State::Uploaded));
    let links = bucket.links();
    let mut read = links
        .granted("team", entry.id, What::Read, uploaded)
        .unwrap();
    let out = File::create(given.dir.join("out")).unwrap();
    out.set_len(entry.length).unwrap();
    let done = fetch(&given, &entry.record(), &read, &out);
    assert_eq!(done.status, 0, "{}", done.text);
    let raw = fs::read(given.dir.join("image.raw")).unwrap();
    assert!(fs::read(given.dir.join("out")).unwrap() == raw);

    // The rest needs the repository's config, which the caller can't give.
    for (args, why) in [
        (&["list"][..], "no config of a repository"),
        (&["check"], "no config of a repository"),
        (&["list", "--config", "/c"], "not the caller's to give"),
    ] {
        let refused = call(&given.socket, args, &[]).unwrap();
        assert_eq!(refused.status, 2, "{args:?}: {}", refused.text);
        assert!(refused.text.contains(why), "{args:?}: {}", refused.text);
    }

    // No public authority made this bucket's certificate.
    let public = served("public", uid(), |_| Vec::new());
    let failed = fetch(&public, &entry.record(), &read, &out);
    assert_eq!(failed.status, 1, "{}", failed.text);
    assert!(failed.text.contains("certificate"), "{}", failed.text);

    read.links[0].url = read.links[0].url.replacen("https", "http", 1);
    let failed = fetch(&given, &entry.record(), &read, &out);
    assert_eq!(failed.status, 2, "{}", failed.text);
    assert!(failed.text.contains("the link"), "{}", failed.text);
}

#[test]
fn a_step_that_does_not_read_is_refused() {
    let bucket = Bucket::start("refused").unwrap();
    let serving = serving("refused", &bucket, uid());
    let ask = |args: &[&str]| call(&serving.socket, args, &[]).unwrap();
    for (args, why) in [
        (
            &["list", "--config", "/etc/other"][..],
            "--config given twice",
        ),
        (&["back-up", "--vm", "a"], "no --spec-fd"),
        (&["serve"], "unknown step"),
        (&[], "the command line doesn't read"),
        (
            &["restore", "--vm", "a", "--backup", "b", "--disk", "vda=3"],
            "descriptor 3 was not passed",
        ),
        // A step with the bucket's key, which this machine doesn't have.
        (&["list"], "/none/a"),
    ] {
        let refused = ask(args);
        assert_eq!(refused.status, 2, "{args:?}: {}", refused.text);
        assert!(refused.text.contains(why), "{args:?}: {}", refused.text);
    }
    assert!(bucket.log().is_empty());
}

/// Its directory says who can reach the socket, and it looks as well.
#[test]
fn nobody_else_has_a_step_done() {
    let bucket = Bucket::start("peer").unwrap();
    let serving = serving("peer", &bucket, uid() + 1);
    assert!(serving.socket.exists());
    assert!(call(&serving.socket, &["list"], &[]).is_err());
}
