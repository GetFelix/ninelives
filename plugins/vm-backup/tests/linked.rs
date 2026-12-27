//! A backup's whole way on a machine that holds no key: `nl-backup serve`, the
//! program itself, does the steps by links that it asks for over a descriptor,
//! and what answers there is `nl-links`'s own part, in this test.

#![cfg(all(feature = "standin", target_os = "linux"))]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs::{self, File, OpenOptions};
use std::io::{Seek as _, SeekFrom, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nl_vm_backup::CHUNK;
use nl_vm_backup::asks::{MAX_MESSAGE, NONE, SEALED};
use nl_vm_backup::call::{Outcome, call};
use nl_vm_backup::controller::What;
use nl_vm_backup::links::Signer;
use nl_vm_backup::links::ask::Asked;
use nl_vm_backup::links::steps::{Step, Want};
use nl_vm_backup::standin::Bucket;
use nl_vm_images::links::seal_to;
use ring::rand::SystemRandom;
use rustix::net::{
    AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socketpair,
};

struct Machine {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn uid() -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata("/proc/self").unwrap().uid()
}

fn machine(name: &str, bucket: &Bucket) -> Machine {
    let dir = std::env::temp_dir().join(format!("nl-linked-{}-{name}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let socket = dir.join("socket");
    let child = Command::new(env!("CARGO_BIN_EXE_nl-backup"))
        .args(["serve", "--ca"])
        .arg(bucket.ca())
        .arg("--socket")
        .arg(&socket)
        .args(["--peer", &uid().to_string()])
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(10);
    while !socket.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(50));
    Machine { child, dir, socket }
}

/// How what a step asks is answered.
type Answers = Box<dyn Fn(&Signer, &Asked) -> Vec<u8> + Send>;

/// As `nl-links` does for `step`, over a service that passes it on.
fn for_step(step: Step) -> Answers {
    Box::new(move |signer, asked| {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let now = i64::try_from(now.as_secs()).unwrap();
        let answer = signer.answer_step(&step, &asked.wants, now);
        let sealed = seal_to(&SystemRandom::new(), &asked.id, &asked.key, &answer).unwrap();
        [&[SEALED], &sealed[..]].concat()
    })
}

/// Does a step, and gives how it ended and what it asked for.
fn step(
    machine: &Machine,
    signer: Signer,
    answers: Answers,
    args: &[&str],
    fds: &[BorrowedFd<'_>],
) -> (Outcome, Vec<Want>) {
    let (ours, theirs): (OwnedFd, OwnedFd) = socketpair(
        AddressFamily::UNIX,
        SocketType::SEQPACKET,
        SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let wanted = Arc::new(Mutex::new(Vec::new()));
    let seen = wanted.clone();
    let answering = std::thread::spawn(move || {
        let mut bytes = vec![0; MAX_MESSAGE];
        loop {
            let (_, n) = recv(&ours, bytes.as_mut_slice(), RecvFlags::empty()).unwrap();
            if n == 0 {
                return;
            }
            let asked = Asked::decode(&bytes[..n]).unwrap();
            seen.lock().unwrap().extend(asked.wants.clone());
            send(&ours, &answers(&signer, &asked), SendFlags::NOSIGNAL).unwrap();
        }
    });
    let last = (3 + fds.len()).to_string();
    let args = [args, &["--links-fd", &last]].concat();
    let fds = [fds, &[theirs.as_fd()]].concat();
    let done = call(&machine.socket, &args, &fds).unwrap();
    drop(theirs);
    answering.join().unwrap();
    let wanted = wanted.lock().unwrap().clone();
    (done, wanted)
}

fn file(dir: &Path, name: &str, length: u64) -> File {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dir.join(name))
        .unwrap();
    file.set_len(length).unwrap();
    file
}

const LENGTH: u64 = 7 * CHUNK + 4096;

/// A disk of six chunks with data, two of them alike, with a hole before the
/// last.
fn disk(dir: &Path, name: &str) -> File {
    let mut disk = file(dir, name, LENGTH);
    for (at, what) in [(0, 1), (1, 2), (2, 1), (3, 3), (4, 4), (6, 5)] {
        disk.seek(SeekFrom::Start(at * CHUNK)).unwrap();
        disk.write_all(&vec![what; 8192]).unwrap();
    }
    disk
}

fn spec(dir: &Path) -> File {
    fs::write(dir.join("spec"), "{}").unwrap();
    File::open(dir.join("spec")).unwrap()
}

fn back_up(machine: &Machine, signer: Signer, backup: &str, disk: &File) -> (Outcome, Vec<Want>) {
    let spec = spec(&machine.dir);
    let what = What::BackUp {
        vm: "web".to_owned(),
        backup: backup.to_owned(),
    };
    step(
        machine,
        signer,
        for_step(Step::Asked(what)),
        &[
            "back-up",
            "--vm",
            "web",
            "--backup",
            backup,
            "--time",
            "5",
            "--spec-fd",
            "3",
            "--disk",
            "os=4",
        ],
        &[spec.as_fd(), disk.as_fd()],
    )
}

fn ok(done: &Outcome) -> Vec<&str> {
    assert_eq!(done.status, 0, "{}", done.text);
    done.text.lines().collect()
}

#[test]
fn a_backup_and_its_restore_with_no_key_on_the_machine() {
    let bucket = Bucket::start("linked").unwrap();
    let machine = machine("whole", &bucket);
    let from = disk(&machine.dir, "disk");

    let (done, wanted) = back_up(&machine, bucket.signer(), "b1", &from);
    let lines = ok(&done);
    assert!(lines.contains(&"chunks=6"), "{lines:?}");
    // The two alike are one object.
    assert!(lines.contains(&"uploaded=5"), "{lines:?}");
    let named = "c/backups/web/b1".to_owned();
    assert!(bucket.objects().contains(&named));
    assert_eq!(bucket.objects().len(), 1 + 5 + 1);
    // Four chunks at a time are looked for, and the one that was sent
    // meanwhile once more.
    let sends = |wants: &[Want]| wants.iter().filter(|w| matches!(w, Want::Send(_))).count();
    assert!((6..=7).contains(&sends(&wanted)), "{wanted:?}");

    // Nothing is sent again.
    let (done, _) = back_up(&machine, bucket.signer(), "b2", &from);
    assert!(ok(&done).contains(&"uploaded=0"));

    let to = file(&machine.dir, "restored", LENGTH);
    let restore = Step::Restore {
        vm: "web".to_owned(),
        backup: "b1".to_owned(),
    };
    let args = ["restore", "--vm", "web", "--backup", "b1", "--into", "0=3"];
    let (done, wanted) = step(
        &machine,
        bucket.signer(),
        for_step(restore.clone()),
        &args,
        &[to.as_fd()],
    );
    ok(&done);
    let read = |name: &str| fs::read(machine.dir.join(name)).unwrap();
    assert!(read("disk") == read("restored"));
    let chunks = wanted.iter().filter(|w| matches!(w, Want::Chunk(_)));
    assert!((6..=7).contains(&chunks.count()), "{wanted:?}");

    // Another VM's backup isn't this restore's to read.
    let args = ["restore", "--vm", "web", "--backup", "b2", "--into", "0=3"];
    let (done, _) = step(
        &machine,
        bucket.signer(),
        for_step(restore),
        &args,
        &[to.as_fd()],
    );
    assert_eq!(done.status, 1);
    assert!(
        done.text.contains("nl-links refused: step"),
        "{}",
        done.text
    );
}

#[test]
fn a_prune_and_a_collection_by_links() {
    let bucket = Bucket::start("linked-gc").unwrap();
    let machine = machine("gc", &bucket);
    let mut from = disk(&machine.dir, "disk");
    ok(&back_up(&machine, bucket.signer(), "b1", &from).0);
    from.seek(SeekFrom::Start(0)).unwrap();
    from.write_all(&[9; 8192]).unwrap();
    ok(&back_up(&machine, bucket.signer(), "b2", &from).0);
    // The disk's first chunk of now, beside the five of before.
    assert_eq!(bucket.objects().len(), 1 + 6 + 2);

    let prune = Step::Asked(What::Prune {
        vm: "web".to_owned(),
        backups: vec!["b2".to_owned()],
    });
    let args = |backup| ["delete", "--vm", "web", "--backup", backup];
    let signer = || bucket.signer();
    let (done, _) = step(
        &machine,
        signer(),
        for_step(prune.clone()),
        &args("b1"),
        &[],
    );
    assert!(done.text.contains("refused: step"), "{}", done.text);
    ok(&step(&machine, signer(), for_step(prune), &args("b2"), &[]).0);
    assert!(!bucket.objects().contains(&"c/backups/web/b2".to_owned()));

    let collect = || for_step(Step::Asked(What::Collect));
    let (done, _) = step(&machine, signer(), collect(), &["collect"], &[]);
    assert_eq!(ok(&done), ["named=5", "young=1", "deleted=0"]);
    bucket.age(3 * 24 * 3600);
    let (done, _) = step(&machine, signer(), collect(), &["collect"], &[]);
    assert_eq!(ok(&done), ["named=5", "young=0", "deleted=1"]);
    assert_eq!(bucket.objects().len(), 1 + 5 + 1);
}

#[test]
fn a_backup_there_already_is_not_written_over() {
    let bucket = Bucket::start("linked-twice").unwrap();
    let machine = machine("twice", &bucket);
    let from = disk(&machine.dir, "disk");
    ok(&back_up(&machine, bucket.signer(), "b1", &from).0);
    let was = bucket.object("c/backups/web/b1");
    let (done, _) = back_up(&machine, bucket.signer(), "b1", &from);
    assert_eq!(done.status, 1);
    assert!(done.text.contains("is there already"), "{}", done.text);
    assert_eq!(bucket.object("c/backups/web/b1"), was);
}

#[test]
fn without_links_a_step_says_why() {
    let bucket = Bucket::start("linked-none").unwrap();
    let machine = machine("none", &bucket);
    let from = disk(&machine.dir, "disk");
    let args = [
        "back-up",
        "--vm",
        "web",
        "--backup",
        "b",
        "--time",
        "5",
        "--spec-fd",
        "3",
        "--disk",
        "os=4",
    ];
    let run = |signer, answers| {
        let spec = spec(&machine.dir);
        step(
            &machine,
            signer,
            answers,
            &args,
            &[spec.as_fd(), from.as_fd()],
        )
        .0
    };

    let silent = "nl-links did not answer";
    let done = run(
        bucket.signer(),
        Box::new(move |_, _| [&[NONE], silent.as_bytes()].concat()),
    );
    assert_eq!(done.status, 1);
    assert!(done.text.contains(silent), "{}", done.text);

    // Sealed to another's key.
    let done = run(
        bucket.signer(),
        Box::new(|_, _| [&[SEALED], &[4; 90][..]].concat()),
    );
    assert!(done.text.contains("isn't for this step"), "{}", done.text);

    let what = What::BackUp {
        vm: "web".to_owned(),
        backup: "b".to_owned(),
    };
    let mut signer = bucket.signer();
    signer.repository_key = None;
    let done = run(signer, for_step(Step::Asked(what)));
    assert!(done.text.contains("refused: key"), "{}", done.text);

    // And with no descriptor for them, it begins nothing.
    let fds = [spec(&machine.dir), from.try_clone().unwrap()];
    let fds = [fds[0].as_fd(), fds[1].as_fd()];
    let done = call(&machine.socket, &args, &fds).unwrap();
    assert_eq!(done.status, 2, "{}", done.text);
    assert!(bucket.objects().is_empty());
}
