//! Against real servers of both kinds, on this machine: tgt for iSCSI and
//! nfs-ganesha for NFS. They need root, so the tests run where
//! `NL_STORAGE_BOX_SERVERS` is set, as CI does, and pass without it.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::print_stderr,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nl_storage_box::held::{Connect, Held};
use nl_storage_box::iscsi::{Disk as Lun, SignIn, Target};
use nl_storage_box::nfs::{File, Share};
use nl_storage_box::rpc::User;
use nl_storage_box::{Fail, Remote};
use nl_storage_replicated::nbd::Disk as _;

const IQN: &str = "iqn.2026-12.test.ninelives:vms";
const PASSWORD: &str = "correct horse 12";
const MIB: u64 = 1 << 20;
const LENGTH: u64 = 64 * MIB;

fn wanted() -> bool {
    let yes = std::env::var_os("NL_STORAGE_BOX_SERVERS").is_some();
    if !yes {
        eprintln!("skipped: NL_STORAGE_BOX_SERVERS is not set");
    }
    yes
}

fn port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nl-storage-box-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn answers(port: u16) {
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(start.elapsed() < Duration::from_secs(20), "port {port}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A server that can be killed and started again.
trait Server: Send {
    fn start(&mut self);
    fn kill(&mut self);
    fn dir(&self) -> &Path;
}

struct Tgt {
    dir: PathBuf,
    port: u16,
    control: u16,
    block: u32,
    sign_in: bool,
    child: Option<Child>,
}

impl Tgt {
    fn new(name: &str, block: u32, sign_in: bool) -> Self {
        let dir = dir(name);
        let disk = std::fs::File::create(dir.join("disk")).unwrap();
        disk.set_len(LENGTH).unwrap();
        // A control number of its own, as tgtd's socket is one of the system's.
        let control = port() % 30_000 + 1;
        let mut tgt = Self {
            dir,
            port: port(),
            control,
            block,
            sign_in,
            child: None,
        };
        tgt.start();
        tgt
    }

    fn admin(&self, args: &str) {
        let mut all = vec!["-C".to_owned(), self.control.to_string()];
        all.extend(["--lld".to_owned(), "iscsi".to_owned()]);
        all.extend(args.split('|').map(str::to_owned));
        let done = Command::new("tgtadm").args(&all).output().unwrap();
        assert!(done.status.success(), "{args}: {done:?}");
    }

    fn target(&self) -> Target {
        Target {
            address: ([127, 0, 0, 1], self.port).into(),
            name: IQN.to_owned(),
            lun: 1,
            initiator: "iqn.2026-12.test.ninelives:a".to_owned(),
            session: Some(Target::session_of(IQN, 1)),
        }
    }
}

impl Server for Tgt {
    fn start(&mut self) {
        let child = Command::new("tgtd")
            .args(["-f", "-C", &self.control.to_string(), "--iscsi"])
            .arg(format!("portal=127.0.0.1:{}", self.port))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        answers(self.port);
        self.admin(&format!("--op|new|--mode|target|--tid|1|-T|{IQN}"));
        if self.sign_in {
            self.admin(&format!(
                "--op|new|--mode|account|--user|nl|--password|{PASSWORD}"
            ));
            self.admin("--op|bind|--mode|account|--tid|1|--user|nl");
        }
        self.admin(&format!(
            "--op|new|--mode|logicalunit|--tid|1|--lun|1|-b|{}|--blocksize={}",
            self.dir.join("disk").display(),
            self.block
        ));
        self.admin("--op|bind|--mode|target|--tid|1|-I|ALL");
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill().unwrap();
            c.wait().unwrap();
        }
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

struct Ganesha {
    dir: PathBuf,
    nfs: u16,
    mount: u16,
    child: Option<Child>,
}

/// ganesha starts only where it can say its ports to a port mapper, of which a
/// machine has one. Held while a test uses it.
static MAPPER: Mutex<()> = Mutex::new(());

fn mapper() -> MutexGuard<'static, ()> {
    let held = lock(&MAPPER);
    if std::net::TcpStream::connect(("127.0.0.1", 111)).is_err() {
        // It stays, as a service of the machine would.
        assert!(
            Command::new("rpcbind")
                .arg("-w")
                .status()
                .unwrap()
                .success()
        );
        answers(111);
    }
    held
}

impl Ganesha {
    fn new(name: &str) -> Self {
        let dir = dir(name);
        std::fs::create_dir(dir.join("share")).unwrap();
        let mut g = Self {
            nfs: port(),
            mount: port(),
            child: None,
            dir,
        };
        g.start();
        g
    }

    fn share(&self) -> PathBuf {
        self.dir.join("share")
    }

    fn open(&self) -> Result<Share, Fail> {
        Share::open_at(
            ([127, 0, 0, 1], self.mount).into(),
            ([127, 0, 0, 1], self.nfs).into(),
            self.share().to_str().unwrap(),
            User::default(),
        )
    }
}

impl Server for Ganesha {
    fn start(&mut self) {
        let config = format!(
            "NFS_CORE_PARAM {{ Protocols = 3; NFS_Port = {}; MNT_Port = {}; Bind_addr = 127.0.0.1;
               Enable_NLM = false; Enable_RQUOTA = false; Enable_UDP = false; }}
             EXPORT {{ Export_Id = 1; Path = {share}; Pseudo = /vms; Protocols = 3; Access_Type = RW;
               Squash = No_Root_Squash; SecType = sys; Transports = TCP; FSAL {{ Name = VFS; }} }}
             LOG {{ Default_Log_Level = EVENT; }}",
            self.nfs,
            self.mount,
            share = self.share().display()
        );
        std::fs::write(self.dir.join("conf"), config).unwrap();
        let child = Command::new("ganesha.nfsd")
            .arg("-F")
            .arg("-f")
            .arg(self.dir.join("conf"))
            .arg("-L")
            .arg(self.dir.join("log"))
            .arg("-p")
            .arg(self.dir.join("pid"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        answers(self.nfs);
        answers(self.mount);
    }

    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            c.kill().unwrap();
            c.wait().unwrap();
        }
    }

    fn dir(&self) -> &Path {
        &self.dir
    }
}

struct Killed<S: Server>(Arc<Mutex<S>>);

impl<S: Server> Drop for Killed<S> {
    fn drop(&mut self) {
        let mut server = lock(&self.0);
        server.kill();
        let _ = std::fs::remove_dir_all(server.dir());
    }
}

fn lock<S>(m: &Mutex<S>) -> MutexGuard<'_, S> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

struct ToLun(Target, Option<SignIn>);
impl Connect for ToLun {
    type Remote = Lun;
    fn connect(&mut self) -> Result<Lun, Fail> {
        Lun::open(&self.0, self.1.as_ref())
    }
}

struct ToFile {
    mount: u16,
    nfs: u16,
    share: PathBuf,
}
impl Connect for ToFile {
    type Remote = File;
    fn connect(&mut self) -> Result<File, Fail> {
        let at = |p: u16| ([127, 0, 0, 1], p).into();
        let path = self.share.to_str().unwrap();
        Share::open_at(at(self.mount), at(self.nfs), path, User::default())?.volume("v1", LENGTH)
    }
}

/// xorshift, so that a failure can be run again.
struct Dice(u64);
impl Dice {
    fn next(&mut self, below: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % below
    }
    fn part(&mut self) -> (u64, usize) {
        // Whole pages mostly, as guests write; some smaller and some torn.
        let length = match self.next(10) {
            0 => 1 + self.next(5000),
            1 => 512 * (1 + self.next(20)),
            2 => MIB * (1 + self.next(4)),
            _ => 4096 * (1 + self.next(64)),
        };
        let unit = if self.next(10) == 0 { 1 } else { 4096 };
        let offset = self.next((LENGTH - length) / unit) * unit;
        (offset, usize::try_from(length).unwrap())
    }
    fn data(&mut self, n: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(n + 8);
        while out.len() < n {
            out.extend_from_slice(&self.next(u64::MAX).to_le_bytes());
        }
        out.truncate(n);
        out
    }
}

/// Random reads, writes and flushes held against a copy in memory, while the
/// server is killed and started again under them.
fn under_kills<C: Connect, S: Server + 'static>(
    box_: C,
    server: &Arc<Mutex<S>>,
    on_disk: &Path,
    seed: u64,
) {
    let mut disk = Held::open(box_, LENGTH).unwrap();
    let watch = disk.watch();
    let mut copy = vec![0u8; usize::try_from(LENGTH).unwrap()];
    let stop = Arc::new(AtomicBool::new(false));
    let (killer, stopped) = (server.clone(), stop.clone());
    let kills = std::thread::spawn(move || {
        let mut kills = 0;
        while !stopped.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(700));
            let mut s = lock(&killer);
            s.kill();
            std::thread::sleep(Duration::from_millis(150));
            s.start();
            kills += 1;
        }
        kills
    });
    let mut dice = Dice(seed);
    let start = Instant::now();
    let (mut writes, mut reads) = (0, 0);
    while start.elapsed() < Duration::from_secs(8) {
        let (offset, n) = dice.part();
        let at = usize::try_from(offset).unwrap();
        match dice.next(10) {
            0..=5 => {
                let data = dice.data(n);
                assert_eq!(disk.write(offset, &data), Ok(()), "{:?}", watch.waits());
                copy[at..at + n].copy_from_slice(&data);
                writes += 1;
            }
            6 => {
                assert_eq!(disk.zero(offset, n as u64), Ok(()));
                copy[at..at + n].fill(0);
            }
            7 => assert_eq!(disk.flush(), Ok(())),
            _ => {
                let mut data = vec![0u8; n];
                assert_eq!(disk.read(offset, &mut data), Ok(()), "{:?}", watch.waits());
                assert!(data == copy[at..at + n], "read at {offset}, {n} bytes");
                reads += 1;
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let kills = kills.join().unwrap();
    assert_eq!(disk.flush(), Ok(()));
    let mut all = vec![0u8; copy.len()];
    for (i, part) in all.chunks_mut(4 << 20).enumerate() {
        assert_eq!(disk.read((i as u64) * (4 << 20), part), Ok(()));
    }
    assert!(all == copy, "the volume at the end");
    assert!(
        std::fs::read(on_disk).unwrap() == copy,
        "the box's own disk"
    );
    eprintln!("{writes} writes, {reads} reads, {kills} kills");
    assert!(kills > 4 && writes > 100, "{writes} writes, {kills} kills");
}

#[test]
fn a_disk_over_iscsi_whose_box_is_killed() {
    if !wanted() {
        return;
    }
    for (block, seed) in [(512, 3), (4096, 4)] {
        let tgt = Tgt::new(&format!("tgt-{block}"), block, true);
        let (target, on_disk) = (tgt.target(), tgt.dir.join("disk"));
        let server = Killed(Arc::new(Mutex::new(tgt)));
        let who = SignIn {
            user: "nl".to_owned(),
            password: PASSWORD.as_bytes().to_vec(),
        };
        under_kills(ToLun(target, Some(who)), &server.0, &on_disk, seed);
    }
}

#[test]
fn what_an_iscsi_box_refuses() {
    if !wanted() {
        return;
    }
    let tgt = Tgt::new("tgt-refuses", 512, true);
    let target = tgt.target();
    let server = Killed(Arc::new(Mutex::new(tgt)));
    let who = |user: &str, password: &str| SignIn {
        user: user.to_owned(),
        password: password.as_bytes().to_vec(),
    };
    let open = |t: &Target, s: Option<SignIn>| Lun::open(t, s.as_ref()).map(|d| d.length());
    let right = who("nl", PASSWORD);
    assert_eq!(open(&target, Some(right.clone())), Ok(LENGTH));
    for wrong in [
        Some(who("nl", "wrong horse 123")),
        Some(who("no", PASSWORD)),
        None,
    ] {
        let said = open(&target, wrong);
        assert!(matches!(said, Err(Fail::SignIn(_))), "{said:?}");
    }
    let other = Target {
        name: format!("{IQN}2"),
        ..target.clone()
    };
    let said = open(&other, Some(right.clone()));
    assert!(matches!(said, Err(Fail::Refused(_))), "{said:?}");
    let other = Target {
        lun: 7,
        ..target.clone()
    };
    let said = open(&other, Some(right.clone()));
    assert!(matches!(said, Err(Fail::Refused(_))), "{said:?}");
    lock(&server.0).kill();
    let said = open(&target, Some(right));
    assert!(matches!(said, Err(Fail::Away(_))), "{said:?}");
}

/// The next session of a disk ends the one before, so that nothing the old
/// one left in the box is written after it. A look with a number of its own
/// ends none.
#[test]
fn a_new_session_ends_the_old_one() {
    if !wanted() {
        return;
    }
    let tgt = Tgt::new("tgt-session", 512, false);
    let target = tgt.target();
    let _server = Killed(Arc::new(Mutex::new(tgt)));
    let mut old = Lun::open(&target, None).unwrap();
    old.write(0, &[1; 512]).unwrap();
    let look = Target {
        session: None,
        ..target.clone()
    };
    drop(Lun::open(&look, None).unwrap());
    old.write(0, &[2; 512]).unwrap();
    let mut new = Lun::open(&target, None).unwrap();
    let said = old.write(0, &[3; 512]);
    assert!(matches!(said, Err(Fail::Away(_))), "{said:?}");
    let mut data = [0; 512];
    new.read(0, &mut data).unwrap();
    assert_eq!(data, [2; 512]);
}

#[test]
fn a_disk_over_nfs_whose_box_is_killed() {
    if !wanted() {
        return;
    }
    let _one = mapper();
    let g = Ganesha::new("nfs");
    let mut share = g.open().unwrap();
    share.make("v1", LENGTH).unwrap();
    let on_disk = g.share().join("v1");
    let to = ToFile {
        mount: g.mount,
        nfs: g.nfs,
        share: g.share(),
    };
    let server = Killed(Arc::new(Mutex::new(g)));
    under_kills(to, &server.0, &on_disk, 5);
}

#[test]
fn files_on_a_share() {
    if !wanted() {
        return;
    }
    let _one = mapper();
    let g = Ganesha::new("files");
    let path = g.share();
    let mut share = g.open().unwrap();
    let (nfs, mount) = (g.nfs, g.mount);
    let _server = Killed(Arc::new(Mutex::new(g)));
    assert_eq!(share.find("v1"), Ok(None));
    let file = share.make("v1", 8 * MIB).unwrap();
    assert_eq!(share.find("v1"), Ok(Some((file.clone(), 8 * MIB))));
    // Made again after a crash: the same file. Never over another length.
    assert_eq!(share.make("v1", 8 * MIB), Ok(file.clone()));
    let said = share.make("v1", 9 * MIB);
    assert!(matches!(said, Err(Fail::Refused(_))), "{said:?}");
    share.lengthen(&file, 16 * MIB).unwrap();
    assert_eq!(std::fs::metadata(path.join("v1")).unwrap().len(), 16 * MIB);
    share.rename("v1", "v2").unwrap();
    assert_eq!(share.find("v1"), Ok(None));
    std::fs::create_dir(path.join("folder")).unwrap();
    let said = share.find("folder");
    assert!(matches!(said, Err(Fail::Refused(_))), "{said:?}");
    let (all, ours) = share.room().unwrap();
    assert!(all >= ours && ours > 0, "{all} {ours}");
    share.remove("v2").unwrap();
    share.remove("v2").unwrap();
    assert!(!path.join("v2").exists());
    let at = |p: u16| ([127, 0, 0, 1], p).into();
    let said = Share::open_at(at(mount), at(nfs), "/no/such", User::default());
    assert!(matches!(said, Err(Fail::Refused(_))), "{said:?}");
    // The same by the box's port mapper, as every box is found.
    let path_of = path.to_str().unwrap();
    let local = std::net::IpAddr::from([127, 0, 0, 1]);
    assert_eq!(
        Share::open(local, path_of, User::default())
            .unwrap()
            .find("v2"),
        Ok(None)
    );
    // A volume whose file is gone, or shorter than it should be.
    share.make("v3", MIB).unwrap();
    let again =
        || Share::open_at(at(mount), at(nfs), path.to_str().unwrap(), User::default()).unwrap();
    assert!(matches!(
        again().volume("v3", 2 * MIB),
        Err(Fail::Refused(_))
    ));
    assert!(matches!(again().volume("v4", MIB), Err(Fail::Refused(_))));
    let mut v = again().volume("v3", MIB).unwrap();
    v.write(5, b"hello").unwrap();
    v.flush().unwrap();
    assert_eq!(&std::fs::read(path.join("v3")).unwrap()[5..10], b"hello");
}

/// Folders and whole files, as a backup repository on a share uses them.
#[test]
fn folders_and_whole_files_on_a_share() {
    if !wanted() {
        return;
    }
    let _one = mapper();
    let g = Ganesha::new("folders");
    let path = g.share();
    let mut share = g.open().unwrap();
    let _server = Killed(Arc::new(Mutex::new(g)));
    let root = share.root();
    let repo = share.folder(&root, "repo").unwrap();
    // Made again: the same folder.
    assert_eq!(share.folder(&root, "repo").unwrap(), repo);
    let chunks = share.folder(&repo, "chunks").unwrap();
    assert!(path.join("repo/chunks").is_dir());

    // A file written whole under a name of its own, then given its real one.
    let body: Vec<u8> = (0..5 * MIB as u32).map(|i| (i % 251) as u8).collect();
    let tmp = share.new_file(&repo, "t-1").unwrap();
    share.write_all(&tmp, &body).unwrap();
    assert_eq!(share.link(&tmp, &chunks, "ab"), Ok(true));
    assert_eq!(share.link(&tmp, &chunks, "ab"), Ok(false));
    share.remove_from(&repo, "t-1").unwrap();
    assert_eq!(std::fs::read(path.join("repo/chunks/ab")).unwrap(), body);
    let found = share.look(&chunks, "ab").unwrap().unwrap();
    assert!(!found.folder);
    assert_eq!(found.length, body.len() as u64);
    assert_eq!(share.read_all(&found.handle, found.length).unwrap(), body);
    assert!(matches!(
        share.new_file(&chunks, "ab"),
        Err(Fail::Refused(_))
    ));

    // Moved over what has the name.
    let other = share.new_file(&repo, "t-2").unwrap();
    share.write_all(&other, b"new").unwrap();
    share.move_to(&repo, "t-2", &chunks, "ab").unwrap();
    assert_eq!(std::fs::read(path.join("repo/chunks/ab")).unwrap(), b"new");
    assert_eq!(share.look(&repo, "t-2"), Ok(None));

    // A folder's entries, more than one answer holds.
    for i in 0..3000 {
        std::fs::write(path.join(format!("repo/chunks/f{i:05}")), b"x").unwrap();
    }
    let mut names: Vec<String> = share
        .entries(&chunks)
        .unwrap()
        .into_iter()
        .map(|(name, found)| {
            assert!(!found.folder && found.modified > 1_700_000_000);
            name
        })
        .collect();
    names.sort();
    assert_eq!(names.len(), 3001);
    assert_eq!(names[0], "ab");
    let all = share.entries(&root).unwrap();
    assert_eq!(all.len(), 1);
    assert!(all[0].1.folder);

    // The box's clock, by a file it marks as changed.
    let clock = share.new_file(&repo, "clock").unwrap();
    let now = share.clock(&clock).unwrap();
    let ours = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((now - ours).abs() < 5, "{now} {ours}");
    assert!(matches!(share.look(&root, "a/b"), Err(Fail::Refused(_))));
}
