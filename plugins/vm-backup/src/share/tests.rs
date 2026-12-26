#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

#[test]
fn a_key_is_its_folder_and_its_name() {
    assert_eq!(split("a/b/c").unwrap(), ("a/b", "c"));
    assert!(split("c").is_err());
    assert!(split("a/").is_err());
    assert!(split("/c").is_err());
    let name = tmp_name().unwrap();
    assert_eq!(name.len(), 18);
    assert!(name.starts_with(TMP_PREFIX));
    assert_ne!(name, tmp_name().unwrap());
}

/// A real NFS server on this machine: nfs-ganesha, which needs root, so it
/// runs where `NL_STORAGE_BOX_SERVERS` is set, as CI does for storage-box.
mod real {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::print_stderr,
        clippy::arithmetic_side_effects
    )]

    use std::fs::{self, File, OpenOptions};
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::path::PathBuf;
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use super::super::*;
    use crate::format::{CHUNK, RepoKey};
    use crate::service::{self, Taken};

    fn answers(port: u16) {
        let start = Instant::now();
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(start.elapsed() < Duration::from_secs(20), "port {port}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    /// One ganesha at a time: they share the port mapper.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Ganesha {
        dir: PathBuf,
        child: Child,
        _one: std::sync::MutexGuard<'static, ()>,
    }

    impl Drop for Ganesha {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    /// The share, its server, and where its files are on this machine.
    fn ganesha(name: &str) -> Option<(Ganesha, Target)> {
        if std::env::var_os("NL_STORAGE_BOX_SERVERS").is_none() {
            eprintln!("skipped: NL_STORAGE_BOX_SERVERS is not set");
            return None;
        }
        let one = ONE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if std::net::TcpStream::connect(("127.0.0.1", 111)).is_err() {
            assert!(
                Command::new("rpcbind")
                    .arg("-w")
                    .status()
                    .unwrap()
                    .success()
            );
            answers(111);
        }
        let dir =
            std::env::temp_dir().join(format!("nl-vm-backup-share-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("share")).unwrap();
        let (nfs, mount) = (port(), port());
        let config = format!(
            "NFS_CORE_PARAM {{ Protocols = 3; NFS_Port = {nfs}; MNT_Port = {mount}; Bind_addr = 127.0.0.1;
               Enable_NLM = false; Enable_RQUOTA = false; Enable_UDP = false; }}
             EXPORT {{ Export_Id = 1; Path = {share}; Pseudo = /backups; Protocols = 3; Access_Type = RW;
               Squash = No_Root_Squash; SecType = sys; Transports = TCP; FSAL {{ Name = VFS; }} }}
             LOG {{ Default_Log_Level = EVENT; }}",
            share = dir.join("share").display()
        );
        fs::write(dir.join("conf"), config).unwrap();
        let child = Command::new("ganesha.nfsd")
            .arg("-F")
            .arg("-f")
            .arg(dir.join("conf"))
            .arg("-L")
            .arg(dir.join("log"))
            .arg("-p")
            .arg(dir.join("pid"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        answers(nfs);
        answers(mount);
        // Found through the port mapper, as a box is.
        let start = Instant::now();
        let target = Target {
            address: [127, 0, 0, 1].into(),
            path: dir.join("share").to_str().unwrap().to_owned(),
            user: 0,
            group: 0,
        };
        while Share::open(target.address, &target.path, User::default()).is_err() {
            assert!(start.elapsed() < Duration::from_secs(20), "ganesha's mount");
            std::thread::sleep(Duration::from_millis(100));
        }
        Some((
            Ganesha {
                dir,
                child,
                _one: one,
            },
            target,
        ))
    }

    #[test]
    fn objects_on_a_share() {
        let Some((g, target)) = ganesha("objects") else {
            return;
        };
        let files = g.dir.join("share");
        let store = ShareStore::open(target.clone(), "cluster-a").unwrap();
        assert_eq!(store.get("cluster-a/config", 100).unwrap(), None);
        assert!(!store.exists("cluster-a/config").unwrap());
        assert!(store.put_new("cluster-a/config", b"one").unwrap());
        assert!(!store.put_new("cluster-a/config", b"two").unwrap());
        assert_eq!(store.get("cluster-a/config", 100).unwrap().unwrap(), b"one");
        assert!(store.get("cluster-a/config", 2).is_err());
        store.put("cluster-a/config", b"three").unwrap();
        assert_eq!(fs::read(files.join("cluster-a/config")).unwrap(), b"three");
        store.put("cluster-a/chunks/ab/ab01", b"x").unwrap();
        store.put("cluster-a/chunks/cd/cd02", b"y").unwrap();
        store.put("cluster-a/backups/web/b1", b"m").unwrap();
        let listing = store.list("cluster-a/chunks/").unwrap();
        let keys: Vec<_> = listing.objects.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(
            keys,
            ["cluster-a/chunks/ab/ab01", "cluster-a/chunks/cd/cd02"]
        );
        let now = listing.now.unwrap();
        assert!(listing.objects.iter().all(|o| (now - o.modified).abs() < 5));
        let all = store.list("cluster-a/").unwrap();
        assert_eq!(all.objects.len(), 4, "{:?}", all.objects);
        assert_eq!(store.list("cluster-b/").unwrap().objects, []);
        store.delete("cluster-a/chunks/ab/ab01").unwrap();
        store.delete("cluster-a/chunks/ab/ab01").unwrap();
        store.delete("cluster-a/nothing/here").unwrap();
        assert!(!store.exists("cluster-a/chunks/ab/ab01").unwrap());
        // Nothing is left under a first name.
        assert_eq!(
            fs::read_dir(files.join("cluster-a/tmp")).unwrap().count(),
            1
        );

        // A first name a step left a day ago goes when the store opens again.
        let old = files.join("cluster-a/tmp/t-0000000000000000");
        fs::write(&old, b"half").unwrap();
        let young = files.join("cluster-a/tmp/t-0000000000000001");
        fs::write(&young, b"half").unwrap();
        let day_ago = std::time::SystemTime::now() - Duration::from_secs(25 * 3600);
        File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(day_ago)
            .unwrap();
        drop(store);
        let store = ShareStore::open(target, "cluster-a").unwrap();
        assert!(!old.exists() && young.exists());
        drop(store);
    }

    fn temp(dir: &std::path::Path, name: &str, length: u64) -> (PathBuf, File) {
        let path = dir.join(name);
        let f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        f.set_len(length).unwrap();
        (path, f)
    }

    /// A VM's disk backed up to the share, restored and collected, by the
    /// same steps as to a bucket.
    #[test]
    fn a_backup_on_a_share() {
        let Some((g, target)) = ganesha("backup") else {
            return;
        };
        let work = g.dir.join("work");
        fs::create_dir(&work).unwrap();
        let store = ShareStore::open(target, "cluster-a").unwrap();
        let key = RepoKey::new(&[9; 32]).unwrap();
        let step = |line: &str, taken: Taken<File>| {
            let args = format!("--config /c {line}");
            let command = service::Command::parse(args.split(' ').map(str::to_owned)).unwrap();
            service::run(&store, "cluster-a", &key, &command, taken)
        };
        let none = || Taken {
            spec: None,
            disks: Vec::new(),
        };
        step("check", none()).unwrap();
        let (src, mut f) = temp(&work, "src", 3 * CHUNK);
        f.seek(SeekFrom::Start(CHUNK + 5)).unwrap();
        f.write_all(b"data").unwrap();
        f.seek(SeekFrom::Start(2 * CHUNK + 4096)).unwrap();
        f.write_all(&[7u8; 300_000]).unwrap();
        f.sync_all().unwrap();
        let taken = Taken {
            spec: Some("{\"vcpus\":1}".into()),
            disks: vec![("vda".into(), File::open(&src).unwrap())],
        };
        let lines = step(
            "back-up --vm web-1 --backup b1 --time 100 --spec-fd 3 --disk vda=4",
            taken,
        )
        .unwrap();
        assert_eq!(lines[1..3], ["chunks=2".to_owned(), "uploaded=2".into()]);
        assert_eq!(step("list", none()).unwrap(), ["backup=web-1 b1"]);
        let (dst, out) = temp(&work, "dst", 3 * CHUNK);
        step(
            "restore --vm web-1 --backup b1 --disk vda=4",
            Taken {
                spec: None,
                disks: vec![("vda".into(), out)],
            },
        )
        .unwrap();
        let (mut a, mut b) = (Vec::new(), Vec::new());
        File::open(&src).unwrap().read_to_end(&mut a).unwrap();
        File::open(&dst).unwrap().read_to_end(&mut b).unwrap();
        assert!(a == b);
        // The share holds sealed chunks only: never the disk's bytes.
        let chunk = fs::read_dir(g.dir.join("share/cluster-a/chunks"))
            .unwrap()
            .flat_map(|d| fs::read_dir(d.unwrap().path()).unwrap())
            .map(|f| fs::read(f.unwrap().path()).unwrap())
            .find(|c| c.len() > 1000)
            .unwrap();
        assert!(!chunk.windows(64).any(|w| w.iter().all(|b| *b == 7)));
        assert_eq!(
            step("delete --vm web-1 --backup b1", none()).unwrap(),
            ["deleted=yes"]
        );
        // Its chunks are new by the box's clock, so they stay.
        assert_eq!(
            step("collect", none()).unwrap(),
            ["named=0", "young=2", "deleted=0"]
        );
    }
}
