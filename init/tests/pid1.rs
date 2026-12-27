//! Runs the real binary as PID 1 of new PID, mount, UTS and network
//! namespaces, as root
//! through `sudo`, which is as close to a boot as CI gets without qemu (#2).
//! `reboot(2)` from a namespace's PID 1 ends the namespace instead of the
//! machine: the init is killed with SIGINT for a power-off and SIGHUP for a
//! restart, so the exit status shows which one it asked for.
//!
//! Before the init starts, a shell in the new namespace unmounts the host's
//! `/dev`, `/sys` and `/proc` there, as a real boot has none of them. The
//! kernel refuses to mount a filesystem on top of itself (`EBUSY`), and
//! devtmpfs and sysfs are one filesystem for the whole machine, so the
//! host's would otherwise block the init's.
//!
//! The tests need `sudo -n`, `unshare` and `nsenter`. Without sudo they skip,
//! unless `NL_INIT_ROOT_TESTS` is set, as CI sets it, so CI cannot pass by
//! skipping.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader};
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

const INIT: &str = env!("CARGO_BIN_EXE_init");
const SIGHUP: i32 = 1;
const SIGINT: i32 = 2;
const TIMEOUT: Duration = Duration::from_secs(30);
/// The config every image ships (init.md, "The config").
const IMAGE_TOML_WHOLE: &str = include_str!("../../images/init.toml");

/// The image's config without its own `[[service]]` tables: they run
/// programs only the image has (the time service is Debian's chronyd), so
/// each test adds the stand-in services it needs, as `TIME_SERVICE` does.
/// The machine settings and mounts are the image's.
fn image_toml() -> String {
    let mut out = String::new();
    let mut in_service = false;
    for line in IMAGE_TOML_WHOLE.lines() {
        if line.starts_with('[') {
            in_service = line == "[[service]]";
        }
        if !in_service {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}
/// The machine's state once booted here. The test's root is not on a disk
/// with a `ninelives-data` partition, so step 4 finds none and every boot
/// is `degraded`; the qemu boot job is the one that sees `up`.
const BOOTED: &str = r#""machine":"degraded""#;

/// The image's config, waiting 1 s for the data partition instead of 60,
/// since none comes here.
/// One classic BPF instruction, `BPF_RET | BPF_K` with `SECCOMP_RET_ALLOW`,
/// as `printf` octal escapes.
const PROGRAM: &str = r"\006\000\000\000\000\000\377\177";

fn image_config() -> String {
    let wait = "data_wait_s = 60";
    let image = image_toml();
    assert!(image.contains(wait), "the image's data_wait_s changed");
    image.replace(wait, "data_wait_s = 1")
}

/// The filters the image build compiles from the image's config
/// (`init filters`), written once per run for every namespace to copy:
/// PID 1 reads its own filter there and each launcher its prefixes, as in
/// the image, whatever config a test boots with.
fn filters() -> &'static str {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let base = std::env::temp_dir().join(format!("nl-init-pid1-{}", std::process::id()));
        let dir = base.join("filters");
        std::fs::create_dir_all(&dir).unwrap();
        let config = base.join("init.toml");
        std::fs::write(&config, image_toml()).unwrap();
        let out = Command::new(INIT)
            .arg("filters")
            .args([&config, &dir])
            .output()
            .unwrap();
        assert!(out.status.success(), "init filters: {out:?}");
        dir.to_str().unwrap().to_owned()
    })
}

fn root_available() -> bool {
    let sudo = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    let cgroups = host_cgroup2().is_some();
    let ok = sudo && cgroups;
    if !ok {
        assert!(
            std::env::var_os("NL_INIT_ROOT_TESTS").is_none(),
            "NL_INIT_ROOT_TESTS is set but `sudo -n` fails ({sudo}) or there is no \
             cgroup2 mount whose root passes cpu, io, memory and pids down ({cgroups})"
        );
        eprintln!("skipped: needs passwordless sudo and cgroup v2 with its controllers");
    }
    ok
}

/// Where the host mounts cgroup2, if its root passes down every controller
/// the init enables: a cgroup v1 or hybrid host cannot run the boot, which
/// writes the tree and fails closed when it cannot.
fn host_cgroup2() -> Option<String> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    let target = mountinfo.lines().find_map(|l| {
        let (left, right) = l.split_once(" - ")?;
        (right.split(' ').next() == Some("cgroup2"))
            .then(|| left.split(' ').nth(4).map(str::to_owned))?
    })?;
    let control = std::fs::read_to_string(format!("{target}/cgroup.subtree_control")).ok()?;
    let have: HashSet<&str> = control.split_whitespace().collect();
    ["cpu", "io", "memory", "pids"]
        .iter()
        .all(|c| have.contains(c))
        .then_some(target)
}

/// A new group under the host's cgroup2 root for one init, so each test's
/// tree is its own and removed after it.
fn test_cgroup() -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    format!(
        "ninelives-test-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// A console line with its colour codes (`ESC [ ... m`) taken out.
fn strip_colour(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn sudo(args: &[&str]) -> std::process::Output {
    Command::new("sudo")
        .arg("-n")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

struct Pid1 {
    child: Child,
    lines: Receiver<String>,
    seen: Vec<String>,
    /// The console banner's identity line, which comes once, before any
    /// record (init.md, "Console banner").
    banner: Option<String>,
    /// The init's pid outside its namespace.
    pid: u32,
    /// Its cgroup namespace's root, on the host.
    cgroup: String,
}

impl Pid1 {
    /// Starts the init and waits for its ready line.
    fn start() -> Pid1 {
        let mut init = Pid1::spawn(&["/dev", "/sys", "/proc"]);
        init.expect(|l| l.contains(BOOTED));
        init
    }

    /// Starts the init, with the image's config, after unmounting `unmount`
    /// in its namespace.
    fn spawn(unmount: &[&str]) -> Pid1 {
        Pid1::spawn_with(Some(&image_config()), unmount)
    }

    /// Starts the init after putting `config` at the path it reads (none
    /// when `None`) and unmounting `unmount` in its namespace. `exec` keeps
    /// the shell's pid, so the init is still PID 1.
    ///
    /// Beside it go the seccomp programs the test services name, one
    /// instruction each, and `link.bpf`, a symlink to one of them: a
    /// launcher reads its program at fork, and loads none until the start
    /// loop exists. The compiled filters go there too ([`filters`]).
    ///
    /// The config goes on a tmpfs mounted in the namespace only, so the
    /// host's files are untouched; `mkdir -p` does leave an empty
    /// /usr/lib/ninelives on the host when it has none, because a mount
    /// point has to exist.
    ///
    /// The init sets the host name and brings loopback up, so it gets its
    /// own UTS namespace, and its own network namespace when the host's
    /// /sys is unmounted. sysfs belongs to a network namespace: in a new
    /// one the init's /sys mount would no longer meet the host's and fail,
    /// which the tests that keep the host's /sys rely on. Those stop at
    /// that mount, before loopback, so the host's network is untouched.
    ///
    /// The init writes its cgroup tree from its cgroup2 root, so it gets a
    /// cgroup namespace whose root is a new, empty group on the host: the
    /// shell moves itself into that group, enters a new cgroup namespace
    /// there, and moves on into a child of it, since a group that holds a
    /// process cannot pass controllers down. The init then sees itself in
    /// `/leaf` and writes everything else under its own root. `Drop`
    /// removes the group.
    fn spawn_with(config: Option<&str>, unmount: &[&str]) -> Pid1 {
        let host = host_cgroup2().expect("checked by root_available");
        let cgroup = format!("{host}/{}", test_cgroup());
        let mut namespaces = vec!["--pid", "--fork", "--mount", "--uts"];
        if unmount.contains(&"/sys") {
            namespaces.push("--net");
        }
        let rest = format!(
            "cg=$1; cfg=$2; shift 2; \
             mkdir \"$cg/leaf\" && echo 0 > \"$cg/leaf/cgroup.procs\" && \
             mkdir -p /usr/lib/ninelives && \
             mount -t tmpfs -o mode=0755,size=1m tmpfs /usr/lib/ninelives && \
             if [ -n \"$cfg\" ]; then printf '%s' \"$cfg\" > /usr/lib/ninelives/init.toml; fi && \
             mkdir /usr/lib/ninelives/seccomp && \
             for p in one time; do printf '{PROGRAM}' > /usr/lib/ninelives/seccomp/$p.bpf; done && \
             ln -s one.bpf /usr/lib/ninelives/seccomp/link.bpf && \
             cp -r {filters} /usr/lib/ninelives/filters && \
             umount -l \"$@\" && exec {INIT}",
            filters = filters()
        );
        let script = "cg=$1; rest=$2; shift 2; \
             mkdir \"$cg\" && echo 0 > \"$cg/cgroup.procs\" && \
             exec unshare --cgroup -- /bin/sh -c \"$rest\" sh \"$cg\" \"$@\"";
        let mut child = Command::new("sudo")
            .args(["-n", "unshare"])
            .args(&namespaces)
            .args([
                "--propagation",
                "private",
                "--kill-child",
                "--",
                "/bin/sh",
                "-c",
                script,
                "sh",
                &cgroup,
                &rest,
                config.unwrap_or(""),
            ])
            .args(unmount)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                // sudo may relay through a pty, which ends lines with \r\n.
                if tx.send(line.trim_end_matches('\r').to_owned()).is_err() {
                    return;
                }
            }
        });
        let pid = find_namespace_init(child.id());
        Pid1 {
            child,
            lines,
            seen: Vec::new(),
            banner: None,
            pid,
            cgroup,
        }
    }

    /// The next line matching `pred`. Every line must be one record, but
    /// for the banner before the first.
    fn expect(&mut self, pred: impl Fn(&str) -> bool) -> String {
        self.expect_within(TIMEOUT, pred)
    }

    /// The same, for a line that may come later than `TIMEOUT`.
    fn expect_within(&mut self, timeout: Duration, pred: impl Fn(&str) -> bool) -> String {
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(line) if self.seen.is_empty() && self.banner.is_none() => {
                    // If sudo relays through a pty, the init sees a terminal
                    // and colours the line; without the codes it is the same.
                    let plain = strip_colour(&line);
                    assert!(
                        plain.starts_with("ninelives  "),
                        "not a record or the banner: {line:?}"
                    );
                    self.banner = Some(plain);
                }
                Ok(line) => {
                    assert!(
                        line.starts_with("ninelives-init {") && line.ends_with('}'),
                        "not a record: {line:?}"
                    );
                    self.seen.push(line.clone());
                    if pred(&line) {
                        return line;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!(
                        "no matching line; saw:\n{}\n{}",
                        self.seen.join("\n"),
                        self.diagnose()
                    )
                }
            }
        }
    }

    /// What the init is doing, for a failure message.
    fn diagnose(&mut self) -> String {
        let mut out = format!("exited: {:?}\n", self.child.try_wait());
        for file in ["status", "wchan", "stack", "mountinfo"] {
            let o = sudo(&["cat", &format!("/proc/{}/{file}", self.pid)]);
            out += &format!("--- {file}\n{}\n", String::from_utf8_lossy(&o.stdout));
        }
        let o = sudo(&["ls", "-l", &format!("/proc/{}/fd", self.pid)]);
        out += &format!("--- fd\n{}", String::from_utf8_lossy(&o.stdout));
        out
    }

    fn signal(&self, name: &str) {
        let out = sudo(&["kill", "-s", name, &self.pid.to_string()]);
        assert!(out.status.success(), "kill -s {name}: {out:?}");
    }

    /// Runs a shell command inside the init's namespaces.
    fn nsenter(&self, script: &str) -> std::process::Output {
        sudo(&[
            "nsenter",
            "-t",
            &self.pid.to_string(),
            "-p",
            "-m",
            "-C",
            "-u",
            "-n",
            "--",
            "/bin/sh",
            "-c",
            script,
        ])
    }

    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < deadline, "the init did not stop");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Pid1 {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = sudo(&["kill", "-s", "KILL", &self.pid.to_string()]);
            let _ = self.child.wait();
        }
        // The namespace's processes are gone once its init is, but a group
        // can be removed only after the kernel has let them go, and only
        // from the leaves up.
        let _ = sudo(&[
            "sh",
            "-c",
            "i=0; while [ -d \"$1\" ] && [ $i -lt 100 ]; do \
             find \"$1\" -depth -type d -exec rmdir {} + 2>/dev/null; \
             i=$((i+1)); sleep 0.05; done",
            "sh",
            &self.cgroup,
        ]);
    }
}

/// The descendant of `ancestor` that is PID 1 in its own namespace.
fn find_namespace_init(ancestor: u32) -> u32 {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        let procs = processes();
        let mut tree: HashSet<u32> = HashSet::from([ancestor]);
        // Parents have lower pids only usually, so iterate to a fixed point.
        loop {
            let before = tree.len();
            for (pid, p) in &procs {
                if tree.contains(&p.ppid) {
                    tree.insert(*pid);
                }
            }
            if tree.len() == before {
                break;
            }
        }
        if let Some(pid) = tree
            .iter()
            .find(|pid| procs.get(pid).is_some_and(|p| p.nspid_is_init))
        {
            return *pid;
        }
        assert!(Instant::now() < deadline, "no namespace init appeared");
        thread::sleep(Duration::from_millis(20));
    }
}

struct Proc {
    ppid: u32,
    state: char,
    nspid_is_init: bool,
}

fn processes() -> HashMap<u32, Proc> {
    let mut out = HashMap::new();
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) else {
            continue;
        };
        let Ok(status) = std::fs::read_to_string(entry.path().join("status")) else {
            continue;
        };
        let field = |name: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(name))
                .map(str::trim)
                .unwrap_or("")
        };
        let nspid: Vec<&str> = field("NSpid:").split_whitespace().collect();
        out.insert(
            pid,
            Proc {
                ppid: field("PPid:").parse().unwrap_or(0),
                state: field("State:").chars().next().unwrap_or('?'),
                nspid_is_init: nspid.len() >= 2 && nspid.last() == Some(&"1"),
            },
        );
    }
    out
}

fn powered_off(status: ExitStatus) -> bool {
    status.signal() == Some(SIGINT) || status.code() == Some(128 + SIGINT)
}

fn restarted(status: ExitStatus) -> bool {
    status.signal() == Some(SIGHUP) || status.code() == Some(128 + SIGHUP)
}

#[test]
fn refuses_to_run_unless_pid_1() {
    let out = Command::new(INIT).output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("runs only as PID 1"));
    assert!(out.stdout.is_empty());
}

#[test]
fn boots_and_powers_off_on_sigusr2() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    let banner = init
        .banner
        .clone()
        .expect("the banner comes before the first record");
    let fields: Vec<&str> = banner.split_whitespace().collect();
    assert_eq!(fields.len(), 6, "{banner}");
    assert_eq!((fields[0], fields[3]), ("ninelives", "linux"), "{banner}");
    let booting = init.seen[0].clone();
    assert!(booting.contains(r#""machine":"booting""#), "{booting}");
    assert!(!booting.contains(r#""boot":null"#), "{booting}");
    // The devtmpfs here is the host's, and so is any /dev/watchdog in it:
    // the init in a namespace leaves it alone, or the host would reset.
    assert!(
        init.seen.iter().any(|l| {
            l.contains(r#""step":"watchdog""#) && l.contains(r#""result":"not the machine's init""#)
        }),
        "{:?}",
        init.seen
    );

    // The kernel log is the host's here, opened as root before the drop.
    assert!(
        init.seen.iter().any(|l| {
            l.contains(r#""step":"kernel log""#) && l.contains(r#""result":"reading""#)
        }),
        "{:?}",
        init.seen
    );

    init.signal("USR2");
    init.expect(|l| l.contains(r#""signal":12,"action":"poweroff""#));
    init.expect(|l| l.contains(r#""step":"shutdown","result":""#));
    init.expect(|l| l.contains(r#""step":"sync","result":"done""#));
    init.expect(|l| l.contains(r#""action":"poweroff","step":"reboot""#));
    let status = init.wait();
    // I1: the only way out was reboot(2).
    assert!(powered_off(status), "{status:?}");
}

/// Step 4 with no data partition on the root's disk: the failure is
/// recorded while booting, within the 1 s wait, and the machine comes up
/// `degraded` with the reason, never `up`, and mounts nothing.
#[test]
fn without_the_data_partition_the_machine_is_degraded_and_says_why() {
    if !root_available() {
        return;
    }
    let started = Instant::now();
    let mut init = Pid1::start();
    // The wait, the rest of boot and the harness, with room to spare.
    assert!(started.elapsed() < Duration::from_secs(20));
    let step = |l: &str| {
        l.contains(r#""step":"data partition: root disk""#)
            || l.contains(r#""step":"data partition: not found""#)
    };
    let booting = init
        .seen
        .iter()
        .find(|l| step(l))
        .cloned()
        .unwrap_or_default();
    assert!(
        booting.contains(r#""machine":"booting""#),
        "{:?}",
        init.seen
    );
    let last = init.seen.last().cloned().unwrap_or_default();
    assert!(last.contains(BOOTED) && step(&last), "{last}");
    assert!(!init.seen.iter().any(|l| l.contains(r#""machine":"up""#)));
    let out = sudo(&["cat", &format!("/proc/{}/mountinfo", init.pid)]);
    let mountinfo = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(!mountinfo.contains(" /var/lib/ninelives "), "{mountinfo}");
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

#[test]
fn sigterm_and_sigint_reboot() {
    if !root_available() {
        return;
    }
    for (name, signo) in [("TERM", 15), ("INT", 2)] {
        let mut init = Pid1::start();
        init.signal(name);
        init.expect(|l| l.contains(&format!(r#""signal":{signo},"action":"reboot""#)));
        init.expect(|l| l.contains(r#""action":"reboot","step":"reboot""#));
        let status = init.wait();
        assert!(restarted(status), "SIG{name}: {status:?}");
    }
}

#[test]
fn other_signals_are_recorded_and_ignored() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    for (name, signo) in [("HUP", 1), ("USR1", 10), ("QUIT", 3)] {
        init.signal(name);
        init.expect(|l| {
            l.contains(&format!(
                r#""machine":"degraded","signal":{signo},"action":"ignored""#
            ))
        });
    }
    assert!(init.child.try_wait().unwrap().is_none());
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// I2: orphans are reparented to the init and reaped at once.
#[test]
fn i2_orphans_are_reaped_promptly() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    // The shell exits at once, so its three children become the init's. They
    // let go of the output pipe, so the watch below covers their exits.
    let out = init.nsenter("for i in 1 2 3; do sleep 0.3 </dev/null >/dev/null 2>&1 & done");
    assert!(out.status.success(), "{out:?}");

    // Watch for zombies of the init for a second, polling every 10 ms. None
    // may be seen in two polls 100 ms or more apart.
    let mut first_seen: HashMap<u32, Instant> = HashMap::new();
    let end = Instant::now() + Duration::from_secs(1);
    while Instant::now() < end {
        for (pid, p) in processes() {
            if p.ppid == init.pid && p.state == 'Z' {
                let since = *first_seen.entry(pid).or_insert_with(Instant::now);
                assert!(
                    since.elapsed() < Duration::from_millis(100),
                    "zombie {pid} outlived 100 ms"
                );
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
    let children = processes()
        .into_values()
        .filter(|p| p.ppid == init.pid)
        .count();
    assert_eq!(children, 0, "the init still has children");

    init.signal("USR2");
    init.expect(|l| l.contains(r#""action":"poweroff","step":"reboot","orphans_reaped":3"#));
    assert!(powered_off(init.wait()));
}

/// The mounts in init.md's step 1, with their options, and step 7's
/// read-only /proc/sys (I19).
#[test]
fn mounts_match_init_md_and_proc_sys_is_read_only() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    let out = sudo(&["cat", &format!("/proc/{}/mountinfo", init.pid)]);
    assert!(out.status.success(), "{out:?}");
    let mountinfo = String::from_utf8(out.stdout).unwrap();

    // The last entry for a mount point is the one on top.
    let top = |target: &str| -> (Vec<String>, String, Vec<String>) {
        let line = mountinfo
            .lines()
            .rfind(|l| l.split(' ').nth(4) == Some(target))
            .unwrap_or_else(|| panic!("{target} is not mounted:\n{mountinfo}"));
        let (left, right) = line.split_once(" - ").unwrap();
        let opts = left.split(' ').nth(5).unwrap();
        let mut right = right.split(' ');
        let fstype = right.next().unwrap().to_owned();
        let superopts = right.nth(1).unwrap_or("");
        (
            opts.split(',').map(str::to_owned).collect(),
            fstype,
            superopts.split(',').map(str::to_owned).collect(),
        )
    };
    let has = |set: &[String], want: &[&str]| want.iter().all(|w| set.iter().any(|s| s == w));

    // tmpfs leaves its default mode, 1777, out of mountinfo, so /tmp's is
    // not listed.
    for (target, fstype, opts, superopts) in [
        (
            "/proc",
            "proc",
            &["nosuid", "nodev", "noexec"][..],
            &["hidepid=invisible", "gid=902"][..],
        ),
        ("/sys", "sysfs", &["nosuid", "nodev", "noexec"], &[]),
        ("/dev", "devtmpfs", &["nosuid", "noexec"], &[]),
        (
            "/sys/fs/cgroup",
            "cgroup2",
            &["nosuid", "nodev", "noexec"],
            &["nsdelegate", "memory_recursiveprot"],
        ),
        (
            "/run",
            "tmpfs",
            &["nosuid", "nodev", "noexec"],
            &["mode=755", "size=16384k"],
        ),
        (
            "/tmp",
            "tmpfs",
            &["nosuid", "nodev", "noexec"],
            &["size=65536k"],
        ),
        (
            "/proc/sys",
            "proc",
            &["ro", "nosuid", "nodev", "noexec"],
            &[],
        ),
    ] {
        let (got_opts, got_type, got_super) = top(target);
        assert_eq!(got_type, fstype, "{target}");
        assert!(has(&got_opts, opts), "{target}: {got_opts:?}");
        assert!(has(&got_super, superopts), "{target}: {got_super:?}");
        if target == "/dev" {
            assert!(!got_opts.iter().any(|o| o == "nodev"), "/dev: {got_opts:?}");
        }
    }

    // Writing a sysctl's own value back is harmless even if this test fails.
    let out =
        init.nsenter("v=$(cat /proc/sys/vm/swappiness) && echo \"$v\" > /proc/sys/vm/swappiness");
    assert!(!out.status.success(), "a sysctl write succeeded");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Read-only file system"),
        "{out:?}"
    );

    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// A failed early mount: `emergency` with the step and errno, nothing marked
/// up, /proc/sys still locked because /proc was mounted (I19), and a stop
/// request still powers off.
#[test]
fn a_failed_mount_is_an_emergency_that_still_locks_and_stops() {
    if !root_available() {
        return;
    }
    // The host's sysfs stays, so mounting /sys fails with EBUSY.
    let mut init = Pid1::spawn(&["/dev", "/proc"]);
    let line = init.expect(|l| l.contains(r#""machine":"emergency""#));
    assert!(
        line.contains(r#""step":"mount /sys","error":"EBUSY""#),
        "{line}"
    );
    assert!(
        !init
            .seen
            .iter()
            .any(|l| l.contains(r#""machine":"up""#) || l.contains(BOOTED))
    );

    let out =
        init.nsenter("v=$(cat /proc/sys/vm/swappiness) && echo \"$v\" > /proc/sys/vm/swappiness");
    assert!(!out.status.success(), "a sysctl write succeeded");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Read-only file system"),
        "{out:?}"
    );

    init.signal("USR2");
    init.expect(|l| l.contains(r#""action":"poweroff","step":"reboot""#));
    assert!(powered_off(init.wait()));
}

/// Steps 2 and 3: without its config the machine is `emergency`, names the
/// step and errno, mounts nothing the config would name, and still stops.
#[test]
fn a_missing_config_is_an_emergency() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::spawn_with(None, &["/dev", "/sys", "/proc"]);
    let line = init.expect(|l| l.contains(r#""machine":"emergency""#));
    assert!(
        line.contains(r#""step":"read config","error":"ENOENT""#),
        "{line}"
    );
    let out = init.nsenter("grep -c ' /tmp ' /proc/self/mountinfo || true");
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "0", "{out:?}");
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// A config that fails its checks is refused at boot with its first
/// problem on the console, as `init check` would refuse it.
#[test]
fn an_invalid_config_is_an_emergency_that_names_a_problem() {
    if !root_available() {
        return;
    }
    let bad = image_config().replace("noexec,size=64m", "exec,size=64m");
    let mut init = Pid1::spawn_with(Some(&bad), &["/dev", "/sys", "/proc"]);
    let line = init.expect(|l| l.contains(r#""step":"check config""#));
    assert!(line.contains("mount flag the init does not set"), "{line}");
    let line = init.expect(|l| l.contains(r#""machine":"emergency""#));
    assert!(
        line.contains(r#""step":"check config","error":"EINVAL""#),
        "{line}"
    );
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// What `/proc/<pid>/status` says about a process, read as root.
fn status(pid: u32) -> HashMap<String, String> {
    let out = sudo(&["cat", &format!("/proc/{pid}/status")]);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        .collect()
}

/// S24, I17: PID 1 is not root after boot and keeps only CAP_KILL and
/// CAP_SYS_BOOT, permitted. The kernel's own view, not the init's.
#[test]
fn pid1_drops_root_and_keeps_two_capabilities() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    let status = status(init.pid);
    assert_eq!(status["Uid"], "900\t900\t900\t900", "{status:?}");
    assert_eq!(status["Gid"], "900\t900\t900\t900", "{status:?}");
    assert_eq!(status["Groups"], "", "{status:?}");
    assert_eq!(status["CapPrm"], "0000000000400020", "{status:?}");
    assert_eq!(status["CapEff"], "0000000000000000", "{status:?}");
    assert_eq!(status["CapInh"], "0000000000000000", "{status:?}");
    assert_eq!(status["CapAmb"], "0000000000000000", "{status:?}");
    assert_eq!(status["CapBnd"], "0000000000400020", "{status:?}");
    assert_eq!(status["NoNewPrivs"], "1", "{status:?}");

    let drop = init
        .seen
        .iter()
        .find(|l| l.contains(r#""step":"drop root""#))
        .unwrap();
    assert!(drop.contains(r#""uid":[900,900,900]"#), "{drop}");
    assert!(drop.contains(r#""securebits":207"#), "{drop}");
    assert!(drop.contains(r#""dumpable":0"#), "{drop}");

    // Step 6: every thread of PID 1, the loop's and the worker's, is held
    // to its one filter, loaded once the worker ran.
    assert!(
        init.seen
            .iter()
            .any(|l| l.contains(r#""step":"drop: seccomp","result":"loaded""#)),
        "{:?}",
        init.seen
    );
    let out = sudo(&[
        "sh",
        "-c",
        &format!("grep -h '^Seccomp' /proc/{}/task/*/status", init.pid),
    ]);
    let lines = String::from_utf8_lossy(&out.stdout).into_owned();
    let modes = lines.lines().filter(|l| l.starts_with("Seccomp:")).count();
    assert!(modes >= 2, "{lines}");
    assert!(
        lines
            .lines()
            .all(|l| l == "Seccomp:\t2" || l == "Seccomp_filters:\t1"),
        "{lines}"
    );

    // The drop leaves a PID 1 that can still reboot: reboot(2) needs the
    // capability it raises for the call.
    init.signal("USR2");
    init.expect(|l| l.contains(r#""action":"poweroff","step":"reboot""#));
    assert!(powered_off(init.wait()));
}

/// The drop happens in an emergency too: no root PID 1, whatever failed.
#[test]
fn an_emergency_machine_has_dropped_root_as_well() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::spawn(&["/dev", "/proc"]);
    init.expect(|l| l.contains(r#""machine":"emergency""#));
    assert!(
        init.seen
            .iter()
            .any(|l| l.contains(r#""step":"drop root""#)),
        "{:?}",
        init.seen
    );
    assert_eq!(status(init.pid)["Uid"], "900\t900\t900\t900");
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// Step 7: the host name, loopback and the core limit, set as root before
/// the drop and seen from the init's own namespaces. The UTS and network
/// namespaces keep the host's name and interfaces untouched.
#[test]
fn the_host_name_loopback_and_core_limit_are_set() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::start();
    let out = init.nsenter("cat /proc/sys/kernel/hostname /sys/class/net/lo/flags");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("ninelives"), "{out:?}");
    let flags = lines.next().and_then(|f| f.strip_prefix("0x")).unwrap();
    assert_eq!(u32::from_str_radix(flags, 16).unwrap() & 1, 1, "lo is down");

    let limits = sudo(&["cat", &format!("/proc/{}/limits", init.pid)]);
    let core = String::from_utf8_lossy(&limits.stdout)
        .lines()
        .find(|l| l.starts_with("Max core file size"))
        .map(|l| {
            l.split_whitespace()
                .skip(4)
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap();
    assert_eq!(core, "0 0");

    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// The image's config with one service, for the cgroup tree.
fn config_with_a_service() -> String {
    format!(
        "{}\n\
         [[service]]\n\
         name = \"one\"\n\
         roles = [\"core\", \"storage\", \"worker\"]\n\
         phase = 2\n\
         kind = \"long-running\"\n\
         exec = [\"/usr/bin/one\"]\n\
         uid = 1001\n\
         gid = 1001\n\
         seccomp = \"/usr/lib/ninelives/seccomp/one.bpf\"\n\
         landlock = {{ execute = [\"/usr\"], read = [\"/usr\"] }}\n\
         stop_timeout_s = 10\n\
         cgroup = {{ cpu_weight = 200, memory_min = \"0\", memory_low = \"16M\", \
         memory_max = \"64M\", io_weight = 100, pids_max = 16 }}\n",
        image_config()
    )
}

/// Step 6: the tree is written as root before the drop, with each limit and
/// owner, and PID 1 ends up in its own group. Read from the init's own
/// cgroup namespace, where its root is the test's group.
#[test]
fn the_cgroup_tree_is_written_and_the_init_moves_into_it() {
    if !root_available() {
        return;
    }
    let mut init = Pid1::spawn_with(Some(&config_with_a_service()), &["/dev", "/sys", "/proc"]);
    // The host's disk and cgroup root are not the namespace's to change.
    init.expect(|l| {
        l.contains(r#""step":"iocost""#) && l.contains(r#""result":"not the machine's init""#)
    });
    init.expect(|l| l.contains(BOOTED));
    let g = "/sys/fs/cgroup/ninelives/system/one";
    let out = init.nsenter(&format!(
        "cat /proc/1/cgroup {g}/cpu.weight {g}/memory.low {g}/memory.max {g}/pids.max \
         /sys/fs/cgroup/ninelives/memory.low {g}/run/memory.oom.group && \
         stat -c %u {g}/cgroup.procs {g}/run/cgroup.procs {g}/launcher/cgroup.procs \
         {g}/run/cgroup.kill {g}/memory.max"
    ));
    assert!(out.status.success(), "{out:?}");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(
        text.lines().collect::<Vec<_>>(),
        [
            "0::/ninelives/init",
            "200",
            "16777216",
            "67108864",
            "16",
            // The sum of its children's.
            "16777216",
            "1",
            "1001",
            "1001",
            "900",
            "900",
            "0",
        ],
        "{out:?}"
    );
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// A second service, the one that may hold `CAP_SYS_TIME`, and one of the
/// two that start without the data partition. The host's `sleep` stands in
/// for its program.
const TIME_SERVICE: &str = "\n\
    [[service]]\n\
    name = \"time\"\n\
    roles = [\"core\", \"storage\", \"worker\"]\n\
    phase = 1\n\
    kind = \"long-running\"\n\
    exec = [\"/usr/bin/sleep\", \"1000\"]\n\
    uid = 1002\n\
    gid = 1002\n\
    ambient = [\"CAP_SYS_TIME\"]\n\
    seccomp = \"/usr/lib/ninelives/seccomp/time.bpf\"\n\
    landlock = { read = [\"/usr\"], execute = [\"/usr\"] }\n\
    stop_timeout_s = 5\n\
    cgroup = { cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
    memory_max = \"64M\", io_weight = 100, pids_max = 16 }\n";

/// On a machine with no hypervisor clock the service whose sandbox names it
/// is not started and has no launcher, which its record says in place of a
/// failure; the next service in the config still gets its own launcher and
/// runs. Skipped where the machine under the test has that clock; another
/// one, as Hyper-V's, is not given either.
#[test]
fn without_a_hypervisor_clock_the_time_service_is_not_started() {
    let clock = std::fs::read_to_string("/sys/class/ptp/ptp0/clock_name");
    if !root_available() || clock.is_ok_and(|name| name == "KVM virtual PTP\n") {
        return;
    }
    let landlock = "landlock = { read = [\"/usr\"], execute = [\"/usr\"]";
    let time = TIME_SERVICE.replace(landlock, &format!("{landlock}, devices = [\"/dev/ptp0\"]"));
    assert_ne!(time, TIME_SERVICE);
    let network = TIME_SERVICE
        .replace("\"time\"", "\"network\"")
        .replace("1002", "1003")
        .replace("\"CAP_SYS_TIME\"", "\"CAP_NET_ADMIN\"");
    let config = format!("{}{time}{network}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    let ptp = init.expect(|l| l.contains(r#""step":"ptp device""#));
    assert!(!ptp.contains(r#""result":"given""#), "{ptp}");
    init.expect(|l| {
        l.contains(
            r#""service":"time","step":"launcher","result":"not forked: no hypervisor clock""#,
        )
    });
    init.expect(|l| l.contains(r#""service":"network""#) && l.contains(r#""state":"running""#));
    assert_eq!(launcher_of(&init, "network").len(), 1);
    assert!(launcher_of(&init, "time").is_empty());
    init.signal("USR2");
    init.expect(|l| l.contains(r#""service":"network""#) && l.contains(r#""state":"stopped""#));
    let states: Vec<_> = init
        .seen
        .iter()
        .filter(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"#))
        .collect();
    assert!(states.is_empty(), "{states:?}");
    assert!(powered_off(init.wait()));
}

/// The pids in a service's `launcher/` group under this init's own root:
/// its launcher, while it runs. Other tests run inits with services of
/// the same name at the same time, so the path is matched from the test's
/// group, as the host's cgroup namespace shows it.
fn launcher_of(init: &Pid1, name: &str) -> Vec<u32> {
    let root = init.cgroup.rsplit('/').next().unwrap_or_default();
    let path = format!("/{root}/ninelives/system/{name}/launcher");
    processes()
        .into_keys()
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .is_ok_and(|c| c.trim_end().ends_with(&path))
        })
        .collect()
}

/// Waits up to five seconds for `check`, so a test does not race the loop.
fn eventually(check: impl Fn() -> bool) -> bool {
    for _ in 0..50 {
        if check() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    false
}

/// Step 9: each service's launcher, forked as root before the drop, sits
/// in its own `launcher/` group at its service's ids, with only that
/// service's capabilities, -1000 for the OOM killer, not dumpable, under
/// one seccomp filter (its own, built from the service's program), and only
/// its socket, its three files and its ruleset open. The kernel's own view.
/// It reports `up` from inside that filter, so the filter lets it talk.
/// Without the data partition only `time` runs this boot, so the loop drops
/// the other launcher, which exits.
#[test]
fn each_launcher_drops_to_its_services_ids_in_its_group() {
    if !root_available() {
        return;
    }
    let config = format!("{}{TIME_SERVICE}", config_with_a_service());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| l.contains(BOOTED));
    for name in ["one", "time"] {
        assert!(
            init.seen
                .iter()
                .any(|l| l.contains(&format!(r#""service":"{name}""#))
                    && l.contains(r#""step":"launcher""#)
                    && l.contains(r#""result":"up""#)),
            "{name}: {:?}",
            init.seen
        );
    }

    assert!(
        eventually(|| launcher_of(&init, "one").is_empty()),
        "one's launcher stayed"
    );
    // After its start: it holds the same fds again once `started` is sent.
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"running""#));
    let launchers = launcher_of(&init, "time");
    assert_eq!(launchers.len(), 1, "{launchers:?}");
    for pid in launchers {
        let status = status(pid);
        let (name, uid, caps) = match status["Uid"].as_str() {
            "1002\t1002\t1002\t1002" => ("time", "1002", "0000000002000000"),
            other => panic!("launcher {pid} at uid {other}: {status:?}"),
        };
        assert_eq!(status["Gid"], format!("{uid}\t{uid}\t{uid}\t{uid}"));
        assert_eq!(status["Groups"], "", "{status:?}");
        assert_eq!(status["CapPrm"], caps, "{status:?}");
        assert_eq!(status["CapInh"], caps, "{status:?}");
        assert_eq!(status["CapEff"], "0000000000000000", "{status:?}");
        assert_eq!(status["CapAmb"], "0000000000000000", "{status:?}");
        assert_eq!(status["CapBnd"], caps, "{status:?}");
        assert_eq!(status["NoNewPrivs"], "1", "{status:?}");
        assert_eq!(status["Seccomp"], "2", "{status:?}");
        assert_eq!(status["Seccomp_filters"], "1", "{status:?}");

        let out = sudo(&[
            "sh",
            "-c",
            "cat /proc/$1/cgroup /proc/$1/oom_score_adj && stat -c %u /proc/$1/status \
             && ls /proc/$1/fd | wc -l",
            "sh",
            &pid.to_string(),
        ]);
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines[0].ends_with(&format!("/ninelives/system/{name}/launcher")),
            "{text}"
        );
        // -1000, and the minimum that lets it write -1000 again after each
        // start without a capability.
        assert_eq!(lines[1], "-1000", "{text}");
        // Not dumpable: the kernel gives its /proc entries to root.
        assert_eq!(lines[2], "0", "{text}");
        // /dev/null as fds 0 to 2, the socket, the run/ group,
        // oom_score_adj and the service's Landlock ruleset.
        assert_eq!(lines[3].trim(), "7", "{text}");
    }

    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// #48: without the data partition the time service starts. Its launcher
/// clones it into its `run/` group as PID 1's child, PID 1 checks the pidfd
/// and sends `go`, the program runs at the service's ids with its one
/// capability, and the ordered shutdown stops it before the power-off.
#[test]
fn the_time_service_runs_and_is_stopped_at_shutdown() {
    if !root_available() {
        return;
    }
    let config = format!("{}{TIME_SERVICE}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"starting""#));
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"running""#));

    let main: Vec<u32> = processes()
        .into_iter()
        .filter(|(_, p)| p.ppid == init.pid)
        .map(|(pid, _)| pid)
        .filter(|pid| {
            std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
                .is_ok_and(|c| c.trim_end().ends_with("/ninelives/system/time/run"))
        })
        .collect();
    assert_eq!(main.len(), 1, "{main:?}");
    let status = status(main[0]);
    assert_eq!(status["Uid"], "1002\t1002\t1002\t1002", "{status:?}");
    assert_eq!(status["CapAmb"], "0000000002000000", "{status:?}");
    assert_eq!(status["CapEff"], "0000000002000000", "{status:?}");
    assert_eq!(status["NoNewPrivs"], "1", "{status:?}");

    // The state snapshot follows the records: written by PID 1's uid,
    // readable by all, with the time service running.
    let snapshot = || {
        let out = init.nsenter(
            "stat -c '%u %a' /run/ninelives/init/state.json && \
             cat /run/ninelives/init/state.json",
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    assert!(
        eventually(|| snapshot().contains(r#""time":"running""#)),
        "{}",
        snapshot()
    );
    let seen = snapshot();
    assert!(seen.starts_with("900 644\n{\"v\":1,"), "{seen}");
    assert!(seen.contains(r#""machine":""#), "{seen}");
    assert!(seen.contains(r#""longest_iteration_us":"#), "{seen}");

    init.signal("USR2");
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"stopped""#));
    // Final step 1 killed every group, the time launcher's included, as
    // PID 1's own uid: no group failed, and the launcher it killed was not
    // heard as lost.
    init.expect(|l| l.contains(r#""step":"shutdown""#) && l.contains(r#""result":"clean""#));
    assert!(
        !init
            .seen
            .iter()
            .any(|l| l.contains(r#""step":"group kill""#) || l.contains("launcher lost")),
        "{}",
        init.seen.join("\n")
    );
    assert!(powered_off(init.wait()));
}

/// #48: a service's stdout and stderr go to PID 1 through its output pipe,
/// never to the console. A service that writes without pause fills what
/// PID 1 holds, which is recorded once, and the loop stays responsive.
#[test]
fn a_service_that_floods_its_output_cannot_stall_the_init() {
    if !root_available() {
        return;
    }
    let flood = TIME_SERVICE.replace(r#""/usr/bin/sleep", "1000""#, r#""/usr/bin/yes""#);
    assert_ne!(flood, TIME_SERVICE);
    let config = format!("{}{flood}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"running""#));
    init.expect(|l| {
        l.contains(r#""service":"time""#)
            && l.contains(r#""step":"output""#)
            && l.contains(r#""result":"held output full""#)
    });
    // I14: with the pipe still full, no iteration of the loop has taken
    // 100 ms, as the state snapshot reports it.
    std::thread::sleep(std::time::Duration::from_secs(1));
    let longest = longest_iteration_us(&init);
    assert!(longest < 100_000, "longest iteration {longest} us");
    init.signal("USR2");
    init.expect(|l| l.contains(r#""service":"time""#) && l.contains(r#""state":"stopped""#));
    assert!(powered_off(init.wait()));
    // `expect` refuses any console line that is not a record, so a `y`
    // there would have failed the test already.
    assert_eq!(
        init.seen
            .iter()
            .filter(|l| {
                l.contains(r#""service":"time""#) && l.contains(r#""result":"held output full""#)
            })
            .count(),
        1,
        "{:?}",
        init.seen
    );
}

/// A whole-number field of a record, such as `mono_ms` or `delay_ms`.
fn number(line: &str, key: &str) -> u64 {
    let rest = line
        .split_once(&format!(r#""{key}":"#))
        .unwrap_or_else(|| panic!("no {key} in {line}"))
        .1;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().unwrap_or_else(|_| panic!("{key} in {line}"))
}

/// The state snapshot's longest loop iteration so far, in microseconds.
fn longest_iteration_us(init: &Pid1) -> u64 {
    let out = init.nsenter("cat /run/ninelives/init/state.json");
    let snapshot = String::from_utf8_lossy(&out.stdout).into_owned();
    snapshot
        .split(r#""longest_iteration_us":"#)
        .nth(1)
        .and_then(|rest| rest.split(',').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no longest iteration in {snapshot:?}"))
}

/// Whether `line` is `name`'s record in `state`.
fn service_in(line: &str, name: &str, state: &str) -> bool {
    line.contains(&format!(r#""service":"{name}""#))
        && line.contains(&format!(r#""state":"{state}""#))
}

/// #48, "Restart with backoff": a long-running service that exits is
/// restarted after `min(1 s × 2^(n-1), 30 s)` with ±25% jitter, counted from
/// its exit (I5), and one waiting out a backoff when the stop comes is not
/// started again (I7). The host's `false` exits at once, every time.
///
/// The first instance runs `false` on every kernel. A later one runs it only
/// on a kernel with 8e3599202166, the fix init.md names under "Every restart
/// writes `run/cgroup.kill`": without it the kernel kills each later
/// `CLONE_INTO_CGROUP` child at birth, so the launcher reads end of file
/// before the child's setup and the start ends as `setup`, errno 0. The
/// image's kernel has the fix; a CI runner's may not, so either ending
/// counts here, and the backoff and the stop are checked the same way.
#[test]
fn a_crashed_service_restarts_with_backoff_and_not_after_the_stop() {
    if !root_available() {
        return;
    }
    let crash = TIME_SERVICE.replace(r#""/usr/bin/sleep", "1000""#, r#""/usr/bin/false""#);
    assert_ne!(crash, TIME_SERVICE);
    let config = format!("{}{crash}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    let mut waits = Vec::new();
    for (n, (low, high)) in [(750, 1250), (1500, 2500)].into_iter().enumerate() {
        let exited = init.expect(|l| service_in(l, "time", "exited"));
        let killed_at_birth = n > 0
            && exited.contains(r#""step":"setup""#)
            && exited.contains(r#""error":"errno 0""#);
        if killed_at_birth {
            eprintln!("this kernel kills a killed group's later children: {exited}");
        }
        assert!(
            exited.contains(r#""code":1"#) || killed_at_birth,
            "restart {n}: {exited}"
        );
        let backoff = init.expect(|l| service_in(l, "time", "backoff"));
        let delay = number(&backoff, "delay_ms");
        assert!(
            (low..=high).contains(&delay),
            "restart {n}: {delay} ms outside {low} to {high}: {backoff}"
        );
        let started = init.expect(|l| service_in(l, "time", "starting"));
        let waited = number(&started, "mono_ms").saturating_sub(number(&exited, "mono_ms"));
        waits.push((n, waited, delay));
    }
    // A record is stamped when it is written, not when the loop read its
    // clock. The backoff counts from the iteration's clock reading, which
    // comes before the `exited` record's stamp by at most that iteration's
    // own work, and the state snapshot keeps the longest. Allow that, and
    // one more millisecond for the rounding of both stamps.
    let longest_ms = longest_iteration_us(&init).div_ceil(1000);
    for (n, waited, delay) in waits {
        assert!(
            waited.saturating_add(1).saturating_add(longest_ms) >= delay,
            "restart {n}: started {waited} ms after the exit, wanted {delay} \
             less the longest iteration, {longest_ms} ms"
        );
    }
    // The third exit waits about 4 s, the stop comes inside that wait.
    init.expect(|l| service_in(l, "time", "backoff"));
    init.signal("USR2");
    init.expect(|l| service_in(l, "time", "stopped"));
    init.expect(|l| l.contains(r#""step":"shutdown""#) && l.contains(r#""result":"clean""#));
    assert!(powered_off(init.wait()));
    let stopped = init
        .seen
        .iter()
        .position(|l| service_in(l, "time", "stopped"))
        .unwrap();
    assert!(
        !init.seen[stopped..]
            .iter()
            .any(|l| service_in(l, "time", "starting")),
        "started after the stop:\n{}",
        init.seen.join("\n")
    );
}

/// #48, "Ordered shutdown": a service that ignores `SIGTERM` gets its
/// `stop_timeout_s`, 5 s here, is then killed with its whole group, and the
/// shutdown still ends in a power-off, recorded as forced. `trap '' TERM`
/// ignores the signal and `exec` keeps it ignored in `sleep`, the service's
/// main process.
#[test]
fn a_service_that_ignores_sigterm_is_killed_at_its_deadline() {
    if !root_available() {
        return;
    }
    let deaf = TIME_SERVICE.replace(
        r#""/usr/bin/sleep", "1000""#,
        r#""/usr/bin/sh", "-c", "trap '' TERM; exec /usr/bin/sleep 1000""#,
    );
    assert_ne!(deaf, TIME_SERVICE);
    let config = format!("{}{deaf}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| service_in(l, "time", "running"));
    // The trap is set before `exec`, and the shell runs both at once; give
    // it the moment that takes before the stop.
    thread::sleep(Duration::from_millis(500));
    init.signal("USR2");
    let stopping = init.expect(|l| service_in(l, "time", "stopping"));
    let killed = init.expect(|l| service_in(l, "time", "killed-at-deadline"));
    let after = number(&killed, "mono_ms").saturating_sub(number(&stopping, "mono_ms"));
    assert!(
        (4999..8000).contains(&after),
        "killed {after} ms after SIGTERM, wanted 5000 or a little more"
    );
    let exited = init.expect(|l| service_in(l, "time", "exited"));
    assert!(exited.contains(r#""signal":"#), "{exited}");
    init.expect(|l| service_in(l, "time", "stopped"));
    init.expect(|l| l.contains(r#""step":"shutdown""#) && l.contains(r#""result":"forced""#));
    assert!(powered_off(init.wait()));
}

/// A phase 0 service, as the firewall is, that runs `exec`.
fn phase_0_service(exec: &str) -> String {
    format!(
        "\n\
        [[service]]\n\
        name = \"zero\"\n\
        roles = [\"core\", \"storage\", \"worker\"]\n\
        phase = 0\n\
        kind = \"once\"\n\
        exec = [\"{exec}\"]\n\
        uid = 1003\n\
        gid = 1003\n\
        seccomp = \"/usr/lib/ninelives/seccomp/one.bpf\"\n\
        landlock = {{ read = [\"/usr\"], execute = [\"/usr\"] }}\n\
        stop_timeout_s = 5\n\
        run_timeout_s = 30\n\
        cgroup = {{ cpu_weight = 100, memory_min = \"0\", memory_low = \"0\", \
        memory_max = \"64M\", io_weight = 100, pids_max = 16 }}\n"
    )
}

/// #48, step 10: a phase 0 service runs to its end before the drop, and
/// its exit 0 lets the boot go on.
#[test]
fn a_phase_0_service_runs_before_the_boot_goes_on() {
    if !root_available() {
        return;
    }
    let config = format!("{}{}", image_config(), phase_0_service("/usr/bin/true"));
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| {
        l.contains(r#""service":"zero""#)
            && l.contains(r#""step":"phase 0""#)
            && l.contains(r#""result":"exited 0""#)
    });
    init.expect(|l| l.contains(BOOTED));
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// A phase 0 service that fails makes the machine `emergency`, with its
/// exit code, and the machine still stops.
#[test]
fn a_failed_phase_0_service_is_an_emergency() {
    if !root_available() {
        return;
    }
    let config = format!("{}{}", image_config(), phase_0_service("/usr/bin/false"));
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    let line =
        init.expect(|l| l.contains(r#""service":"zero""#) && l.contains(r#""step":"phase 0""#));
    assert!(
        line.contains(r#""result":"phase 0 exited non-zero""#),
        "{line}"
    );
    assert!(line.contains(r#""code":1"#), "{line}");
    let line = init.expect(|l| l.contains(r#""machine":"emergency""#));
    assert!(
        line.contains(r#""step":"phase 0 exited non-zero""#),
        "{line}"
    );
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}

/// The request FIFO: made in step 5 with its owner, group and mode, read by
/// the loop after the drop, `r` reboots and `p` powers off, anything else
/// is ignored.
#[test]
fn the_request_fifo_reboots_and_powers_off() {
    if !root_available() {
        return;
    }
    for (bytes, action) in [("xr", "reboot"), ("hello p", "poweroff")] {
        // `start` has read up to the booted record, which comes after this.
        let mut init = Pid1::start();
        assert!(
            init.seen.iter().any(|l| {
                l.contains(r#""step":"request fifo""#) && l.contains(r#""result":"watching""#)
            }),
            "{:?}",
            init.seen
        );
        let out = init.nsenter("stat -c '%u:%g %a %F' /run/ninelives/init/request");
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            "900:901 620 fifo",
            "{out:?}"
        );
        // Ignored: no stop follows a byte that is neither `r` nor `p`.
        let out = init.nsenter("printf 'q' > /run/ninelives/init/request");
        assert!(out.status.success(), "{out:?}");
        let out = init.nsenter(&format!("printf '{bytes}' > /run/ninelives/init/request"));
        assert!(out.status.success(), "{out:?}");
        let line =
            init.expect(|l| l.contains(r#""step":"request fifo""#) && l.contains(r#""action""#));
        assert!(line.contains(&format!(r#""action":"{action}""#)), "{line}");
        let status = init.wait();
        let stopped = if action == "reboot" {
            restarted(status)
        } else {
            powered_off(status)
        };
        assert!(stopped, "{bytes:?}: {status:?}");
    }
}

/// A restart FIFO (renew.md, "The control plane's restart"): made in step
/// 5, the init's with the service's group, 0620, and read by the loop after
/// the drop. A byte within a minute of `running` is deferred to that
/// minute; then the service gets `SIGTERM` and starts again at once, with
/// no backoff. It takes the minute, since that bound is the point.
#[test]
fn a_byte_on_a_restart_fifo_restarts_its_service() {
    if !root_available() {
        return;
    }
    let restartable = TIME_SERVICE.replace(
        "stop_timeout_s = 5\n",
        "stop_timeout_s = 5\nrestart_fifo = true\n",
    );
    assert_ne!(restartable, TIME_SERVICE);
    let config = format!("{}{restartable}", image_config());
    let mut init = Pid1::spawn_with(Some(&config), &["/dev", "/sys", "/proc"]);
    init.expect(|l| {
        l.contains(r#""service":"time""#)
            && l.contains(r#""step":"restart fifo""#)
            && l.contains(r#""result":"watching""#)
    });
    let running = init.expect(|l| service_in(l, "time", "running"));
    let fifo = "/run/ninelives/init/restart-time";
    let out = init.nsenter(&format!("stat -c '%u:%g %a %F' {fifo}"));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        "900:1002 620 fifo",
        "{out:?}"
    );
    let out = init.nsenter(&format!("printf 'x' > {fifo}"));
    assert!(out.status.success(), "{out:?}");
    init.expect(|l| {
        l.contains(r#""service":"time""#)
            && l.contains(r#""result":"deferred until it has run 60 s""#)
    });
    let restarting = init.expect_within(Duration::from_secs(75), |l| {
        service_in(l, "time", "restarting")
    });
    let after = number(&restarting, "mono_ms").saturating_sub(number(&running, "mono_ms"));
    assert!(
        (59_999..75_000).contains(&after),
        "restarted {after} ms after running"
    );
    init.expect(|l| service_in(l, "time", "exited"));
    let starting = init.expect(|l| service_in(l, "time", "starting"));
    assert!(
        !init.seen.iter().any(|l| service_in(l, "time", "backoff")),
        "a requested restart backed off:\n{}",
        init.seen.join("\n")
    );
    assert!(number(&starting, "mono_ms") >= number(&restarting, "mono_ms"));
    init.expect(|l| service_in(l, "time", "running"));
    init.signal("USR2");
    init.expect(|l| l.contains(r#""step":"shutdown""#) && l.contains(r#""result":"clean""#));
    assert!(powered_off(init.wait()));
}

/// A launcher builds its service's sandbox before it reports `up`: a
/// seccomp program that is missing, or a Landlock path reached through a
/// symlink, fails it at boot with the errno, and the machine goes on.
#[test]
fn a_launcher_whose_sandbox_cannot_be_built_fails_at_boot() {
    if !root_available() {
        return;
    }
    let missing = config_with_a_service().replace("seccomp/one.bpf", "seccomp/none.bpf");
    let mut init = Pid1::spawn_with(Some(&missing), &["/dev", "/sys", "/proc"]);
    init.expect(|l| l.contains(BOOTED));
    assert!(
        init.seen.iter().any(|l| l.contains(r#""service":"one""#)
            && l.contains(r#""step":"launcher: build sandbox""#)
            && l.contains(r#""error":"ENOENT""#)),
        "{:?}",
        init.seen
    );
    init.signal("USR2");
    assert!(powered_off(init.wait()));

    // `link.bpf` is a symlink to `one.bpf`, made by `spawn_with`.
    let linked = config_with_a_service().replace("seccomp/one.bpf", "seccomp/link.bpf");
    let mut init = Pid1::spawn_with(Some(&linked), &["/dev", "/sys", "/proc"]);
    init.expect(|l| l.contains(BOOTED));
    assert!(
        init.seen.iter().any(|l| l.contains(r#""service":"one""#)
            && l.contains(r#""step":"launcher: build sandbox""#)
            && l.contains(r#""error":"ELOOP""#)),
        "{:?}",
        init.seen
    );
    init.signal("USR2");
    assert!(powered_off(init.wait()));
}
