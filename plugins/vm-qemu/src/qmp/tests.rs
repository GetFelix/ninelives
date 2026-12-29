#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::Cursor;
use std::os::unix::fs::OpenOptionsExt as _;

use super::*;

/// A stream that reads a script of QEMU's lines and records what is
/// written.
struct Fake {
    input: Cursor<Vec<u8>>,
    output: Vec<u8>,
}

impl Read for Fake {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // A few bytes at a time, as a socket may give them.
        let n = buf.len().min(7);
        self.input.read(&mut buf[..n])
    }
}

impl Write for Fake {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.output.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn fake(lines: &[&str]) -> Fake {
    let mut input = Vec::new();
    for l in lines {
        input.extend_from_slice(l.as_bytes());
        input.extend_from_slice(b"\r\n");
    }
    Fake {
        input: Cursor::new(input),
        output: Vec::new(),
    }
}

const GREETING: &str = r#"{"QMP": {"version": {"qemu": {"micro": 2, "minor": 2, "major": 8}, "package": "Debian 1:8.2.2"}, "capabilities": ["oob"]}}"#;

#[test]
fn handshake_status_and_events() {
    let f = fake(&[
        GREETING,
        r#"{"return": {}, "id": 1}"#,
        r#"{"timestamp": {"seconds": 1, "microseconds": 2}, "event": "POWERDOWN"}"#,
        r#"{"return": {"status": "running", "running": true}, "id": 2}"#,
        r#"{"event": "SHUTDOWN", "data": {"guest": true, "reason": "guest-shutdown"}}"#,
    ]);
    let mut s = Session::handshake(f).unwrap();
    assert_eq!(s.version, "8.2.2");
    assert_eq!(s.status().unwrap(), RunState::Running);
    assert_eq!(s.take_events(), [("POWERDOWN".to_owned(), Value::Null)]);
    let (name, data) = s.wait_event().unwrap();
    assert_eq!(name, "SHUTDOWN");
    assert_eq!(data["reason"], "guest-shutdown");
    assert!(matches!(s.wait_event(), Err(QmpError::Closed)));
    let sent = String::from_utf8(s.stream.output.clone()).unwrap();
    assert_eq!(
        sent,
        "{\"execute\":\"qmp_capabilities\",\"id\":1}\n{\"execute\":\"query-status\",\"id\":2}\n"
    );
}

#[test]
fn refusals_and_wrong_ids() {
    let f = fake(&[
        GREETING,
        r#"{"return": {}, "id": 1}"#,
        r#"{"error": {"class": "GenericError", "desc": "no\u0007 way"}, "id": 2}"#,
        r#"{"return": {}, "id": 9}"#,
    ]);
    let mut s = Session::handshake(f).unwrap();
    match s.execute(Command::SystemPowerdown) {
        Err(QmpError::Refused { class, desc }) => {
            assert_eq!((class.as_str(), desc.as_str()), ("GenericError", "no way"));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(s.execute(Command::Quit), Err(QmpError::Id)));
}

#[test]
fn no_greeting_no_session() {
    assert!(Session::handshake(fake(&[r#"{"return": {}, "id": 1}"#])).is_err());
    assert!(Session::handshake(fake(&[r#"{"QMP": {}}"#])).is_err());
}

#[test]
fn bounded_lines_and_events() {
    let long = "x".repeat(MAX_LINE + 10);
    let f = fake(&[GREETING, &long]);
    assert!(matches!(Session::handshake(f), Err(QmpError::TooMuch)));

    let event = r#"{"event": "RTC_CHANGE", "data": {"offset": 1}}"#;
    let mut lines = vec![GREETING, r#"{"return": {}, "id": 1}"#];
    lines.extend(std::iter::repeat_n(event, MAX_EVENTS + 1));
    let mut s = Session::handshake(fake(&lines)).unwrap();
    assert!(matches!(s.status(), Err(QmpError::TooMuch)));
}

#[test]
fn parse_refuses_what_it_does_not_know() {
    for line in [
        &b"not json"[..],
        b"[1, 2]",
        b"{}",
        br#"{"return": {}}"#,
        br#"{"return": {}, "id": "a"}"#,
        br#"{"error": {"class": "x"}, "id": 1}"#,
        br#"{"event": "lower"}"#,
        br#"{"event": ""}"#,
    ] {
        assert!(parse(line).is_err(), "{}", String::from_utf8_lossy(line));
    }
}

#[test]
fn run_states() {
    let st = |s: &str| RunState::from_status(&serde_json::json!({"status": s})).unwrap();
    assert_eq!(st("paused"), RunState::Paused);
    assert_eq!(st("shutdown"), RunState::Shutdown);
    assert_eq!(st("guest-panicked"), RunState::Failed);
    assert_eq!(st("internal-error"), RunState::Failed);
    assert_eq!(st("io-error"), RunState::IoError);
    assert_eq!(st("prelaunch"), RunState::Other("prelaunch".to_owned()));
    assert!(RunState::from_status(&serde_json::json!({})).is_err());
}

#[test]
fn command_lines() {
    assert_eq!(
        Command::SystemPowerdown.line(7),
        "{\"execute\":\"system_powerdown\",\"id\":7}\n"
    );
}

/// Answers a byte at a time, slowly.
struct Drip(Fake);

impl Read for Drip {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::thread::sleep(Duration::from_millis(1));
        self.0.read(&mut buf[..1])
    }
}

impl Write for Drip {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_reply_a_byte_at_a_time_ends_at_the_limit() {
    let mut s = Session {
        stream: Drip(fake(&[&"x".repeat(MAX_LINE)])),
        buf: Vec::new(),
        next_id: 1,
        version: String::new(),
        events: Vec::new(),
    };
    let until = Instant::now() + Duration::from_millis(50);
    assert!(matches!(s.read_message(Some(until)), Err(QmpError::Slow)));
}

#[test]
fn screen_command_lines() {
    let get: Value = serde_json::from_str(&Command::GetScreenFd.line(3)).unwrap();
    assert_eq!(
        get,
        serde_json::json!({"execute": "getfd", "id": 3, "arguments": {"fdname": "nl-screen"}})
    );
    let add: Value = serde_json::from_str(&Command::AddScreenClient.line(4)).unwrap();
    assert_eq!(
        add,
        serde_json::json!({"execute": "add_client", "id": 4,
            "arguments": {"protocol": "vnc", "fdname": "nl-screen", "skipauth": true}})
    );
}

/// A QEMU that takes the descriptor `getfd` carries and writes an RFB
/// greeting into it on `add_client`, as its VNC server does.
#[test]
fn a_screen_client_goes_to_qemu_with_getfd() {
    use std::io::{BufRead as _, BufReader};
    use std::os::unix::net::UnixStream;

    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};

    let (driver, qemu) = UnixStream::pair().unwrap();
    let fake = std::thread::spawn(move || {
        let mut out = qemu.try_clone().unwrap();
        writeln!(out, r#"{{"QMP": {{"version": {{"qemu": {{"micro": 2, "minor": 2, "major": 8}}}}, "capabilities": []}}}}"#).unwrap();
        let mut reader = BufReader::new(qemu.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        writeln!(out, r#"{{"return": {{}}, "id": 1}}"#).unwrap();
        // getfd: the line and the descriptor together.
        let mut buf = [0u8; 256];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = RecvAncillaryBuffer::new(&mut space);
        let msg = recvmsg(
            &qemu,
            &mut [std::io::IoSliceMut::new(&mut buf)],
            &mut control,
            RecvFlags::empty(),
        )
        .unwrap();
        let mut fds = Vec::new();
        for m in control.drain() {
            if let RecvAncillaryMessage::ScmRights(f) = m {
                fds.extend(f);
            }
        }
        let got: Value = serde_json::from_slice(&buf[..msg.bytes]).unwrap();
        assert_eq!(got["execute"], "getfd");
        assert_eq!(fds.len(), 1);
        writeln!(out, r#"{{"return": {{}}, "id": 2}}"#).unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("add_client"), "{line}");
        let mut client = UnixStream::from(fds.pop().unwrap());
        client.write_all(b"RFB 003.008\n").unwrap();
        writeln!(out, r#"{{"return": {{}}, "id": 3}}"#).unwrap();
    });
    driver.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut session = Session::handshake(driver).unwrap();
    let (mine, theirs) = UnixStream::pair().unwrap();
    session.add_screen_client(theirs.as_fd()).unwrap();
    drop(theirs);
    fake.join().unwrap();
    let mut greeting = [0u8; 12];
    (&mine).read_exact(&mut greeting).unwrap();
    assert_eq!(&greeting, b"RFB 003.008\n");
}

/// The same against a real QEMU, where qemu-system-x86_64 is installed: the
/// screen's options from the command line, no listener, and a client added
/// over QMP gets QEMU's RFB greeting.
#[test]
fn a_real_qemu_greets_a_screen_client() {
    use std::os::unix::net::UnixStream;
    use std::process::{Command as Process, Stdio};

    if Process::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let dir = std::env::temp_dir().join(format!("nl-vm-qemu-screen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let qmp = dir.join("qmp.sock");
    let mut child = Process::new("qemu-system-x86_64")
        .args([
            "-nodefaults",
            "-no-user-config",
            "-display",
            "none",
            "-vnc",
            "none",
        ])
        .args([
            "-device",
            "bochs-display",
            "-machine",
            "q35",
            "-accel",
            "tcg",
            "-S",
        ])
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", qmp.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stream = None;
    for _ in 0..100 {
        if let Ok(s) = UnixStream::connect(&qmp) {
            stream = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let stream = stream.unwrap();
    stream.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut session = Session::handshake(stream).unwrap();
    let (mine, theirs) = UnixStream::pair().unwrap();
    session.add_screen_client(theirs.as_fd()).unwrap();
    drop(theirs);
    mine.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut greeting = [0u8; 12];
    (&mine).read_exact(&mut greeting).unwrap();
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(&greeting, b"RFB 003.008\n");
}

/// figures.md: a VM's disk counters, without the firmware's flash.
#[test]
fn disk_bytes_sum_the_guests_devices() {
    assert_eq!(
        Command::QueryBlockstats.line(4),
        "{\"execute\":\"query-blockstats\",\"id\":4}\n"
    );
    let reply = serde_json::json!([
        {"device": "", "qdev": "/machine/system.flash0", "stats": {"rd_bytes": 4_194_304, "wr_bytes": 0}},
        {"device": "", "qdev": "/machine/peripheral-anon/device[0]/virtio-backend",
         "stats": {"rd_bytes": 1000, "wr_bytes": 200, "rd_operations": 3}},
        {"device": "", "qdev": "/machine/peripheral-anon/device[1]/virtio-backend",
         "stats": {"rd_bytes": 24, "wr_bytes": 0}},
    ]);
    assert_eq!(disk_bytes(&reply), Some((1024, 200)));
    assert_eq!(disk_bytes(&serde_json::json!([])), Some((0, 0)));
    assert_eq!(disk_bytes(&serde_json::json!({"rd_bytes": 1})), None);
    assert_eq!(
        disk_bytes(&serde_json::json!([{"qdev": "x", "stats": {"rd_bytes": -1, "wr_bytes": 0}}])),
        None
    );
}

/// volumes-and-networks.md, "Attaching while a VM runs", against a real QEMU
/// where qemu-system-x86_64 is installed: a disk given over QMP as an fd lands
/// on its hot-plug port, with its node names and serial.
#[test]
fn a_real_qemu_takes_a_disk_while_it_runs() {
    use std::os::unix::net::UnixStream;
    use std::process::{Command as Process, Stdio};

    if Process::new("qemu-system-x86_64")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    // Not a tmpfs, which has no O_DIRECT.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("nl-vm-qemu-attach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let qmp = dir.join("qmp.sock");
    let mut child = Process::new("qemu-system-x86_64")
        .args(["-nodefaults", "-no-user-config", "-display", "none"])
        .args(["-machine", "q35", "-accel", "tcg", "-S"])
        .args(["-device", "pcie-root-port,id=hp1,chassis=2"])
        .arg("-qmp")
        .arg(format!("unix:{},server=on,wait=off", qmp.display()))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stream = None;
    for _ in 0..100 {
        if let Ok(s) = UnixStream::connect(&qmp) {
            stream = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let stream = stream.unwrap();
    stream.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut session = Session::handshake(stream).unwrap();
    let path = dir.join("data.raw");
    std::fs::write(&path, vec![0u8; 1 << 20]).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        // O_DIRECT on x86_64, as storage-local opens a disk.
        .custom_flags(0o40000)
        .open(&path)
        .unwrap();
    let disk = HotDisk {
        index: 1,
        volume: "v7-d0".to_owned(),
        serial: "data".to_owned(),
        read_only: false,
    };
    let attached = session.attach_disk(file.as_fd(), &disk);
    // Again, as a step tried again: nothing is added twice.
    let again = session.attach_disk(file.as_fd(), &disk);
    // And on a session of its own, as every step's is: what QEMU keeps when
    // one ends still says whose the disk there is.
    drop(session);
    let stream = UnixStream::connect(&qmp).unwrap();
    stream.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut session = Session::handshake(stream).unwrap();
    let later = session.attach_disk(file.as_fd(), &disk);
    let other = HotDisk {
        volume: "v9-d0".to_owned(),
        ..disk
    };
    let others = session.attach_disk(file.as_fd(), &other);
    let block = session.send_with_fd("query-block", serde_json::json!({}), None);
    let bus = session.send_with_fd(
        "qom-get",
        serde_json::json!({"path": "/machine/peripheral/disk1-dev", "property": "parent_bus"}),
        None,
    );
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    attached.unwrap();
    again.unwrap();
    later.unwrap();
    assert!(
        matches!(
            others,
            Err(QmpError::Message("another disk is at that place"))
        ),
        "{others:?}"
    );
    // The disk is its node, on the device the driver named, with the serial.
    let block = block.unwrap().to_string();
    assert!(block.contains("/machine/peripheral/disk1-dev/"), "{block}");
    let bus = bus.unwrap().to_string();
    assert!(bus.contains("/machine/peripheral/hp1/"), "{bus}");
}

#[test]
fn qmp_live_migration_pause_before_switchover_sequence() {
    use std::io::BufRead as _;
    use std::os::unix::net::UnixStream;

    let (driver, fake_stream) = UnixStream::pair().unwrap();
    let fake = std::thread::spawn(move || {
        let mut out = fake_stream.try_clone().unwrap();
        let mut reader = std::io::BufReader::new(fake_stream);
        writeln!(
            out,
            r#"{{"QMP": {{"version": {{"qemu": {{"major": 9, "minor": 2, "micro": 0}}}}, "capabilities": []}}}}"#
        )
        .unwrap();
        let mut line = String::new();
        // 1. qmp_capabilities
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("qmp_capabilities"));
        writeln!(out, r#"{{"return": {{}}, "id": 1}}"#).unwrap();

        // 2. migrate-set-capabilities (pause-before-switchover)
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("migrate-set-capabilities"));
        assert!(line.contains("pause-before-switchover"));
        writeln!(out, r#"{{"return": {{}}, "id": 2}}"#).unwrap();

        // 3. getfd (nl-migrate)
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("getfd") && line.contains(MIGRATE_FD));
        writeln!(out, r#"{{"return": {{}}, "id": 3}}"#).unwrap();

        // 4. migrate (fd:nl-migrate)
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"execute\":\"migrate\"") && line.contains("fd:nl-migrate"));
        writeln!(out, r#"{{"return": {{}}, "id": 4}}"#).unwrap();

        // 5. query-migrate -> pre-switchover
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("query-migrate"));
        writeln!(
            out,
            r#"{{"return": {{"status": "pre-switchover", "ram": {{"total": 1073741824, "remaining": 4096}}, "downtime": 12}}, "id": 5}}"#
        )
        .unwrap();

        // 6. migrate-continue (pre-switchover)
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("migrate-continue") && line.contains("pre-switchover"));
        writeln!(out, r#"{{"return": {{}}, "id": 6}}"#).unwrap();

        // 7. query-migrate -> completed
        line.clear();
        reader.read_line(&mut line).unwrap();
        writeln!(
            out,
            r#"{{"return": {{"status": "completed", "downtime": 18}}, "id": 7}}"#
        )
        .unwrap();
    });

    driver.set_read_timeout(Some(REPLY_LIMIT)).unwrap();
    let mut session = Session::handshake(driver).unwrap();
    session.enable_pause_before_switchover().unwrap();
    let (_mig_peer, mig_fd) = UnixStream::pair().unwrap();
    session.migrate_to_fd(mig_fd.as_fd()).unwrap();
    let info = session.query_migrate().unwrap();
    assert_eq!(info.status, MigrationStatus::PreSwitchover);
    assert_eq!(info.total_ram_bytes, 1_073_741_824);
    assert_eq!(info.remaining_ram_bytes, 4096);
    assert_eq!(info.downtime_ms, Some(12));
    session.migrate_continue().unwrap();
    let done = session.query_migrate().unwrap();
    assert_eq!(done.status, MigrationStatus::Completed);
    assert_eq!(done.downtime_ms, Some(18));
    fake.join().unwrap();
}
