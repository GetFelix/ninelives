//! `init probe`, the test image's service program (`src/probe.rs`): only a
//! build with the `test-image` feature has it, and a production build
//! answers it with the usage line, exit 2, as any unknown command.

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr
)]

use std::process::Command;

const INIT: &str = env!("CARGO_BIN_EXE_init");

#[cfg(not(feature = "test-image"))]
#[test]
fn a_production_init_has_no_probe() {
    for args in [&["probe", "exit", "0"][..], &["probe", "deaf"]] {
        let out = Command::new(INIT).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("runs only as PID 1"));
    }
}

#[cfg(feature = "test-image")]
#[test]
fn exit_ends_with_the_status_it_was_given() {
    for code in [0, 3, 255] {
        let out = Command::new(INIT)
            .args(["probe", "exit", &code.to_string()])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(code));
    }
    let out = Command::new(INIT)
        .args(["probe", "exit", "256"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

/// `deaf` outlives a `SIGTERM` and ends only with `SIGKILL`.
#[cfg(all(feature = "test-image", target_os = "linux"))]
#[test]
fn deaf_ignores_sigterm_until_killed() {
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = Command::new(INIT)
        .args(["probe", "deaf"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The line comes after the signals are blocked.
    let mut stdout = child.stdout.take().unwrap();
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    while stdout.read(&mut byte).unwrap() == 1 && byte != *b"\n" {
        line.extend_from_slice(&byte);
    }
    assert!(
        String::from_utf8_lossy(&line).contains("every signal blocked"),
        "{line:?}"
    );
    let pid = child.id().to_string();
    let term = Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    assert!(term.success());
    let until = Instant::now() + Duration::from_millis(500);
    while Instant::now() < until {
        assert!(child.try_wait().unwrap().is_none(), "it ended on SIGTERM");
        std::thread::sleep(Duration::from_millis(50));
    }
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "{status:?}");
}

#[cfg(all(feature = "test-image", target_os = "linux"))]
fn root_available() -> bool {
    let ok = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !ok {
        assert!(
            std::env::var_os("NL_INIT_ROOT_TESTS").is_none(),
            "NL_INIT_ROOT_TESTS is set but `sudo -n` fails"
        );
        eprintln!("skipped: needs passwordless sudo");
    }
    ok
}

/// Runs `script` with sh as root in a new network namespace, with a veth
/// pair standing in for the NIC (`nic`) and the switch it is plugged into
/// (`wire`), and its own `/sys`; `$1` is the init binary.
#[cfg(all(feature = "test-image", target_os = "linux"))]
fn with_a_nic(script: &str) -> std::process::Output {
    let script = format!(
        "mount -t sysfs sysfs /sys && \
         ip link add nic type veth peer name wire && ip link set wire up && {script}"
    );
    Command::new("sudo")
        .args([
            "-n", "unshare", "--net", "--mount", "sh", "-euc", &script, "sh", INIT,
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap()
}

/// PID 1's `nll0` step (init.md, boot step 7) on a real kernel: the bridge
/// has the NIC's MAC and is up, the NIC is its port, up, with no IPv6
/// address of its own.
#[cfg(all(feature = "test-image", target_os = "linux"))]
#[test]
fn lan_makes_nll0_with_the_nic_as_its_port() {
    if !root_available() {
        return;
    }
    let out = with_a_nic(
        "\"$1\" probe lan nic && \
         cat /sys/class/net/nll0/address /sys/class/net/nic/address && \
         basename \"$(readlink /sys/class/net/nic/master)\" && \
         cat /sys/class/net/nll0/flags /sys/class/net/nic/flags && \
         if [ -d /proc/sys/net/ipv6 ]; then \
           cat /proc/sys/net/ipv6/conf/nic/addr_gen_mode; \
           ip -6 -o addr show dev nic | wc -l; \
         fi",
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "{out:?}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines[0], "init probe: nll0 made on nic", "{stdout}");
    assert_eq!(lines[1], lines[2], "nll0 has the NIC's MAC: {stdout}");
    assert_eq!(lines[3], "nll0", "{stdout}");
    for flags in &lines[4..6] {
        let flags = u32::from_str_radix(flags.trim_start_matches("0x"), 16).unwrap();
        assert_eq!(flags & 1, 1, "down: {stdout}");
    }
    // A kernel booted without IPv6 has neither line, and no address to give.
    if lines.len() > 6 {
        assert_eq!(
            lines[6], "1",
            "the NIC makes its own IPv6 address: {stdout}"
        );
        assert_eq!(lines[7], "0", "the NIC has an IPv6 address: {stdout}");
    }
}

/// When the bridge cannot be made the NIC is left as it was: nobody's
/// port, with its IPv6 address mode back, so the network service leases on
/// it as on any machine.
#[cfg(all(feature = "test-image", target_os = "linux"))]
#[test]
fn a_failed_nll0_leaves_the_nic_as_it_was() {
    if !root_available() {
        return;
    }
    let out = with_a_nic(
        "ip link add nll0 type veth peer name other && \
         if \"$1\" probe lan nic; then echo made; fi && \
         if [ -e /sys/class/net/nic/master ]; then echo port; fi && \
         if [ -d /proc/sys/net/ipv6 ]; then \
           cat /proc/sys/net/ipv6/conf/nic/addr_gen_mode; \
         else echo 0; fi",
    );
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(stdout.trim(), "0", "{stdout}");
    assert!(stderr.contains("lan bridge: make: errno 17"), "{stderr}");
}
