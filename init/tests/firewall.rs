//! `init firewall load` against a real kernel: as root through `sudo`, in a
//! network namespace of its own, so the host's ruleset is never touched.
//! Each run compiles the batches with `init filters`, as the image build
//! does, then loads one. Checks that the kernel takes the batch, that it
//! holds what `init firewall print` shows (where `nft` is installed), and
//! that the loaded ruleset lets through only what the config lists.
//!
//! Like `pid1.rs`, the tests skip without `sudo -n` unless
//! `NL_INIT_ROOT_TESTS` is set, as CI sets it.

#![cfg(target_os = "linux")]
#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::print_stderr
)]

use std::process::{Command, Output, Stdio};

const INIT: &str = env!("CARGO_BIN_EXE_init");

/// The unit tests' valid config, which lists `connect`, `listen` and
/// `metadata`.
fn config() -> String {
    let src = include_str!("../src/config/tests.rs");
    let start = src.find("pub(crate) const VALID: &str = r#\"").unwrap();
    let body = &src[start..];
    let open = body.find("r#\"").unwrap() + "r#\"".len();
    let end = open + body[open..].find("\"#;").unwrap();
    body[open..end].to_string()
}

fn root_available() -> bool {
    let ok = Command::new("sudo")
        .args(["-n", "true"])
        .stdin(Stdio::null())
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

/// Runs `script` with sh as root in a new network namespace; `$1` is the
/// init binary and `$2` the config.
fn in_netns(script: &str, config: &std::path::Path) -> Output {
    Command::new("sudo")
        .args(["-n", "unshare", "--net", "sh", "-euc", script, "sh", INIT])
        .arg(config)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn write_config(test: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "nl-init-firewall-{}-{test}.toml",
        std::process::id()
    ));
    std::fs::write(&path, config()).unwrap();
    path
}

fn show(out: &Output) -> String {
    format!(
        "status {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn the_kernel_holds_what_print_shows() {
    if !root_available() {
        return;
    }
    let path = write_config("print");
    for scope in ["first-boot", "core", "worker"] {
        let printed = Command::new(INIT)
            .args([
                "firewall".as_ref(),
                "print".as_ref(),
                path.as_os_str(),
                scope.as_ref(),
            ])
            .output()
            .unwrap();
        assert!(printed.status.success(), "{}", show(&printed));
        // Loaded twice: the second load must replace the table, not add to it.
        let script = format!(
            r#"d=$(mktemp -d); "$1" filters "$2" "$d" >/dev/null
"$1" firewall load "$d" {scope} >/dev/null
"$1" firewall load "$d" {scope}
rm -r "$d"
if PATH="$PATH:/usr/sbin:/sbin" command -v nft >/dev/null; then
  echo ---; PATH="$PATH:/usr/sbin:/sbin" nft list ruleset
fi"#
        );
        let loaded = in_netns(&script, &path);
        assert!(loaded.status.success(), "{}", show(&loaded));
        let text = String::from_utf8_lossy(&loaded.stdout);
        assert!(
            text.starts_with("init firewall: loaded table inet ninelives"),
            "{text}"
        );
        match text.split_once("---\n") {
            Some((_, listed)) => {
                assert_eq!(listed, String::from_utf8_lossy(&printed.stdout), "{scope}");
            }
            None => eprintln!("nft not installed: compared nothing for {scope}"),
        }
    }
    let _ = std::fs::remove_file(&path);
}

/// Brings loopback up, loads the core ruleset, listens on loopback as root
/// and connects as several uids. The unit config gives uid 1105 (felixd and
/// its renewal helper) `udp/7000` and `tcp/8443`, and `tcp/9095` on
/// loopback alone, and uid 1002 (time) only `udp/123`.
const BEHAVIOUR: &str = r#"
import fcntl, os, socket, struct, subprocess, sys
init, config = sys.argv[1], sys.argv[2]
s = socket.socket()
flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, struct.pack("16sH", b"lo", 0)))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))
import tempfile
d = tempfile.mkdtemp()
subprocess.run([init, "filters", config, d], check=True, stdout=subprocess.DEVNULL)
subprocess.run([init, "firewall", "load", d, "core"], check=True, stdout=subprocess.DEVNULL)
listener = socket.socket()
listener.bind(("127.0.0.1", 8443))
listener.listen()
local = socket.socket()
local.bind(("127.0.0.1", 9095))
local.listen()
def connect(uid, proto, port):
    pid = os.fork()
    if pid == 0:
        os.setgroups([]); os.setgid(uid); os.setuid(uid)
        try:
            if proto == "tcp":
                socket.create_connection(("127.0.0.1", port), timeout=2).close()
            else:
                u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                u.sendto(b"x", ("127.0.0.1", port))
            os._exit(0)
        except OSError:
            os._exit(1)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0
for uid, proto, port in [(1105, "tcp", 8443), (1105, "udp", 7000), (1002, "tcp", 8443),
                         (1002, "udp", 7000), (1105, "udp", 7001), (0, "tcp", 8443),
                         (1105, "tcp", 9095), (1002, "tcp", 9095)]:
    print(uid, f"{proto}/{port}", "open" if connect(uid, proto, port) else "refused")
"#;

#[test]
fn the_loaded_ruleset_lets_through_only_what_is_listed() {
    if !root_available() {
        return;
    }
    let path = write_config("behaviour");
    let script = format!("python3 -I -c '{BEHAVIOUR}' \"$1\" \"$2\"");
    let out = in_netns(&script, &path);
    assert!(out.status.success(), "{}", show(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "1105 tcp/8443 open\n\
         1105 udp/7000 open\n\
         1002 tcp/8443 refused\n\
         1002 udp/7000 refused\n\
         1105 udp/7001 refused\n\
         0 tcp/8443 refused\n\
         1105 tcp/9095 open\n\
         1002 tcp/9095 refused\n"
    );
    let _ = std::fs::remove_file(&path);
}

/// The expressions of each rule in `nft --debug=netlink` output, by chain:
/// a block starts with `inet ninelives <chain>` (then any handles) and
/// holds the `[ ... ]` lines under it. The table and chain lines `nft -c`
/// prints first hold no expressions and are left out, and so is the
/// ruleset's text, which `list` prints after the debug lines.
fn expressions(debug: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    for line in debug.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("inet ninelives ") {
            let chain = rest.split_whitespace().next().unwrap_or_default();
            out.push((chain.to_string(), Vec::new()));
        } else if line.starts_with('[') {
            let expr = line.split_whitespace().collect::<Vec<_>>().join(" ");
            out.last_mut().unwrap().1.push(expr);
        }
    }
    out.retain(|(_, exprs)| !exprs.is_empty());
    out
}

/// The batch the init builds and the batch nft builds from the same rules
/// as `init firewall print` writes them, expression by expression (#271).
/// The test above compares what nft reads back with the printed text,
/// which nft could print the same for two different programs; this one
/// compares the programs. nft builds its own with `-c`, which checks the
/// batch against the kernel and commits nothing; the init's is loaded, then
/// listed with the same debug output, so both go through one printer.
#[test]
fn nft_builds_the_same_expressions_from_the_printed_rules() {
    if !root_available() {
        return;
    }
    let path = write_config("expressions");
    for scope in ["first-boot", "core", "storage", "worker"] {
        let script = format!(
            r#"export PATH="$PATH:/usr/sbin:/sbin"
if ! command -v nft >/dev/null; then echo "no nft" >&2; exit 3; fi
printed=$(mktemp)
d=$(mktemp -d)
"$1" firewall print "$2" {scope} > "$printed"
"$1" filters "$2" "$d" >/dev/null
"$1" firewall load "$d" {scope} >/dev/null
rm -r "$d"
nft --debug=netlink list table inet ninelives
echo ---
nft delete table inet ninelives
nft -c --debug=netlink -f "$printed"
rm -f "$printed""#
        );
        let out = in_netns(&script, &path);
        assert!(out.status.success(), "{scope}: {}", show(&out));
        let text = String::from_utf8_lossy(&out.stdout);
        let (ours, nfts) = text.split_once("---\n").unwrap();
        let (ours, nfts) = (expressions(ours), expressions(nfts));
        assert!(
            ours.len() >= 4,
            "{scope}: {} rules read back:\n{text}",
            ours.len()
        );
        for (i, (a, b)) in ours.iter().zip(&nfts).enumerate() {
            assert_eq!(a, b, "{scope}: rule {i}, the init's then nft's");
        }
        assert_eq!(ours.len(), nfts.len(), "{scope}: rules");
    }
    let _ = std::fs::remove_file(&path);
}
