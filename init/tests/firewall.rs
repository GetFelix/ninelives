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
    write(test, &config())
}

fn write(test: &str, config: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!(
        "nl-init-firewall-{}-{test}.toml",
        std::process::id()
    ));
    std::fs::write(&path, config).unwrap();
    path
}

/// [`config`] on a machine that runs VMs: networks whose prefix is whole bytes
/// and ones whose isn't, which nft compares in different ways.
fn guest_config() -> String {
    let guest = "[guest]\nsubnets = [\"10.20.0.0/16\", \"172.16.0.0/12\"]\n\
                 machines = [\"10.77.0.0/20\", \"192.0.2.7/32\"]\nlease_s = 600\n\n";
    config().replacen("[[mount]]", &format!("{guest}[[mount]]"), 1)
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
        holds_what_print_shows(&path, scope);
    }
    let _ = std::fs::remove_file(&path);
    let path = write("print-guests", &guest_config());
    holds_what_print_shows(&path, "worker");
    let _ = std::fs::remove_file(&path);
}

fn holds_what_print_shows(path: &std::path::Path, scope: &str) {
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
    let loaded = in_netns(&script, path);
    assert!(loaded.status.success(), "{}", show(&loaded));
    let text = String::from_utf8_lossy(&loaded.stdout);
    assert!(
        text.starts_with("init firewall: loaded table inet ninelives"),
        "{text}"
    );
    match text.split_once("---\n") {
        Some((_, listed)) => {
            // nft lists a rule without its EtherType where another match needs the
            // same one. The test below compares those.
            let plain = |text: &str| {
                text.replace("ether type arp ", "")
                    .replace("ether type ip ", "")
            };
            let printed = String::from_utf8_lossy(&printed.stdout);
            assert_eq!(plain(listed), plain(&printed), "{scope}");
        }
        None => eprintln!("nft not installed: compared nothing for {scope}"),
    }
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
/// a block starts with `<table> <chain>` (then any handles) and
/// holds the `[ ... ]` lines under it. The table and chain lines `nft -c`
/// prints first hold no expressions and are left out, and so is the
/// ruleset's text, which `list` prints after the debug lines.
fn expressions(debug: &str, table: &str) -> Vec<(String, Vec<String>)> {
    let mut out: Vec<(String, Vec<String>)> = Vec::new();
    let mut ours = false;
    for line in debug.lines() {
        let line = line.trim();
        if ["inet ", "bridge "].iter().any(|f| line.starts_with(f)) {
            ours = line.starts_with(table);
        }
        if !ours {
            continue;
        }
        if let Some(rest) = line.strip_prefix(table) {
            let chain = rest.split_whitespace().next().unwrap_or_default();
            out.push((chain.to_string(), Vec::new()));
        } else if line.starts_with('[') {
            // Read back, a set has an id beside its name.
            let expr = line.replace(" timeout 0ms", "").replace(" 0x0 ]", " ]");
            let expr = if line.contains("lookup") || line.contains("dynset") {
                expr
            } else {
                line.to_owned()
            };
            let expr = expr.split_whitespace().collect::<Vec<_>>().join(" ");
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
        same_expressions(&path, scope, "inet ninelives", 4);
    }
    let _ = std::fs::remove_file(&path);
    let path = write("expressions-guests", &guest_config());
    same_expressions(&path, "worker", "inet ninelives", 10);
    same_expressions(&path, "worker", "bridge nl-guests", 16);
    let _ = std::fs::remove_file(&path);
}

/// nft can't write the pin's address as the rule reads it, since raw bytes have
/// no type and the set wants an address. It is given the IPv4 destination
/// instead, the one expression that then differs.
const PIN: (&str, &str) = ("ether daddr . @th,192,32", "ether daddr . ip daddr");
const PIN_EXPRESSION: (&str, &str) = (
    "[ payload load 4b @ transport header + 24 => reg 14 ]",
    "[ payload load 4b @ network header + 16 => reg 14 ]",
);

fn same_expressions(path: &std::path::Path, scope: &str, table: &str, least: usize) {
    let (wrote, nft_takes) = PIN;
    let script = format!(
        r#"export PATH="$PATH:/usr/sbin:/sbin"
if ! command -v nft >/dev/null; then echo "no nft" >&2; exit 3; fi
printed=$(mktemp)
d=$(mktemp -d)
"$1" firewall print "$2" {scope} | sed 's/{wrote}/{nft_takes}/' > "$printed"
"$1" filters "$2" "$d" >/dev/null
"$1" firewall load "$d" {scope} >/dev/null
rm -r "$d"
nft --debug=netlink list table {table}
echo ---
nft flush ruleset
nft -c --debug=netlink -f "$printed"
rm -f "$printed""#
    );
    let out = in_netns(&script, path);
    assert!(out.status.success(), "{scope}: {}", show(&out));
    let text = String::from_utf8_lossy(&out.stdout);
    let (ours, nfts) = text.split_once("---\n").unwrap();
    let (mut ours, nfts) = (expressions(ours, table), expressions(nfts, table));
    assert!(
        ours.len() >= least,
        "{scope}: {} rules of {table} read back:\n{text}",
        ours.len()
    );
    let mut pins = 0;
    for expr in ours.iter_mut().flat_map(|(_, exprs)| exprs) {
        if expr == PIN_EXPRESSION.0 {
            PIN_EXPRESSION.1.clone_into(expr);
            pins += 1;
        }
    }
    assert_eq!(pins, usize::from(table.starts_with("bridge")), "{text}");
    for (i, (a, b)) in ours.iter().zip(&nfts).enumerate() {
        assert_eq!(a, b, "{scope}: rule {i} of {table}, the init's then nft's");
    }
    assert_eq!(ours.len(), nfts.len(), "{scope}: rules of {table}");
}

/// Two guests, the responder and the way to the network on one bridge, set up as
/// the net-bridge helper does (guest-network.md, "Devices"), and a tap that
/// stands for the machine's own card. Each step sends one frame and prints who
/// got it.
const GUESTS: &str = r#"
import fcntl, os, select, socket, struct, subprocess, sys, tempfile, time
init, config = sys.argv[1], sys.argv[2]
os.environ["PATH"] += ":/usr/sbin:/sbin"
def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
def silent(name):
    # No IPv6 of the host's own on it, which would be frames nobody sent here.
    path = f"/proc/sys/net/ipv6/conf/{name}/disable_ipv6"
    if os.path.exists(path):
        open(path, "w").write("1")
def tap(name):
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH22x", name.encode(), 0x1002))
    silent(name)
    return fd
d = tempfile.mkdtemp()
run(init, "filters", config, d)
run(init, "firewall", "load", d, "worker")
# Where Docker runs, the kernel also takes bridged frames through the host's own
# rules, which no machine of ours does.
if os.path.exists("/proc/sys/net/bridge"):
    open("/proc/sys/net/bridge/bridge-nf-call-iptables", "w").write("0")
    open("/proc/sys/net/bridge/bridge-nf-call-arptables", "w").write("0")
# The host answers an ARP from a network it has no route to only when this is
# off, and the namespace takes it from the machine, where a distribution sets it.
for conf in ("all", "default"):
    open(f"/proc/sys/net/ipv4/conf/{conf}/rp_filter", "w").write("0")
A, B, R, N, HOST = "nlt00000000000a", "nlt00000000000b", "nld120", "nlu120", "eth0"
a, b, r, n = (bytes.fromhex("024e000000" + x) for x in ("0a", "0b", "01", "99"))
run("ip", "link", "add", "nlb120", "type", "bridge", "mcast_snooping", "0")
silent("nlb120")
run("ip", "link", "set", "nlb120", "up")
fds = {}
for name in (A, B, R, N, HOST):
    fds[name] = tap(name)
    if name != HOST:
        run("ip", "link", "set", name, "master", "nlb120")
for name, mac in ((A, a), (B, b)):
    run("bridge", "link", "set", "dev", name, "locked", "on", "learning", "off", "flood", "off", "mcast_flood", "off")
    run("bridge", "fdb", "replace", mac.hex(":"), "dev", name, "master", "static", "sticky")
for name in fds:
    run("ip", "link", "set", name, "up")
run("ip", "addr", "add", "10.77.0.9/24", "dev", HOST)
for _ in range(100):
    shown = subprocess.run(["bridge", "link"], capture_output=True, text=True).stdout
    if shown.count("state forwarding") == 4:
        break
    time.sleep(0.05)
else:
    sys.exit("the ports forward nothing: " + shown)
def address(name):
    return fcntl.ioctl(socket.socket(), 0x8927, struct.pack("16s16x", name.encode()))[18:24]
ALL = b"\xff" * 6
def ip(text): return bytes(map(int, text.split(".")))
def v4(src, dst, proto, body):
    def header(checksum):
        return struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 1, 0, 64, proto, checksum, ip(src), ip(dst))
    total = sum(struct.unpack("!10H", header(0)))
    return header(0xffff - ((total >> 16) + (total & 0xffff)) % 0xffff) + body
def udp(sport, dport, body): return struct.pack("!HHHH", sport, dport, 8 + len(body), 0) + body
def eth(dst, src, kind, body): return dst + src + struct.pack("!H", kind) + body.ljust(46, b"\0")
def arp(op, sha, spa, tpa, sizes=(6, 4)):
    return eth(ALL, a, 0x806, struct.pack("!HHBBH6s4s6s4s", 1, 0x800, *sizes, op, sha, ip(spa), bytes(6), ip(tpa)))
def dhcp(op, yiaddr, kind):
    return struct.pack("!BBBB12x4s216x4B4B", op, 1, 6, 0, ip(yiaddr), 99, 130, 83, 99, 53, 1, kind, 255)
def reply(kind, to=a, frm=r, src="10.20.0.1", dst="10.20.0.5"):
    return eth(to, frm, 0x800, v4(src, dst, 17, udp(67, 68, dhcp(2, "10.20.0.5", kind))))
def ask(frm): return eth(ALL, frm, 0x800, v4("0.0.0.0", "255.255.255.255", 17, udp(68, 67, dhcp(1, "0.0.0.0", 1))))
def data(src, dst, to=n, frm=a): return eth(to, frm, 0x800, v4(src, dst, 17, udp(9, 9, b"x")))
SHOWN = {A: "a", B: "b", R: "responder", N: "network", HOST: "host's card"}
def drain():
    got = {}
    while ready := select.select(list(fds.values()), [], [], 0.05)[0]:
        for name, fd in fds.items():
            if fd in ready:
                got.setdefault(name, []).append(os.read(fd, 4096))
    return got
def send(what, port, frame):
    drain()
    os.write(fds[port], frame)
    got = drain()
    who = sorted(SHOWN[name] for name, frames in got.items() if frame in frames)
    # The host's own answer, which none of these may get.
    answers = [SHOWN[name] for name, frames in got.items() if any(f != frame for f in frames)]
    print(f"{what}: {', '.join(who) or 'nobody'}" + "".join(f", and {x} an answer" for x in answers))
send("a asks for an address", A, ask(a))
send("a sends before it has one", A, data("10.20.0.5", "10.20.0.6"))
send("a asks for a MAC before", A, arp(1, a, "10.20.0.5", "10.20.0.6"))
send("the responder offers", R, reply(2))
send("a sends after an offer", A, data("10.20.0.5", "10.20.0.6"))
send("the responder acks to all", R, reply(5, to=ALL, dst="255.255.255.255"))
send("a sends after an ack to all", A, data("10.20.0.5", "10.20.0.6"))
send("the responder acks", R, reply(5))
send("a sends", A, data("10.20.0.5", "10.20.0.6"))
send("a sends to b", A, data("10.20.0.5", "10.20.0.6", to=b))
send("a asks for a MAC", A, arp(1, a, "10.20.0.5", "10.20.0.6"))
send("a asks for the host's MAC", A, arp(1, a, "10.20.0.5", "10.77.0.9"))
send("a sends to the bridge", A, data("10.20.0.5", "10.77.0.9", to=address("nlb120")))
send("a sends from another address", A, data("10.20.0.6", "10.20.0.7"))
send("a claims another address", A, arp(2, a, "10.20.0.6", "10.20.0.7"))
send("a claims its address for b's MAC", A, arp(2, b, "10.20.0.5", "10.20.0.7"))
send("a sends an ARP of other sizes", A, arp(2, a, "10.20.0.5", "10.20.0.7", sizes=(4, 6)))
send("a sends from b's MAC", A, data("10.20.0.5", "10.20.0.7", frm=b))
send("b sends from a's address", B, data("10.20.0.5", "10.20.0.7", frm=b))
send("a sends to metadata", A, data("10.20.0.5", "169.254.169.254"))
send("a sends to a machine", A, data("10.20.0.5", "10.77.15.200"))
send("a sends to a machine listed alone", A, data("10.20.0.5", "192.0.2.7"))
send("a sends beside the machines", A, data("10.20.0.5", "10.77.16.1"))
send("a answers as a DHCP server", A, reply(5, to=b, frm=a, src="10.20.0.5"))
# A DHCP client reads whole frames, and not every one looks at the IP version or
# length, by which the kernel says that it doesn't know the protocol.
odd = bytearray(reply(5, to=b, frm=a, src="10.20.0.5"))
odd[14] = 0x55
send("a answers so in IP of no known version", A, bytes(odd))
odd[14], odd[16] = 0x45, 0x7f
send("a answers so in IP longer than its frame", A, bytes(odd))
tag = struct.pack("!HH", 0x8100, 7)
send("a sends in a VLAN of its own", A, data("10.20.0.5", "10.20.0.6")[:12] + tag + data("10.20.0.5", "10.20.0.6")[12:])
send("a sends IPv6", A, eth(n, a, 0x86dd, b"\x60" + bytes(39)))
send("the network sends to a", N, data("10.20.0.6", "10.20.0.5", to=a, frm=n))
send("the network sends as a", N, data("10.20.0.5", "10.20.0.6", to=b, frm=a))
send("the network sends to a again", N, data("10.20.0.6", "10.20.0.5", to=a, frm=n))
send("the network answers as a DHCP server", N, reply(5, frm=n, src="10.20.0.2"))
send("the network asks for an address", N, ask(n))
def nft(*args):
    return subprocess.run(["nft", *args], check=True, capture_output=True, text=True).stdout
pins = nft("list", "set", "bridge", "nl-guests", "pins").split("elements = {")[1]
for pin in pins.split("}")[0].split(","):
    pin, left = pin.strip().split(" expires ")
    print("pinned:", pin, "for its time" if left.startswith(("9m", "10m")) else left)
# What the host would have answered, so that its silence above says something.
nft("delete", "table", "bridge", "nl-guests")
send("a asks for the host's MAC, with no rules", A, arp(1, a, "10.20.0.5", "10.77.0.9"))
"#;

#[test]
fn a_guest_sends_from_its_own_address_and_to_no_machine() {
    if !root_available() {
        return;
    }
    let path = write("guests", &guest_config());
    let script = std::env::temp_dir().join(format!("nl-init-guests-{}.py", std::process::id()));
    std::fs::write(&script, GUESTS).unwrap();
    let out = in_netns(
        &format!("python3 -I {} \"$1\" \"$2\"", script.display()),
        &path,
    );
    assert!(out.status.success(), "{}", show(&out));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "\
         a asks for an address: responder\n\
         a sends before it has one: nobody\n\
         a asks for a MAC before: nobody\n\
         the responder offers: a\n\
         a sends after an offer: nobody\n\
         the responder acks to all: a, b\n\
         a sends after an ack to all: nobody\n\
         the responder acks: a\n\
         a sends: network, responder\n\
         a sends to b: b\n\
         a asks for a MAC: b, network, responder\n\
         a asks for the host's MAC: b, network, responder\n\
         a sends to the bridge: nobody\n\
         a sends from another address: nobody\n\
         a claims another address: nobody\n\
         a claims its address for b's MAC: nobody\n\
         a sends an ARP of other sizes: nobody\n\
         a sends from b's MAC: nobody\n\
         b sends from a's address: nobody\n\
         a sends to metadata: nobody\n\
         a sends to a machine: nobody\n\
         a sends to a machine listed alone: nobody\n\
         a sends beside the machines: network, responder\n\
         a answers as a DHCP server: nobody\n\
         a answers so in IP of no known version: nobody\n\
         a answers so in IP longer than its frame: nobody\n\
         a sends in a VLAN of its own: nobody\n\
         a sends IPv6: nobody\n\
         the network sends to a: a\n\
         the network sends as a: b\n\
         the network sends to a again: a\n\
         the network answers as a DHCP server: nobody\n\
         the network asks for an address: a, b\n\
         pinned: \"nlt00000000000a\" . 02:4e:00:00:00:0a . 10.20.0.5 for its time\n\
         a asks for the host's MAC, with no rules: b, network, responder, and a an answer\n"
    );
    let _ = std::fs::remove_file(&script);
    let _ = std::fs::remove_file(&path);
}
