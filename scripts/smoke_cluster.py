#!/usr/bin/env python3
"""Three test-image machines running Felix and felixd, and a failover (#265).

  smoke_cluster.py run --image X.raw --components DIR --counter counter.wasm
                       --out DIR [--work DIR] [--felixctl IMAGE@sha256:...]
  smoke_cluster.py form --bin DIR --work DIR      (inside `unshare -n`; run starts it)
  smoke_cluster.py vms --work DIR --out DIR --qemu Q --ovmf-code F --ovmf-vars F
                                                  (inside the pinned container; run starts it)

`run`, as root on a Linux host with docker and KVM, boots three copies of the
test image (images/test/) on one bridge, each running a Felix control plane,
a broker and a felixd agent as the test image's smoke-* services. It submits
felixd's counter workload with a steady producer, kills the machine whose
agent holds the workload's lease, and passes when another agent takes it
over, the output keeps growing, and `felixd check --complete` finds no gap,
duplicate or divergence. It is felixd's own failover check
(scripts/compose-failover.sh there) with each node a NineLives machine: the
pairing of felixd and Felix that images/components.toml pins has no other
test (#116).

What differs between the machines, and what a cluster needs before it can
start, is made on the host and written onto each copy's data partition
before its first boot, where the test image's `init probe planted` finds it
(images/test/init.toml):

  - A CA, each broker's peer certificate (named broker-N, as Felix wants
    its node id) and one client-facing certificate (felix-broker).
  - The control plane's Raft group, formed by `form`: the three control
    planes run once on the host, in a network namespace of their own at the
    machines' addresses, the tenant is initialized through the loopback
    bootstrap listener and its development tokens are minted, and each
    member's data directory is copied to its machine. Felix mints
    development tokens only on a loopback bootstrap listener, which the
    host cannot reach inside a machine, so the group is formed where it
    can.
  - The tokens, and a few `NAME=VALUE` lines per service: its node id and
    the addresses it advertises.

Each machine's NIC is a tap on bridge nlbr0, 10.77.0.1/24, with a MAC whose
last byte is its address's: machine N is 10.77.0.(10+N). A DHCP server on
the bridge (scripts/dhcp_server.py) leases each MAC that address, and the
image's network service applies it (docs/components/network.md). qemu runs in
the pinned container (`vms`), with the host's network, so the taps are
there; it kills a machine or powers them all off when the host leaves a
file asking for it in the shared directory. The host runs felixd's CLI from
the release the image ships, the producer from the felixctl image
images/tools.toml pins ([smoke]), and the checks. DIR in --components is
what `fetch_image.py --components` fetched, and counter.wasm is built from
the felixd source [smoke] pins (CI's smoke job).

Once the machines are down, each one's service output, which the init keeps
on its data partition, is copied to DIR/machine-N/. The result is one
`smoke-result:` line, and the exit status is 0 only if the failover held.
"""

import argparse
import json
import os
import pathlib
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.error
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import boot_image as bi  # noqa: E402
import check_image as ci  # noqa: E402
import dhcp_server  # noqa: E402
import image_stage  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
MACHINES = (1, 2, 3)
NETWORK = "10.77.0"
BRIDGE = "nlbr0"
HOST_ADDR = f"{NETWORK}.1/24"
CLUSTER_ID = "smoke"
TENANT = "dev"
DATA = "/var/lib/ninelives"
# The smoke services of images/test/init.toml: state directory, uid.
CONTROLPLANE, BROKER, FELIXD = "smoke-controlplane", "smoke-broker", "smoke-felixd"
UIDS = {CONTROLPLANE: 1931, BROKER: 1932, FELIXD: 1933}
API_PORT, RAFT_PORT, CLIENT_PORT, PEER_PORT = 8443, 9444, 5000, 5001
STREAM = "in"
WORKLOAD = "counter"
# The name service (names.md): system workload reading sys.names.in in
# default.sys; client.jwt is p:dev, whose own view key prefix is u:p_3adev.
NAMES_WORKLOAD = "names"
NAMES_STREAM = "sys.names.in"
NAMES_NAMESPACE = "default.sys"
NAMES_VIEW = "u:p_3adev"
# felixd's lease: short, so a failover takes seconds, as compose-failover.sh's.
LEASE_TTL_MS = 4000
# Each producer batch is a new felixctl: a long-lived `felixctl pub`
# (0.8.0-preview.1) stops publishing, and never exits, once the broker
# that owns its stream dies, so a batch that hangs is killed and the next
# starts fresh.
BATCH, BATCH_TIMEOUT = 10, 15.0
# The container's setup, the machines' boot, and compose-failover.sh's bounds.
PREPARE_TIMEOUT, BOOT_TIMEOUT, CLAIM_TIMEOUT, GROW_TIMEOUT, CHECK_TIMEOUT = 900, 600, 90, 120, 120
GROWTH = 30
MEMORY_MIB = 2048
# The control plane's fleet features a 0.8 cluster finalizes once every
# broker runs 0.8 (felix's deploy/felix-fleet there), and the tenant's
# policies, as felixd's tests/felix/credentials.sh sets them up.
FEATURES = ("generation_start", "majority_ack", "lease_free_reads", "fenced_caches", "head_trim",
            "publisher_principal")
TENANT_INIT = {
    "display_name": TENANT, "idp_issuers": [], "initial_admin_principals": ["p:admin"],
    "policies": [
        {"subject": "role:broker", "object": "cluster:*", "action": "node.view"},
        {"subject": "role:broker", "object": "cluster:*", "action": "node.manage"},
        {"subject": "role:dev", "object": f"namespace:{TENANT}/*", "action": "ns.manage"},
        {"subject": "role:dev", "object": f"tenant:{TENANT}", "action": "rbac.view"},
        {"subject": "role:dev", "object": f"tenant:{TENANT}", "action": "rbac.policy.manage"},
    ],
    "groupings": [{"user": "p:broker", "role": "role:broker"}, {"user": "p:dev", "role": "role:dev"}],
}
# Token name: the dev-token request for it.
TOKENS = {
    **{f"node-{n}": {"principal": "p:broker", "audience": "felix-controlplane"} for n in MACHINES},
    "operator": {"principal": "p:broker", "audience": "felix-controlplane"},
    "controlplane": {"principal": "p:dev", "audience": "felix-controlplane",
                     "requested": ["ns.manage", "stream.manage", "cache.manage", "rbac.view", "rbac.policy.manage"]},
    "client": {"principal": "p:dev", "audience": "felix-broker",
               "requested": ["stream.publish", "stream.subscribe", "stream.manage", "cache.read", "cache.write"]},
}
BOOTSTRAP = "127.0.0.1:9095"
# Minted on the host just before the boots; a day is far longer than a run.
TOKEN_TTL_S = 86400


def pins() -> dict:
    """images/tools.toml's [smoke] table."""
    with (REPO / "images" / "tools.toml").open("rb") as f:
        return tomllib.load(f)["smoke"]


def addr(n: int) -> str:
    return f"{NETWORK}.{10 + n}"


def tap(n: int) -> str:
    return f"nltap{10 + n}"


def mac(n: int) -> str:
    """Machine N's MAC, whose last byte is its address's (boot_image.py)."""
    return f"{bi.NIC_MAC_PREFIX}{10 + n:02x}"


def leases() -> dict[bytes, str]:
    """What the bridge's DHCP server leases: each machine's MAC its address."""
    return {dhcp_server.mac_bytes(mac(n)): addr(n) for n in MACHINES}


def peers() -> str:
    return ",".join(f"{n}={addr(n)}:{RAFT_PORT}" for n in MACHINES)


def project_id(path: str) -> int:
    """The init's ext4 project id for a directory under $DATA (init/src/data.rs, project_id)."""
    h = 0x811C9DC5
    for b in path.encode():
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def env_file(values: dict[str, str]) -> str:
    return "".join(f"{k}={v}\n" for k, v in values.items())


def plants(n: int, pki: pathlib.Path, tokens: pathlib.Path, peer_token: str) -> dict[str, list[tuple[str, bytes]]]:
    """What machine N gets in each smoke service's `planted/` directory: (file name, bytes)."""
    read = lambda p: p.read_bytes()  # noqa: E731
    return {
        CONTROLPLANE: [("env", env_file({
            "FELIX_RAFT_NODE_ID": str(n),
            "FELIX_RAFT_BIND_ADDR": f"{addr(n)}:{RAFT_PORT}",
            "FELIX_RAFT_PEER_TOKEN": peer_token,
        }).encode()), ("ca.pem", read(pki / "ca.pem"))],
        BROKER: [
            ("env", env_file({
                "FELIX_NODE_ID": f"broker-{n}",
                "FELIX_NODE_ADVERTISE_ADDR": f"{addr(n)}:{PEER_PORT}",
                "FELIX_CLIENT_ADVERTISE_ADDR": f"{addr(n)}:{CLIENT_PORT}",
            }).encode()),
            ("ca.pem", read(pki / "ca.pem")),
            ("internal.pem", read(pki / f"broker-{n}.pem")),
            ("internal-key.pem", read(pki / f"broker-{n}-key.pem")),
            ("client-facing.pem", read(pki / "client-facing.pem")),
            ("client-facing-key.pem", read(pki / "client-facing-key.pem")),
            ("node.jwt", read(tokens / f"node-{n}.jwt")),
            ("node-refresh.jwt", read(tokens / f"node-{n}-refresh.jwt")),
        ],
        FELIXD: [
            ("env", env_file({"FELIXD_NODE_ID": f"node-{n}"}).encode()),
            ("ca.pem", read(pki / "ca.pem")),
            ("client.jwt", read(tokens / "client.jwt")),
            ("controlplane.jwt", read(tokens / "controlplane.jwt")),
        ],
    }


def fleet_ready(f: dict | None) -> bool:
    """Whether every broker is serving and has reported its features."""
    if f and "unreadable" in f:
        return True  # the operator token may not view nodes: finalize as before
    # `supported` is what every serving broker reported and is not yet
    # finalized: empty while any broker's record lacks its features. From
    # Felix 0.8.0-preview.4 a new cluster finalizes all of them on the first
    # registration, so `enabled` holds them and `supported` stays empty.
    reported = bool(f) and bool(f.get("supported") or f.get("enabled"))
    return reported and f.get("serving_nodes", 0) >= len(MACHINES)


def holder(ps: str, workload: str = WORKLOAD) -> str | None:
    """The agent holding `workload`'s lease in `felixd ps` output, or None."""
    for line in ps.splitlines():
        cells = line.split()
        if len(cells) >= 3 and cells[0] == workload and cells[2] != "-":
            return cells[2]
    return None


def bind_request(path: str, **target: str) -> str:
    """A bind request in the client's own view, as `sys.names.in` takes it."""
    return json.dumps(
        {"format": 1, "op": "bind", "view": "own", "path": path, "target": target},
        separators=(",", ":"),
    )


def names_entries(rendered: str) -> dict[str, dict] | None:
    """The `entries` map from `felixd at --id names --last` output, or None."""
    for line in reversed(rendered.splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            doc = json.loads(line)
        except ValueError:
            continue
        if isinstance(doc, dict) and doc.get("format") == 1 and isinstance(doc.get("entries"), dict):
            return doc["entries"]
    return None


def nodes_up(ps: str) -> set[str]:
    """The agents `felixd ps` reports up, from its second table."""
    up, in_nodes = set(), False
    for line in ps.splitlines():
        cells = line.split()
        if cells[:2] == ["NODE", "UP"]:
            in_nodes = True
        elif in_nodes and len(cells) >= 2 and cells[1] == "yes":
            up.add(cells[0])
    return up


def records(check: str) -> int | None:
    """The record count `felixd check --id counter` reports for its output, or None."""
    for line in check.splitlines():
        _, sep, rest = line.partition(": ")
        if sep:
            count, _, verdict = rest.partition(" records, ")
            if count.isdigit() and verdict.startswith("ok"):
                return int(count)
    return None


def machine_of(node: str | None) -> int | None:
    if node and node.startswith("node-") and node[5:].isdigit() and int(node[5:]) in MACHINES:
        return int(node[5:])
    return None


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sh(*cmd: str, check: bool = True, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=check, **kw)


def within(seconds: float, what, every: float = 1.0):
    """Call what() until it returns something truthy or the time is up; the last value."""
    deadline = time.monotonic() + seconds
    while True:
        got = what()
        if got or time.monotonic() >= deadline:
            return got
        time.sleep(every)


def http(method: str, url: str, body: dict | None = None, headers: dict | None = None,
         cert: tuple[pathlib.Path, pathlib.Path] | None = None, timeout: float = 10) -> tuple[int, str]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={**({"Content-Type": "application/json"} if data else {}), **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode(errors="replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")
    except (urllib.error.URLError, OSError) as e:
        return 0, str(e)


# --- PKI --------------------------------------------------------------------

def make_pki(pki: pathlib.Path) -> None:
    pki.mkdir(parents=True, exist_ok=True)
    curve = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    sh("openssl", "req", "-x509", *curve, "-subj", "/CN=ninelives-smoke-ca", "-days", "2",
       "-keyout", str(pki / "ca-key.pem"), "-out", str(pki / "ca.pem"), capture_output=True)
    for name, san in [*((f"broker-{n}", f"DNS:broker-{n}") for n in MACHINES), ("client-facing", "DNS:felix-broker")]:
        sh("openssl", "req", *curve, "-subj", f"/CN={name}", "-keyout", str(pki / f"{name}-key.pem"),
           "-out", str(pki / f"{name}.csr"), capture_output=True)
        (pki / f"{name}.ext").write_text(
            f"subjectAltName={san}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,clientAuth\n")
        sh("openssl", "x509", "-req", "-in", str(pki / f"{name}.csr"), "-CA", str(pki / "ca.pem"),
           "-CAkey", str(pki / "ca-key.pem"), "-CAcreateserial", "-days", "2",
           "-extfile", str(pki / f"{name}.ext"), "-out", str(pki / f"{name}.pem"), capture_output=True)


# --- form: the Raft group and the tokens, in a network namespace -------------

def form(args: argparse.Namespace) -> int:
    """Inside `unshare -n`: run the three control planes at the machines' addresses,
    initialize the tenant, mint the tokens, stop them and keep their data."""
    work = args.work
    sh("ip", "link", "set", "lo", "up")
    for n in MACHINES:
        sh("ip", "addr", "add", f"{addr(n)}/32", "dev", "lo")
    peer_token = (work / "peer-token").read_text().strip()
    bootstrap_token = secrets.token_hex(24)
    procs = {}
    for n in MACHINES:
        raft = work / f"raft-{n}"
        raft.mkdir()
        env = {
            "PATH": "/usr/bin:/bin", "RUST_LOG": "info",
            "FELIX_RAFT_NODE_ID": str(n), "FELIX_RAFT_DATA_DIR": str(raft), "FELIX_RAFT_PEERS": peers(),
            "FELIX_RAFT_BIND_ADDR": f"{addr(n)}:{RAFT_PORT}", "FELIX_RAFT_CLUSTER_ID": CLUSTER_ID,
            "FELIX_RAFT_PEER_TOKEN": peer_token, "FELIX_RAFT_INITIAL_CLUSTER_STATE": "new",
            "FELIX_CONTROLPLANE_BIND": f"{addr(n)}:{API_PORT}",
            "FELIX_CONTROLPLANE_METRICS_BIND": f"127.0.0.1:{8080 + n}",
            "FELIX_EXCHANGE_TOKEN_TTL_SECONDS": str(TOKEN_TTL_S),
        }
        if n == 1:
            env.update({"FELIX_BOOTSTRAP_ENABLED": "true", "FELIX_BOOTSTRAP_BIND_ADDR": BOOTSTRAP,
                        "FELIX_BOOTSTRAP_TOKEN": bootstrap_token, "FELIX_BOOTSTRAP_DEV_TOKENS": "true"})
        out = (work / f"form-controlplane-{n}.log").open("wb")
        procs[n] = subprocess.Popen([str(args.bin / "felix-controlplane")], env=env, stdout=out, stderr=out)
    try:
        ready = lambda: all(http("GET", f"http://127.0.0.1:{8080 + n}/ready")[0] == 200 for n in MACHINES)  # noqa: E731
        if not within(60, ready):
            print("form: the control planes did not form a group in 60 s", file=sys.stderr)
            return 1
        base = f"http://{BOOTSTRAP}/internal/bootstrap/tenants/{TENANT}"
        auth = {"X-Felix-Bootstrap-Token": bootstrap_token}
        status, body = http("POST", f"{base}/initialize", TENANT_INIT, auth)
        if status != 200:
            print(f"form: initializing the tenant: {status} {body}", file=sys.stderr)
            return 1
        tokens = work / "tokens"
        tokens.mkdir()
        for name, request in TOKENS.items():
            status, body = http("POST", f"{base}/dev-token", request, auth)
            if status != 200:
                print(f"form: minting {name}: {status} {body}", file=sys.stderr)
                return 1
            got = json.loads(body)
            (tokens / f"{name}.jwt").write_text(got["felix_token"])
            if name.startswith("node-"):
                (tokens / f"{name}-refresh.jwt").write_text(got["refresh_token"])
        print("form: group formed, tenant initialized, tokens minted", flush=True)
        return 0
    finally:
        for p in procs.values():
            p.terminate()
        for p in procs.values():
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()


# --- vms: the three machines, inside the pinned container --------------------

def vms(args: argparse.Namespace) -> int:
    """Boot each machine on its tap and wait. A file kill-N in --out kills machine N
    at once, as a power cut; a file stop presses every other machine's power
    button and waits for it to power off."""
    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    accel = bi.pick_accel("auto", os.access("/dev/kvm", os.R_OK | os.W_OK))
    procs = {}
    for n in MACHINES:
        vars_ = args.work / f"vars-{n}.fd"
        shutil.copyfile(args.ovmf_vars, vars_)
        cmd = bi.qemu_command(args.qemu, accel, args.work / f"disk-{n}.raw", args.ovmf_code, vars_,
                              out / f"serial-{n}.log", snapshot=False, arch=args.arch,
                              qmp=args.work / f"qmp-{n}.sock", nic=(tap(n), 10 + n), memory_mib=MEMORY_MIB)
        print(f"+ machine {n}:", " ".join(cmd), flush=True)
        err = (out / f"qemu-{n}.stderr").open("wb")
        procs[n] = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
    (out / "started").write_text(accel + "\n")
    stopping = None
    while any(p.poll() is None for p in procs.values()):
        for n, p in procs.items():
            if p.poll() is None and (out / f"kill-{n}").exists():
                p.send_signal(signal.SIGKILL)
                p.wait()
                print(f"machine {n} killed", flush=True)
        if stopping is None and (out / "stop").exists():
            stopping = time.monotonic()
            for n, p in procs.items():
                if p.poll() is None:
                    why = bi.qmp_powerdown(args.work / f"qmp-{n}.sock")
                    print(f"machine {n}: power button {'pressed' if why is None else why}", flush=True)
        if stopping is not None and time.monotonic() - stopping > 120:
            for p in procs.values():
                if p.poll() is None:
                    p.kill()
        time.sleep(0.2)
    for n, p in procs.items():
        print(f"machine {n} exited {p.returncode}", flush=True)
    os.system(f"chmod -R a+rX {out}")
    return 0


# --- run: the host's part ----------------------------------------------------

class Run:
    def __init__(self, args: argparse.Namespace):
        self.args = args
        self.work = args.work
        self.out = args.out
        self.bin = self.work / "bin"
        self.pki = self.work / "pki"
        self.tokens = self.work / "form" / "tokens"
        self.shared = self.work / "shared"
        self.dead: set[int] = set()
        self.producing = threading.Event()
        self.batches = {"ok": 0, "failed": 0}
        self.container = f"ninelives-smoke-{os.getpid()}"
        self.dhcp: dhcp_server.Server | None = None

    # binaries and inputs

    def unpack(self) -> None:
        comps = self.args.components
        felix = next(comps.glob("felix-v*-linux-x86_64.tar.gz"))
        felixd = next(comps.glob("felixd-v*-x86_64-unknown-linux-gnu.tar.gz"))
        image_stage.safe_unpack(felix, {"felix-controlplane": "/felix-controlplane"}, self.bin)
        if self.args.felixd is not None:
            # The nightly against felixd's main branch (#51): the CLI from the
            # same build as the image's felixd.
            shutil.copyfile(self.args.felixd, self.bin / "felixd")
        else:
            image_stage.safe_unpack(felixd, {"felixd": "/felixd"}, self.bin)
        for f in self.bin.iterdir():
            f.chmod(0o755)

    def formed(self) -> None:
        d = self.work / "form"
        d.mkdir()
        (d / "peer-token").write_text(secrets.token_hex(24))
        sh("unshare", "-n", sys.executable, "-I", str(pathlib.Path(__file__).resolve()), "form", "--bin", str(self.bin), "--work", str(d))

    # disks

    def disk(self, n: int) -> pathlib.Path:
        return self.shared / f"disk-{n}.raw"

    def data_partition(self, disk: pathlib.Path) -> dict:
        parts = [p for p in ci.read_gpt(disk) if p["name"] == "ninelives-data"]
        if len(parts) != 1:
            raise SystemExit(f"{disk.name}: no single ninelives-data partition")
        return parts[0]

    def mounted(self, n: int):
        run = self

        class Mount:
            def __enter__(self):
                part = run.data_partition(run.disk(n))
                self.loop = sh("losetup", "--find", "--show", "--offset", str(part["offset"]),
                               "--sizelimit", str(part["size"]), str(run.disk(n)),
                               capture_output=True, text=True).stdout.strip()
                self.dir = pathlib.Path(tempfile.mkdtemp(prefix=f"smoke-data-{n}-"))
                sh("mount", "-t", "ext4", self.loop, str(self.dir))
                return self.dir

            def __exit__(self, *exc):
                sh("umount", str(self.dir), check=False)
                sh("losetup", "-d", self.loop, check=False)
                self.dir.rmdir()

        return Mount()

    def plant(self, n: int, peer_token: str) -> None:
        with self.mounted(n) as data:
            for service, files in plants(n, self.pki, self.tokens, peer_token).items():
                uid = UIDS[service]
                state = data / service
                planted = state / "planted"
                planted.mkdir(parents=True)
                for name, content in files:
                    (planted / name).write_bytes(content)
                if service == CONTROLPLANE:
                    shutil.copytree(self.work / "form" / f"raft-{n}", state / "raft")
                # Owned by the service and counted against its own quota, as
                # what it writes there itself would be (the init sets the
                # same owner, mode and project on the directory at boot).
                project = str(project_id(service))
                for dirpath, _, filenames in os.walk(state):
                    os.chown(dirpath, uid, uid)
                    os.chmod(dirpath, 0o700)
                    sh("chattr", "-p", project, "+P", dirpath)
                    for f in filenames:
                        path = os.path.join(dirpath, f)
                        os.chown(path, uid, uid)
                        os.chmod(path, 0o600)
                        sh("chattr", "-p", project, path)

    def collect(self, n: int) -> None:
        dest = self.out / f"machine-{n}"
        dest.mkdir(parents=True, exist_ok=True)
        with self.mounted(n) as data:
            output = data / "init" / "output"
            if output.is_dir():
                for f in sorted(output.iterdir()):
                    if f.is_file():
                        shutil.copyfile(f, dest / f.name)
        os.system(f"chmod -R a+rX {dest}")

    # network

    def net_up(self) -> None:
        sh("ip", "link", "add", BRIDGE, "type", "bridge")
        sh("ip", "addr", "add", HOST_ADDR, "dev", BRIDGE)
        sh("ip", "link", "set", BRIDGE, "up")
        for n in MACHINES:
            sh("ip", "tuntap", "add", "dev", tap(n), "mode", "tap")
            sh("ip", "link", "set", tap(n), "master", BRIDGE)
            sh("ip", "link", "set", tap(n), "up")
        # Docker's FORWARD policy is DROP, and with br_netfilter loaded bridged
        # frames pass through it: let the machines reach one another.
        sh("iptables", "-I", "FORWARD", "-i", BRIDGE, "-o", BRIDGE, "-j", "ACCEPT", check=False)
        # Each machine's address, by DHCP from this host's end of the bridge,
        # where its network service asks for it (network.md).
        dhcp_log = self.out / "dhcp.log"

        def note(line: str) -> None:
            with dhcp_log.open("a", encoding="utf-8") as f:
                f.write(line + "\n")

        self.dhcp = dhcp_server.Server(BRIDGE, NETWORK + ".1", int(HOST_ADDR.split("/")[1]), leases(), log=note).start()

    def net_down(self) -> None:
        if self.dhcp is not None:
            self.dhcp.stop()
            self.dhcp = None
        sh("iptables", "-D", "FORWARD", "-i", BRIDGE, "-o", BRIDGE, "-j", "ACCEPT", check=False,
           capture_output=True)
        for n in MACHINES:
            sh("ip", "link", "del", tap(n), check=False, capture_output=True)
        sh("ip", "link", "del", BRIDGE, check=False, capture_output=True)

    # what went wrong, in the job's own log: the artifact has the whole of it

    def network_report(self) -> None:
        print("--- the test network, seen from the host", flush=True)
        for cmd in (["ip", "-br", "link"], ["ip", "-br", "addr", "show", "dev", BRIDGE], ["ip", "neigh", "show", "dev", BRIDGE],
                    ["bridge", "link"], ["iptables", "-S", "FORWARD"]):
            p = sh(*cmd, check=False, capture_output=True, text=True)
            print("$ " + " ".join(cmd) + "\n" + (p.stdout + p.stderr).rstrip(), flush=True)
        for n in self.alive():
            p = sh("ping", "-c", "1", "-W", "2", addr(n), check=False, capture_output=True, text=True)
            print(f"ping {addr(n)}: {'answers' if p.returncode == 0 else 'no answer'}", flush=True)

    def logs_report(self, lines: int = 40) -> None:
        def tail(path: pathlib.Path, keep: int = lines) -> None:
            text = path.read_text(errors="replace").splitlines() if path.is_file() else ["(missing)"]
            print(f"--- {path.relative_to(self.out)}, last {keep} lines", flush=True)
            print("\n".join(text[-keep:]), flush=True)

        tail(self.out / "vms.log")
        tail(self.out / "dhcp.log", 10)
        for n in MACHINES:
            tail(self.out / f"qemu-{n}.stderr", 10)
            tail(self.out / f"serial-{n}.log")
            for f in sorted((self.out / f"machine-{n}").glob("*")):
                if f.is_file() and ("network" in f.name or "smoke" in f.name):
                    tail(f, 20)

    # machines

    def boot(self) -> subprocess.Popen:
        container = sh("sed", "-n", 's/^image = "\\(.*\\)"/\\1/p', str(REPO / "images" / "tools.toml"),
                       capture_output=True, text=True).stdout.strip()
        cmd = ["docker", "run", "--rm", "--name", self.container, "--network", "host",
               "--device", "/dev/kvm", "--device", "/dev/net/tun", "--cap-add", "NET_ADMIN",
               "-e", "NL_ARCH=x86_64", "-v", f"{REPO}:/src:ro", "-v", f"{self.shared}:/shared",
               container, "/src/scripts/boot-run.sh", "cluster", "--work", "/tmp/work", "--disks", "/shared",
               "--out", "/shared/vms"]
        log("booting the machines: " + " ".join(cmd))
        out = (self.out / "vms.log").open("wb")
        return subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT)

    def kill(self, n: int) -> None:
        self.dead.add(n)
        (self.shared / "vms" / f"kill-{n}").write_text("")

    def alive(self) -> list[int]:
        return [n for n in MACHINES if n not in self.dead]

    # Felix and felixd from the host

    def api(self, method: str, n: int, path: str, token: str, body: dict | None = None) -> tuple[int, str]:
        jwt = (self.tokens / f"{token}.jwt").read_text().strip()
        return http(method, f"http://{addr(n)}:{API_PORT}{path}", body, {"Authorization": f"Bearer {jwt}"})

    def fleet(self) -> dict | None:
        status, body = self.api("GET", 1, "/v1/fleet/features", "operator")
        if status in (401, 403):
            return {"unreadable": status, "body": body[:200]}
        try:
            return json.loads(body) if status == 200 else None
        except ValueError:
            return None

    def fleet_ready(self) -> bool:
        return fleet_ready(self.fleet())

    def client_env(self, n: int) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin", "NO_COLOR": "1",
            "FELIX_BROKERS": ",".join(f"{addr(m)}:{CLIENT_PORT}" for m in MACHINES),
            "FELIX_SERVER_NAME": "felix-broker", "FELIX_AUTH_TENANT": TENANT,
            "FELIX_AUTH_TOKEN_FILE": str(self.tokens / "client.jwt"), "FELIX_CA_FILE": str(self.pki / "ca.pem"),
            "FELIX_CONTROLPLANE_URL": f"http://{addr(n)}:{API_PORT}",
            "FELIX_CONTROLPLANE_TOKEN_FILE": str(self.tokens / "controlplane.jwt"),
        }

    def felixd(self, *argv: str, timeout: float = 60) -> tuple[int, str]:
        n = self.alive()[0]
        try:
            p = subprocess.run([str(self.bin / "felixd"), *argv], env=self.client_env(n), capture_output=True,
                               text=True, timeout=timeout)
            return p.returncode, p.stdout + p.stderr
        except subprocess.TimeoutExpired:
            return 124, f"felixd {' '.join(argv)}: timed out"

    def produce(self) -> None:
        image = self.args.felixctl
        home = self.work / "felixctl-home"
        home.mkdir(exist_ok=True)
        home.chmod(0o777)
        batch = 0
        while self.producing.is_set():
            batch += 1
            env = self.client_env(self.alive()[0])
            env.update({"HOME": "/home/felixctl", "FELIX_AUTH_TOKEN_FILE": "/smoke/tokens/client.jwt",
                        "FELIX_CA_FILE": "/smoke/pki/ca.pem",
                        "FELIX_CONTROLPLANE_TOKEN_FILE": "/smoke/tokens/controlplane.jwt"})
            env.pop("PATH")
            name = f"{self.container}-pub-{batch}"
            lines = "".join(f"{time.time_ns()}\n" for _ in range(BATCH))
            cmd = ["docker", "run", "--rm", "-i", "--name", name, "--network", "host",
                   "-v", f"{self.tokens}:/smoke/tokens:ro", "-v", f"{self.pki}:/smoke/pki:ro",
                   "-v", f"{home}:/home/felixctl", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")],
                   image, "pub", STREAM]
            try:
                p = subprocess.run(cmd, input=lines, text=True, capture_output=True, timeout=BATCH_TIMEOUT)
                self.batches["ok" if p.returncode == 0 else "failed"] += 1
            except subprocess.TimeoutExpired:
                sh("docker", "kill", name, check=False, capture_output=True)
                self.batches["failed"] += 1
            time.sleep(0.5)

    def output_records(self) -> int | None:
        # From the start: by default the check reads only what came after
        # the latest snapshot, which would make the count go down.
        return records(self.felixd("check", "--id", WORKLOAD, "--from-start")[1])

    def publish_names(self, *requests: str) -> bool:
        """Publish JSON requests onto `sys.names.in` in `default.sys`."""
        image = self.args.felixctl
        home = self.work / "felixctl-home"
        home.mkdir(exist_ok=True)
        home.chmod(0o777)
        env = self.client_env(self.alive()[0])
        env.update({"HOME": "/home/felixctl", "FELIX_NAMESPACE": NAMES_NAMESPACE,
                    "FELIX_AUTH_TOKEN_FILE": "/smoke/tokens/client.jwt",
                    "FELIX_CA_FILE": "/smoke/pki/ca.pem",
                    "FELIX_CONTROLPLANE_TOKEN_FILE": "/smoke/tokens/controlplane.jwt"})
        env.pop("PATH")
        name = f"{self.container}-names-{time.monotonic_ns()}"
        lines = "".join(f"{r}\n" for r in requests)
        cmd = ["docker", "run", "--rm", "-i", "--name", name, "--network", "host",
               "-v", f"{self.tokens}:/smoke/tokens:ro", "-v", f"{self.pki}:/smoke/pki:ro",
               "-v", f"{home}:/home/felixctl", *[x for k, v in env.items() for x in ("-e", f"{k}={v}")],
               image, "pub", NAMES_STREAM]
        try:
            p = subprocess.run(cmd, input=lines, text=True, capture_output=True, timeout=BATCH_TIMEOUT)
            return p.returncode == 0
        except subprocess.TimeoutExpired:
            sh("docker", "kill", name, check=False, capture_output=True)
            return False

    def names_tree(self) -> dict[str, dict] | None:
        code, out = self.felixd("at", "--id", NAMES_WORKLOAD, "--last")
        return names_entries(out) if code == 0 else None

    # the test

    def setup_cluster(self, vms: subprocess.Popen) -> str | None:
        # The container first fetches and verifies qemu and the firmware.
        started = lambda: (self.shared / "vms" / "started").exists() or vms.poll() is not None  # noqa: E731
        within(PREPARE_TIMEOUT, started, every=2)
        if not (self.shared / "vms" / "started").exists():
            return "the machines did not start; see vms.log"
        log("machines started")
        answers: dict[int, tuple[int, str]] = {}

        def ready() -> bool:
            for n in MACHINES:
                answers[n] = self.api("GET", n, f"/v1/tenants/{TENANT}/namespaces", "controlplane")
            return all(a[0] == 200 for a in answers.values())

        if not within(BOOT_TIMEOUT, ready, every=5):
            last = "; ".join(f"machine {n}: {code} {body.strip()[:160]}" for n, (code, body) in answers.items())
            return f"the control planes did not answer within {BOOT_TIMEOUT} s ({last})"
        log("control planes answer on every machine")
        status, body = self.api("POST", 1, f"/v1/tenants/{TENANT}/namespaces", "controlplane",
                                {"namespace": "default", "display_name": "default"})
        if status not in (200, 201, 409):
            return f"creating the namespace: {status} {body}"
        # Every broker counted and reporting what it supports before any
        # finalize: the control plane refuses one while a serving broker's
        # record lacks the feature.
        if not within(180, lambda: self.fleet_ready(), every=2):
            return f"the brokers did not all report their features: {self.fleet()}"
        fleet = self.fleet() or {}
        for feature in FEATURES:
            if feature in fleet.get("enabled", ()):
                continue
            if "supported" in fleet and feature not in fleet["supported"]:
                # Not offered by the Felix release the image pins: a new
                # cluster finalizes what its release needs on the first
                # registration, and a feature a later release drops or
                # renames has nothing to finalize.
                log(f"{feature}: not offered by this Felix, left as it is")
                continue
            done = lambda: self.api("POST", 1, f"/v1/fleet/features/{feature}/finalize", "operator")[0] in (200, 204)  # noqa: E731,B023
            if not within(180, done, every=2):
                return (f"finalizing {feature}: {self.api('POST', 1, f'/v1/fleet/features/{feature}/finalize', 'operator')}"
                        f"; fleet: {self.fleet()}")
        log("brokers registered, features finalized")
        time.sleep(8)
        stream = {"stream": STREAM, "kind": "Stream", "shards": 1, "replication_factor": 3,
                  "retention": {"max_age_seconds": None, "max_size_bytes": None},
                  "consistency": "Quorum", "delivery": "AtLeastOnce", "durable": True}
        made = lambda: 200 <= self.api(  # noqa: E731
            "POST", 1, f"/v1/tenants/{TENANT}/namespaces/default/streams", "controlplane", stream)[0] < 300
        if not within(60, made, every=3):
            return "creating the input stream"
        log("stream created")
        return None

    def failover(self) -> str | None:
        code, out = self.felixd("run", "--id", WORKLOAD, "--input", STREAM, "--replication-factor", "3",
                                "--snapshot-every", "25", str(self.args.counter))
        if code != 0:
            return f"felixd run: {out}"
        if self.args.names is not None:
            code, out = self.felixd("run", "--id", NAMES_WORKLOAD, "--input", NAMES_STREAM,
                                    "--replication-factor", "3", "--snapshot-every", "1",
                                    "--render", "--view", "entry", str(self.args.names))
            if code != 0:
                return f"felixd run names: {out}"
        # felixd's own caches, nodes and leases among them, come with the
        # first submission, so the agents can only show up after it.
        nodes = lambda: nodes_up(self.felixd("ps")[1]) >= {f"node-{n}" for n in MACHINES}  # noqa: E731
        if not within(180, nodes, every=3):
            return "not every felixd agent showed up in `felixd ps`:\n" + self.felixd("ps")[1]
        log("counter submitted, three agents up")
        if self.args.names is not None:
            names_holder = within(CLAIM_TIMEOUT, lambda: machine_of(holder(self.felixd("ps")[1], NAMES_WORKLOAD)), every=2)
            if not names_holder:
                return "no agent claimed names:\n" + self.felixd("ps")[1]
            if not within(CLAIM_TIMEOUT, lambda: self.publish_names(bind_request("/svc/before", stream=STREAM)), every=2):
                return "could not publish initial bind request to sys.names.in"
            before_key = f"{NAMES_VIEW}:/svc/before"
            resolved = within(
                CLAIM_TIMEOUT,
                lambda: (self.names_tree() or {}).get(before_key, {}).get("target") == {"stream": STREAM},
                every=2,
            )
            if not resolved:
                return f"names did not resolve {before_key} before failover: {self.felixd('at', '--id', NAMES_WORKLOAD, '--last')[1]}"
            log(f"names held by node-{names_holder} and resolved /svc/before -> stream:{STREAM}")
        self.producing.set()
        producer = threading.Thread(target=self.produce, daemon=True)
        producer.start()
        try:
            first = within(CLAIM_TIMEOUT, lambda: machine_of(holder(self.felixd("ps")[1])), every=2)
            if not first:
                return "no agent claimed the counter:\n" + self.felixd("ps")[1]
            time.sleep(5)
            before = self.output_records() or 0
            log(f"node-{first} holds the counter with {before} outputs; killing machine {first}")
            self.kill(first)
            second = within(CLAIM_TIMEOUT, lambda: (lambda m: m if m and m != first else None)(
                machine_of(holder(self.felixd("ps")[1]))), every=2)
            if not second:
                return "no other agent took the counter over:\n" + self.felixd("ps")[1]
            log(f"node-{second} took the counter over")
            grew = within(GROW_TIMEOUT, lambda: (self.output_records() or 0) >= before + GROWTH, every=2)
            if not grew:
                return f"the output did not grow by {GROWTH} after the kill (from {before}):\n" + self.felixd("ps")[1]
            log(f"the output grew to {self.output_records()}")
        finally:
            self.producing.clear()
            producer.join(BATCH_TIMEOUT + 5)
        log(f"producer stopped: {self.batches['ok']} batches published, {self.batches['failed']} failed")
        if self.args.names is not None:
            after_holder = within(
                CLAIM_TIMEOUT,
                lambda: (lambda m: m if m and m != first else None)(
                    machine_of(holder(self.felixd("ps")[1], NAMES_WORKLOAD))),
                every=2,
            )
            if not after_holder:
                return "no surviving agent holds names after failover:\n" + self.felixd("ps")[1]
            if not within(CLAIM_TIMEOUT, lambda: self.publish_names(bind_request("/svc/after", workload=WORKLOAD)), every=2):
                return "could not publish post-failover bind request to sys.names.in"
            before_key, after_key = f"{NAMES_VIEW}:/svc/before", f"{NAMES_VIEW}:/svc/after"

            def both_resolved() -> bool:
                tree = self.names_tree() or {}
                return (tree.get(before_key, {}).get("target") == {"stream": STREAM}
                        and tree.get(after_key, {}).get("target") == {"workload": WORKLOAD})

            if not within(CLAIM_TIMEOUT, both_resolved, every=2):
                return f"names did not resolve both binds after failover: {self.felixd('at', '--id', NAMES_WORKLOAD, '--last')[1]}"
            log(f"names held by node-{after_holder} and resolved both /svc/before and /svc/after after failover")
        last = ""

        def complete() -> bool:
            nonlocal last
            code, last = self.felixd("check", "--complete")
            return code == 0
        ok = within(CHECK_TIMEOUT, complete, every=3)
        print(last, flush=True)
        print(self.felixd("ps")[1], flush=True)
        if not ok:
            return "felixd check --complete found problems"
        return None

    def main(self) -> int:
        start = time.monotonic()
        self.out.mkdir(parents=True, exist_ok=True)
        self.shared.mkdir(parents=True, exist_ok=True)
        self.unpack()
        make_pki(self.pki)
        self.formed()
        log("Raft group formed and tokens minted on the host")
        peer_token = (self.work / "form" / "peer-token").read_text().strip()
        for n in MACHINES:
            sh("cp", "--sparse=always", str(self.args.image), str(self.disk(n)))
            self.plant(n, peer_token)
        log("three disks planted")
        self.net_up()
        vms = None
        why = None
        try:
            vms = self.boot()
            why = self.setup_cluster(vms) or self.failover()
        except Exception as e:  # noqa: BLE001 - report it with the logs
            why = f"{type(e).__name__}: {e}"
        finally:
            self.producing.clear()
            if why is not None:
                self.network_report()
            (self.shared / "vms").mkdir(parents=True, exist_ok=True)
            (self.shared / "vms" / "stop").write_text("")
            if vms is not None:
                try:
                    vms.wait(300)
                except subprocess.TimeoutExpired:
                    sh("docker", "kill", self.container, check=False, capture_output=True)
                    vms.wait()
            self.net_down()
        for f in (self.shared / "vms").glob("*"):
            if f.is_file() and f.suffix in (".log", ".stderr"):
                shutil.copyfile(f, self.out / f.name)
        for n in MACHINES:
            try:
                self.collect(n)
            except (subprocess.CalledProcessError, OSError) as e:
                print(f"machine {n}: could not read its service output: {e}", flush=True)
        os.system(f"chmod -R a+rX {self.out}")
        if why is not None:
            self.logs_report()
        result = {"ok": why is None, "seconds": round(time.monotonic() - start), "killed": sorted(self.dead),
                  "batches": self.batches, **({"error": why} if why else {})}
        print("smoke-result: " + json.dumps(result), flush=True)
        return 0 if why is None else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--image", type=pathlib.Path, required=True)
    r.add_argument("--components", type=pathlib.Path, required=True)
    r.add_argument("--counter", type=pathlib.Path, required=True)
    r.add_argument("--names", type=pathlib.Path,
                   help="the name service component (names.wasm); when given, binds before and after failover")
    r.add_argument("--felixctl", default=pins()["felixctl"], help="default: images/tools.toml's [smoke] felixctl")
    r.add_argument("--out", type=pathlib.Path, required=True)
    r.add_argument("--work", type=pathlib.Path)
    r.add_argument("--felixd", type=pathlib.Path,
                   help="a felixd binary to run on the host instead of the release's (#51)")
    f = sub.add_parser("form")
    f.add_argument("--bin", type=pathlib.Path, required=True)
    f.add_argument("--work", type=pathlib.Path, required=True)
    v = sub.add_parser("vms")
    v.add_argument("--work", type=pathlib.Path, required=True)
    v.add_argument("--out", type=pathlib.Path, required=True)
    v.add_argument("--qemu", required=True)
    v.add_argument("--ovmf-code", type=pathlib.Path, required=True)
    v.add_argument("--ovmf-vars", type=pathlib.Path, required=True)
    v.add_argument("--arch", default="x86_64", choices=sorted(bi.MACHINES))
    args = parser.parse_args()
    if args.cmd == "form":
        return form(args)
    if args.cmd == "vms":
        return vms(args)
    if os.geteuid() != 0:
        raise SystemExit("run needs root: it makes a bridge and taps and mounts the disks")
    if not args.felixctl.partition("@sha256:")[2]:
        raise SystemExit("--felixctl must be pinned by digest")
    args.out = args.out.resolve()
    args.counter = args.counter.resolve()
    if args.names is not None:
        args.names = args.names.resolve()
    args.image = args.image.resolve()
    args.components = args.components.resolve()
    if args.felixd is not None:
        args.felixd = args.felixd.resolve()
    if args.work is None:
        args.work = pathlib.Path(tempfile.mkdtemp(prefix="ninelives-smoke-"))
    args.work = args.work.resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    return Run(args).main()


if __name__ == "__main__":
    sys.exit(main())
