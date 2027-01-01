#!/usr/bin/env python3
"""A network, a volume and a VM made through fx on a real broker (#582, #506).

  fx_e2e.py fetch --out DIR
  fx_e2e.py run --felix DIR --felixd BIN --wasm DIR --out DIR -- COMMAND...

`fetch` downloads Felix and felixd as images/components.toml pins them,
checked by sha256, into DIR/felix/ and DIR/felixd. The test needs a felixd
with typed requests, policies that share decisions and controllers' views
(0.2.0-preview.6 or later): with an older pin it downloads nothing, prints one
`fx-e2e: skipped:` line and exits 0, and so does `run` with a felixd that
says it is older.

`run` starts, on 127.0.0.1 and with nothing but the files it is given:

  - Felix's control plane and one broker, as felixd's tests/felix/compose.yaml
    does: development tokens from the loopback bootstrap listener, durable
    streams, publishers recorded and a lease key;
  - the control plane behind TLS as well, on `localhost`, for fx's own
    calls to it (`fx grant`), which are made over TLS 1.3 only: a
    certificate made for the run, and a relay to the plain listener;
  - `felixd init` in namespace `system` with NineLives' admission (WASM DIR
    holds admission.wasm, ipam.wasm, vm-placement.wasm, volume-copies.wasm,
    vm-ha.wasm, images.wasm, vm-backup.wasm and tunnel.wasm, each a component),
    and the drivers
    of vm-qemu and storage-local following vm-placement's view. Those of
    storage-replicated, storage-box and vm-backup are named too, so that what they would
    report is a stream there, but no machine here has one;
  - one felixd agent, which holds admission and copies the tenant's rules to
    it;
  - `ipam`, `vm-placement`, `volume-copies`, `vm-ha`, `images`, `vm-backup` and `tunnel`,
    submitted through admission with `felixd run`, with the inputs, settings and views that `fx cluster init
    --programs` starts them with (tools/fx/src/cluster/programs.rs).

One principal, `p:dev`, is the operator, the agent and the person: the
grants it is given for typed requests are on names that begin with `e2e-`
(an image's key begins with its namespace, so those are on the namespace
`e2e`), so a request about any other name has none. A second person, by a
principal as `fx login` prints one, holds no grant until the test gives one
with `fx grant`; it may publish requests and read the decisions and answers.
Each of the stand-in machine's two drivers gets a token of its own, as the
principal vm-placement takes its word from
(`nl/<machine>/<incarnation>/<plugin>` at the test issuer), holding the
plugin's driver role that `felixd init --grant-driver` writes.

Then COMMAND runs, with fx's settings (FX_*) in its environment and
NL_FX_E2E naming a JSON file with the drivers' machine, incarnation, token
file and what each says the machine has, the second person's principal,
token file and how to get them another token, and the control plane's TLS
address, its CA and the operator's token for it. tools/fx/tests/cluster.rs is the command: the
drivers that stand in for QEMU and storage-local, and the steps. Every
process's output is kept in DIR, and the status is COMMAND's, or 1 if the
cluster did not come up.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import tomllib
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
TENANT, NAMESPACE = "dev", "system"
# felixd with typed requests (#478), policies that share decisions (#479) and
# drivers that follow a controller's view (#474).
NEEDS_FELIXD = (0, 2, 0, 6)
# The issuer vm-placement is told of. Its drivers' principals are named from it.
ISSUER = "https://issuer.e2e.invalid"
# The one stand-in machine, and what its drivers say it has.
MACHINE = "e2e-h1"
INCARNATION = "0e2e0e2e0e2e0e2e0e2e0e2e0e2e0e2e"
FACTS = {
    "vm-qemu": {"vcpus": 8, "memory_mib": 8192, "labels": ["ssd"]},
    "storage-local": {"pool_bytes": 64 << 30},
}
PLUGINS = tuple(FACTS)
# The grants of typed requests, each on `e2e-.*`: admission's table
# (docs/components/admission.md, "Requests").
GRANTS = (
    "vm.create", "vm.reconfigure", "vm.start", "vm.stop", "vm.delete",
    "volume.create", "volume.grow", "volume.delete", "volume.attach",
    "network.create", "network.change", "network.delete", "network.attach",
)
PREFIX = "e2e-"
# An image's key is `<namespace>_<name>` (docs/components/vm-images.md).
IMAGE_GRANTS = ("image.upload", "image.delete", "image.read")
IMAGE_PREFIX = "e2e_"
# The second person: no grant but those the test gives it.
PERSON = "alice"
PERSON_ACTIONS = ["stream.publish", "stream.subscribe", "cache.read"]
# What a person needs of the broker to ask and hear back, beside the grants.
PERSON_STREAMS = (("stream.publish", f"{NAMESPACE}.sys/sys.intake"),
                  *(("stream.subscribe", f"{NAMESPACE}/wl.{w}.out") for w in ("admission", "vm-placement", "ipam")))
# The name on the control plane's certificate.
CP_NAME = "localhost"
# DEVELOPMENT ONLY, as felixd's test stack: tokens anyone on this machine
# could mint while it runs, and a lease key that is no secret.
BOOTSTRAP_TOKEN = "fx-e2e-development-only"
LEASE_KEY = "HbR61HKF+73cqUyZQRgK4h3yRUEyBGo51a1LNeKISQo="
UP_TIMEOUT_S, RUN_WAIT_S = 60, 90
BROKER_ACTIONS = ["stream.publish", "stream.subscribe", "stream.manage", "cache.read", "cache.write"]
DRIVER_ACTIONS = ["stream.publish", "stream.subscribe", "cache.read", "cache.write"]


def log(msg: str) -> None:
    print(f"fx-e2e: {msg}", flush=True)


# --- what the pins allow ----------------------------------------------------

def version(text: str) -> tuple[int, int, int, int] | None:
    """`1.2.3` or `1.2.3-preview.4`, comparable: a release sorts after its previews."""
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-preview\.(\d+))?", text.strip())
    if not m:
        return None
    major, minor, patch, preview = m.groups()
    return (int(major), int(minor), int(patch), int(preview) if preview else 1 << 30)


def too_old(felixd_version: str) -> str | None:
    """Why this felixd can't run the test, or None if it can."""
    v = version(felixd_version)
    if v is None:
        return f"felixd {felixd_version!r} is not a version this script reads"
    if v < NEEDS_FELIXD:
        return (f"felixd {felixd_version} has no typed requests, shared decisions or "
                "controllers' views; the test needs 0.2.0-preview.6 or later")
    return None


def pins(components: pathlib.Path) -> dict[str, dict]:
    """images/components.toml's felix and felixd, by name."""
    with components.open("rb") as f:
        listed = tomllib.load(f)["component"]
    return {c["name"]: c for c in listed if c["name"] in ("felix", "felixd")}


def driver_principal(issuer: str, host: str, incarnation: str, plugin: str) -> str:
    """The principal vm-placement takes a machine's driver's word from
    (nl_vm_placement::controller::principal)."""
    return hashlib.sha256(f"{issuer}|nl/{host}/{incarnation}/{plugin}".encode()).hexdigest()


def person_principal(issuer: str, subject: str) -> str:
    """A person's principal, as `fx login` prints it: the hex SHA-256 of
    `iss|sub`."""
    return hashlib.sha256(f"{issuer}|{subject}".encode()).hexdigest()


def tenant_init(issuer: str) -> dict:
    """The tenant, as felixd's test stack initializes it: the broker may see
    the cluster, and p:dev manages the namespaces and the tenant's rules. With
    p:dev's grants for typed requests, the second person's way to ask, and
    the drivers in their plugins' roles, which `felixd init` fills in."""
    return {
        "display_name": TENANT, "idp_issuers": [], "initial_admin_principals": ["p:admin"],
        "policies": [
            {"subject": "role:broker", "object": "cluster:*", "action": "node.view"},
            {"subject": "role:dev", "object": f"namespace:{TENANT}/*", "action": "ns.manage"},
            {"subject": "role:dev", "object": f"tenant:{TENANT}", "action": "rbac.view"},
            {"subject": "role:dev", "object": f"tenant:{TENANT}", "action": "rbac.policy.manage"},
            {"subject": "role:dev", "object": "cluster:*", "action": "node.view"},
            *grant_policies("p:dev"), *person_policies(person_principal(issuer, PERSON)),
        ],
        "groupings": [{"user": "p:broker", "role": "role:broker"}, {"user": "p:dev", "role": "role:dev"},
                      *driver_groupings(issuer)],
    }


def grant_policies(principal: str) -> list[dict]:
    """A grant is publish on `<namespace>.sys/ask.<grant>=<key>` (admission.md)."""
    return [{"subject": principal, "action": "stream.publish",
             "object": f"stream:{TENANT}/{NAMESPACE}.sys/ask.{g}={prefix}.*"}
            for grants, prefix in ((GRANTS, PREFIX), (IMAGE_GRANTS, IMAGE_PREFIX)) for g in grants]


def person_policies(principal: str) -> list[dict]:
    """A person's requests on `sys.intake`, and the decisions and answers to
    them. No grant: admission decides each from the grants alone."""
    return [{"subject": principal, "action": action, "object": f"stream:{TENANT}/{stream}"}
            for action, stream in PERSON_STREAMS]


def driver_groupings(issuer: str) -> list[dict]:
    """Each driver principal in its plugin's role, which `--grant-driver` writes."""
    return [{"user": driver_principal(issuer, MACHINE, INCARNATION, p),
             "role": f"role:felixd.{NAMESPACE}.driver-{p}"} for p in PLUGINS]


def specs(wasm: pathlib.Path) -> list[list[str]]:
    """`felixd run` for each program, in the order and with the inputs,
    settings and views that `fx cluster init --programs` gives them."""
    return [
        ["--id", "ipam", "--input", "wl.admission.out", "--input", "wl.vm-placement.out", "--input", "wl.vm-ha.out",
         "--input", "inputs.guest-dhcp",
         "--set", "lease-seconds=3600", "--view", "out", str(wasm / "ipam.wasm")],
        ["--id", "vm-placement", "--input", "wl.admission.out", "--input", "wl.ipam.out",
         "--input", "wl.images.out", "--input", "obs.vm-qemu", "--input", "obs.storage-local",
         "--input", "obs.storage-box", "--input", "wl.volume-copies.out", "--input", "wl.vm-ha.out",
         "--set", f"issuer={ISSUER}", "--view", "desired", str(wasm / "vm-placement.wasm")],
        ["--id", "volume-copies", "--input", "wl.admission.out", "--input", "wl.vm-placement.out",
         "--input", "wl.vm-ha.out", "--input", "obs.storage-replicated",
         "--set", f"issuer={ISSUER}", "--view", "desired", str(wasm / "volume-copies.wasm")],
        ["--id", "vm-ha", "--input", "wl.vm-placement.out", "--input", "wl.volume-copies.out",
         "--input", "wl.ipam.out", "--input", "obs.vm-qemu",
         "--set", f"issuer={ISSUER}", "--view", "out", str(wasm / "vm-ha.wasm")],
        ["--id", "images", "--input", "wl.admission.out", "--view", "out", str(wasm / "images.wasm")],
        ["--id", "vm-backup", "--input", "wl.admission.out", "--input", "wl.vm-placement.out",
         "--input", "obs.vm-backup", "--set", f"issuer={ISSUER}", "--view", "desired", str(wasm / "vm-backup.wasm")],
        ["--id", "tunnel", "--input", "inputs.tunnel", "--set", f"issuer={ISSUER}", "--view", "out",
         str(wasm / "tunnel.wasm")],
    ]


def certificate(out: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
    """A CA of the run's own and a certificate it signs for CP_NAME, each good
    for a day: the control plane's for this run. The CA's file, the
    certificate's and its key's."""
    ca, ca_key = out / "controlplane-ca.pem", out / "controlplane-ca-key.pem"
    cert, key, csr = out / "controlplane-cert.pem", out / "controlplane-key.pem", out / "controlplane.csr"
    ext = out / "controlplane-ext.cnf"
    ext.write_text(f"subjectAltName=DNS:{CP_NAME}\nbasicConstraints=critical,CA:FALSE\n"
                   "extendedKeyUsage=serverAuth\n")
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    for argv in (
        ["req", "-x509", *ec, "-days", "1", "-subj", "/CN=fx-e2e development CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign",
         "-keyout", str(ca_key), "-out", str(ca)],
        ["req", *ec, "-subj", f"/CN={CP_NAME}", "-keyout", str(key), "-out", str(csr)],
        ["x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key), "-set_serial", "1",
         "-days", "1", "-extfile", str(ext), "-out", str(cert)],
    ):
        subprocess.run(["openssl", *argv], check=True, capture_output=True)
    for secret in (ca_key, key):
        secret.chmod(0o600)
    return ca, cert, key


class Relay:
    """TLS on `port`, relayed to the plain listener on `to`: the control
    plane as fx reaches it."""

    def __init__(self, port: int, to: int, cert: pathlib.Path, key: pathlib.Path):
        self.to = to
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(cert, key)
        self.server = socket.create_server(("127.0.0.1", port))
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self) -> None:
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(conn,), daemon=True).start()

    def one(self, conn: socket.socket) -> None:
        try:
            with self.context.wrap_socket(conn, server_side=True) as tls, \
                    socket.create_connection(("127.0.0.1", self.to)) as plain:
                tls.settimeout(30)
                plain.settimeout(30)
                there = threading.Thread(target=pump, args=(plain, tls), daemon=True)
                there.start()
                pump(tls, plain)
                there.join(30)
        except (OSError, ssl.SSLError):
            pass

    def close(self) -> None:
        self.server.close()


def pump(src: socket.socket, dst: socket.socket) -> None:
    """Bytes from `src` to `dst` until `src` ends, and then the end."""
    try:
        while data := src.recv(65536):
            dst.sendall(data)
        # The control plane answers and closes, since fx asks it to; fx reads
        # to the end. A TLS socket is shut down whole, which also wakes the
        # thread reading it.
        dst.shutdown(socket.SHUT_RDWR if isinstance(dst, ssl.SSLSocket) else socket.SHUT_WR)
    except (OSError, ssl.SSLError):
        pass


# --- fetch ------------------------------------------------------------------

def download(url: str, sha256: str, to: pathlib.Path) -> None:
    with urllib.request.urlopen(url, timeout=120) as r, to.open("wb") as f:
        shutil.copyfileobj(r, f)
    got = hashlib.sha256(to.read_bytes()).hexdigest()
    if got != sha256:
        raise SystemExit(f"fx-e2e: {url}: sha256 {got}, the pin says {sha256}")


def unpack(archive: pathlib.Path, names: dict[str, pathlib.Path]) -> None:
    """Each member whose base name is a key, as a regular file, to its path."""
    with tarfile.open(archive) as t:
        for member in t.getmembers():
            base = member.name.rsplit("/", 1)[-1]
            if base in names and member.isfile():
                with t.extractfile(member) as src, names[base].open("wb") as dst:
                    shutil.copyfileobj(src, dst)
                names[base].chmod(0o755)
    missing = [n for n, p in names.items() if not p.exists()]
    if missing:
        raise SystemExit(f"fx-e2e: {archive.name} has no {', '.join(missing)}")


def fetch(args: argparse.Namespace) -> int:
    pinned = pins(REPO / "images" / "components.toml")
    why = too_old(pinned["felixd"]["version"])
    if why:
        log(f"skipped: images/components.toml pins {why}")
        return 0
    out = args.out
    (out / "felix").mkdir(parents=True, exist_ok=True)
    for name, members in (("felix", {"felix-broker": out / "felix" / "felix-broker",
                                     "felix-controlplane": out / "felix" / "felix-controlplane"}),
                          ("felixd", {"felixd": out / "felixd"})):
        art = pinned[name]["artifacts"]["x86_64"]
        archive = out / f"{name}.tar.gz"
        download(art["url"], art["sha256"], archive)
        unpack(archive, members)
        archive.unlink()
    log(f"fetched felix {pinned['felix']['version']} and felixd {pinned['felixd']['version']}")
    return 0


# --- run --------------------------------------------------------------------

def free_port(kind: int = socket.SOCK_STREAM) -> int:
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(method: str, url: str, body: dict | None = None, headers: dict | None = None) -> tuple[int | None, str]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, method=method, data=data,
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except (urllib.error.URLError, OSError) as e:
        return None, str(e)


def within(seconds: float, ready) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if ready():
            return True
        time.sleep(0.5)
    return False


class Cluster:
    def __init__(self, args: argparse.Namespace):
        self.args, self.out = args, args.out
        self.procs: list[tuple[str, subprocess.Popen]] = []
        self.api, self.cp_metrics, self.boot = free_port(), free_port(), free_port()
        self.quic, self.broker_metrics, self.agent_metrics = free_port(socket.SOCK_DGRAM), free_port(), free_port()
        self.api_tls = free_port()
        self.tokens = self.out / "tokens"
        self.relay: Relay | None = None

    def start(self, name: str, argv: list[str], env: dict[str, str]) -> subprocess.Popen:
        out = (self.out / f"{name}.log").open("wb")
        p = subprocess.Popen(argv, env={"PATH": "/usr/bin:/bin", "RUST_LOG": "info", **env},
                             stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        self.procs.append((name, p))
        return p

    def stop(self) -> None:
        if self.relay:
            self.relay.close()
        for _, p in reversed(self.procs):
            if p.poll() is None:
                os.killpg(p.pid, signal.SIGTERM)
        for name, p in self.procs:
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid, signal.SIGKILL)
                p.wait()

    def dead(self) -> str | None:
        gone = [f"{n} (status {p.returncode})" for n, p in self.procs if p.poll() is not None]
        return ", ".join(gone) or None

    def mint(self, name: str, request: dict, refresh: bool = False) -> pathlib.Path:
        base = f"http://127.0.0.1:{self.boot}/internal/bootstrap/tenants/{TENANT}"
        status, body = http("POST", f"{base}/dev-token", request, {"X-Felix-Bootstrap-Token": BOOTSTRAP_TOKEN})
        if status != 200:
            raise SystemExit(f"fx-e2e: minting {name}: {status} {body}")
        got = json.loads(body)
        path = self.tokens / f"{name}.jwt"
        path.write_text(got["felix_token"])
        path.chmod(0o600)
        if refresh:
            (self.tokens / f"{name}-refresh.jwt").write_text(got["refresh_token"])
        return path

    def felix_env(self) -> dict[str, str]:
        return {
            "FELIX_BROKERS": f"127.0.0.1:{self.quic}", "FELIX_SERVER_NAME": "localhost",
            "FELIX_AUTH_TENANT": TENANT, "FELIX_NAMESPACE": NAMESPACE,
            "FELIX_AUTH_TOKEN_FILE": str(self.tokens / "client.jwt"),
            "FELIX_CA_FILE": str(self.out / "broker-cert.pem"),
            "FELIX_CONTROLPLANE_URL": f"http://127.0.0.1:{self.api}",
            "FELIX_CONTROLPLANE_TOKEN_FILE": str(self.tokens / "controlplane.jwt"),
        }

    def felixd(self, name: str, *argv: str, timeout: float = RUN_WAIT_S + 30) -> None:
        with (self.out / f"{name}.log").open("wb") as out:
            done = subprocess.run([str(self.args.felixd), *argv], env={"PATH": "/usr/bin:/bin", **self.felix_env()},
                                  stdout=out, stderr=subprocess.STDOUT, timeout=timeout)
        if done.returncode:
            text = (self.out / f"{name}.log").read_text(errors="replace")
            raise SystemExit(f"fx-e2e: felixd {argv[0]} ({name}) failed:\n{text}")

    def up(self) -> None:
        felix = self.args.felix
        self.tokens.mkdir(mode=0o700)
        self.start("controlplane", [str(felix / "felix-controlplane")], {
            "FELIX_CONTROLPLANE_STORAGE_BACKEND": "memory",
            "FELIX_CONTROLPLANE_BIND": f"127.0.0.1:{self.api}",
            "FELIX_CONTROLPLANE_METRICS_BIND": f"127.0.0.1:{self.cp_metrics}",
            "FELIX_BOOTSTRAP_ENABLED": "true", "FELIX_BOOTSTRAP_BIND_ADDR": f"127.0.0.1:{self.boot}",
            "FELIX_BOOTSTRAP_TOKEN": BOOTSTRAP_TOKEN, "FELIX_BOOTSTRAP_DEV_TOKENS": "true",
            "FELIX_EXCHANGE_TOKEN_TTL_SECONDS": "86400",
        })
        if not within(UP_TIMEOUT_S, lambda: http("GET", f"http://127.0.0.1:{self.cp_metrics}/ready")[0] == 200):
            raise SystemExit("fx-e2e: the control plane was not ready")
        self.ca, cert, key = certificate(self.out)
        self.relay = Relay(self.api_tls, self.api, cert, key)
        base = f"http://127.0.0.1:{self.boot}/internal/bootstrap/tenants/{TENANT}"
        status, body = http("POST", f"{base}/initialize", tenant_init(ISSUER), {"X-Felix-Bootstrap-Token": BOOTSTRAP_TOKEN})
        if status != 200:
            raise SystemExit(f"fx-e2e: initializing the tenant: {status} {body}")
        self.mint("broker", {"principal": "p:broker", "audience": "felix-controlplane"}, refresh=True)
        self.mint("controlplane", {"principal": "p:dev", "audience": "felix-controlplane",
                                   "requested": ["ns.manage", "stream.manage", "cache.manage", "rbac.view",
                                                 "rbac.policy.manage", "node.view"]})
        self.mint("client", {"principal": "p:dev", "audience": "felix-broker", "requested": BROKER_ACTIONS})
        (self.out / "lease-keys").write_text(LEASE_KEY + "\n")
        (self.out / "data").mkdir()
        self.start("broker", [str(felix / "felix-broker")], {
            "FELIX_CONTROLPLANE_URL": f"http://127.0.0.1:{self.api}",
            "FELIX_NODE_TOKEN_FILE": str(self.tokens / "broker.jwt"),
            "FELIX_NODE_REFRESH_TOKEN_FILE": str(self.tokens / "broker-refresh.jwt"),
            "FELIX_TLS_CERT_EXPORT": str(self.out / "broker-cert.pem"),
            "FELIX_DURABLE_STORAGE_DIR": str(self.out / "data"),
            # Admission decides on who published, and fails closed without it.
            "FELIX_RECORD_PUBLISHERS": "true",
            "FELIX_LEASE_TOKEN_KEY_FILE": str(self.out / "lease-keys"),
            "FELIX_QUIC_BIND": f"127.0.0.1:{self.quic}", "FELIX_QUIC_LISTENERS": "1",
            "FELIX_BROKER_METRICS_BIND": f"127.0.0.1:{self.broker_metrics}",
        })
        if not within(UP_TIMEOUT_S, lambda: http("GET", f"http://127.0.0.1:{self.broker_metrics}/ready")[0] == 200):
            raise SystemExit("fx-e2e: the broker was not ready")
        drivers = [f"--grant-driver={p}=vm-placement" for p in PLUGINS]
        drivers += ["--grant-driver=storage-box=vm-placement", "--grant-driver=storage-replicated=volume-copies",
                    "--grant-driver=vm-backup"]
        self.felixd("init", "init", "--replication-factor", "1", "--copier", "p:dev", *drivers,
                    str(self.args.wasm / "admission.wasm"))
        drivers_file = []
        for plugin in PLUGINS:
            principal = driver_principal(ISSUER, MACHINE, INCARNATION, plugin)
            token = self.mint(f"driver-{plugin}", {"principal": principal, "audience": "felix-broker",
                                                   "requested": DRIVER_ACTIONS})
            drivers_file.append({"host": MACHINE, "incarnation": INCARNATION, "plugin": plugin,
                                 "principal": principal, "token_file": str(token), "has": FACTS[plugin]})
        person = person_principal(ISSUER, PERSON)
        person_token = self.mint(PERSON, {"principal": person, "audience": "felix-broker",
                                          "requested": PERSON_ACTIONS})
        given = {
            "issuer": ISSUER, "drivers": drivers_file,
            "person": {
                "principal": person, "token_file": str(person_token),
                # A revoke ends the person's sessions and the tokens they had, so
                # the test signs them in again, here, as they would at the issuer.
                "sign_in": {"address": f"127.0.0.1:{self.boot}",
                            "path": f"/internal/bootstrap/tenants/{TENANT}/dev-token",
                            "bootstrap_token": BOOTSTRAP_TOKEN,
                            "body": {"principal": person, "audience": "felix-broker",
                                     "requested": PERSON_ACTIONS}},
            },
            "control_plane": {"address": f"{CP_NAME}:{self.api_tls}", "ca_file": str(self.ca),
                              "token_file": str(self.tokens / "controlplane.jwt")},
        }
        (self.out / "drivers.json").write_text(json.dumps(given, indent=1))
        env = self.felix_env()
        self.start("agent", [str(self.args.felixd), "agent", "--node-id", "e2e-node-1",
                             "--admission-token-file", env["FELIX_AUTH_TOKEN_FILE"], "--claim-delay-ms", "0",
                             "--metrics-bind", f"127.0.0.1:{self.agent_metrics}"], env)
        self.make_stream("inputs.guest-dhcp", "obs.vm-qemu")
        self.make_stream("inputs.tunnel", "obs.vm-qemu")
        for spec in specs(self.args.wasm):
            self.felixd(f"run-{spec[1]}", "run", "--replication-factor", "1", "--wait-secs", str(RUN_WAIT_S), *spec)
        log(f"up: broker 127.0.0.1:{self.quic}, control plane 127.0.0.1:{self.api} ({CP_NAME}:{self.api_tls} "
            "with TLS), admission and every program submitted")

    def make_stream(self, stream: str, like: str) -> None:
        """Makes `stream` as `like` is, which `felixd init` made: what `fx
        cluster init` does for the streams that the machines' services write."""
        streams = f"http://127.0.0.1:{self.api}/v1/tenants/{TENANT}/namespaces/{NAMESPACE}/streams"
        token = {"Authorization": f"Bearer {(self.tokens / 'controlplane.jwt').read_text().strip()}"}
        status, body = http("GET", f"{streams}/{like}", headers=token)
        if status != 200:
            raise SystemExit(f"fx-e2e: the control plane didn't say how {like} is ({status}): {body}")
        made = json.loads(body)
        for field in ("tenant_id", "namespace", "routing", "incarnation"):
            made.pop(field, None)
        status, body = http("POST", streams, {**made, "stream": stream}, token)
        if status is None or not 200 <= status < 300:
            raise SystemExit(f"fx-e2e: the control plane didn't make {stream} ({status}): {body}")

    def test_env(self) -> dict[str, str]:
        env = dict(os.environ)
        env.update({
            "FX_BROKERS": f"127.0.0.1:{self.quic}", "FX_SERVER_NAME": "localhost", "FX_TENANT": TENANT,
            "FX_NAMESPACE": NAMESPACE, "FX_TOKEN_FILE": str(self.tokens / "client.jwt"),
            "FX_CA_FILE": str(self.out / "broker-cert.pem"),
            "NL_FX_E2E": str(self.out / "drivers.json"),
        })
        return env


def felixd_version(felixd: pathlib.Path) -> str:
    out = subprocess.run([str(felixd), "--version"], capture_output=True, text=True, check=True).stdout
    return out.split()[-1]


def run(args: argparse.Namespace) -> int:
    why = too_old(felixd_version(args.felixd))
    if why:
        log(f"skipped: {why}")
        return 0
    if not args.command:
        raise SystemExit("fx-e2e: run needs a command after --")
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"fx-e2e: {args.out} is not empty")
    args.out.mkdir(parents=True, exist_ok=True)
    cluster = Cluster(args)
    # A run that is stopped stops what it started.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        cluster.up()
        dead = cluster.dead()
        if dead:
            log(f"stopped before the test: {dead}")
            return 1
        status = subprocess.run(args.command, env=cluster.test_env()).returncode
        dead = cluster.dead()
        if dead:
            log(f"stopped during the test: {dead}")
        log(f"result: {'passed' if status == 0 else 'failed'} (status {status}); logs in {args.out}")
        return status
    except SystemExit as e:
        print(e, file=sys.stderr)
        return 1
    finally:
        cluster.stop()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--out", type=pathlib.Path, required=True)
    r = sub.add_parser("run")
    r.add_argument("--felix", type=pathlib.Path, required=True, help="holds felix-broker and felix-controlplane")
    r.add_argument("--felixd", type=pathlib.Path, required=True)
    r.add_argument("--wasm", type=pathlib.Path, required=True,
                   help="admission.wasm, and a module for each program")
    r.add_argument("--out", type=pathlib.Path, required=True)
    r.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    if args.cmd == "fetch":
        return fetch(args)
    if args.command[:1] == ["--"]:
        args.command = args.command[1:]
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
