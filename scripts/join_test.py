#!/usr/bin/env python3
"""A machine joins a real issuer (#5; join.md and issuer.md, "Test plan").

  join_test.py host --issuer-bin nl-issuer --join-bin nl-join
                    --ceremony-bin nl-test-ceremony --work DIR --out DIR

`host`, as root on Linux with a synchronized clock, runs the join's
happy path with the real programs and no image: nl-test-ceremony makes
throwaway roots and the provisioning request; `nl-issuer provision`, given
the request on a loop device as its fd 3, makes its keys and waits with its
block in $DATA/issuer/block (exit 75); the ceremony signs the answer for
that block; provisioning again takes it (exit 0) and zeroes the partition;
`nl-issuer serve` serves on 127.0.0.1:7443; the ceremony's operator makes a
storage token over the issuer's port; and `nl-join`, given the token's
config on another loop device as its fd 3, joins.

It passes when the join exits 0 and its outputs are what join.md's "Files
the join writes" says: `join/role` is the role, `join/env` names the node,
no pending or failed state is left, each credential the role needs is
there with its key, the six roots in `trust/` are the ones the config
pinned, `trust/client-ca.pem` is the cluster root then the People root the
config pins (and the People root is in no other trust file), the config
partition reads all zeros, the issuer's output has one
`Join(Issued)`, and the token's secret is in no output and no file under
the machine's $DATA. The result is one `join-result:` line, and the exit
status is 0 only if every check held.

What it does not show is the image: the init's sandbox, the config
partition PID 1 opens, the time service and the network. That is the qemu
test's, which boots the production image against this issuer (join.md, "Test
plan") and isn't built yet. `write_config` and `join_errors` are its pieces.

Every key here is made for this run and is worth nothing outside it.
"""

import argparse
import contextlib
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_image as ci  # noqa: E402

# The issuer's name and its one address. 7443 is the issuer's port
# (issuer.md, "Where it runs").
ISSUER_NAME = "issuer.join-test.example"
ISSUER_ADDR = ("127.0.0.1", 7443)
# The machine that joins, at the fixed address its token gives it. Nothing
# connects to it here.
ROLE, NODE, NODE_ADDR = "storage", "storage-1", "192.0.2.21"
# The names a storage machine's answer carries (issuer/src/join.rs, env):
# the node id under its two names, the storage brokers with Felix's client
# port, this machine's own among them, and where its own broker is reached,
# by its peers and by clients. The join refuses an answer with a name the
# image's services do not list in join_env, so --join-env lists them as the
# production image's felixd and broker services do.
JOIN_ENV = ("FELIXD_NODE_ID", "FELIX_BROKERS", "FELIX_CLIENT_ADVERTISE_ADDR", "FELIX_NODE_ADVERTISE_ADDR", "FELIX_NODE_ID")
BROKER_PORT = 7000
INTERNAL_PORT = 5001
# The partition, the join config's layout (join.md, "The config partition").
PARTITION = 1 << 20
MAGIC = b"NLJOIN01"
# Record tags in a join config.
TOKEN_SECRET, ISSUER_ROOT, CLUSTER_ROOT, INTERNAL_ROOT, RAFT_ROOT, STORAGE_ROOT = 2, 5, 6, 7, 8, 9
CREDENTIALS_ROOT = 11
# Optional: the People root, from an issuer provisioned with it (join.md,
# "The config partition"). It has no file of its own: it is the second
# certificate of trust/client-ca.pem, the bundle only brokers' client
# listeners and the control-plane API read (sign-in.md, I7).
PEOPLE_ROOT = 10
CLIENT_CA = "client-ca.pem"
ROOT_TAGS = {"issuer": ISSUER_ROOT, "cluster": CLUSTER_ROOT, "internal": INTERNAL_ROOT, "raft": RAFT_ROOT,
             "storage": STORAGE_ROOT, "credentials": CREDENTIALS_ROOT}
# Each kind's files under credentials/ (join/src/install.rs, place), by role
# (join/src/answer.rs, kinds_for).
KIND_FILES = {
    "felixd-client": ("felixd", "client"),
    "broker-tls": ("broker", "tls"),
    "broker-internal": ("broker", "internal"),
    "broker-cp-client": ("broker", "cp-client"),
    "control-plane-api": ("control-plane", "api"),
    "control-plane-raft": ("control-plane", "raft"),
    "storage-peer": ("storage-replicated", "peer"),
    "credentials": ("credentials", "core"),
    "credentials-client": ("credentials", "client"),
    "figures-client": ("figures", "client"),
    "tunnel-client": ("tunnel", "client"),
    "vm-qemu-client": ("vm-qemu", "client"),
    "storage-local-client": ("storage-local", "client"),
    "guest-dhcp-client": ("guest-dhcp", "client"),
    "felixd-system-client": ("felixd-system", "client"),
    "vm-console-client": ("vm-console", "client"),
    "links-client": ("links", "client"),
    "apps-client": ("apps", "client"),
    "storage-replicated-client": ("storage-replicated", "client"),
    "storage-box-client": ("storage-box", "client"),
    "vm-guest-client": ("vm-guest", "client"),
}
ROLE_KINDS = {
    "core": tuple(k for k in KIND_FILES if k not in
                  ("storage-peer", "tunnel-client", "vm-qemu-client", "storage-local-client", "guest-dhcp-client",
                   "vm-console-client", "links-client", "storage-replicated-client", "storage-box-client",
                   "vm-guest-client")),
    "storage": ("felixd-client", "broker-tls", "broker-internal", "broker-cp-client", "figures-client", "links-client"),
    "worker": ("felixd-client", "storage-peer", "figures-client", "tunnel-client", "vm-qemu-client",
               "storage-local-client", "guest-dhcp-client", "vm-console-client", "storage-replicated-client",
               "storage-box-client", "vm-guest-client"),
}
# nl-issuer provision's and nl-join's exits (issuer/src/main.rs, join.md).
TEMPORARY, PERMANENT = 75, 78
JOIN_TIMEOUT, SERVE_TIMEOUT = 300, 20


# --- what a join config holds ------------------------------------------------

def config_records(config: bytes) -> dict[int, list[bytes]]:
    """The records of a join config partition, by tag, after the layout
    checks the join makes; ValueError if any fails."""
    if len(config) != PARTITION or config[:8] != MAGIC:
        raise ValueError("not a 1 MiB join config")
    version, flags, n = int.from_bytes(config[8:10], "big"), int.from_bytes(config[10:12], "big"), int.from_bytes(config[12:16], "big")
    if version != 1 or flags != 0 or not 1 <= n <= 4096:
        raise ValueError("version, flags or body length")
    if hashlib.sha256(config[:16 + n]).digest() != config[16 + n:48 + n]:
        raise ValueError("digest")
    if any(config[48 + n:]):
        raise ValueError("padding")
    body, out = config[16:16 + n], {}
    while body:
        if len(body) < 4:
            raise ValueError("a record runs past the body")
        tag, length = int.from_bytes(body[:2], "big"), int.from_bytes(body[2:4], "big")
        if len(body) < 4 + length:
            raise ValueError("a record runs past the body")
        out.setdefault(tag, []).append(body[4:4 + length])
        body = body[4 + length:]
    return out


def pins(config: bytes) -> dict[str, bytes]:
    """The six roots' fingerprints a join config pins, by name."""
    recs = config_records(config)
    return {name: recs[tag][0] for name, tag in ROOT_TAGS.items()}


def people_pin(config: bytes) -> bytes | None:
    """The People root's fingerprint, if the config pins one."""
    found = config_records(config).get(PEOPLE_ROOT)
    return found[0] if found else None


def secret(config: bytes) -> bytes:
    return config_records(config)[TOKEN_SECRET][0]


# --- certificates --------------------------------------------------------------

def der_item(data: bytes, at: int = 0) -> tuple[int, int, int]:
    """The tag, the content's start and the content's end of the DER item
    at `at`."""
    tag, first = data[at], data[at + 1]
    if first < 0x80:
        return tag, at + 2, at + 2 + first
    n = first & 0x7F
    if not 1 <= n <= 3:
        raise ValueError("DER length")
    length = int.from_bytes(data[at + 2:at + 2 + n], "big")
    return tag, at + 2 + n, at + 2 + n + length


def spki(cert: bytes) -> bytes:
    """A certificate's SubjectPublicKeyInfo, whole."""
    _, start, _ = der_item(cert)          # Certificate
    _, at, _ = der_item(cert, start)      # TBSCertificate
    tag, _, end = der_item(cert, at)
    if tag == 0xA0:                       # [0] version
        at = end
    for _ in range(5):                    # serial, signature, issuer, validity, subject
        _, _, at = der_item(cert, at)
    tag, _, end = der_item(cert, at)
    if tag != 0x30:
        raise ValueError("no SubjectPublicKeyInfo")
    return cert[at:end]


def pem_certificates(text: str) -> list[bytes]:
    import base64
    out, inside, lines = [], False, []
    for line in text.splitlines():
        if line == "-----BEGIN CERTIFICATE-----":
            inside, lines = True, []
        elif line == "-----END CERTIFICATE-----" and inside:
            out.append(base64.b64decode("".join(lines), validate=True))
            inside = False
        elif inside:
            lines.append(line)
    return out


# --- the checks ----------------------------------------------------------------

# Broker lease keys file written by join/src/install.rs for roles with a broker.
LEASE_KEYS_FILE = "credentials/broker/lease-keys"
LEASE_KEY_LEN, MAX_LEASE_KEYS = 32, 4
# TPM cluster key left by an attested join for nl-tpm (attested-join.md).
TPM_CLUSTER_KEY = "tpm/cluster-key"
# QEMU vTPM device by architecture (x86_64 uses CRB; aarch64 virt uses TIS).
VTPM_DEVICES = {"x86_64": "tpm-crb", "aarch64": "tpm-tis-device"}


def lease_keys_errors(data: pathlib.Path, role: str) -> list[str]:
    """credentials/broker/lease-keys exists with 1..4 distinct base64 32-byte
    Ed25519 seeds on roles with a broker (core, storage), and is absent on
    workers (join.md, "The lease keys"; S19 #63)."""
    import base64

    has_broker = "broker-tls" in ROLE_KINDS[role]
    f = data / LEASE_KEYS_FILE
    if not has_broker:
        return [f"{LEASE_KEYS_FILE} is there for a {role} machine"] if f.exists() else []
    if not f.is_file():
        return [f"no {LEASE_KEYS_FILE}"]
    raw = f.read_text(errors="replace")
    lines = [line for line in raw.splitlines() if line]
    if not 1 <= len(lines) <= MAX_LEASE_KEYS:
        return [f"{LEASE_KEYS_FILE} has {len(lines)} keys, expected 1 to {MAX_LEASE_KEYS}"]
    seen: set[bytes] = set()
    for line in lines:
        try:
            seed = base64.b64decode(line, validate=True)
        except ValueError:
            return [f"{LEASE_KEYS_FILE} contains invalid base64"]
        if len(seed) != LEASE_KEY_LEN:
            return [f"{LEASE_KEYS_FILE} key is {len(seed)} bytes, not {LEASE_KEY_LEN}"]
        if seed in seen:
            return [f"{LEASE_KEYS_FILE} contains a duplicate key"]
        seen.add(seed)
    return []


def output_errors(data: pathlib.Path, config: bytes, role: str, node: str) -> list[str]:
    """Why the machine's $DATA is not what a finished join leaves for
    `role` and `node` with `config`; empty if it is (join.md, "Files the
    join writes")."""
    errors = []
    join = data / "join"
    role_file = join / "role"
    if not role_file.is_file():
        return [f"no join/role: the join did not finish ({sorted(p.name for p in join.iterdir()) if join.is_dir() else 'no join/'})"]
    if (got := role_file.read_text()) .strip() != role:
        errors.append(f"join/role says {got!r}, not {role!r}")
    for left in ("pending", "failed", "fingerprint"):
        if (join / left).exists():
            errors.append(f"join/{left} is still there")
    env = (join / "env").read_text() if (join / "env").is_file() else ""
    if f"FELIXD_NODE_ID={node}\n" not in env:
        errors.append(f"join/env does not name the node {node}: {env!r}")
    # A storage machine's broker is reached at its token's address (formation.md).
    advertised = {f"FELIX_NODE_ADVERTISE_ADDR={NODE_ADDR}:{INTERNAL_PORT}", f"FELIX_CLIENT_ADVERTISE_ADDR={NODE_ADDR}:{BROKER_PORT}"}
    if role == "storage" and not advertised <= set(env.splitlines()):
        errors.append(f"join/env does not say where the machine's broker is: {env!r}")
    for kind in ROLE_KINDS[role]:
        service, stem = KIND_FILES[kind]
        for ext in ("pem", "key"):
            f = data / "credentials" / service / f"{stem}.{ext}"
            if not f.is_file() or f.stat().st_size == 0:
                errors.append(f"no credentials/{service}/{stem}.{ext}")
    others = set(KIND_FILES) - set(ROLE_KINDS[role])
    for kind in sorted(others):
        service, stem = KIND_FILES[kind]
        if (data / "credentials" / service / f"{stem}.pem").exists():
            errors.append(f"credentials/{service}/{stem}.pem is there for a {role} machine")
    errors += lease_keys_errors(data, role)
    pinned = pins(config)
    for name, fingerprint in pinned.items():
        f = data / "trust" / f"{name}.pem"
        if not f.is_file():
            errors.append(f"no trust/{name}.pem")
            continue
        certs = pem_certificates(f.read_text())
        if len(certs) != 1:
            errors.append(f"trust/{name}.pem holds {len(certs)} certificates, not one")
        elif hashlib.sha256(spki(certs[0])).digest() != fingerprint:
            errors.append(f"trust/{name}.pem is not the root the config pinned")
    errors += client_ca_errors(data, pinned["cluster"], people_pin(config))
    return errors


def attested_output_errors(data: pathlib.Path, config: bytes, role: str, node: str) -> list[str]:
    """`output_errors` plus the attested join's own outputs (#268,
    attested-join.md): `NINELIVES_ATTESTED=1` in join/env and the wrapped
    cluster key in `tpm/cluster-key` for `nl-tpm`."""
    errors = output_errors(data, config, role, node)
    env_file = data / "join" / "env"
    env = env_file.read_text() if env_file.is_file() else ""
    if "NINELIVES_ATTESTED=1\n" not in env:
        errors.append("join/env does not set NINELIVES_ATTESTED=1")
    cluster_key = data / TPM_CLUSTER_KEY
    if not cluster_key.is_file() or cluster_key.stat().st_size == 0:
        errors.append(f"no {TPM_CLUSTER_KEY}")
    return errors


# --- vTPM (swtpm) and CI/test-only EK CA (#268) ------------------------------

def qemu_vtpm_args(sock: pathlib.Path, arch: str = "x86_64") -> list[str]:
    """QEMU arguments wiring a swtpm Unix control socket to a guest TPM 2.0."""
    device = VTPM_DEVICES.get(arch)
    if device is None:
        raise ValueError(f"unsupported vTPM arch {arch!r}")
    return [
        "-chardev", f"socket,id=chrtpm,path={sock}",
        "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
        "-device", f"{device},tpmdev=tpm0",
    ]


def swtpm_setup_command(state_dir: pathlib.Path, config_file: pathlib.Path | None = None,
                        swtpm_setup: str = "swtpm_setup") -> list[str]:
    """Command to initialize a swtpm TPM 2.0 state directory with an EK cert."""
    cmd = [swtpm_setup, "--tpm2", "--tpmstate", str(state_dir),
           "--create-ek-cert", "--create-platform-cert", "--lock-nvram"]
    if config_file is not None:
        cmd += ["--config", str(config_file)]
    return cmd


def swtpm_command(state_dir: pathlib.Path, ctrl_sock: pathlib.Path,
                  swtpm: str = "swtpm", log_file: pathlib.Path | None = None) -> list[str]:
    """Command to run `swtpm socket` beside QEMU over a Unix control socket."""
    cmd = [swtpm, "socket", "--tpm2", "--tpmstate", f"dir={state_dir}",
           "--ctrl", f"type=unixio,path={ctrl_sock}", "--flags", "not-need-init"]
    if log_file is not None:
        cmd += ["--log", f"file={log_file}"]
    return cmd


def swtpm_tcp_command(state_dir: pathlib.Path, port: int, swtpm: str = "swtpm") -> list[str]:
    """Command to run `swtpm socket` over TCP for host-side TPM tests."""
    return [swtpm, "socket", "--tpm2", "--tpmstate", f"dir={state_dir}",
            "--server", f"type=tcp,port={port}", "--ctrl", f"type=tcp,port={port + 1}",
            "--flags", "not-need-init,startup-clear"]


def write_ci_ek_ca_config(ca_dir: pathlib.Path, cert_path: pathlib.Path,
                          key_path: pathlib.Path) -> tuple[pathlib.Path, pathlib.Path]:
    """Writes swtpm_setup.conf and swtpm-localca.conf pointing swtpm_setup at a
    CI/test-only EK CA certificate and key (#268)."""
    ca_dir.mkdir(parents=True, exist_ok=True)
    statedir = ca_dir / "localca-state"
    statedir.mkdir(parents=True, exist_ok=True)
    localca_conf = ca_dir / "swtpm-localca.conf"
    localca_opts = ca_dir / "swtpm-localca.options"
    setup_conf = ca_dir / "swtpm_setup.conf"
    localca_conf.write_text(
        f"statedir = {statedir}\n"
        f"signingkey = {key_path}\n"
        f"issuercert = {cert_path}\n"
        f"certserial = {statedir / 'certserial'}\n"
    )
    localca_opts.write_text("--platform-manufacturer NineLives-CI\n--platform-version 1.0\n--platform-model vTPM\n")
    setup_conf.write_text(
        "create_certs_tool = /usr/share/swtpm/swtpm-localca\n"
        f"create_certs_tool_config = {localca_conf}\n"
        f"create_certs_tool_options = {localca_opts}\n"
    )
    return setup_conf, localca_conf


def generate_ci_ek_ca(ca_dir: pathlib.Path,
                      ceremony_bin: pathlib.Path | None = None) -> tuple[pathlib.Path, pathlib.Path]:
    """Generates a throwaway CI/test-only P-256 EK CA (`ek-ca.pem`, `ek-ca.key`)
    inside `ca_dir`, using `nl-test-ceremony ek-ca` when provided or `openssl`."""
    ca_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(ca_dir, 0o700)
    cert, key = ca_dir / "ek-ca.pem", ca_dir / "ek-ca.key"
    if ceremony_bin is not None:
        sh(str(ceremony_bin), "ek-ca", "--out", str(ca_dir))
        return cert, key
    sh("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key))
    os.chmod(key, 0o600)
    sh("openssl", "req", "-new", "-x509", "-key", str(key), "-out", str(cert),
       "-days", "30", "-subj", "/CN=ninelives ci test ek ca",
       "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    return cert, key


def client_ca_errors(data: pathlib.Path, cluster: bytes, people: bytes | None) -> list[str]:
    """trust/client-ca.pem is the cluster root, then the People root when
    the config pins one, and the People root is in no other trust file
    (join.md, J5)."""
    trust = data / "trust"
    f = trust / CLIENT_CA
    if not f.is_file():
        return [f"no trust/{CLIENT_CA}"]
    want = [cluster] + ([people] if people else [])
    got = [hashlib.sha256(spki(c)).digest() for c in pem_certificates(f.read_text())]
    errors = []
    if got != want:
        errors.append(f"trust/{CLIENT_CA} is not the cluster root{' then the People root' if people else ''}"
                      " the config pinned")
    if people:
        for other in sorted(trust.glob("*.pem")):
            if other.name != CLIENT_CA and any(
                    hashlib.sha256(spki(c)).digest() == people for c in pem_certificates(other.read_text())):
                errors.append(f"the People root is in trust/{other.name}")
    return errors


def secret_errors(token_secret: bytes, places: list[pathlib.Path]) -> list[str]:
    """Where the token's secret shows, raw or in hex, in the files at or
    under `places` (join.md S8, J2)."""
    forms = (token_secret, token_secret.hex().encode(), token_secret.hex().upper().encode())
    errors = []
    for place in places:
        files = [place] if place.is_file() else sorted(p for p in place.rglob("*") if p.is_file())
        for f in files:
            if any(form in f.read_bytes() for form in forms):
                errors.append(f"the token's secret is in {f}")
    return errors


def issued_errors(issuer_log: str) -> list[str]:
    """The issuer's output must say it issued exactly one join."""
    issued = [l for l in issuer_log.splitlines() if l.endswith(": Join(Issued)")]
    if len(issued) != 1:
        return [f"the issuer's output has {len(issued)} Join(Issued) lines, not one"]
    return []


# --- the qemu test's pieces ----------------------------------------------------

def write_config(disk: pathlib.Path, config: bytes) -> None:
    """Writes a join config onto the disk image's `ninelives-config`
    partition, as the operator's tool does before first boot (join.md, "Who
    writes it"): the one partition of that name, exactly 1 MiB."""
    if len(config) != PARTITION:
        raise ValueError(f"a config is {PARTITION} bytes, not {len(config)}")
    parts = [p for p in ci.read_gpt(disk) if p["name"] == "ninelives-config"]
    if len(parts) != 1 or parts[0]["size"] != PARTITION:
        raise ValueError(f"{disk.name}: not one 1 MiB ninelives-config partition")
    with disk.open("r+b") as f:
        f.seek(parts[0]["offset"])
        f.write(config)
        f.flush()
        os.fsync(f.fileno())


def join_errors(records: list[dict], service: str = "join") -> list[str]:
    """Why the init's records do not show the first-boot join exiting 0
    once, after any number of exits 75, and never 78."""
    states = [r for r in records if r.get("service") == service and "state" in r]
    exits = [r for r in states if r["state"] == "exited"]
    if not exits:
        return [f"{service} never exited"]
    errors = []
    if exits[-1].get("code") != 0:
        errors.append(f"{service}'s last exit was {exits[-1].get('code', exits[-1].get('signal'))}, not 0: {exits[-1]}")
    errors += [f"{service} exited {r.get('code')}: {r}" for r in exits[:-1] if r.get("code") != TEMPORARY]
    if any(r["state"] == "failed" for r in states):
        errors.append(f"{service} was marked failed")
    return errors


# --- host: the run ---------------------------------------------------------------

def clock_synchronized() -> bool:
    """Whether the kernel's clock is synchronized: a read-only adjtimex,
    as the issuer and the join read it (STA_UNSYNC clear, not TIME_ERROR).
    Both wait, exiting 75, while it is not."""
    import ctypes
    import struct
    timex = ctypes.create_string_buffer(256)  # struct timex, modes 0: read only
    rc = ctypes.CDLL(None, use_errno=True).adjtimex(timex)
    status = struct.unpack_from("i", timex, 40)[0]  # after modes, pad and four longs
    return rc not in (-1, 5) and not status & 0x40


def log(msg: str) -> None:
    print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


def sh(*cmd: str, **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, **kw)


@contextlib.contextmanager
def loop(path: pathlib.Path):
    """A loop device over `path`: a block device, as fd 3 must be."""
    dev = sh("losetup", "--find", "--show", str(path), capture_output=True, text=True).stdout.strip()
    try:
        yield dev
    finally:
        subprocess.run(["losetup", "-d", dev], check=False)


def with_fd3(dev: str, *cmd: str) -> list[str]:
    """`cmd` with `dev` open read-write as its fd 3 and nothing else
    added, as the init's launcher passes the config partition."""
    return ["sh", "-c", 'dev=$1; shift; exec "$@" 3<>"$dev"', "sh", dev, *cmd]


def read_device(dev: str) -> bytes:
    with open(dev, "rb") as f:
        return f.read(PARTITION)


def write_device(dev: str, data: bytes) -> None:
    fd = os.open(dev, os.O_WRONLY)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)


def wait_serving(log_file: pathlib.Path, timeout: float, proc: subprocess.Popen) -> bool:
    """Whether `nl-issuer serve` said it is serving within `timeout`
    seconds. Its own line, not a probe connection, which it would log as
    a dropped request."""
    end = time.monotonic() + timeout
    while time.monotonic() < end and proc.poll() is None:
        if "nl-issuer: serving on " in log_file.read_text(errors="replace"):
            return True
        time.sleep(0.2)
    return False


def serve_command(issuer_bin: pathlib.Path, issuer_data: pathlib.Path,
                  listen: str = f"{ISSUER_ADDR[0]}:{ISSUER_ADDR[1]}",
                  ek_ca: pathlib.Path | None = None) -> list[str]:
    """Command to start `nl-issuer serve`, optionally pinning a CI/test EK CA."""
    cmd = [str(issuer_bin), "serve", "--data", str(issuer_data), "--listen", listen]
    if ek_ca is not None:
        cmd += ["--ek-ca", str(ek_ca)]
    return cmd


class Host:
    def __init__(self, args: argparse.Namespace):
        self.a = args
        self.work, self.out = args.work, args.out
        self.state = self.work / "ceremony"
        self.issuer_data = self.work / "issuer-data"
        self.machine_data = self.work / "machine-data"
        self.ek_ca: pathlib.Path | None = getattr(args, "ek_ca", None)

    def ceremony(self, *argv: str) -> str:
        p = subprocess.run([str(self.a.ceremony_bin), *argv, "--state", str(self.state)],
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"nl-test-ceremony {argv[0]}: {p.stderr.strip()}")
        return p.stdout.strip()

    def provision(self, dev: str) -> int:
        with (self.out / "issuer-provision.log").open("ab") as o:
            return subprocess.run(with_fd3(dev, str(self.a.issuer_bin), "provision", "--data", str(self.issuer_data)),
                                  stdout=o, stderr=o, timeout=60).returncode

    def provisioned(self) -> str | None:
        log(self.ceremony("request", "--issuer-name", ISSUER_NAME, "--address", f"{ISSUER_ADDR[0]}:{ISSUER_ADDR[1]}"))
        self.issuer_data.mkdir(mode=0o755)
        part = self.work / "issuer-partition"
        part.write_bytes((self.state / "request").read_bytes())
        with loop(part) as dev:
            code = self.provision(dev)
            if code != TEMPORARY:
                return f"provisioning with the request exited {code}, not {TEMPORARY}: see issuer-provision.log"
            block = self.issuer_data / "issuer" / "block"
            if not block.is_file():
                return "provisioning exited 75 with no issuer/block"
            log(self.ceremony("answer", "--block", str(block)))
            write_device(dev, (self.state / "answer").read_bytes())
            code = self.provision(dev)
            if code != 0:
                return f"provisioning with the answer exited {code}, not 0: see issuer-provision.log"
            if any(read_device(dev)):
                return "the issuer's partition is not zeroed after provisioning"
        if block.exists():
            return "issuer/block is still there after provisioning"
        log("issuer provisioned")
        return None

    def joined(self) -> str | None:
        config_file = self.work / "join-config"
        log(self.ceremony("make-token", "--role", ROLE, "--node", NODE, "--address", NODE_ADDR, "--out", str(config_file)))
        self.config = config_file.read_bytes()
        # The directories the init makes at boot step 5 (init.md), here
        # root's, since nothing else runs.
        for d in ("join", "trust", "credentials/felixd", "credentials/broker", "credentials/control-plane",
                  "credentials/figures", "credentials/links"):
            (self.machine_data / d).mkdir(parents=True, mode=0o755)
        with loop(config_file) as dev, (self.out / "join.log").open("wb") as o:
            cmd = with_fd3(dev, str(self.a.join_bin), "--data", str(self.machine_data), "--join-env", ",".join(sorted(JOIN_ENV)))
            try:
                code = subprocess.run(cmd, stdout=o, stderr=o, timeout=JOIN_TIMEOUT).returncode
            except subprocess.TimeoutExpired:
                return f"nl-join did not exit within {JOIN_TIMEOUT} s"
            zeroed = not any(read_device(dev))
        log(f"nl-join exited {code}")
        if code != 0:
            return f"nl-join exited {code}: see join.log"
        if not zeroed:
            return "the config partition is not zeroed after the join"
        return None

    def main(self) -> int:
        start = time.monotonic()
        self.out.mkdir(parents=True, exist_ok=True)
        self.work.mkdir(parents=True, exist_ok=True)
        errors: list[str] = []
        serve = None
        vtpm = None
        try:
            if getattr(self.a, "vtpm", False):
                if self.ek_ca is None:
                    ek_ca_dir = self.work / "ek-ca"
                    cert, key = generate_ci_ek_ca(ek_ca_dir, self.a.ceremony_bin)
                    setup_conf, _ = write_ci_ek_ca_config(ek_ca_dir, cert, key)
                    self.ek_ca = cert
                else:
                    setup_conf = None
                tpm_state = self.work / "swtpm-state"
                tpm_state.mkdir(mode=0o700, exist_ok=True)
                tpm_sock = self.work / "swtpm-sock"
                tpm_sock.unlink(missing_ok=True)
                if subprocess.run(["which", "swtpm_setup"], capture_output=True).returncode == 0:
                    subprocess.run(swtpm_setup_command(tpm_state, setup_conf), check=False, capture_output=True)
                vtpm = subprocess.Popen(swtpm_command(tpm_state, tpm_sock, log_file=self.out / "swtpm.log"),
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            why = self.provisioned()
            if why is None:
                o = (self.out / "issuer-serve.log").open("wb")
                serve = subprocess.Popen(
                    serve_command(self.a.issuer_bin, self.issuer_data, ek_ca=self.ek_ca),
                    stdout=o, stderr=o)
                if not wait_serving(self.out / "issuer-serve.log", SERVE_TIMEOUT, serve):
                    why = f"nl-issuer serve is not listening on {ISSUER_ADDR[0]}:{ISSUER_ADDR[1]}: see issuer-serve.log"
            why = why or self.joined()
            if why is not None:
                errors.append(why)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            errors.append(f"{type(e).__name__}: {e}")
        finally:
            for proc in (serve, vtpm):
                if proc is not None:
                    proc.terminate()
                    with contextlib.suppress(subprocess.TimeoutExpired):
                        proc.wait(10)
                    if proc.poll() is None:
                        proc.kill()
        if not errors:
            errors += output_errors(self.machine_data, self.config, ROLE, NODE)
            errors += issued_errors((self.out / "issuer-serve.log").read_text(errors="replace"))
            errors += secret_errors(secret(self.config), [self.out, self.machine_data])
        for name in ("issuer-provision.log", "issuer-serve.log", "join.log"):
            f = self.out / name
            if f.is_file():
                print(f"--- {name}", flush=True)
                print(f.read_text(errors="replace").rstrip(), flush=True)
        result = {"ok": not errors, "seconds": round(time.monotonic() - start), "role": ROLE, "node": NODE,
                  **({"errors": errors} if errors else {})}
        print("join-result: " + json.dumps(result), flush=True)
        return 0 if not errors else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("host")
    for flag in ("--issuer-bin", "--join-bin", "--ceremony-bin", "--out"):
        h.add_argument(flag, type=pathlib.Path, required=True)
    h.add_argument("--work", type=pathlib.Path)
    h.add_argument("--ek-ca", type=pathlib.Path, help="CI/test-only EK CA PEM for nl-issuer serve (#268)")
    h.add_argument("--vtpm", action="store_true", help="start a swtpm vTPM + CI EK CA alongside the host run (#268)")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("host needs root: fd 3 must be a block device, so the partitions are loop devices")
    if not clock_synchronized():
        raise SystemExit("the clock is not synchronized: nl-issuer and nl-join would wait for it (exit 75)")
    for flag in ("issuer_bin", "join_bin", "ceremony_bin", "out"):
        setattr(args, flag, getattr(args, flag).resolve())
    if args.ek_ca is not None:
        args.ek_ca = args.ek_ca.resolve()
    if args.work is None:
        args.work = pathlib.Path(tempfile.mkdtemp(prefix="ninelives-join-"))
    args.work = args.work.resolve()
    return Host(args).main()


if __name__ == "__main__":
    sys.exit(main())
