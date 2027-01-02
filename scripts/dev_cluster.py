#!/usr/bin/env python3
"""A small NineLives cluster on this computer, from the real machine images.

  tools/cluster.sh up [--kit DIR]         start it: form it the first time, power it on after that
  tools/cluster.sh status                 its machines, and what to do next
  tools/cluster.sh app                    open mission control on it
  tools/cluster.sh seed-apps [APP...]     upload nl-runner and advertised Library container app images
  tools/cluster.sh seed-os [OS...]        download and upload OS VM cloud images (debian-13, ubuntu-24.04, fedora-41)
  tools/cluster.sh fx ARG...              fx, connected to it as its operator
  tools/cluster.sh logs NAME [SERVICE]    show console log, host service log, or $DATA/init/output/<service>
  tools/cluster.sh diag                   dump cluster, VM, app, S3, and driver logs for triage
  tools/cluster.sh shop [--order 1450]    the sample shop's orders to its fraud check, or one of yours
  tools/cluster.sh readings [PROGRAM]     send this computer's load to a program, once a second
  tools/cluster.sh forward VM [PORT...]   forward localhost TCP port(s) to a guest VM over dev_switch
  tools/cluster.sh web [--port 8080]      route *.localhost web apps to guest VMs over dev_switch (nl-web)
  tools/cluster.sh stop NAME, start NAME  power one machine off or on
  tools/cluster.sh down                   power everything off; the disks stay
  tools/cluster.sh reset                  power everything off and delete the cluster

Each machine is a VM (qemu) that boots the image a real machine would: an
issuer, three core machines and a storage machine. They have a network of
their own, 10.77.0.0/24, which this computer is on as 10.77.0.1 and nothing
else is: dev_switch.py joins the machines and answers DHCP, and dev_vmnet.c is
this Mac's end of it. On Linux that end is a tap.

  FOR DEVELOPMENT ONLY. The cluster's root keys are made here by
  nl-test-ceremony and stay in this computer's files, where a real cluster's
  are made apart and kept offline. Its address, its keys and its operator's
  certificate are only good for this cluster, and only this computer reaches
  it. Nothing in it should matter to you.

`up` does what an operator does for a real cluster (formation.md, issuer.md),
in the same order: the ceremony's request onto the issuer's disk, its answer
after the issuer has made its keys, a token for each machine, Form, the core
machine's join approved with the fingerprint on its console, the machines that
joined after it, and `fx cluster init`. What each machine prints is in logs/,
and nothing is planted on any disk but what the operator's tools write there.

The files are in ~/.ninelives-dev, or $NINELIVES_DEV: the kit (the images and
the tools), the machines' disks, the operator's files and the logs. Standard
library only, and Python 3.9, which is what macOS has.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import dev_apps  # noqa: E402
import dev_forward  # noqa: E402
import dev_switch  # noqa: E402
import dev_web_gateway  # noqa: E402

SCRIPTS = pathlib.Path(__file__).resolve().parent
REPO = SCRIPTS.parent
MAC = sys.platform == "darwin"
NETWORK, PREFIX = "10.77.0", 24
HERE = f"{NETWORK}.1"
NIC_MAC_PREFIX = "52:54:00:4e:4c:"
ISSUER_NAME = "issuer.dev-cluster.internal"
CLUSTER = "dev-cluster"
ISSUER_PORT, PEOPLE_PORT, CLIENT_PORT, API_PORT, S3_PORT = 7443, 7444, 5000, 8443, 9443
WEB_PORT = dev_web_gateway.DEFAULT_PORT
S3_BUCKET, S3_REGION = "ninelives", "us-east-1"
S3_ACCESS_KEY, S3_SECRET_KEY = "ninelives-dev", "ninelives-dev-secret"
S3_URL = f"https://{HERE}:{S3_PORT}/{S3_BUCKET}"
MEMORY_MIB = {"issuer": 768, "core": 1536, "storage": 1536, "worker": 1024, "compute": 4096}
VCPU = {"issuer": 2, "core": 2, "storage": 2, "worker": 2, "compute": 4}
# The namespace whose programs run on this cluster: `system`, on the core
# machines, since it is the one with admission until 0036 is built. `default`,
# whose programs every machine runs, has none of its own.
NAMESPACE = "system"
CORES = (1, 3, 5)
# How big each machine's disk may grow. The file is sparse, so a new one takes
# what the image takes. Compute workers keep a volumes partition for nested VMs.
DISK_GIB = {"issuer": 4, "core": 12, "storage": 24, "worker": 12, "compute": 64}
PARTITION = 1 << 20
CONFIG_PARTITION, PEOPLE_PARTITION = "ninelives-config", "ninelives-people"
# The disk whose serial says that the RTC is this computer's own clock
# (init/src/ptp.rs): macOS's hypervisor has no clock for the machine to read.
VOUCHER_SERIAL = "ninelives-host-clock"
# Use a clean Armv8.2-A + VHE EL2 CPU under aarch64 TCG (`neoverse-n1`) so
# nested KVM guests running inner QEMU (`-cpu host`) don't hit
# KVM_GET_ONE_REG EINVAL / SIGSEGV on QEMU 11.x `max` (Armv9) system regs.
CPU_TCG = {"aarch64": "neoverse-n1", "x86_64": "max"}
# The join's exit for a refusal that no retry changes.
PERMANENT = 78
ISSUER_ROOT = 5
JOIN_MAGIC = b"NLJOIN01"
ANSWER_MAGIC, ANSWER_CLUSTER_ROOT, ANSWER_CREDENTIALS_ROOT = b"NLISSA01", 5, 15
MADE_TOKEN = re.compile(r"^made (core|storage|worker) token ([0-9a-f]{32}) for node (\S+);", re.M)
MARKER = "FOR DEVELOPMENT ONLY"
# The longest path a unix socket may have on macOS, with its end.
SOCKET_PATH_MAX = 103
# The first qemu with `-netdev stream`, the first that connects it again by
# itself when the switch comes back, and the first with HVF EL2 nested
# virtualization on Apple silicon (M3/M4).
QEMU_FIRST, QEMU_RECONNECTS, QEMU_HVF_NESTED = (7, 2), (9, 2), (11, 1)
TOKEN_EVERY = 240
SLEPT = 60
APP_NAME = "NineLives mission control"
REPOSITORY = "GetFelix/ninelives"
# Of dev-kit.yml's runs, the newest that main started itself: daily or by hand.
NEWEST_KIT = '[.[] | select(.event == "schedule" or .event == "workflow_dispatch")][0].databaseId // empty'
KITS = ("ninelives-dev-kit-macos-aarch64", "ninelives-dev-kit-linux-x86_64")


class Stop(Exception):
    """What went wrong, said to a person; the run ends there."""


def say(text: str = "") -> None:
    print(text, flush=True)


# --- the machines ---------------------------------------------------------------

class Machine:
    def __init__(self, name: str, role: str, byte: int, compute: bool = False):
        self.name, self.role, self.byte, self.compute = name, role, byte, compute

    @property
    def kind(self) -> str:
        return "compute" if self.compute else self.role

    @property
    def address(self) -> str:
        return f"{NETWORK}.{self.byte}"

    @property
    def mac(self) -> str:
        return f"{NIC_MAC_PREFIX}{self.byte:02x}"


def machines(cores: int, workers: int, compute: int = 0) -> list[Machine]:
    """The issuer first, then the rest in the order they join."""
    if cores not in CORES:
        raise Stop(f"{cores} core machines: 1, 3 or 5, so that more than half of them can agree")
    if not 0 <= workers <= 8:
        raise Stop(f"{workers} workers: 0 to 8")
    if not 0 <= compute <= 8:
        raise Stop(f"{compute} compute workers: 0 to 8")
    return [Machine("issuer", "issuer", 2), *(Machine(f"core-{n}", "core", 10 + n) for n in range(1, cores + 1)),
            Machine("storage-1", "storage", 21), *(Machine(f"worker-{n}", "worker", 30 + n) for n in range(1, workers + 1)),
            *(Machine(f"compute-{n}", "worker", 40 + n, compute=True) for n in range(1, compute + 1))]


def every_machine() -> list[Machine]:
    """Each one that a cluster of any size here may have."""
    return machines(max(CORES), 8, 8)


def cluster_env() -> dict[str, str]:
    """What the issuer gives every machine (formation.md, "What a core
    machine is given")."""
    return {"FELIX_AUTH_TENANT": CLUSTER, "FELIX_CONTROLPLANE_URL": f"https://{NETWORK}.11:{API_PORT}",
            "FELIX_RAFT_CLUSTER_ID": CLUSTER, "FELIX_SERVER_NAME": f"broker.{ISSUER_NAME}"}


# --- the images' disks ------------------------------------------------------------

DATA_PARTITION = "ninelives-data"


def partition_span(disk: pathlib.Path, name: str) -> tuple[int, int]:
    """Byte (offset, size) of the disk's single GPT partition with that name."""
    with disk.open("rb") as f:
        f.seek(512)
        head = f.read(92)
        if head[:8] != b"EFI PART":
            raise Stop(f"{disk.name} is not a machine image: it has no partition table")
        at, count, size = struct.unpack_from("<QII", head, 72)
        f.seek(at * 512)
        table = f.read(count * size)
    found = []
    for i in range(count):
        entry = table[i * size:(i + 1) * size]
        if entry[:16] != bytes(16) and entry[56:128].decode("utf-16-le").rstrip("\0") == name:
            first, last = struct.unpack_from("<QQ", entry, 32)
            found.append((first * 512, (last - first + 1) * 512))
    if len(found) != 1:
        raise Stop(f"{disk.name} has no single partition named {name}")
    return found[0]


def partition(disk: pathlib.Path, name: str) -> int:
    """Where the disk's one 1 MiB partition of that name starts."""
    try:
        offset, length = partition_span(disk, name)
    except Stop as exc:
        raise Stop(f"{disk.name} has no 1 MiB partition named {name}") from exc
    if length != PARTITION:
        raise Stop(f"{disk.name} has no 1 MiB partition named {name}")
    return offset


class Ext4Reader:
    """Minimal pure-Python read-only ext4 reader for inspecting $DATA/init/output
    inside a machine disk image on macOS or Linux without mounting or root."""

    EXTENTS_FL = 0x80000
    INCOMPAT_64BIT = 0x80
    ROOT_INODE = 2

    def __init__(self, f, base: int) -> None:
        self._f = f
        self._base = base
        sb = self._pread(1024, 1024)
        magic = struct.unpack_from("<H", sb, 0x38)[0]
        if magic != 0xEF53:
            raise Stop(f"ninelives-data does not hold an ext4 filesystem (magic 0x{magic:04x})")
        self.block_size = 1024 << struct.unpack_from("<I", sb, 0x18)[0]
        self.inodes_per_group = struct.unpack_from("<I", sb, 0x28)[0]
        rev = struct.unpack_from("<I", sb, 0x4C)[0]
        self.inode_size = struct.unpack_from("<H", sb, 0x58)[0] if rev >= 1 else 128
        incompat = struct.unpack_from("<I", sb, 0x60)[0]
        desc_size = struct.unpack_from("<H", sb, 0xFE)[0] if (incompat & self.INCOMPAT_64BIT) else 32
        self.desc_size = max(desc_size, 32)
        self.gdt_block = 2 if self.block_size == 1024 else 1

    def _pread(self, offset: int, size: int) -> bytes:
        self._f.seek(self._base + offset)
        return self._f.read(size)

    def _read_block(self, block: int) -> bytes:
        return self._pread(block * self.block_size, self.block_size)

    def _inode(self, ino: int) -> bytes:
        group = (ino - 1) // self.inodes_per_group
        index = (ino - 1) % self.inodes_per_group
        gd_off = self.gdt_block * self.block_size + group * self.desc_size
        gd = self._pread(gd_off, self.desc_size)
        it_lo = struct.unpack_from("<I", gd, 8)[0]
        it_hi = struct.unpack_from("<I", gd, 40)[0] if self.desc_size >= 64 else 0
        inode_table = (it_hi << 32) | it_lo
        return self._pread(inode_table * self.block_size + index * self.inode_size, self.inode_size)

    def _walk_extents(self, node: bytes, chunks: list[tuple[int, int, int]]) -> None:
        magic, entries, _max, depth = struct.unpack_from("<HHHH", node, 0)
        if magic != 0xF30A:
            return
        if depth == 0:
            for i in range(entries):
                logical, ee_len, start_hi, start_lo = struct.unpack_from("<IHHI", node, 12 + i * 12)
                unwritten = ee_len > 32768
                count = ee_len - 32768 if unwritten else ee_len
                phys = 0 if unwritten else ((start_hi << 32) | start_lo)
                chunks.append((logical, count, phys))
        else:
            for i in range(entries):
                _logical, leaf_lo, leaf_hi = struct.unpack_from("<IIH", node, 12 + i * 12)
                child = (leaf_hi << 32) | leaf_lo
                if child:
                    self._walk_extents(self._read_block(child), chunks)

    def _read_inode_data(self, ino: int) -> bytes:
        raw = self._inode(ino)
        size_lo = struct.unpack_from("<I", raw, 0x04)[0]
        flags = struct.unpack_from("<I", raw, 0x20)[0]
        size_hi = struct.unpack_from("<I", raw, 0x6C)[0]
        mode = struct.unpack_from("<H", raw, 0x00)[0]
        size = size_lo | ((size_hi << 32) if (mode & 0xF000) == 0x8000 else 0)
        if size == 0:
            return b""
        bs = self.block_size
        out = bytearray(size)
        if flags & self.EXTENTS_FL:
            chunks: list[tuple[int, int, int]] = []
            self._walk_extents(raw[0x28:0x28 + 60], chunks)
            for logical, count, phys in chunks:
                byte_off = logical * bs
                if byte_off >= size:
                    continue
                length = min(count * bs, size - byte_off)
                if phys:
                    out[byte_off:byte_off + length] = self._pread(phys * bs, length)
            return bytes(out)
        # Fallback for direct + single/double indirect blocks.
        ptrs = list(struct.unpack_from("<15I", raw, 0x28))
        blocks: list[int] = ptrs[:12]
        if ptrs[12]:
            ind = self._read_block(ptrs[12])
            blocks.extend(struct.unpack_from(f"<{bs // 4}I", ind, 0))
        if ptrs[13]:
            dind = self._read_block(ptrs[13])
            for blk in struct.unpack_from(f"<{bs // 4}I", dind, 0):
                if blk:
                    ind = self._read_block(blk)
                    blocks.extend(struct.unpack_from(f"<{bs // 4}I", ind, 0))
        pos = 0
        for blk in blocks:
            if pos >= size:
                break
            take = min(bs, size - pos)
            if blk:
                out[pos:pos + take] = self._pread(blk * bs, take)
            pos += take
        return bytes(out)

    def _dir_entries(self, ino: int) -> dict[str, int]:
        data = self._read_inode_data(ino)
        entries: dict[str, int] = {}
        pos = 0
        n = len(data)
        while pos + 8 <= n:
            child_ino, rec_len, name_len, _ftype = struct.unpack_from("<IHBB", data, pos)
            if rec_len < 8 or pos + rec_len > n:
                break
            if child_ino and name_len:
                name = data[pos + 8:pos + 8 + name_len].decode("utf-8", errors="replace")
                if name not in (".", ".."):
                    entries[name] = child_ino
            pos += rec_len
        return entries

    def resolve(self, path: str) -> int | None:
        ino = self.ROOT_INODE
        for part in [p for p in path.strip("/").split("/") if p]:
            ino = self._dir_entries(ino).get(part)
            if ino is None:
                return None
        return ino

    def list_dir(self, path: str) -> list[str]:
        ino = self.resolve(path)
        if ino is None:
            return []
        return sorted(self._dir_entries(ino))

    def read_file(self, path: str) -> bytes | None:
        ino = self.resolve(path)
        if ino is None:
            return None
        return self._read_inode_data(ino)


def list_service_logs(disk: pathlib.Path) -> list[str]:
    """Names of services with output files in $DATA/init/output on `disk`."""
    offset, _ = partition_span(disk, DATA_PARTITION)
    with disk.open("rb") as f:
        reader = Ext4Reader(f, offset)
        names = [n for n in reader.list_dir("init/output") if not n.endswith(".1")]
    return sorted(names)


def read_service_log(disk: pathlib.Path, service: str) -> str | None:
    """Read $DATA/init/output/<service> (preceded by .1 rotation if present)."""
    offset, _ = partition_span(disk, DATA_PARTITION)
    with disk.open("rb") as f:
        reader = Ext4Reader(f, offset)
        older = reader.read_file(f"init/output/{service}.1")
        newer = reader.read_file(f"init/output/{service}")
    if older is None and newer is None:
        return None
    parts = [b.decode("utf-8", errors="replace") for b in (older, newer) if b]
    return "".join(parts)


def write_partition(disk: pathlib.Path, name: str, data: bytes) -> None:
    if len(data) > PARTITION:
        raise Stop(f"{len(data)} bytes don't fit the partition {name}")
    with disk.open("r+b") as f:
        f.seek(partition(disk, name))
        f.write(data.ljust(PARTITION, b"\0"))
        f.flush()
        os.fsync(f.fileno())


def copy_image(image: pathlib.Path, disk: pathlib.Path, gib: int) -> None:
    """A machine's own copy of an image, which shares its blocks where the
    file system can and has room to grow."""
    tries = (["cp", "-c"],) if MAC else (["cp", "--reflink=auto", "--sparse=always"],)
    for command in tries:
        if subprocess.run([*command, str(image), str(disk)], capture_output=True).returncode == 0:
            break
    else:
        shutil.copyfile(image, disk)
    os.chmod(disk, 0o600)
    os.truncate(disk, max(gib << 30, disk.stat().st_size))


def framed(data: bytes, magic: bytes) -> dict[int, list[bytes]]:
    """The records, by tag, of a join config or a provisioning answer: the
    magic, version 1, the body's length, the body and its SHA-256."""
    length = int.from_bytes(data[12:16], "big")
    if (data[:8] != magic or data[8:12] != b"\0\x01\0\0" or not 0 < length <= len(data) - 48
            or hashlib.sha256(data[:16 + length]).digest() != data[16 + length:48 + length]):
        raise Stop(f"not a whole {magic.decode()} partition")
    body, out = data[16:16 + length], {}
    while body:
        tag, size = struct.unpack("!HH", body[:4])
        out.setdefault(tag, []).append(body[4:4 + size])
        body = body[4 + size:]
    return out


def pem(der: bytes, label: str) -> str:
    text = base64.b64encode(der).decode()
    return "".join([f"-----BEGIN {label}-----\n", *(text[i:i + 64] + "\n" for i in range(0, len(text), 64)),
                    f"-----END {label}-----\n"])


def operator_principal(cert_path: pathlib.Path) -> str | None:
    """Extract the 64-hex Felix principal id from an operator certificate PEM's SAN URI."""
    try:
        raw = cert_path.read_text(encoding="ascii", errors="ignore")
    except OSError:
        return None
    for block in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", raw, re.S):
        try:
            der = base64.b64decode("".join(block.split()))
        except ValueError:
            continue
        m = re.search(rb"felix:principal:([0-9a-f]{64})", der) or re.search(
            rb"spiffe://[^/\x00-\x1f]+/[^/\x00-\x1f]+/([0-9a-f]{64})", der
        )
        if m:
            return m.group(1).decode("ascii")
    return None


# --- what a console says ------------------------------------------------------------

def records(text: str) -> list[dict]:
    """Every record of the init on a console, in order. A line that lost
    characters on the serial line isn't one."""
    out = []
    for line in text.splitlines():
        at = line.find("ninelives-init {")
        if at < 0:
            continue
        with contextlib.suppress(ValueError):
            record = json.loads(line[at + len("ninelives-init "):])
            if isinstance(record, dict):
                out.append(record)
    return out


def last_exit(recs: list[dict], service: str) -> int | None:
    codes = [r.get("code") for r in recs if r.get("service") == service and r.get("state") == "exited"]
    return codes[-1] if codes else None


def is_running(recs: list[dict], service: str) -> bool:
    states = [r["state"] for r in recs if r.get("service") == service and "state" in r]
    return bool(states) and states[-1] == "running"


def block(recs: list[dict], service: str) -> str | None:
    """The newest whole provisioning block of a service: numbered lines
    from 1, the last the fingerprint."""
    whole, current = None, []
    for r in recs:
        if r.get("service") != service or r.get("step") != "provisioning" or not isinstance(r.get("block"), str):
            continue
        if r.get("line") == 1:
            current = []
        if r.get("line") != len(current) + 1:
            current = []
            continue
        current.append(r["block"])
        if r["block"].startswith("fingerprint "):
            whole, current = "".join(line + "\n" for line in current), []
    return whole


def fingerprint(recs: list[dict]) -> str | None:
    """The newest fingerprint a held core join shows, as Approve takes it."""
    shown = [r["fingerprint"].replace(" ", "") for r in recs if r.get("service") == "join"
             and r.get("step") == "approval" and isinstance(r.get("fingerprint"), str)]
    return shown[-1] if shown and re.fullmatch(r"[0-9a-f]{32}", shown[-1]) else None


def listed(text: str) -> dict[str, str]:
    """The directories that `fx ls` shows, each with what it says of it."""
    return dict(re.findall(r"^(\S+)/  (.+)$", text, re.M))


# --- the kit ------------------------------------------------------------------------

def sha256(path: pathlib.Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 22):
            digest.update(chunk)
    return digest.hexdigest()


def release_here() -> str | None:
    """The release that this checkout is, if its commit has a release's tag."""
    done = subprocess.run(["git", "-C", str(SCRIPTS), "describe", "--tags", "--exact-match", "--match", "v[0-9]*"],
                          capture_output=True, text=True)
    return done.stdout.strip() or None


def commit_here() -> str | None:
    """The commit hash of this checkout, if git knows it."""
    done = subprocess.run(["git", "-C", str(SCRIPTS), "rev-parse", "HEAD"], capture_output=True, text=True)
    return done.stdout.strip() or None


class Kit:
    """The images and tools the cluster is made of."""

    FILES = {"image": "images/ninelives.raw", "issuer": "images/issuer.raw", "fx": "bin/fx",
             "ceremony": "bin/nl-test-ceremony", "felixd": "bin/felixd", "felixctl": "bin/felixctl",
             "admission": "wasm/admission.wasm"}
    # The sample shop, which kits from before 2026-12-28 lack. A cluster is
    # whole without it, so nobody fetches a kit again for it.
    SHOP = "bin/order-shop"
    # Optional nl-web HTTP/HTTPS gateway binary for local *.localhost routing.
    WEB = "bin/nl-web"
    # The name service (names.md), which kits from before 2026-12-31 lack.
    NAMES = "wasm/names.wasm"
    # Optional compute image for nested VMs (`up --vms` / `up --compute N`).
    COMPUTE = "images/compute.raw"
    # Optional nl-runner guest boot image for 1-click container apps (`system/nl-runner`).
    RUNNER = "images/nl-runner.raw"
    # The modules of the workload library's entries (library/entries/).
    LIBRARY = "wasm/library"
    # Optional system controller modules (admission + VM/volume/network controllers).
    PROGRAMS = "wasm/programs"

    def __init__(self, root: pathlib.Path):
        self.root = root

    def path(self, name: str) -> pathlib.Path:
        return self.root / self.FILES[name]

    def commit(self) -> str | None:
        path = self.root / "COMMIT"
        return path.read_text().strip() or None if path.is_file() else None

    def shop(self) -> pathlib.Path | None:
        return self.root / self.SHOP if (self.root / self.SHOP).is_file() else None

    def web(self) -> pathlib.Path | None:
        return self.root / self.WEB if (self.root / self.WEB).is_file() else None

    def names(self) -> pathlib.Path | None:
        return self.root / self.NAMES if (self.root / self.NAMES).is_file() else None

    def compute(self) -> pathlib.Path | None:
        return self.root / self.COMPUTE if (self.root / self.COMPUTE).is_file() else None

    def runner(self) -> pathlib.Path | None:
        return self.root / self.RUNNER if (self.root / self.RUNNER).is_file() else None

    def missing(self) -> list[str]:
        return [f for name, f in self.FILES.items() if not (self.root / f).is_file()]

    def check(self) -> None:
        """Each file against the kit's SHA256SUMS."""
        listed = {}
        for line in (self.root / "SHA256SUMS").read_text().splitlines():
            digest, _, name = line.partition("  ")
            listed[name] = digest
        files = [
            *self.FILES.values(),
            *([self.SHOP] if self.shop() else []),
            *([self.WEB] if self.web() else []),
            *([self.NAMES] if self.names() else []),
            *([self.COMPUTE] if self.compute() else []),
            *([self.RUNNER] if self.runner() else []),
            *(f"{self.LIBRARY}/{m.name}" for m in self.library()),
            *(f"{self.PROGRAMS}/{m.name}" for m in self.programs()),
        ]
        for f in files:
            if listed.get(f) != sha256(self.root / f):
                raise Stop(f"{f} in {self.root} is not the file its SHA256SUMS lists")

    def library(self) -> list[pathlib.Path]:
        return sorted((self.root / self.LIBRARY).glob("*.wasm"))

    def programs(self) -> list[pathlib.Path]:
        return sorted((self.root / self.PROGRAMS).glob("*.wasm"))

    def app(self) -> pathlib.Path | None:
        """Mission control's program: the kit's, or one that is installed."""
        for folder in (self.root, pathlib.Path("/Applications"), pathlib.Path.home() / "Applications"):
            for program in sorted(folder.glob("*.app/Contents/MacOS/*")):
                if "ission" in program.parts[-4] and "ontrol" in program.parts[-4]:
                    return program
        found = shutil.which("mission-control")
        return pathlib.Path(found) if found else None


# --- qemu -----------------------------------------------------------------------------

def arch() -> str:
    return {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64", "AMD64": "x86_64"}[platform.machine()]


def get(homebrew: str, debian: str) -> str:
    """How to install something here."""
    return f"brew install {homebrew}" if MAC else f"on Debian and Ubuntu, sudo apt install {debian}"


def accelerator() -> str:
    """hvf on a Mac that has it, KVM on Linux, and otherwise qemu's own
    emulation, which is many times slower."""
    if MAC:
        said = subprocess.run(["sysctl", "-n", "kern.hv_support"], capture_output=True, text=True).stdout.strip()
        return "hvf" if said == "1" else "tcg"
    if os.access("/dev/kvm", os.R_OK | os.W_OK):
        return "kvm"
    if os.path.exists("/dev/kvm"):
        raise Stop("/dev/kvm is there, and you may not use it: sudo usermod -aG kvm \"$USER\", then sign in again")
    return "tcg"


def qemu_version(qemu: str) -> tuple[int, int]:
    """The major and minor version of qemu, or Stop if it is older than QEMU_FIRST."""
    said = subprocess.run([qemu, "--version"], capture_output=True, text=True).stdout
    version = re.search(r"version (\d+)\.(\d+)", said)
    if not version or (int(version[1]), int(version[2])) < QEMU_FIRST:
        first_line = said.splitlines()[0] if said.splitlines() else said
        raise Stop(f"qemu {'.'.join(map(str, QEMU_FIRST))} or later is needed, and this is {first_line}")
    return int(version[1]), int(version[2])


def macos_el2_supported() -> bool:
    """Whether this Mac's Hypervisor.framework exposes EL2 for nested VMs
    (Apple silicon M3/M4 on macOS 15+). Checking Hypervisor.framework directly
    avoids starting QEMU with virtualization=on on M1/M2 where HVF aborts."""
    if not MAC or arch() != "aarch64":
        return False
    try:
        hv = ctypes.CDLL("/System/Library/Frameworks/Hypervisor.framework/Hypervisor")
        fn = hv.hv_vm_config_get_el2_supported
        fn.argtypes = [ctypes.POINTER(ctypes.c_bool)]
        fn.restype = ctypes.c_int
        supported = ctypes.c_bool(False)
        return fn(ctypes.byref(supported)) == 0 and bool(supported.value)
    except (OSError, AttributeError):
        return False


def linux_kvm_nested() -> bool:
    """Whether this Linux host's KVM exposes hardware virtualization to guests."""
    if MAC:
        return False
    for vendor in ("kvm_intel", "kvm_amd", "kvm"):
        path = pathlib.Path(f"/sys/module/{vendor}/parameters/nested")
        with contextlib.suppress(OSError):
            if path.read_text().strip().lower() in ("1", "y", "yes"):
                return True
    return False


def nested_virtualization(accel: str, version: tuple[int, int]) -> bool:
    """Whether a compute machine here can run hardware-accelerated nested VMs.

    On Apple silicon, QEMU 11.x + EDK2 UEFI currently hangs at EL2 under
    `-accel hvf` with `virtualization=on`, so HVF EL2 is opt-in via
    `NINELIVES_HVF_NESTED=1` and macOS compute workers default to TCG EL2
    (keeping issuer, core, and storage machines on native HVF)."""
    if accel == "hvf":
        return (os.environ.get("NINELIVES_HVF_NESTED") == "1"
                and arch() == "aarch64" and version >= QEMU_HVF_NESTED and macos_el2_supported())
    if accel == "kvm":
        return linux_kvm_nested()
    return False


def find_qemu() -> tuple[str, pathlib.Path, pathlib.Path, bool]:
    """qemu, its UEFI firmware, the template of its variables, and whether it
    connects again to a switch that went away."""
    qemu = shutil.which(f"qemu-system-{arch()}")
    if qemu is None:
        raise Stop("qemu isn't installed: " + get("qemu", "qemu-system-x86 ovmf" if arch() == "x86_64" else "qemu-system-arm qemu-efi-aarch64"))
    ver = qemu_version(qemu)
    share = pathlib.Path(qemu).resolve().parent.parent / "share" / "qemu"
    for code, variables in firmware(share):
        if code.is_file() and variables.is_file():
            return qemu, code, variables, ver >= QEMU_RECONNECTS
    raise Stop(f"no UEFI firmware for {arch()} is beside qemu, in {share}, nor this system's own"
               + ("" if MAC else ": " + get("", "ovmf" if arch() == "x86_64" else "qemu-efi-aarch64")))


def firmware(share: pathlib.Path) -> list[tuple[pathlib.Path, pathlib.Path]]:
    """Where UEFI and the template of its variables may be: qemu's own in its
    share folder, and then Debian's. qemu 11.2 renamed the aarch64 template and
    left out the x86_64 one."""
    if arch() == "aarch64":
        system = pathlib.Path("/usr/share/AAVMF")
        return [(share / "edk2-aarch64-code.fd", share / "edk2-aarch64-vars.fd"),
                (share / "edk2-aarch64-code.fd", share / "edk2-arm-vars.fd"),
                (system / "AAVMF_CODE.no-secboot.fd", system / "AAVMF_VARS.fd")]
    system = pathlib.Path("/usr/share/OVMF")
    return [(share / "edk2-x86_64-code.fd", share / "edk2-i386-vars.fd"),
            (system / "OVMF_CODE_4M.fd", system / "OVMF_VARS_4M.fd")]


def qemu_command(qemu: str, accel: str, m: Machine, disk: pathlib.Path, code: pathlib.Path, variables: pathlib.Path,
                 voucher: pathlib.Path, switch: pathlib.Path, qmp: pathlib.Path, console: pathlib.Path,
                 reconnects: bool, nested: bool = False) -> list[str]:
    """One machine. The guest's disk is written through to this computer's
    (cache=writeback with the guest's flushes honoured, qemu's default)."""
    # Compute workers need EL2 (/dev/kvm) to launch VMs; on Apple silicon when
    # HVF EL2 is not enabled, run only compute workers under TCG EL2 so UEFI
    # boots cleanly while issuer/core/storage stay on native HVF.
    effective = "tcg" if (m.compute and arch() == "aarch64" and accel == "hvf" and not nested) else accel
    if arch() == "aarch64":
        machine = (f"virt,accel={effective},gic-version=3,virtualization=on,highmem=on"
                   if m.compute and (nested or effective == "tcg") else f"virt,accel={effective}")
    else:
        machine = f"q35,accel={effective}"
    return [qemu, "-name", f"ninelives-{m.name}", "-machine", machine,
            "-cpu", CPU_TCG[arch()] if effective == "tcg" else "host", "-smp", str(VCPU[m.kind]),
            "-m", str(MEMORY_MIB[m.kind]),
            "-nodefaults", "-display", "none", "-monitor", "none", "-no-reboot",
            "-qmp", f"unix:{qmp},server=on,wait=off", "-serial", f"file:{console}",
            "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
            "-drive", f"file={disk},if=none,id=disk0,format=raw", "-device", "virtio-blk-pci,drive=disk0",
            "-drive", f"file={voucher},if=none,id=voucher0,format=raw,readonly=on",
            "-device", f"virtio-blk-pci,drive=voucher0,serial={VOUCHER_SERIAL}",
            "-device", "virtio-rng-pci",
            "-netdev", f"stream,id=net0,server=off,addr.type=unix,addr.path={switch}" + (",reconnect-ms=1000" if reconnects else ""),
            "-device", f"virtio-net-pci,netdev=net0,mac={m.mac},romfile="]


def qmp_run(path: pathlib.Path, command: str) -> None:
    """One command to a qemu through its control socket."""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect(str(path))
        with s.makefile("rw", encoding="utf-8") as f:
            f.readline()  # the greeting
            for name in ("qmp_capabilities", command):
                f.write(json.dumps({"execute": name}) + "\n")
                f.flush()
                while "event" in (answer := json.loads(f.readline() or '{"error": "qemu hung up"}')):
                    pass
                if "error" in answer:
                    raise OSError(f"qemu refused {name}: {answer['error']}")


# --- programs that go on after this one -------------------------------------------------

def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class Programs:
    """What `up` leaves running, each known by the pid file it left."""

    def __init__(self, folder: pathlib.Path, logs: pathlib.Path):
        self.folder, self.logs = folder, logs

    def pid(self, name: str) -> int | None:
        """The program's pid, if it is still that program: a pid file can
        outlive a restart of this computer, and its pid be another's."""
        try:
            pid, started = (self.folder / f"{name}.pid").read_text().split("\n", 1)
        except (OSError, ValueError):
            return None
        return int(pid) if alive(int(pid)) and self.started(int(pid)) == started.strip() else None

    @staticmethod
    def started(pid: int) -> str:
        return subprocess.run(["ps", "-o", "lstart=", "-p", str(pid)], capture_output=True, text=True,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}).stdout.strip()

    def start(self, name: str, command: list[str], env: dict[str, str] | None = None) -> int:
        with (self.logs / f"{name}.log").open("ab") as log:
            program = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                       start_new_session=True, env=env)
        (self.folder / f"{name}.pid").write_text(f"{program.pid}\n{self.started(program.pid)}\n")
        return program.pid

    def end(self, name: str, wait: float = 10) -> None:
        pid = self.pid(name)
        if pid is not None:
            for sig in (signal.SIGTERM, signal.SIGKILL):
                with contextlib.suppress(ProcessLookupError, PermissionError):
                    os.kill(pid, sig)
                if within(wait, lambda: reaped(pid), every=0.1):
                    break
        (self.folder / f"{name}.pid").unlink(missing_ok=True)

    def last_words(self, name: str) -> str:
        with contextlib.suppress(OSError):
            lines = (self.logs / f"{name}.log").read_text(errors="replace").strip().splitlines()
            return "\n".join(lines[-5:])
        return ""


def reaped(pid: int) -> bool:
    """Whether a program is gone; one that this run started is collected."""
    with contextlib.suppress(ChildProcessError, OSError):
        os.waitpid(pid, os.WNOHANG)
    return not alive(pid)


def within(seconds: float, ask, every: float = 1.0):
    """What `ask` came to, once it isn't None or false, or its last answer."""
    end = time.monotonic() + seconds
    while not (got := ask()) and time.monotonic() < end:
        time.sleep(every)
    return got


# --- the cluster ------------------------------------------------------------------------

class Cluster:
    def __init__(self, root: pathlib.Path):
        self.root = root
        self.disks, self.logs, self.run = root / "disks", root / "logs", root / "run"
        self.operator, self.ceremony_dir = root / "operator", root / "ceremony"
        self.s3_dir, self.app_images_dir = root / "s3", root / "app-images"
        self.os_images_dir = root / "os-images"
        self.state_file = root / "cluster.json"
        self.kit = Kit(root / "kit")
        self.programs = Programs(self.run, self.logs)
        self.switch = self.run / "switch.sock"
        self.accel = accelerator()
        # How much longer everything takes without the processor's help.
        self.slow = 6 if self.accel == "tcg" else 1

    # state

    def state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except (OSError, ValueError):
            return {}

    def save(self, **changes) -> None:
        state = {"note": MARKER, **self.state(), **changes}
        fresh = self.state_file.with_suffix(".new")
        fresh.write_text(json.dumps(state, indent=1) + "\n")
        fresh.replace(self.state_file)

    @property
    def machines(self) -> list[Machine]:
        state = self.state()
        return machines(state.get("cores", 3), state.get("workers", 0), state.get("compute", 0))

    def role(self, role: str) -> list[Machine]:
        return [m for m in self.machines if m.role == role]

    def machine(self, name: str) -> Machine:
        for m in self.machines:
            if m.name == name:
                return m
        raise Stop(f"there is no machine {name}: {', '.join(m.name for m in self.machines)}")

    def folders(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        for folder in (
            self.disks,
            self.logs,
            self.run,
            self.operator,
            self.s3_dir,
            self.app_images_dir,
            self.os_images_dir,
        ):
            folder.mkdir(mode=0o700, exist_ok=True)
        (self.root / "README").write_text(
            f"{MARKER}: a NineLives cluster on this computer, made by tools/cluster.sh.\n"
            "The root keys are in ceremony/, in the clear. `tools/cluster.sh reset` deletes it.\n")
        if len(str(self.run / "compute-8.qmp")) > SOCKET_PATH_MAX:
            raise Stop(f"{self.root} is too long a path for the machines' sockets: set NINELIVES_DEV to a shorter one")

    # the network

    def network_up(self) -> None:
        if self.programs.pid("switch") is None:
            leases = [f"{m.mac}={m.address}" for m in every_machine()]
            command = [sys.executable, str(SCRIPTS / "dev_switch.py"), "--socket", str(self.switch), "--server", HERE,
                       "--prefix", str(PREFIX)]
            if not MAC:
                command += ["--tap", os.environ.get("NINELIVES_DEV_TAP", "nldev0")]
            self.switch.unlink(missing_ok=True)
            self.programs.start("switch", [*command, *leases])
            if not within(20, lambda: self.switch.exists() or self.programs.pid("switch") is None, 0.1) \
                    or self.programs.pid("switch") is None:
                raise Stop(f"the machines' network didn't start:\n{self.programs.last_words('switch')}")
        if MAC and not self.linked():
            self.link_up()

    def linked(self) -> bool:
        """Whether this Mac has its address on the machines' network."""
        said = subprocess.run(["ifconfig"], capture_output=True, text=True).stdout
        return f"inet {HERE} " in said

    def link_up(self) -> None:
        """This Mac's own end of the network (dev_vmnet.c). Any user may have
        one from macOS 26, with an entitlement that a program built here can
        carry; before that it takes root, for this one small program."""
        program, source = self.run / "dev_vmnet", SCRIPTS / "dev_vmnet.c"
        entitled = self.run / "dev_vmnet.plist"
        entitled.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>'
                            "<key>com.apple.security.virtualization</key><true/></dict></plist>\n")
        for command in (["clang", "-O2", "-framework", "vmnet", "-o", str(program), str(source)],
                        ["codesign", "--sign", "-", "--force", "--entitlements", str(entitled), str(program)]):
            done = subprocess.run(command, capture_output=True, text=True)
            if done.returncode != 0:
                raise Stop(f"{command[0]} failed on {source.name}. If the Command Line Tools aren't installed: "
                           f"xcode-select --install\n{done.stderr.strip()}")
        command = [str(program), str(self.switch)]
        if int(platform.mac_ver()[0].split(".")[0]) < 26:
            say("  macOS asks for your password: before macOS 26, only root may give this Mac an address")
            say("  on the machines' own network. It is for this one program, scripts/dev_vmnet.c.")
            if subprocess.run(["sudo", "-v"]).returncode != 0:
                raise Stop("this Mac isn't on the machines' network, since sudo refused")
            command = ["sudo", "-n", *command]
        self.programs.start("link", command)
        if not within(15, self.linked, 0.2):
            raise Stop(f"this Mac didn't get its address on the machines' network:\n{self.programs.last_words('link')}")

    def ensure_credentials_root(self) -> pathlib.Path:
        """Ensure operator/credentials.pem exists, extracting it from ceremony/answer if needed."""
        dest = self.operator / "credentials.pem"
        if dest.is_file():
            return dest
        answer_path = self.ceremony_dir / "answer"
        if not answer_path.is_file():
            raise Stop(f"no {dest.name} and no {answer_path}: form the cluster first")
        answer = framed(answer_path.read_bytes(), ANSWER_MAGIC)
        if ANSWER_CREDENTIALS_ROOT not in answer:
            raise Stop("this cluster's ceremony answer holds no credentials root")
        text = pem(answer[ANSWER_CREDENTIALS_ROOT][0], "CERTIFICATE")
        dest.unlink(missing_ok=True)
        with os.fdopen(os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(text)
        return dest

    def ensure_s3_tls(self) -> tuple[pathlib.Path, pathlib.Path]:
        """Generate a TLS server cert/key for 10.77.0.1 signed by the dev cluster's own CA."""
        cert, key = self.operator / "s3-cert.pem", self.operator / "s3-key.pem"
        if cert.is_file() and key.is_file():
            return cert, key
        ca_cert = self.operator / "cluster.pem"
        ca_key_raw = self.ceremony_dir / "cluster-root.key"
        if not ca_cert.is_file() or not ca_key_raw.is_file():
            raise Stop("cannot sign local S3 certificate: cluster CA files are missing")
        raw_bytes = ca_key_raw.read_bytes()
        ca_key_pem = raw_bytes.decode("utf-8") if b"BEGIN " in raw_bytes else pem(raw_bytes, "PRIVATE KEY")
        with tempfile.TemporaryDirectory(prefix="nl-s3-tls-") as td:
            tmp = pathlib.Path(td)
            ca_key_file = tmp / "ca.key"
            with os.fdopen(os.open(ca_key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(ca_key_pem)
            new_key = tmp / "s3.key"
            csr = tmp / "s3.csr"
            ext = tmp / "ext.cnf"
            ext.write_text(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName=IP:{HERE},DNS:dev-s3.{CLUSTER}.internal\n",
                encoding="utf-8",
            )
            new_cert = tmp / "s3.crt"
            serial = tmp / "ca.srl"
            for cmd in (
                ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(new_key)],
                ["openssl", "req", "-new", "-key", str(new_key), "-subj", f"/CN=dev-s3.{CLUSTER}.internal", "-out", str(csr)],
                ["openssl", "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key_file),
                 "-CAcreateserial", "-CAserial", str(serial), "-out", str(new_cert), "-days", "365",
                 "-sha256", "-extfile", str(ext)],
            ):
                done = subprocess.run(cmd, capture_output=True, text=True)
                if done.returncode != 0:
                    raise Stop(f"openssl failed while creating local S3 cert: {done.stderr.strip()}")
            for src, dst in ((new_key, key), (new_cert, cert)):
                dst.unlink(missing_ok=True)
                with os.fdopen(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                    out.write(src.read_bytes())
        return cert, key

    def s3_up(self) -> None:
        """Start the local HTTPS S3 object store on 10.77.0.1:9443 if not running."""
        if self.programs.pid("s3") is not None:
            return
        self.s3_dir.mkdir(mode=0o700, exist_ok=True)
        cert, key = self.ensure_s3_tls()
        cmd = [
            sys.executable, str(SCRIPTS / "dev_s3.py"),
            "--bind", HERE, "--port", str(S3_PORT),
            "--dir", str(self.s3_dir), "--bucket", S3_BUCKET,
            "--cert", str(cert), "--key", str(key),
            "--access-key", S3_ACCESS_KEY,
        ]
        self.programs.start("s3", cmd)

        def listening() -> bool:
            if self.programs.pid("s3") is None:
                return True
            try:
                with socket.create_connection((HERE, S3_PORT), timeout=0.5):
                    return True
            except OSError:
                return False

        if not within(15, listening, 0.1) or self.programs.pid("s3") is None:
            words = self.programs.last_words("s3")
            still_alive = self.programs.pid("s3") is not None
            self.programs.end("s3", wait=3)
            detail = words or (
                f"still starting after 15 s (check {self.logs / 's3.log'})"
                if still_alive
                else f"exited before listening (check {self.logs / 's3.log'})"
            )
            raise Stop(f"the local image store didn't start:\n{detail}")

    # machines

    def disk(self, m: Machine) -> pathlib.Path:
        return self.disks / f"{m.name}.raw"

    def console(self, m: Machine) -> list[dict]:
        """What the machine's console has shown since it last booted."""
        try:
            return records((self.logs / f"console-{m.name}.log").read_text(encoding="utf-8", errors="replace"))
        except OSError:
            return []

    def on(self, m: Machine) -> bool:
        return self.programs.pid(m.name) is not None

    def boot(self, m: Machine) -> None:
        if self.on(m):
            return
        qemu, code, variables, reconnects = find_qemu()
        nested = m.compute and nested_virtualization(self.accel, qemu_version(qemu))
        own, voucher = self.disks / f"{m.name}.vars", self.disks / "host-clock.raw"
        if not own.exists():
            shutil.copyfile(variables, own)
            os.chmod(own, 0o600)
        if not voucher.exists():
            voucher.write_bytes(bytes(PARTITION))
        console, qmp = self.logs / f"console-{m.name}.log", self.run / f"{m.name}.qmp"
        if console.exists():
            console.replace(console.with_suffix(".previous.log"))
        qmp.unlink(missing_ok=True)
        self.programs.start(m.name, qemu_command(qemu, self.accel, m, self.disk(m), code, own, voucher, self.switch,
                                                 qmp, console, reconnects, nested=nested))
        time.sleep(0.5)
        if not self.on(m):
            raise Stop(f"{m.name} didn't start:\n{self.programs.last_words(m.name)}")

    def power_off(self, ms: list[Machine], wait: float = 150) -> None:
        """The power button of each, and the plug where one doesn't answer."""
        ms = [m for m in ms if self.on(m)]
        for m in ms:
            with contextlib.suppress(OSError, ValueError):
                qmp_run(self.run / f"{m.name}.qmp", "system_powerdown")
        end = time.monotonic() + wait
        for m in ms:
            pid = self.programs.pid(m.name)
            if pid is not None and not within(max(1.0, end - time.monotonic()), lambda pid=pid: reaped(pid), 0.3):
                say(f"  {m.name} didn't power off, so it is switched off")
            self.programs.end(m.name)

    def wait_for(self, m: Machine, what: str, seconds: float, ask):
        """What `ask` finds on m's console within the time; it ends early
        when the machine is off."""
        got = within(seconds * self.slow, lambda: ask(self.console(m)) or (not self.on(m) and "off"), 1)
        if got and got != "off":
            return got
        raise Stop(f"{m.name}: {what} " + ("before it went off" if got else f"in {seconds * self.slow:.0f} s")
                   + f". Its console is in {self.logs / f'console-{m.name}.log'}")

    # the operator's tools

    def ceremony(self, *argv: str) -> str:
        """nl-test-ceremony, tried again while the issuer isn't up yet."""
        for left in range(12, -1, -1):
            done = subprocess.run([str(self.kit.path("ceremony")), *argv, "--state", str(self.ceremony_dir)],
                                  capture_output=True, text=True, timeout=120)
            if done.returncode == 0:
                return done.stdout.strip()
            if "could not reach the issuer" not in done.stderr or left == 0:
                raise Stop(f"nl-test-ceremony {argv[0]}: {done.stderr.strip()}")
            time.sleep(5)
        raise AssertionError

    def fx_env(self) -> dict[str, str]:
        """fx's settings as the cluster's operator (fx.md, Configuration)."""
        own = self.operator
        mine = {"FX_ISSUER": f"{NETWORK}.2:{ISSUER_PORT}", "FX_ISSUER_NAME": ISSUER_NAME,
                "FX_ISSUER_ROOT": self.state().get("issuer_root", ""),
                "FX_OPERATOR_CERT": str(own / "operator-cert.pem"), "FX_OPERATOR_KEY": str(own / "operator-key.pem"),
                "FX_CONTROL_PLANE": f"{NETWORK}.11:{API_PORT}", "FX_TOKEN_DIR": str(own / "tokens"),
                "FX_TENANT": CLUSTER, "FX_NAMESPACE": NAMESPACE, "FX_BROKERS": f"{NETWORK}.21:{CLIENT_PORT}",
                "FX_SERVER_NAME": cluster_env()["FELIX_SERVER_NAME"], "FX_CA_FILE": str(own / "cluster.pem"),
                "FX_STORE_CA": str(own / "cluster.pem"), "FX_CREDENTIALS_ROOT": str(own / "credentials.pem"),
                "FX_TOKEN_FILE": str(own / "tokens" / CLUSTER / "broker.jwt"),
                "FX_CERT_FILE": str(own / "tokens" / CLUSTER / "operator.pem"),
                "FX_KEY_FILE": str(own / "operator-key.pem")}
        return {**{k: v for k, v in os.environ.items() if not k.startswith(("FX_", "FELIX"))}, **mine}

    def fx(self, *argv: str, env: dict[str, str] | None = None, timeout: float = 300,
           input_text: str | None = None) -> str:
        done = subprocess.run([str(self.kit.path("fx")), *argv], env={**self.fx_env(), **(env or {})},
                              input=input_text, capture_output=True, text=True, timeout=timeout * self.slow)
        if done.returncode != 0:
            said = f"{done.stdout.strip()}\n{done.stderr.strip()}".strip()
            raise Stop(f"fx {' '.join(argv[:3])}: {said[-900:]}")
        return done.stdout

    def token(self, audience: str) -> pathlib.Path:
        """The operator's token for an audience, good for ten minutes more."""
        self.fx("cluster", "token", "--audience", audience)
        return self.operator / "tokens" / CLUSTER / f"{audience}.jwt"

    # forming it

    def form(self) -> None:
        ms = self.machines
        issuer, cores, workers = ms[0], self.role("core"), self.role("worker")
        compute = [m for m in workers if m.compute]
        minutes = "some minutes" if self.slow == 1 else "many times longer than it should, since this computer has no " + ("hypervisor" if MAC else "/dev/kvm")
        say(f"Forming a cluster of {len(ms)} machines. It takes {minutes}.")
        for m in ms:
            if m.compute:
                image = self.kit.compute()
                if image is None:
                    raise Stop(f"this kit lacks {Kit.COMPUTE}: build one with scripts/dev_kit.sh --compute COMPUTE.raw")
            else:
                image = self.kit.path("issuer" if m is issuer else "image")
            copy_image(image, self.disk(m), DISK_GIB[m.kind])
        say("1/7 the issuer makes its keys, and the ceremony signs them")
        self.ceremony("request", "--issuer-name", ISSUER_NAME, "--address", f"{issuer.address}:{ISSUER_PORT}",
                      "--broker-port", str(CLIENT_PORT),
                      *(x for name, value in sorted(cluster_env().items()) for x in ("--env", f"{name}={value}")))
        os.chmod(self.ceremony_dir, 0o700)
        write_partition(self.disk(issuer), CONFIG_PARTITION, (self.ceremony_dir / "request").read_bytes())
        write_partition(self.disk(issuer), PEOPLE_PARTITION, (self.ceremony_dir / "people-request").read_bytes())
        self.boot(issuer)
        for service, answer in (("nl-issuer", "answer"), ("nl-people", "people-answer")):
            shown = self.wait_for(issuer, f"{service} showed no provisioning block", 180, lambda r, s=service: block(r, s))
            asked = self.ceremony_dir / f"{service}.block"
            asked.write_text(shown)
            self.ceremony(answer, "--block", str(asked))
        self.power_off([issuer])
        write_partition(self.disk(issuer), CONFIG_PARTITION, (self.ceremony_dir / "answer").read_bytes())
        write_partition(self.disk(issuer), PEOPLE_PARTITION, (self.ceremony_dir / "people-answer").read_bytes())
        self.boot(issuer)
        self.wait_for(issuer, "the issuer wasn't serving", 180,
                      lambda r: all(last_exit(r, s) == 0 and is_running(r, f"{s}-serve") for s in ("nl-issuer", "nl-people")))

        say("2/7 the core machines join, each approved with the fingerprint on its console")
        tokens = {}
        for m in cores:
            config = self.join_config(m)
            said = self.ceremony("make-token", "--role", "core", "--node", m.name, "--address", m.address,
                                 "--out", str(config))
            made = MADE_TOKEN.search(said)
            if not made:
                raise Stop(f"nl-test-ceremony make-token said {said!r}")
            tokens[m.name] = made[2]
            if m is cores[0]:
                self.operator_files(config.read_bytes())
            self.give(m, config)
        self.ceremony("form", *(x for m in cores for x in ("--node", m.name)))
        for m in cores:
            self.boot(m)
        for m in cores:
            shown = self.wait_for(m, "its join showed no fingerprint", 300, fingerprint)
            self.ceremony("approve", "--token", tokens[m.name], "--fingerprint", shown)
            say(f"    {m.name} approved: {shown[:4]} {shown[4:8]} ...")
        for m in cores:
            self.joined(m)
        for m in cores:
            self.wait_for(m, "it didn't form the cluster", 600, lambda r: last_exit(r, "form") == 0)

        say("3/7 the storage machine joins")
        self.admit(self.role("storage")[0])
        # What follows needs the storage machine's broker, which registers once
        # its helper has its tokens: soon, but not at once.
        say("4/7 the cluster gets its caches, its rights and its admission")
        # `default` is felixd's and the worker drivers' namespace; `fx issuer
        # make-token worker` clones each driver's action log from `obs.*` there.
        # Deploy `names` beside admission in both `default` and `system` when
        # the kit carries it (names.md).
        names = ["--names", str(self.kit.names())] if self.kit.names() else []
        self.until(900, "the cluster didn't take felixd's settings", lambda: self.fx(
            "cluster", "init", "--namespace", "default", *names, "--felixd", str(self.kit.path("felixd")),
            "--admission", str(self.kit.path("admission")), "--replication-factor", "1", "--yes", timeout=600), 10)
        programs = ["--programs", str(self.kit.root / Kit.PROGRAMS)] if compute and self.kit.programs() else []
        system_names = [] if (programs and (self.kit.root / Kit.PROGRAMS / "names.wasm").is_file()) else names
        self.until(1500 if programs else 900, "the cluster didn't take its programs' settings", lambda: self.fx(
            "cluster", "init", "--namespace", NAMESPACE, *programs, *system_names, "--felixd", str(self.kit.path("felixd")),
            "--admission", str(self.kit.path("admission")), "--replication-factor", "1", "--yes",
            timeout=1200 if programs else 600), 10)
        if workers:
            say("    the workers join")
            for m in workers:
                self.admit(m, wait=False)
            for m in workers:
                self.joined(m)
        say("5/7 the workload library's modules go in")
        self.library()
        # A core machine's felixd gets what `init` gave its role with the next
        # token its helper fetches, which can take some minutes.
        say("6/7 admission starts, which can take some minutes")
        self.admitting()
        self.save(formed=True)
        if compute:
            self.grant_operator_dev_rights()
            self.s3_up()
            self.setup_dev_bucket()
            self.ensure_default_app_network()
            self.save(bucket_ready=True)
        if compute and getattr(self, "_seed_apps_on_form", True):
            say("    seeding container app images (nl-runner + advertised Library apps)")
            try:
                self.seed_apps()
            except (Stop, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                say(f"    app image seeding skipped ({e}); run `tools/cluster.sh seed-apps` when online")
            say("    seeding default OS VM image (default/debian-13)")
            try:
                self.seed_os(["debian-13"])
            except (Stop, RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                say(f"    OS image seeding skipped ({e}); run `tools/cluster.sh seed-os debian-13` when online")
        say("7/7 a sample shop sends its orders to a fraud check, one a second for a minute")
        self.open_shop()

    def ensure_default_app_network(self) -> None:
        """Create a default VLAN 120 network (`app-net`) so container apps and OS VMs
        launched from Mission Control are immediately reachable via localhost forwarding."""
        self.token("broker")
        try:
            self.fx(
                "network", "create", "app-net",
                "--subnet", "10.20.0.0/24",
                "--pool", "10.20.0.10-10.20.0.50",
                "--gateway", "10.20.0.1",
                "--vlan", "120",
                "--wait-secs", "30",
                timeout=45,
            )
            say("    default VLAN 120 network 'app-net' (10.20.0.0/24) ready")
        except (Stop, subprocess.TimeoutExpired) as e:
            # Already exists, overlapping subnet, or VLAN already in use — leave operator networks alone.
            if "already" not in str(e).lower() and "taken" not in str(e).lower() and "overlap" not in str(e).lower():
                say(f"    default network 'app-net' skipped ({e})")

    def grant_operator_dev_rights(self) -> None:
        """Grant the local dev operator full app/VM/volume/network/image/credential
        rights so Mission Control 1-click Library apps and VM operations work out of the box."""
        cert = self.operator / "tokens" / CLUSTER / "operator.pem"
        if not cert.is_file():
            self.token("broker")
        who = operator_principal(cert)
        if not who:
            raise Stop(f"could not read operator principal from {cert}")
        grants = (
            "app.start", "app.stop", "app.update", "app.copy",
            "vm.create", "vm.reconfigure", "vm.start", "vm.stop", "vm.delete", "vm.backup", "vm.migrate",
            "volume.create", "volume.grow", "volume.delete", "volume.attach", "volume.force",
            "volume.snapshot", "volume.rollback",
            "network.create", "network.change", "network.delete", "network.attach", "network.lan", "network.vlan",
            "image.read", "image.upload", "image.delete", "workload.run",
            "credential.set", "credential.delete", "credential.cluster", "credential.use",
            "storage.add", "storage.remove", "storage.use",
            "node.view", "machine.labels", "library.offer", "alert.set", "alert.delete", "quota.set",
        )
        env = {"FX_TOKEN_FILE": str(self.token("controlplane"))}
        held: set[str] = set()
        with contextlib.suppress(Stop, ValueError, KeyError, subprocess.TimeoutExpired):
            listed_raw = self.fx("grant", "list", who, "--json", env=env, timeout=30)
            for row in json.loads(listed_raw).get("grants", []):
                if row.get("pattern") == ".*" and row.get("counted", True) and isinstance(row.get("grant"), str):
                    held.add(row["grant"])
        for action in grants:
            if action in held:
                continue
            try:
                self.fx("grant", who, action, ".*", "--yes", env=env, timeout=30)
            except Stop as e:
                if "admission asks for no grant" not in str(e):
                    raise

    def setup_dev_bucket(self) -> None:
        """Provision nl-credentials (`images-key`, `backup-key`, `bucket`) for the local HTTPS S3 store."""
        creds_root = self.ensure_credentials_root()
        self.token("broker")
        existing = ""
        with contextlib.suppress(Stop, subprocess.TimeoutExpired):
            existing = self.fx("credential", "ls", timeout=30)

        def has_cred(name: str) -> bool:
            return bool(re.search(rf"(?m)^\s*{re.escape(name)}\b", existing))

        if not has_cred("images-key"):
            self.until(60, "images-key credential was not created",
                       lambda: self.fx("credential", "make", "images-key", "--for", "cluster=images-key", timeout=60) or True, 3)
        if not has_cred("backup-key"):
            self.until(60, "backup-key credential was not created",
                       lambda: self.fx("credential", "make", "backup-key", "--for", "cluster=backup-key", timeout=60) or True, 3)
        if not has_cred("bucket"):
            secret = f"{S3_REGION}:{S3_ACCESS_KEY}:{S3_SECRET_KEY}\n"
            self.until(
                60,
                "bucket credential was not stored",
                lambda: self.fx(
                    "credential", "set", "bucket",
                    "--for", f"bucket={S3_URL}",
                    "--credentials-root", str(creds_root),
                    input_text=secret,
                    timeout=60,
                ) or True,
                3,
            )

    def _uploaded_images(self) -> set[str]:
        """Names of images currently `uploaded` in the cluster image library."""
        self.token("broker")
        try:
            raw = self.fx("image", "list", "--json", timeout=30)
            data = json.loads(raw)
            return {
                item["name"]
                for item in data.get("images", [])
                if item.get("state") == "uploaded" and isinstance(item.get("name"), str)
            }
        except (Stop, ValueError, KeyError, subprocess.TimeoutExpired):
            return set()

    def _upload_image_file(self, path: pathlib.Path, name: str, force: bool = False) -> None:
        self.token("broker")
        ca = self.operator / "cluster.pem"
        if force:
            with contextlib.suppress(Stop, subprocess.TimeoutExpired):
                self.fx("image", "delete", name, "--store-ca", str(ca), timeout=60)
        # Wait briefly if nl-links is still picking up fresh credentials.
        self.until(
            90,
            f"upload of {name} did not succeed",
            lambda: self.fx(
                "image", "upload", str(path),
                "--name", name, "--kind", "disk", "--store-ca", str(ca),
                timeout=300,
            ) or True,
            4,
        )

    def seed_apps(
        self,
        names: list[str] | None = None,
        runner_path: pathlib.Path | None = None,
        force: bool = False,
        tag_overrides: dict[str, str] | None = None,
    ) -> None:
        """Seed `system/nl-runner` and every advertised Library container app image."""
        self.ready()
        if not any(m.compute for m in self.machines):
            raise Stop("this cluster has no compute machines: start one with `tools/cluster.sh up --compute 2`")
        self.grant_operator_dev_rights()
        self.s3_up()
        self.setup_dev_bucket()

        all_apps = dev_apps.discover_library_apps(REPO)
        if not all_apps:
            raise Stop(f"no container apps found under {REPO / 'library' / 'entries'}")
        if names:
            wanted = {n.strip().lower() for n in names if n.strip()}
            known = {a.container_name for a in all_apps}
            unknown = sorted(wanted - known)
            if unknown:
                raise Stop(f"unknown app(s): {', '.join(unknown)} (available: {', '.join(sorted(known))})")
            selected = [a for a in all_apps if a.container_name in wanted]
        else:
            selected = all_apps

        already = set() if force else self._uploaded_images()
        runner_img = runner_path or self.kit.runner()
        oci_arch = dev_apps.oci_arch_for(arch())
        total = len(selected) + (1 if runner_img is not None else 0)
        step = 0

        if runner_img is not None:
            step += 1
            if "system/nl-runner" in already:
                say(f"  [{step}/{total}] system/nl-runner (already uploaded)")
            else:
                say(f"  [{step}/{total}] uploading system/nl-runner from {runner_img.name}…")
                self._upload_image_file(runner_img, "system/nl-runner", force=force)
                say(f"  [{step}/{total}] system/nl-runner ready")
        elif "system/nl-runner" not in already:
            say("  note: kit has no images/nl-runner.raw yet; pass `--runner PATH` or run `tools/cluster.sh preload-runner PATH`")

        for app in selected:
            step += 1
            if app.library_image in already:
                say(f"  [{step}/{total}] {app.library_image} (already uploaded)")
                continue
            say(f"  [{step}/{total}] preparing {app.entry_name} ({app.library_image})…")
            erofs = dev_apps.ensure_erofs(
                app,
                oci_arch=oci_arch,
                cache_dir=self.app_images_dir,
                fx_bin=self.kit.path("fx"),
                fx_env=self.fx_env(),
                tag_overrides=tag_overrides,
                force=force,
                log=say,
            )
            say(f"    uploading {app.library_image}…")
            self._upload_image_file(erofs, app.library_image, force=force)
            say(f"  [{step}/{total}] {app.library_image} ready")

    @staticmethod
    def _os_image_catalog(machine_arch: str) -> dict[str, dict[str, str]]:
        """Known regular OS cloud images matching Mission Control's Library templates."""
        deb_arch = "arm64" if machine_arch == "aarch64" else "amd64"
        debian_url = ""
        debian_sha512 = ""
        guest_toml = REPO / "plugins" / "vm-qemu" / "guest-images.toml"
        if guest_toml.is_file():
            section = "debian.aarch64" if machine_arch == "aarch64" else "debian"
            cur = ""
            for raw in guest_toml.read_text(encoding="utf-8").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[") and line.endswith("]"):
                    cur = line[1:-1].strip()
                    continue
                if cur == section and "=" in line:
                    k, v = [p.strip() for p in line.split("=", 1)]
                    v = v.strip('"').strip("'")
                    if k == "url":
                        debian_url = v
                    elif k == "sha512":
                        debian_sha512 = v
        if not debian_url:
            debian_url = f"https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-{deb_arch}.qcow2"
        return {
            "debian-13": {
                "library_image": "default/debian-13",
                "filename": f"debian-13-genericcloud-{deb_arch}.qcow2",
                "url": debian_url,
                "sha512": debian_sha512,
            },
            "ubuntu-24.04": {
                "library_image": "default/ubuntu-24.04",
                "filename": f"ubuntu-24.04-server-cloudimg-{deb_arch}.qcow2",
                "url": f"https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-{deb_arch}.img",
                "sha512": "",
            },
            "fedora-41": {
                "library_image": "default/fedora-41",
                "filename": f"fedora-41-cloud-base-{machine_arch}.qcow2",
                "url": (
                    f"https://download.fedoraproject.org/pub/fedora/linux/releases/41/Cloud/"
                    f"{machine_arch}/images/Fedora-Cloud-Base-Generic-41-1.4.{machine_arch}.qcow2"
                ),
                "sha512": "",
            },
        }

    @staticmethod
    def _sha512(path: pathlib.Path) -> str:
        h = hashlib.sha512()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()

    def _download_os_image(self, url: str, dest: pathlib.Path, expected_sha512: str = "", force: bool = False) -> pathlib.Path:
        if dest.is_file() and not force:
            if not expected_sha512 or self._sha512(dest) == expected_sha512:
                return dest
        dest.parent.mkdir(mode=0o700, exist_ok=True)
        part = dest.with_suffix(dest.suffix + ".part")
        part.unlink(missing_ok=True)
        say(f"    downloading {url}…")
        done = subprocess.run(
            ["curl", "--fail", "--location", "--retry", "3", "-#", "--output", str(part), url],
        )
        if done.returncode != 0:
            part.unlink(missing_ok=True)
            raise Stop(f"could not download {url}")
        if expected_sha512:
            got = self._sha512(part)
            if got != expected_sha512:
                part.unlink(missing_ok=True)
                raise Stop(f"SHA-512 mismatch for {dest.name}: expected {expected_sha512[:16]}…, got {got[:16]}…")
        part.replace(dest)
        return dest

    def seed_os(self, names: list[str] | None = None, force: bool = False) -> None:
        """Download (cached across resets) and upload regular OS VM cloud images."""
        self.ready()
        if not any(m.compute for m in self.machines):
            raise Stop("this cluster has no compute machines: start one with `tools/cluster.sh up --compute 2`")
        self.grant_operator_dev_rights()
        self.s3_up()
        self.setup_dev_bucket()

        catalog = self._os_image_catalog(arch())
        wanted = [n.strip().lower() for n in (names or ["debian-13"]) if n.strip()]
        unknown = sorted(set(wanted) - set(catalog))
        if unknown:
            raise Stop(f"unknown OS image(s): {', '.join(unknown)} (available: {', '.join(sorted(catalog))})")

        already = set() if force else self._uploaded_images()
        total = len(wanted)
        for idx, os_id in enumerate(wanted, 1):
            spec = catalog[os_id]
            lib_name = spec["library_image"]
            if lib_name in already:
                say(f"  [{idx}/{total}] {lib_name} (already uploaded)")
                continue
            local = self._download_os_image(
                spec["url"],
                self.os_images_dir / spec["filename"],
                expected_sha512=spec["sha512"],
                force=force,
            )
            say(f"    uploading {lib_name} (converting qcow2 & encrypting)…")
            self._upload_image_file(local, lib_name, force=force)
            say(f"  [{idx}/{total}] {lib_name} ready")

    def until(self, seconds: float, what: str, ask, every: float):
        """What `ask` came to, once it raises nothing and isn't false."""
        last = [""]

        def tried():
            try:
                return ask()
            except (Stop, subprocess.TimeoutExpired) as e:
                last[0] = str(e)
                return None

        got = within(seconds * self.slow, tried, every)
        if not got:
            raise Stop(f"{what} in {seconds * self.slow:.0f} s" + (f": {last[0]}" if last[0] else ""))
        return got

    def admitting(self) -> None:
        """Until admission runs: the cluster starts nothing before."""
        self.until(1200, "admission didn't start",
                   lambda: any(re.search(r"holds [1-9]", said) for said in self.nodes().values()), 5)

    def open_shop(self) -> None:
        """Something to see at once: the library's order fraud check, and the
        shop of examples/order-shop beside it. The cluster is whole without."""
        shop = self.kit.shop()
        if shop is None:
            say("    this kit is from before the shop, and the cluster is up all the same")
            return
        try:
            self.fx("library", "start", "getfelix/order-check", "--as", "order", "--copies", "1")
            self.token("broker")
        except (Stop, subprocess.TimeoutExpired) as e:
            say(f"    it didn't start, and the cluster is up all the same: {e}")
            return
        self.programs.start("shop", [str(shop)], env=self.fx_env())

    def shop(self, argv: list[str]) -> int:
        self.ready()
        shop = self.kit.shop()
        if shop is None:
            raise Stop(f"this kit is from before the sample shop: `reset`, remove {self.kit.root}, and `up` fetches a newer one")
        self.token("broker")
        return subprocess.run([str(shop), *argv], env=self.fx_env()).returncode

    def library(self) -> None:
        """The modules of the workload library into the cluster, so that its
        entries can be started from mission control, which uploads none. A
        module this small is one value, under its own hash (felixd, module.rs)."""
        self.token("controlplane")
        self.token("broker")
        for module in self.kit.library():
            self.until(120, f"{module.name} didn't go into the cluster's modules", lambda m=module: self.felixctl(
                "cache", "put", "modules", sha256(m), "--file", str(m)) or True, 5)

    def operator_files(self, config: bytes) -> None:
        """The operator's certificate and key for fx, the issuer's root by its
        fingerprint, and the cluster's roots (issuer.md, "A test ceremony")."""
        key = (self.ceremony_dir / "operator.key").read_bytes()
        answer = framed((self.ceremony_dir / "answer").read_bytes(), ANSWER_MAGIC)
        (self.operator / "tokens").mkdir(mode=0o700, exist_ok=True)
        files = [
            ("operator-cert.pem", pem((self.ceremony_dir / "operator.der").read_bytes(), "CERTIFICATE")),
            ("operator-key.pem", pem(key, "PRIVATE KEY")),
            ("cluster.pem", pem(answer[ANSWER_CLUSTER_ROOT][0], "CERTIFICATE")),
        ]
        if ANSWER_CREDENTIALS_ROOT in answer:
            files.append(("credentials.pem", pem(answer[ANSWER_CREDENTIALS_ROOT][0], "CERTIFICATE")))
        for name, text in files:
            path = self.operator / name
            path.unlink(missing_ok=True)
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(text)
        self.save(issuer_root=framed(config, JOIN_MAGIC)[ISSUER_ROOT][0].hex())

    def join_config(self, m: Machine) -> pathlib.Path:
        """Where its token's file goes, new: the tools write no file twice."""
        config = self.root / f"join-{m.name}"
        config.unlink(missing_ok=True)
        return config

    def give(self, m: Machine, config: pathlib.Path) -> None:
        """A machine's join config onto its disk, and off this one: the token
        in it is good once."""
        write_partition(self.disk(m), CONFIG_PARTITION, config.read_bytes())
        config.unlink()

    def admit(self, m: Machine, wait: bool = True) -> None:
        config = self.join_config(m)
        address = ["--address", m.address] if m.role == "storage" else []
        self.fx("issuer", "make-token", m.role, m.name, *address, "--out", str(config), "--yes",
                env={"FX_TOKEN_FILE": str(self.token("controlplane"))})
        self.give(m, config)
        self.boot(m)
        if wait:
            self.joined(m)

    def joined(self, m: Machine) -> None:
        def came(recs):
            code = last_exit(recs, "join")
            if code == PERMANENT:
                raise Stop(f"{m.name}'s join was refused. Its console is in {self.logs / f'console-{m.name}.log'}")
            return code == 0

        self.wait_for(m, "it didn't join", 600, came)
        say(f"    {m.name} joined")

    def nodes(self) -> dict[str, str]:
        """What the felixd of each core machine says, by `fx ls /node`."""
        self.token("broker")
        return listed(self.fx("ls", "/node", timeout=30))

    # the commands

    def check_nested(self, qemu: str) -> bool:
        """Check whether nested hardware virtualization is ready for compute workers."""
        ver = qemu_version(qemu)
        if self.accel == "hvf":
            if arch() == "aarch64" and os.environ.get("NINELIVES_HVF_NESTED") != "1":
                say("  note: compute workers run with TCG EL2 on Apple silicon (QEMU 11.x HVF hangs in UEFI at EL2; "
                    "issuer/core/storage stay on native HVF; set NINELIVES_HVF_NESTED=1 to opt in)")
                return False
            if arch() == "aarch64" and macos_el2_supported():
                if ver < QEMU_HVF_NESTED:
                    raise Stop(
                        f"this Mac supports nested virtualization (Apple silicon EL2), but QEMU "
                        f"{'.'.join(map(str, QEMU_HVF_NESTED))} or later is needed for HVF nested VMs: "
                        f"brew upgrade qemu"
                    )
                return True
            say("  note: this Mac has no EL2 nested virtualization (Apple M3/M4 on macOS 15+ is needed); "
                "compute workers will run with TCG EL2")
            return False
        if self.accel == "kvm":
            if linux_kvm_nested():
                return True
            say("  note: host KVM nested virtualization is off; VMs inside compute workers will run without KVM")
            return False
        return False

    def up(self, cores: int, workers: int, kit: pathlib.Path | None, release: str | None = None,
           compute: int = 0, seed_apps: bool = True) -> None:
        self.folders()
        qemu, _, _, _ = find_qemu()
        state = self.state()
        if state.get("formed"):
            wanted = release or release_here()
            if wanted and (release or (commit_here() and self.kit.commit() != commit_here())):
                say(f"note: this cluster was formed with an older kit (not {wanted}); "
                    f"run `tools/cluster.sh reset && tools/cluster.sh up --release {wanted}` to rebuild with it.")
            if state.get("compute", 0):
                self.check_nested(qemu)
            self.network_up()
            if state.get("compute", 0):
                self.s3_up()
            for m in self.machines:
                self.boot(m)
            say("The machines are booting.")
            self.admitting()
            if state.get("compute", 0) and not state.get("bucket_ready"):
                self.grant_operator_dev_rights()
                self.setup_dev_bucket()
                self.save(bucket_ready=True)
        else:
            if state:
                say("The last start didn't finish, so the cluster is made again.")
                self.clear()
            self.take_kit(kit, release)
            machines(cores, workers, compute)
            if compute > 0:
                if self.kit.compute() is None:
                    raise Stop(
                        f"this kit lacks {Kit.COMPUTE}, which --vms / --compute needs. "
                        f"Build a kit with a compute image (`scripts/dev_kit.sh --compute COMPUTE.raw ... --out DIR`) "
                        f"and pass `--kit DIR`"
                    )
                self.check_nested(qemu)
            self._seed_apps_on_form = seed_apps
            self.save(cores=cores, workers=workers, compute=compute)
            self.network_up()
            self.form()
        self.programs.start("keeper", [sys.executable, str(SCRIPTS / "dev_cluster.py"), "keep"]) \
            if self.programs.pid("keeper") is None else None
        if self.switch.exists():
            self.web_up(required=False)
        say()
        self.status()

    def take_kit(self, given: pathlib.Path | None, release: str | None = None) -> None:
        if given is not None:
            given = given.resolve()
            if Kit(given).missing():
                raise Stop(f"{given} isn't a whole kit: it lacks {', '.join(Kit(given).missing())}")
            if self.kit.root.is_symlink():
                self.kit.root.unlink()
            elif self.kit.root.exists():
                shutil.rmtree(self.kit.root)
            self.kit.root.symlink_to(given)
        else:
            here_release = None if release else release_here()
            here_commit = commit_here() if here_release else None
            stale = bool(here_release and here_commit and self.kit.commit() != here_commit)
            if release or self.kit.missing() or stale:
                self.fetch_kit(release or here_release)
        self.kit.check()

    def fetch_kit(self, release: str | None = None) -> None:
        """The kit of a release, when this checkout is one, and otherwise the
        newest that CI made of main."""
        kit = f"ninelives-dev-kit-{'macos' if MAC else 'linux'}-{arch()}"
        if kit not in KITS:
            raise Stop("CI makes no kit for this computer. Make one here with scripts/dev_kit.sh, and give it with --kit")
        release = release or release_here()
        fresh = self.root / "kit.new"
        shutil.rmtree(fresh, ignore_errors=True)
        fresh.mkdir()
        if release:
            say(f"Fetching the machine images and tools of {release}, about 180 MB, once.")
            self.from_release(release, f"{kit}.tar.gz", fresh)
        else:
            self.from_ci(kit, fresh)
        subprocess.run(["tar", "-xzf", str(fresh / f"{kit}.tar.gz"), "-C", str(fresh)], check=True)
        (fresh / f"{kit}.tar.gz").unlink()
        if self.kit.root.is_symlink():
            self.kit.root.unlink()
        shutil.rmtree(self.kit.root, ignore_errors=True)
        fresh.replace(self.kit.root)

    @staticmethod
    def from_release(release: str, name: str, folder: pathlib.Path) -> None:
        """One file of a release, checked against the release's SHA256SUMS."""
        for f, quiet in (("SHA256SUMS", "-sS"), (name, "-#")):
            done = subprocess.run(["curl", "--fail", "--location", "--retry", "3", quiet, "--output", str(folder / f),
                                   f"https://github.com/{REPOSITORY}/releases/download/{release}/{f}"])
            if done.returncode != 0:
                raise Stop(f"the release {release} has no {f}, or GitHub can't be reached")
        sums = dict(reversed(line.split(maxsplit=1)) for line in (folder / "SHA256SUMS").read_text().splitlines())
        if sums.get(name) != sha256(folder / name):
            raise Stop(f"{name} is not the file that the release's SHA256SUMS lists")

    @staticmethod
    def from_ci(kit: str, folder: pathlib.Path) -> None:
        """A run's files, which GitHub gives only to someone who is signed in
        (.github/workflows/dev-kit.yml)."""
        if shutil.which("gh") is None:
            raise Stop("the images and tools come from GitHub with gh: " + get("gh", "gh"))

        def gh(*argv: str) -> str:
            done = subprocess.run(["gh", *argv], capture_output=True, text=True)
            if done.returncode != 0:
                raise Stop(f"gh {' '.join(argv[:2])}: {done.stderr.strip()[-400:]}\nIf you aren't signed in: gh auth login")
            return done.stdout.strip()

        # A pull request from a fork's own main has that branch name too, and its kit is anybody's.
        found = gh("run", "list", "--repo", REPOSITORY, "--workflow", "dev-kit.yml", "--branch", "main", "--status",
                   "success", "--limit", "100", "--json", "databaseId,event", "--jq", NEWEST_KIT)
        if not found:
            raise Stop(f"no kit is kept at {REPOSITORY} now: they go after 90 days")
        say("Fetching the machine images and tools of main, about 180 MB, once.")
        gh("run", "download", found, "--repo", REPOSITORY, "--name", kit, "--dir", str(folder))

    def status(self) -> None:
        state = self.state()
        if not state:
            say("There is no cluster here. `tools/cluster.sh up` makes one.")
            return
        ms = self.machines
        seen: dict[str, str] = {}
        why = ""
        if state.get("formed") and self.on(self.role("storage")[0]) and self.programs.pid("switch"):
            try:
                seen = self.nodes()
            except (Stop, subprocess.TimeoutExpired) as e:
                why = str(e)
        nested = False
        if any(m.compute for m in ms):
            with contextlib.suppress(Stop):
                qemu, _, _, _ = find_qemu()
                nested = nested_virtualization(self.accel, qemu_version(qemu))
        does = {
            "issuer": "signs the cluster's certificates",
            "storage": "keeps the log",
            "worker": "no programs yet",
            "compute": "runs VMs (nested virt)" if nested else "runs VMs (emulated)",
        }
        say(f"{'machine':<11}{'address':<16}{'power':<7}what it does")
        for m in ms:
            runs = seen.get(m.name)
            programs = re.search(r"holds (\d+)", runs or "")
            what = does.get(m.kind) or (f"runs programs: {programs[1]} now" if programs else "runs programs")
            say(f"{m.name:<11}{m.address:<16}{'on' if self.on(m) else 'off':<7}{what if self.on(m) else ''}".rstrip())
        if any(m.compute for m in ms):
            s3_on = self.programs.pid("s3") is not None
            say(f"{'s3-store':<11}{f'{HERE}:{S3_PORT}':<16}{'on' if s3_on else 'off':<7}"
                f"{f'holds VM & app images ({S3_URL})' if s3_on else ''}".rstrip())
        web_on = self.programs.pid("web") is not None
        web_port = int(state.get("web_port", int(os.environ.get("NL_WEB_PORT", str(WEB_PORT)))))
        web_bind = str(state.get("web_bind", dev_web_gateway.DEFAULT_BIND))
        if web_on or any(m.compute for m in ms):
            web_what = (
                "routes *.localhost web apps (nl-web)"
                if web_on
                else "start with `tools/cluster.sh web`"
            )
            say(f"{'web-gw':<11}{f'{web_bind}:{web_port}':<16}{'on' if web_on else 'off':<7}{web_what}")
        if web_on and seen:
            routes = self.web_routes()
            if routes:
                say("\nWeb apps (*.localhost):")
                for route in routes:
                    say(f"  {route.url(web_port):<38} -> {route.vm}:{route.port} ({route.source})")
        if why:
            say(f"\nThe storage machine didn't answer: {why}")
        slept = self.root / "slept"
        if slept.exists() and any(self.on(m) for m in ms):
            say("\nThis computer slept, and the machines' clocks stood still meanwhile.")
            say("`tools/cluster.sh down` and then `up` sets them right.")
        elif state.get("formed"):
            say("\nNext: `tools/cluster.sh app` opens mission control on it.")
        else:
            say("\nIt isn't formed yet, or its start failed. `tools/cluster.sh up` makes it again.")

    def app(self) -> None:
        self.ready()
        program = self.kit.app()
        if program is None:
            raise Stop(f"mission control isn't in the kit or in /Applications ({APP_NAME}.app)")
        self.token("broker")
        # Started from here and not from the Finder, it has the cluster's
        # settings, and macOS counts it as the terminal's: an app of its own
        # is asked first whether it may use the local network.
        self.programs.end("app")
        self.programs.start("app", [str(program)], env=self.fx_env())
        say("Mission control is open on this cluster.")

    def ready(self) -> None:
        if not self.state().get("formed") or not self.on(self.role("storage")[0]):
            raise Stop("the cluster isn't running: `tools/cluster.sh up`")

    def fx_command(self, argv: list[str]) -> int:
        self.ready()
        audience = "controlplane" if argv[:1] in (["grant"], ["revoke"], ["issuer"]) else "broker"
        env = {**self.fx_env(), "FX_TOKEN_FILE": str(self.token(audience))}
        return subprocess.run([str(self.kit.path("fx")), *argv], env=env).returncode

    def felixctl_env(self) -> dict[str, str]:
        own = self.operator
        client = {"CERT": str(own / "tokens" / CLUSTER / "operator.pem"), "KEY": str(own / "operator-key.pem")}
        env = cluster_env()
        return {"PATH": "/usr/bin:/bin", "HOME": str(own), "NO_COLOR": "1",
                "FELIX_BROKERS": f"{NETWORK}.21:{CLIENT_PORT}", "FELIX_SERVER_NAME": env["FELIX_SERVER_NAME"],
                "FELIX_AUTH_TENANT": CLUSTER, "FELIX_NAMESPACE": NAMESPACE,
                "FELIX_AUTH_TOKEN_FILE": str(own / "tokens" / CLUSTER / "broker.jwt"),
                "FELIX_CA_FILE": str(own / "cluster.pem"),
                "FELIX_CLIENT_CERT_FILE": client["CERT"], "FELIX_CLIENT_KEY_FILE": client["KEY"],
                "FELIX_CONTROLPLANE_URL": env["FELIX_CONTROLPLANE_URL"],
                "FELIX_CONTROLPLANE_TOKEN_FILE": str(own / "tokens" / CLUSTER / "controlplane.jwt"),
                "FELIX_CONTROLPLANE_CA": str(own / "cluster.pem"),
                "FELIX_CONTROLPLANE_CLIENT_CERT": client["CERT"], "FELIX_CONTROLPLANE_CLIENT_KEY": client["KEY"]}

    def felixctl(self, *argv: str) -> str:
        done = subprocess.run([str(self.kit.path("felixctl")), *argv], env=self.felixctl_env(),
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60 * self.slow)
        if done.returncode != 0:
            raise Stop(f"felixctl {' '.join(argv[:2])}: {(done.stderr or done.stdout).strip()[-300:]}")
        return done.stdout

    def readings(self, program: str, seconds: float | None = None) -> None:
        """This computer's load, as a share of its processors in percent, to a
        program's own input, once a second until Ctrl-C."""
        self.ready()
        self.token("broker")
        try:
            self.fx("cat", f"/proc/{program}")
        except Stop as e:
            # One that never started says why.
            if "knows no stream" not in str(e):
                raise
            raise Stop(f"no program {program} is on the cluster: start one from mission control's library first") from e
        say(f"Sending this computer's load to {program}, once a second. Ctrl-C stops it.")
        started = renewed = time.monotonic()
        with contextlib.suppress(KeyboardInterrupt):
            while seconds is None or time.monotonic() - started < seconds:
                load = round(100 * os.getloadavg()[0] / (os.cpu_count() or 1), 1)
                try:
                    self.felixctl("pub", f"wl.{program}.in", json.dumps({"value": load}))
                    wrote = ""
                except Stop as e:
                    wrote = f"  not sent: {str(e).rpartition(': ')[2]}"
                say(f"  {time.strftime('%H:%M:%S')}  load {load}%{wrote}")
                if time.monotonic() - renewed > TOKEN_EVERY:
                    self.token("broker")
                    renewed = time.monotonic()
                time.sleep(1)

    def forward(
        self,
        vm: str,
        ports: list[str],
        *,
        bind: str = "127.0.0.1",
        ip: str | None = None,
        vlan: int | None = None,
        mac: str | None = None,
        gateway: str | None = None,
    ) -> None:
        """Forward local TCP port(s) on 127.0.0.1 into a guest VM over dev_switch.sock."""
        self.ready()
        if not self.switch.exists():
            raise Stop(f"cluster switch socket not found at {self.switch}: is the cluster running?")

        hints: dict[int, str] = {}
        if ports:
            try:
                port_pairs = [dev_forward.parse_port_spec(p) for p in ports]
            except ValueError as e:
                raise Stop(str(e)) from e
            for r, l, url in dev_forward.guess_app_ports(vm):
                if (r, l) in port_pairs:
                    hints[l] = url
        else:
            guessed = dev_forward.guess_app_ports(vm)
            if not guessed:
                raise Stop(f"give at least one port to forward, e.g. `tools/cluster.sh forward {vm} 8080`")
            port_pairs = [(r, l) for r, l, _ in guessed]
            hints = {l: url for _, l, url in guessed}

        if ip is not None:
            target_ip = ip
            wire_vlan = vlan
            target_mac = dev_forward.parse_mac(mac) if mac else None
            local_ip = dev_forward.pick_local_ip(f"{ip}/24", ip, gateway)
            net_desc = f"vlan {wire_vlan}" if wire_vlan is not None else "untagged"
        else:
            self.token("broker")
            raw = self.fx("cat", "/proc/ipam", "--last", "500", "--json")
            try:
                records = json.loads(raw).get("records", [])
                ep = dev_forward.parse_ipam_records(records, vm)
            except (json.JSONDecodeError, ValueError) as e:
                raise Stop(str(e)) from e
            if ep.is_tunnel:
                raise Stop(
                    f"network {ep.network!r} on {vm} is an isolated private tunnel (vlan {ep.vlan}); "
                    f"attach a VLAN network (e.g. `tools/cluster.sh fx network create lab --subnet 10.20.0.0/24 "
                    f"--pool 10.20.0.10-10.20.0.50 --gateway 10.20.0.1 --vlan 120`) to reach it from this computer"
                )
            target_ip = ep.ip
            wire_vlan = vlan if vlan is not None else ep.wire_vlan
            target_mac = dev_forward.parse_mac(mac) if mac else (dev_forward.parse_mac(ep.mac) if ep.mac else None)
            local_ip = gateway or ep.gateway
            net_desc = f"network {ep.network}, vlan {wire_vlan}" if wire_vlan is not None else f"network {ep.network} ({ep.kind})"

        fwd = dev_forward.SwitchForwarder(
            self.switch,
            target_ip,
            local_ip,
            port_pairs,
            vlan=wire_vlan,
            target_mac=target_mac,
            bind=bind,
        )
        fwd.verbose = True
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, fwd.stop)
        for remote_port, local_port in fwd.bound_ports():
            url = hints.get(local_port) or f"http://{bind}:{local_port}/"
            say(f"Forwarding {bind}:{local_port} -> {vm} ({target_ip}:{remote_port}, {net_desc})")
            say(f"  Connect: {url}")
        say("Press Ctrl-C to stop forwarding.")
        try:
            fwd.run()
        finally:
            fwd.close()

    def web_routes(self) -> list[dev_web_gateway.WebRoute]:
        """Best-effort list of primary active `*.localhost` web routes."""
        try:
            fetcher = dev_web_gateway.make_fx_fetcher(self.kit.path("fx"), self.fx_env())
            endpoints, specs = fetcher()
            routes = dev_web_gateway.build_routes(endpoints, specs)
            return sorted((r for r in routes.values() if r.primary), key=lambda r: r.host)
        except Exception:
            return []

    def _web_gateway_cmd(self, bind: str, port: int, engine: str) -> list[str]:
        cmd = [
            sys.executable,
            str(SCRIPTS / "dev_web_gateway.py"),
            "--switch", str(self.switch),
            "--fx", str(self.kit.path("fx")),
            "--bind", bind,
            "--port", str(port),
            "--engine", engine,
            "--routes-out", str(self.run / "web-routes.json"),
        ]
        nl_web = self.kit.web()
        if nl_web is not None:
            cmd += ["--nl-web", str(nl_web)]
        return cmd

    def web_up(
        self,
        *,
        port: int | None = None,
        bind: str = dev_web_gateway.DEFAULT_BIND,
        engine: str = "auto",
        required: bool = False,
    ) -> bool:
        """Start the local *.localhost web gateway daemon on 127.0.0.1:<port>."""
        state = self.state()
        target_port = (
            port
            if port is not None
            else int(os.environ.get("NL_WEB_PORT", str(state.get("web_port", WEB_PORT))))
        )
        if not (1 <= target_port <= 65535):
            if required:
                raise Stop(f"invalid web gateway port: {target_port}")
            return False
        if (
            self.programs.pid("web") is not None
            and state.get("web_port") == target_port
            and state.get("web_bind", dev_web_gateway.DEFAULT_BIND) == bind
        ):
            return True
        self.programs.end("web")
        with contextlib.suppress(Stop, subprocess.TimeoutExpired):
            self.token("broker")
        cmd = self._web_gateway_cmd(bind, target_port, engine)
        self.programs.start("web", cmd, env=self.fx_env())

        def listening() -> bool:
            if self.programs.pid("web") is None:
                return True
            try:
                with socket.create_connection((bind, target_port), timeout=0.3):
                    return True
            except OSError:
                return False

        if not within(10, listening, 0.1) or self.programs.pid("web") is None:
            words = self.programs.last_words("web")
            still_alive = self.programs.pid("web") is not None
            self.programs.end("web", wait=3)
            detail = words or (
                f"still starting after 10 s (check {self.logs / 'web.log'})"
                if still_alive
                else f"exited before listening (check {self.logs / 'web.log'})"
            )
            if required:
                raise Stop(f"the web gateway didn't start on {bind}:{target_port}:\n{detail}")
            say(f"note: web gateway didn't start on {bind}:{target_port} ({detail.splitlines()[0]}); "
                f"run `tools/cluster.sh web --port {target_port + 1}` to choose another port.")
            return False

        self.save(web_port=target_port, web_bind=bind)
        return True

    def web(
        self,
        *,
        port: int | None = None,
        bind: str = dev_web_gateway.DEFAULT_BIND,
        foreground: bool = False,
        stop: bool = False,
        engine: str = "auto",
    ) -> None:
        """Start, inspect, or stop the local *.localhost HTTP web gateway."""
        if stop:
            self.programs.end("web")
            say("Web gateway stopped.")
            return
        self.ready()
        if not self.switch.exists():
            raise Stop(f"cluster switch socket not found at {self.switch}: is the cluster running?")
        target_port = (
            port
            if port is not None
            else int(os.environ.get("NL_WEB_PORT", str(self.state().get("web_port", WEB_PORT))))
        )
        if foreground:
            self.programs.end("web")
            self.token("broker")
            routes = self.web_routes()
            say(f"Web gateway listening on http://{bind}:{target_port} (*.localhost)")
            for route in routes:
                say(f"  {route.url(target_port):<38} -> {route.vm}:{route.port} ({route.source})")
            if not routes:
                say("  (no web apps running yet; openbao.localhost / forgejo.localhost / caddy.localhost and `fx web open` routes appear automatically)")
            say("Press Ctrl-C to stop.")
            cmd = self._web_gateway_cmd(bind, target_port, engine)
            with contextlib.suppress(KeyboardInterrupt):
                done = subprocess.run(cmd, env=self.fx_env())
                if done.returncode not in (0, -signal.SIGINT, 130):
                    raise Stop(f"web gateway exited with status {done.returncode}")
            return

        self.web_up(port=target_port, bind=bind, engine=engine, required=True)
        routes = self.web_routes()
        say(f"Web gateway listening on http://{bind}:{target_port} (*.localhost)")
        for route in routes:
            say(f"  {route.url(target_port):<38} -> {route.vm}:{route.port} ({route.source})")
        if not routes:
            say("  No web apps running yet. Start OpenBao, Forgejo, or Caddy in Mission Control,")
            say("  or open a route with `tools/cluster.sh fx web open <name>.localhost ...`.")
        say(f"  Index: http://localhost:{target_port}/  (logs: `tools/cluster.sh logs web`, stop: `tools/cluster.sh web --stop`)")

    def down(self) -> None:
        if not self.state():
            say("There is no cluster here.")
            return
        for name in ("web", "keeper", "app", "shop"):
            self.programs.end(name)
        # Workers first and storage last, so that each still has where to write
        # what it says as it goes.
        for role in ("worker", "core", "storage", "issuer"):
            self.power_off(self.role(role))
        self.programs.end("s3")
        self.programs.end("switch")
        self.programs.end("link")
        (self.root / "slept").unlink(missing_ok=True)
        say("Every machine is off. `tools/cluster.sh up` starts the same cluster again.")

    def clear(self) -> None:
        """Everything of the cluster but the kit and cached flattened app images."""
        for m in every_machine():
            self.programs.end(m.name, wait=3)
        for name in ("web", "keeper", "app", "shop", "s3", "switch", "link"):
            self.programs.end(name)
        for folder in (self.disks, self.logs, self.run, self.operator, self.ceremony_dir, self.s3_dir):
            shutil.rmtree(folder, ignore_errors=True)
        for f in [self.state_file, self.root / "slept", *self.root.glob("join-*")]:
            f.unlink(missing_ok=True)
        self.folders()

    def keep(self) -> None:
        """What goes on beside the machines: the operator's token stays good,
        for mission control, and a sleep of this computer is noted. Under
        macOS and Linux the monotonic clock stands still in a sleep, as the
        machines' clocks do."""
        wall, still, renewed = time.time(), time.monotonic(), 0.0
        while True:
            if (time.time() - wall) - (time.monotonic() - still) > SLEPT:
                (self.root / "slept").write_text(time.strftime("%F %T\n"))
            wall, still = time.time(), time.monotonic()
            if time.monotonic() - renewed > TOKEN_EVERY or not renewed:
                try:
                    self.token("broker")
                    renewed = time.monotonic()
                except (Stop, subprocess.TimeoutExpired) as e:
                    print(f"{time.strftime('%F %T')} no fresh token: {e}", flush=True)
            time.sleep(10)

    def preload_runner_image(self, image_path: pathlib.Path, name: str = "system/nl-runner") -> None:
        """Upload a deterministic nl-runner EROFS/raw disk image into the cluster's
        image library (`system/nl-runner`) so 1-click container apps can boot."""
        if not image_path.is_file():
            raise Stop(f"runner image not found: {image_path}")
        if not self.state():
            raise Stop("no dev cluster found: run `tools/cluster.sh up --compute 1` first")
        self.ready()
        self.grant_operator_dev_rights()
        self.s3_up()
        self.setup_dev_bucket()
        say(f"Uploading runner image {image_path.name} as {name}…")
        self._upload_image_file(image_path, name)
        say(f"Preloaded {name} into the cluster image library.")

    def show_logs(self, target: str, service: str | None = None, *, lines: int = 120, list_services: bool = False) -> None:
        """Show a host-side helper log, a machine console log, or a service's
        output file from $DATA/init/output/<service> inside the machine disk."""
        host_logs = {"s3", "switch", "link", "keeper", "app", "shop", "web"}
        if target in host_logs and not service and not list_services:
            path = self.logs / f"{target}.log"
            if not path.is_file():
                raise Stop(f"no {target} log at {path}")
            self._print_tail(path.read_text(errors="replace"), lines)
            return
        m = self.machine(target)
        if list_services:
            disk = self.disk(m)
            if not disk.is_file():
                raise Stop(f"no disk for {m.name} at {disk}")
            services = list_service_logs(disk)
            if not services:
                say(f"{m.name}: no service outputs found in init/output")
                return
            for name in services:
                say(name)
            return
        if service:
            disk = self.disk(m)
            if not disk.is_file():
                raise Stop(f"no disk for {m.name} at {disk}")
            text = read_service_log(disk, service)
            if text is None:
                avail = ", ".join(list_service_logs(disk)) or "none"
                raise Stop(f"{m.name}: no init/output/{service} (available: {avail})")
            self._print_tail(text, lines)
            return
        console = self.logs / f"console-{m.name}.log"
        if not console.is_file():
            raise Stop(f"no console log for {m.name} at {console}")
        self._print_tail(console.read_text(errors="replace"), lines)

    @staticmethod
    def _print_tail(text: str, lines: int) -> None:
        chunks = text.splitlines()
        if lines > 0 and len(chunks) > lines:
            chunks = chunks[-lines:]
        for line in chunks:
            say(line)

    def _run_fx_diag(self, *args: str, timeout: int = 20) -> str:
        try:
            out = self.fx(*args, timeout=timeout)
            return out.strip() or "(empty)"
        except (Stop, subprocess.TimeoutExpired, OSError) as e:
            return f"(error: {e})"

    def diag(self, lines: int = 40) -> None:
        """One-command cluster, VM, app, S3, and service-log triage dump."""
        say("================ cluster status ================")
        self.status()
        if not self.state():
            return
        if self.state().get("formed") and self.on(self.role("storage")[0]):
            sections = [
                ("fx ls /vm", ("ls", "/vm")),
                ("fx ls /app", ("ls", "/app")),
                ("fx image list", ("image", "list")),
                ("fx credential ls", ("credential", "ls")),
                ("vm-placement (last 20)", ("cat", "/proc/vm-placement", "--last", "20")),
                ("obs.vm-qemu (last 20)", ("cat", "/stream/obs.vm-qemu", "--last", "20")),
            ]
            for title, cmd in sections:
                say(f"\n================ {title} ================")
                say(self._run_fx_diag(*cmd))
        s3_log = self.logs / "s3.log"
        if s3_log.is_file():
            say("\n================ s3.log (tail) ================")
            self._print_tail(s3_log.read_text(errors="replace"), lines)
        say("\n================ console anomalies ================")
        any_anomaly = False
        for m in self.machines:
            console = self.logs / f"console-{m.name}.log"
            if not console.is_file():
                continue
            bad = [
                ln for ln in console.read_text(errors="replace").splitlines()
                if any(tok in ln for tok in ("crash-looping", "backoff", '"code":1', '"code":2', "panic", "OOM", "error"))
            ]
            if bad:
                any_anomaly = True
                say(f"--- {m.name} ({len(bad)} matching lines, last {min(len(bad), 15)}) ---")
                for ln in bad[-15:]:
                    say(ln)
        if not any_anomaly:
            say("(none)")
        for m in self.machines:
            disk = self.disk(m)
            if not disk.is_file():
                continue
            services = ["vm-qemu", "storage-local"] if m.compute else (["felixd", "broker-storage"] if m.role == "storage" else [])
            for svc in services:
                try:
                    text = read_service_log(disk, svc)
                except (Stop, OSError):
                    text = None
                if text and text.strip():
                    say(f"\n================ {m.name} init/output/{svc} (tail) ================")
                    self._print_tail(text, lines)


def _parse_tag_overrides(raw: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw or []:
        if "=" not in item:
            raise Stop(f"--tag expects NAME=TAG, got {item!r}")
        name, tag = item.split("=", 1)
        out[name.strip().lower()] = tag.strip()
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tools/cluster.sh", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True, metavar="COMMAND")
    up = sub.add_parser("up")
    up.add_argument("--cores", type=int, default=3, help="for a new cluster: 1, 3 unless given, or 5 core machines")
    up.add_argument("--workers", type=int, default=0, help="for a new cluster: 0 unless given, to 8")
    up.add_argument("--compute", type=int, default=0, help="for a new cluster: 0 unless given, to 8 compute workers for VMs")
    up.add_argument("--vms", action="store_true", help="for a new cluster: add a compute worker with nested virtualization (same as --compute 1)")
    up.add_argument("--no-apps", action="store_true", help="skip automatic seeding of advertised Library container app images")
    up.add_argument("--kit", type=pathlib.Path, help="a folder with the images and tools, instead of fetching them")
    up.add_argument("--release", metavar="TAG", help="the images and tools of this release, instead of this checkout's")
    for name in ("status", "app", "down", "reset", "keep"):
        sub.add_parser(name)
    for name in ("stop", "start"):
        sub.add_parser(name).add_argument("machine")
    logs = sub.add_parser("logs", help="show console log, host service log, or $DATA/init/output/<service> from a machine disk")
    logs.add_argument("target", help="machine name (e.g. compute-1, storage-1) or host helper (s3, switch, link, keeper, app, web)")
    logs.add_argument("service", nargs="?", help="service name inside $DATA/init/output (e.g. vm-qemu, felixd, storage-local)")
    logs.add_argument("-n", "--lines", type=int, default=120, help="lines to print from the end (0 for all; default: 120)")
    logs.add_argument("--list", action="store_true", dest="list_services", help="list available service logs in $DATA/init/output")
    diag = sub.add_parser("diag", help="dump cluster status, VM/app/image state, S3 log, and driver service logs")
    diag.add_argument("-n", "--lines", type=int, default=40, help="tail lines per log section (default: 40)")
    preload = sub.add_parser("preload-runner", help="upload an nl-runner disk image into the cluster image library")
    preload.add_argument("image", type=pathlib.Path, help="path to runner disk image (built by scripts/runner_image.py)")
    preload.add_argument("--name", default="system/nl-runner", help="image library name (default: system/nl-runner)")
    seed = sub.add_parser("seed-apps", help="pull, flatten, and upload nl-runner and advertised Library container app images")
    seed.add_argument("apps", nargs="*", help="specific app names (e.g. openbao postgres forgejo caddy); omit for all advertised apps")
    seed.add_argument("--runner", type=pathlib.Path, help="override path to nl-runner disk image")
    seed.add_argument("--force", action="store_true", help="re-pull, re-flatten, and re-upload even if already present")
    seed.add_argument("--tag", action="append", metavar="NAME=TAG", help="override upstream OCI tag for an app")
    seed_os = sub.add_parser("seed-os", help="download (cached) and upload OS VM cloud images (debian-13, ubuntu-24.04, fedora-41)")
    seed_os.add_argument("images", nargs="*", help="OS image IDs (debian-13, ubuntu-24.04, fedora-41); defaults to debian-13")
    seed_os.add_argument("--force", action="store_true", help="re-download and re-upload even if already present")
    readings = sub.add_parser("readings")
    readings.add_argument("program", nargs="?", default="load-alert")
    readings.add_argument("--seconds", type=float, help="stop after this long")
    fwd = sub.add_parser("forward", help="forward localhost TCP port(s) into a guest VM over the dev switch")
    fwd.add_argument("vm", help="guest VM name (e.g. openbao-vault, forgejo-git, postgres-db)")
    fwd.add_argument("ports", nargs="*", metavar="REMOTE[:LOCAL]", help="guest TCP port(s) (optional for known Library apps)")
    fwd.add_argument("--bind", default="127.0.0.1", help="local bind address (default: 127.0.0.1)")
    fwd.add_argument("--ip", help="override guest IPv4 address (skips IPAM lookup)")
    fwd.add_argument("--vlan", type=int, help="override 802.1Q VLAN ID")
    fwd.add_argument("--mac", help="override guest MAC address")
    fwd.add_argument("--gateway", help="override proxy source IPv4 address on the guest subnet")
    web = sub.add_parser("web", help="route *.localhost HTTP web apps to guest VMs over the dev switch (nl-web)")
    web.add_argument("--port", type=int, default=None, help=f"local HTTP port (default: $NL_WEB_PORT or {WEB_PORT})")
    web.add_argument("--bind", default=dev_web_gateway.DEFAULT_BIND, help=f"local bind address (default: {dev_web_gateway.DEFAULT_BIND})")
    web.add_argument("--foreground", action="store_true", help="run in the foreground until Ctrl-C instead of as a background daemon")
    web.add_argument("--stop", action="store_true", help="stop the background web gateway daemon")
    web.add_argument("--engine", choices=("auto", "nl-web", "python"), default="auto", help="gateway engine (default: auto)")
    for name in ("fx", "shop"):
        sub.add_parser(name)
    # What follows these two is theirs, options too, which argparse would take.
    argv = sys.argv[1:] if argv is None else argv
    theirs = argv[1:] if argv[:1] in (["fx"], ["shop"]) else []
    args = ap.parse_args(argv[:1] if theirs else argv)
    try:
        cluster = Cluster(pathlib.Path(os.environ.get("NINELIVES_DEV") or pathlib.Path.home() / ".ninelives-dev"))
        if args.command == "up":
            compute = max(args.compute, 1) if args.vms else args.compute
            cluster.up(args.cores, args.workers, args.kit, args.release, compute=compute, seed_apps=not args.no_apps)
        elif args.command == "preload-runner":
            cluster.preload_runner_image(args.image, name=args.name)
        elif args.command == "seed-apps":
            cluster.seed_apps(
                names=args.apps or None,
                runner_path=args.runner,
                force=args.force,
                tag_overrides=_parse_tag_overrides(args.tag),
            )
        elif args.command == "seed-os":
            cluster.seed_os(
                names=args.images or None,
                force=args.force,
            )
        elif args.command == "logs":
            cluster.show_logs(args.target, args.service, lines=args.lines, list_services=args.list_services)
        elif args.command == "diag":
            cluster.diag(lines=args.lines)
        elif args.command == "stop":
            m = cluster.machine(args.machine)
            cluster.power_off([m])
            say(f"{m.name} is off.")
        elif args.command == "start":
            cluster.ready() if args.machine != "storage-1" else None
            cluster.boot(cluster.machine(args.machine))
            say(f"{args.machine} is booting.")
        elif args.command == "reset":
            cluster.clear()
            say("The cluster is gone. The images and tools stay, for the next one.")
        elif args.command == "fx":
            return cluster.fx_command(theirs)
        elif args.command == "shop":
            return cluster.shop(theirs)
        elif args.command == "readings":
            cluster.readings(args.program, args.seconds)
        elif args.command == "forward":
            cluster.forward(
                args.vm,
                args.ports,
                bind=args.bind,
                ip=args.ip,
                vlan=args.vlan,
                mac=args.mac,
                gateway=args.gateway,
            )
        elif args.command == "web":
            cluster.web(
                port=args.port,
                bind=args.bind,
                foreground=args.foreground,
                stop=args.stop,
                engine=args.engine,
            )
        else:
            getattr(cluster, args.command)()
    except Stop as e:
        print(f"cluster.sh: {e}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
