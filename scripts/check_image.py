#!/usr/bin/env python3
"""Check a built image against docs/components/image.md, "Checks".

Every check reads what boots: the erofs partition and the unified kernel
image are cut out of the finished disk, the way firmware and the kernel will
read them, never taken from the staging directory they were made from. Each
check returns every violation it finds, so one run shows the whole list.

  check_image.py --image X.raw --meta DIR --out DIR [--propose-executables]
                 [--variant production|test|development]

--meta holds origins.json and stage.json from image_stage.py. Writes
X.files.json next to the other outputs. Needs no privilege: the root is read
from the erofs format (erofs_read.py), and veritysetup verify works on files.
Needs the build tools (veritysetup, fsck.erofs, mcopy), and runs the image's
own init, which must be for this machine's architecture, for `init check`
and `init probe`. --variant (production by default) picks the users, the
os-release line and the probe answer the image is held to. NL_PROFILE (base
if unset; images/profiles/) picks the partitions, the kernel policy and the
volumes partition's templates it is held to.
"""
import argparse
import json
import os
import pathlib
import posixpath
import re
import shlex
import stat
import struct
import tomllib
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_kernel_config as kc  # noqa: E402
import erofs_read as er  # noqa: E402
import image_assemble as asm  # noqa: E402
import image_common as ic  # noqa: E402
import volumes_templates as vt  # noqa: E402

# Shells and interpreters by name, with version suffixes (python3.13, perl5.40.1, bash-static).
BANNED_NAME = re.compile(r"^(a?sh|bash|dash|zsh|t?csh|ksh\d*|fish|busybox|perl[\d.]*|python[\d.]*|g?awk|mawk|nawk|lua[\d.]*|"
                         r"tclsh[\d.]*|wish[\d.]*|ruby[\d.]*|node|nodejs|php[\d.]*|pwsh)(-.*)?$")
# Programs that create, check, resize or edit a filesystem. The data partition's
# filesystem is made by the build and never touched on the machine (docs/components/data.md).
FS_TOOL_NAME = re.compile(r"^(mke2fs|mkfs(\..*)?|e2fsck|fsck(\..*)?|resize2fs|tune2fs|debugfs|e2label|e4defrag|e2image|"
                          r"mklost\+found|xfs_.*|btrfs.*)$")
BANNED_PACKAGES = {"apt", "dpkg", "aptitude", "gcc", "g++", "clang", "make", "openssh-server", "openssh-client", "bash", "dash",
                   "perl", "perl-base", "python3", "sudo", "login", "passwd"}
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY")
SECRET_PATTERNS = [
    PRIVATE_KEY,
    re.compile(rb"\bghp_[A-Za-z0-9]{36}\b"),
    re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{50,}\b"),
    re.compile(rb"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
]
# Discoverable Partitions Specification types of the root and its hash tree, by architecture.
ROOT_TYPES = {
    "x86_64": ("4f68bce3-e8cd-4db1-96e7-fbcaf984b709", "2c7357ed-ebd2-46d9-aec1-23d437ec2bf5"),
    "aarch64": ("b921b045-1df0-41c3-af44-4c6f280d3fae", "df3300ce-d69f-4c92-978c-9bfb0f38d820"),
}


LINUX_DATA = "0fc63daf-8483-4772-8e79-3d69d8477de4"


def gpt_partitions(arch: str, volumes: bool = False, variant: str = "production") -> list[tuple[str, str]]:  # name, type GUID
    """The layout image_assemble.py writes: the issuer variant has
    nl-people's provisioning partition after the config partition, and a
    profile with volumes the volumes partition and its sums after the data."""
    root, verity = ROOT_TYPES[arch]
    extra = [(asm.VOLUMES_LABEL, LINUX_DATA), (asm.SUMS_LABEL, LINUX_DATA)] if volumes else []
    return [
        ("esp", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"),
        ("ninelives-root-a", root),
        ("ninelives-verity-a", verity),
        ("ninelives-root-b", root),
        ("ninelives-verity-b", verity),
        *asm.provisioning_partitions(variant),
        ("ninelives-data", LINUX_DATA),
        *extra,
    ]


GPT_PARTITIONS = gpt_partitions("x86_64")


class Entry:
    def __init__(self, path, kind, mode=0o444, uid=0, gid=0, size=0, xattrs=(), link="", content=None, reader=None, mtime=None):
        self.path, self.kind, self.mode, self.uid, self.gid, self.mtime = path, kind, mode, uid, gid, mtime
        self.size, self.xattrs, self.link = size, list(xattrs), link
        self._content, self._reader = content, reader

    def content(self) -> bytes:
        if self._content is None:
            self._content = self._reader(self.path) if self._reader else b""
        return self._content

    def sha256(self) -> str:
        import hashlib
        return hashlib.sha256(self.content()).hexdigest()


def read_tree(erofs: pathlib.Path) -> list[Entry]:
    """Every inode of the root image, read from the format itself: no mount, so no privilege."""
    def make(path, kind, mode, uid, gid, size, xattrs, link, reader, mtime):
        return Entry(path, kind, mode, uid, gid, size, xattrs, link, reader=reader, mtime=mtime)
    return er.walk(erofs, make)


# ---------------------------------------------------------------------------
# The checks. Each takes entries (and config) and returns violation strings.


def check_setuid(entries):
    return [f"setuid/setgid: {e.path} mode {e.mode:o}" for e in entries if e.mode & (stat.S_ISUID | stat.S_ISGID)]


def check_times(entries, sde: int):
    return [f"timestamp: {e.path} is {e.mtime}, not SOURCE_DATE_EPOCH {sde}" for e in entries if e.mtime is not None and e.mtime != sde]


def check_xattrs(entries):
    return [f"extended attribute: {e.path} has {', '.join(e.xattrs)}" for e in entries if e.xattrs]


def check_ownership(entries):
    out = []
    for e in entries:
        if (e.uid, e.gid) != (0, 0):
            out.append(f"owner: {e.path} is {e.uid}:{e.gid}, not 0:0")
        if e.kind != "symlink" and e.mode & 0o222:
            out.append(f"write bit: {e.path} mode {e.mode:o}")
        if e.kind != "symlink" and e.mode & 0o002:
            out.append(f"world-writable: {e.path}")
    return out


def glob_match(path: str, pattern: str) -> bool:
    """* matches within one path segment, never across a /."""
    rx = "".join("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c) for c in pattern)
    return re.fullmatch(rx, path) is not None


def check_special(entries, allowed_links: dict[str, str]):
    out = []
    paths = {e.path for e in entries}
    for e in entries:
        if e.kind not in ("file", "dir", "symlink"):
            out.append(f"special file: {e.path} is a {e.kind}")
        elif e.kind == "symlink":
            target = e.link if e.link.startswith("/") else posixpath.normpath(posixpath.join(posixpath.dirname(e.path), e.link))
            if allowed_links.get(e.path) == e.link:
                continue
            if target not in paths:
                out.append(f"symlink: {e.path} -> {e.link} leaves the root and is not in images/symlinks.toml")
            elif target.startswith(("/run", "/tmp", "/var/lib/ninelives", "/proc", "/sys", "/dev")):
                out.append(f"symlink: {e.path} -> {e.link} points into writable storage")
    return out


def check_users(entries, users: dict):
    by = {e.path: e for e in entries}
    out = []
    want_passwd = "".join(f"{u['name']}:x:{u['uid']}:{u['gid']}:{u['name']}:{u['home']}:{u['shell']}\n" for u in users["user"])
    want_group = "".join(f"{g['name']}:x:{g['gid']}:\n" for g in users["group"])
    for path, want in (("/etc/passwd", want_passwd), ("/etc/group", want_group)):
        e = by.get(path)
        if e is None or e.content().decode("utf-8", "replace") != want:
            out.append(f"users: {path} is not what images/users.toml says")
    for path in ("/etc/shadow", "/etc/gshadow"):
        e = by.get(path)
        if e is not None:
            for line in e.content().decode().splitlines():
                if line.split(":")[1:2] not in (["*"], ["!"], ["!*"], ["x"]) and not line.split(":")[1].startswith("!"):
                    out.append(f"users: {path} has an unlocked entry")
    uid0 = [u for u in users["user"] if u["uid"] == 0]
    if len(uid0) != 1 or uid0[0]["name"] != "root":
        out.append("users: users.toml must have exactly one uid 0 entry, root")
    for u in users["user"]:
        if u["shell"] != "/usr/sbin/nologin":
            out.append(f"users: {u['name']} has shell {u['shell']}")
        if u["home"] in by:
            out.append(f"users: {u['name']}'s home {u['home']} exists")
    return out


def is_exec_candidate(e: Entry) -> bool:
    if e.kind != "file":
        return False
    return bool(e.mode & 0o111) or e.content()[:4] == b"\x7fELF"


def check_executables(entries, allowlist: list[dict], shells: frozenset[str] = frozenset()):
    """`shells` are the paths of the development image's shell, the only
    shell any image may hold (ic.variant_shells)."""
    out = []
    for item in allowlist:
        if item["path"] in shells:
            continue
        if BANNED_NAME.match(posixpath.basename(item["path"])):
            out.append(f"executables.toml: {item['path']} is a shell or interpreter")
        if FS_TOOL_NAME.match(posixpath.basename(item["path"])):
            out.append(f"executables.toml: {item['path']} is a filesystem tool")
    used = [0] * len(allowlist)
    for e in entries:
        if e.kind != "file":
            continue
        if e.content()[:2] == b"#!":
            out.append(f"script: {e.path} starts with #!")
        if not is_exec_candidate(e):
            continue
        # Every file that is actually there, whatever pattern lets it in.
        if BANNED_NAME.match(posixpath.basename(e.path)) and e.path not in shells:
            out.append(f"shell or interpreter: {e.path}")
        if FS_TOOL_NAME.match(posixpath.basename(e.path)):
            out.append(f"filesystem tool: {e.path}")
        hits = [i for i, item in enumerate(allowlist) if glob_match(e.path, item["path"])]
        for i in hits:
            used[i] += 1
        if not hits:
            out.append(f"executable not in images/executables.toml: {e.path}")
    for i, item in enumerate(allowlist):
        if not used[i]:
            out.append(f"executables.toml lists {item['path']}, which is not in the image")
    return out


def check_elf(entries):
    out = []
    for e in entries:
        if e.kind == "file" and e.content()[:4] == b"\x7fELF":
            try:
                elf = ic.Elf(e.content())
            except ValueError as ex:
                out.append(f"ELF: {e.path}: {ex}")
                continue
            if elf.executable_stack:
                out.append(f"ELF: {e.path} has an executable stack")
            if elf.writable_executable:
                out.append(f"ELF: {e.path} has a segment that is writable and executable")
    return out


def check_needed(entries, allowlist: list[dict]):
    out = []
    for item in allowlist:
        if "needed" not in item:
            continue
        for e in entries:
            if e.kind == "file" and glob_match(e.path, item["path"]):
                got = sorted(ic.Elf(e.content()).needed)
                if got != sorted(item["needed"]):
                    out.append(f"DT_NEEDED: {e.path} needs {got}, images/executables.toml says {sorted(item['needed'])}")
    return out


def check_needed_resolve(entries):
    """Every shared library an ELF names is somewhere in the root."""
    libs = {posixpath.basename(e.path) for e in entries if e.kind in ("file", "symlink")}
    out = []
    for e in entries:
        if e.kind == "file" and e.content()[:4] == b"\x7fELF":
            for n in ic.Elf(e.content()).needed:
                if n not in libs:
                    out.append(f"DT_NEEDED: {e.path} needs {n}, which is not in the root")
    return out


def check_packages(stage: dict, keep: list[dict], removals: dict[str, str], lock: dict,
                   shells: frozenset[str] = frozenset()):
    out = ic.package_set_errors({p["name"] for p in stage["installed"]}, {p["name"] for p in keep}, removals)
    locked = {p["name"]: p for p in lock["root"]["package"]}
    for p in stage["installed"]:
        l = locked.get(p["name"])
        if l is None or (l["version"], l["sha256"]) != (p["version"], p["sha256"]):
            out.append(f"package: {p['name']} does not match debian.lock")
        if p["name"] in BANNED_PACKAGES and p["kept"] and p["name"] not in shells:
            out.append(f"package: {p['name']} is a package manager, compiler, shell or interpreter")
    if {p["name"] for p in stage["installed"] if p["kept"]} != {p["name"] for p in keep}:
        out.append("package: the kept packages are not packages.toml")
    return out


def check_origins(entries, origins: dict):
    out = []
    dirs_with_children = {posixpath.dirname(e.path) for e in entries}
    for e in entries:
        if e.path == "/":
            continue
        o = origins.get(e.path)
        if o is None:
            if e.kind == "dir" and e.path in dirs_with_children:
                # A directory is explained by what is inside it.
                continue
            out.append(f"origin: {e.path} has none")
            continue
        if o["type"] != e.kind:
            out.append(f"origin: {e.path} is a {e.kind}, {o['package']} says {o['type']}")
        elif e.kind == "file" and e.sha256() != o["sha256"]:
            out.append(f"origin: {e.path} differs from {o['package']}'s member")
        elif e.kind == "symlink" and e.link != o["link"]:
            out.append(f"origin: {e.path} points to {e.link}, {o['package']} says {o['link']}")
    return out


# Strings in every libfaketime build: its soname, and the name of a setting
# it reads from the environment. Either in an ELF file means a copy, renamed
# or not (#113).
FAKETIME_MARKS = (b"libfaketime.so", b"FAKETIME_NO_CACHE")


def check_faketime(entries):
    """The rebuild's clock library is a build tool, not part of the root:
    not by its name or directory, and not as an ELF file that carries its
    soname or settings under another name."""
    out = []
    for e in entries:
        if posixpath.basename(e.path).startswith("libfaketime") or "ninelives-faketime" in e.path:
            out.append(f"faketime: {e.path} is in the sealed root")
        elif e.kind == "file" and e.content()[:4] == b"\x7fELF" and any(m in e.content() for m in FAKETIME_MARKS):
            out.append(f"faketime: {e.path} is libfaketime under another name")
    return out


# A kernel module by name, compressed or not, and the directories kmod and the
# kernel's own install put modules in.
MODULE_NAME = re.compile(r"\.ko(\.(xz|zst|gz))?$")
MODULE_DIRS = ("/lib/modules/", "/usr/lib/modules/")


def check_modules(entries):
    """Decision 0001 and S2: the kernel is built without module support and
    every driver is built in, so the root holds no module at all, not even one
    of the pinned kernel's own. A compressed module is not ELF, so the
    executable and ELF checks would not see it."""
    return [f"kernel module: {e.path} is in the sealed root" for e in entries
            if e.kind != "dir" and (MODULE_NAME.search(e.path) or e.path.startswith(MODULE_DIRS))]


CHRONY_CONF = "/etc/chrony/chrony.conf"
# Directives the config must hold exactly (join.md, "Time"; init.md,
# "Bounding the clock and the network helpers"): rtcsync, without which
# chrony never clears STA_UNSYNC on Linux and the join waits for ever; the
# step and slew limits that keep an honest client inside PID 1's clock
# policy; no port and no command socket (S7). `user` names the service's own
# account: chronyd stops at start if /etc/passwd lacks the one it was built
# with, Debian's `_chrony`.
CHRONY_REQUIRED = {
    "user": "time",
    "rtcsync": "",
    "makestep": "1 3",
    "maxchange": "1000 1 2",
    "maxslewrate": "500",
    "port": "0",
    "cmdport": "0",
    "bindcmdaddress": "/",
}
# Sources that take time from the network. S15 allows only NTS among them.
CHRONY_NETWORK_SOURCES = ("server", "pool", "peer")
# Directives that read a file of sources or more config from elsewhere.
CHRONY_INCLUDES = ("include", "confdir", "sourcedir")


def check_chrony(entries) -> list[str]:
    """chronyd's config (#59, S15): every directive in CHRONY_REQUIRED with
    exactly its value, each once; a network source only with `nts`, so an
    unauthenticated server can never move the clock; nothing included from
    elsewhere, so this one file is the whole config."""
    by_path = {e.path: e for e in entries}
    e = by_path.get(CHRONY_CONF)
    if e is None or e.kind != "file":
        return [f"chrony: {CHRONY_CONF} is not a file in the sealed root"]
    out, seen = [], {}
    for n, raw in enumerate(e.content().decode("utf-8", "replace").splitlines(), 1):
        line = raw.split("#", 1)[0].split("!", 1)[0].strip()
        if not line:
            continue
        name, _, value = line.partition(" ")
        name, value = name.lower(), " ".join(value.split())
        seen.setdefault(name, []).append(value)
        if name in CHRONY_NETWORK_SOURCES and "nts" not in value.split():
            out.append(f"chrony: line {n}: `{name}` without `nts` is an unauthenticated source (S15)")
        if name in CHRONY_INCLUDES:
            out.append(f"chrony: line {n}: `{name}` reads config from elsewhere; the image's file is the whole config")
    for name, want in CHRONY_REQUIRED.items():
        got = seen.get(name, [])
        if got != [want]:
            shown = ", ".join(f"`{name} {v}`".replace(" `", "`") for v in got) or "nothing"
            out.append(f"chrony: needs `{name}{' ' + want if want else ''}` once, has {shown}")
    return out


INIT = "/usr/lib/ninelives/init"
INIT_CONFIG = "/usr/lib/ninelives/init.toml"
PASSWD = "/etc/passwd"
GROUP = "/etc/group"


def check_init_config(entries, work: pathlib.Path, run=subprocess.run, variant: str = "production"):
    """The init's half of the checks table (#97): the image's own init runs
    `init check` on the image's own init.toml, both read from the sealed
    root, so the config that boots is the one checked by the binary that
    reads it. Run as anything but PID 1 the binary only parses the file.
    The root's /etc/passwd and /etc/group go with it, so the init compares
    every service's uid and gid with the accounts the image names, and
    refuses an account no service runs as (image.md, "Only allowed users
    and groups").

    Then `init probe exit 0`: only the test image's init has the probe
    (init/src/probe.rs), so it must exit 0 in the test image and give the
    usage line, exit 2, in any other."""
    by_path = {e.path: e for e in entries}
    missing = [p for p in (INIT, INIT_CONFIG, PASSWD, GROUP) if p not in by_path or by_path[p].kind != "file"]
    if missing:
        return [f"init check: {p} is not a file in the sealed root" for p in missing]
    binary, config, passwd, group = work / "init", work / "init.toml", work / "passwd", work / "group"
    binary.write_bytes(by_path[INIT].content())
    binary.chmod(0o500)
    config.write_bytes(by_path[INIT_CONFIG].content())
    passwd.write_bytes(by_path[PASSWD].content())
    group.write_bytes(by_path[GROUP].content())
    try:
        r = run([str(binary), "check", str(config), str(passwd), str(group)], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"init check: the image's init did not run: {e}"]
    if r.returncode != 0:
        said = " ".join((r.stdout + r.stderr).split())
        return [f"init check: the image's init refuses its own init.toml (exit {r.returncode}): {said}"]
    want = 0 if variant == "test" else 2
    try:
        r = run([str(binary), "probe", "exit", "0"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"init probe: the image's init did not run: {e}"]
    if r.returncode != want:
        return [f"init probe: `init probe exit 0` exits {r.returncode}; a {variant} image's init exits {want}"]
    return []


FILTERS_DIR = "/usr/lib/ninelives/filters"


def check_filters(entries, work: pathlib.Path, run=subprocess.run):
    """The filters in the sealed root are what the image's own init compiles
    from the image's own init.toml (init.md, "Filters compiled at build
    time"; #370): `init filters` again into an empty directory, then the two
    sets compared file by file and byte by byte. The init's boot check reads
    a program's shape and what its compiler always writes; this is what
    holds the rest of each file to the config that boots."""
    by_path = {e.path: e for e in entries}
    if any(p not in by_path or by_path[p].kind != "file" for p in (INIT, INIT_CONFIG)):
        return []  # check_init_config reports it
    binary, config, out = work / "init-filters", work / "init-filters.toml", work / "filters"
    binary.write_bytes(by_path[INIT].content())
    binary.chmod(0o500)
    config.write_bytes(by_path[INIT_CONFIG].content())
    out.mkdir()
    try:
        r = run([str(binary), "filters", str(config), str(out)], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return [f"init filters: the image's init did not run: {e}"]
    if r.returncode != 0:
        said = " ".join((r.stdout + r.stderr).split())
        return [f"init filters: the image's init refuses its own init.toml (exit {r.returncode}): {said}"]
    want = {p.name: p.read_bytes() for p in out.iterdir() if p.is_file()}
    have = {posixpath.basename(e.path): e for e in entries
            if posixpath.dirname(e.path) == FILTERS_DIR}
    errors = [f"filters: {FILTERS_DIR}/{name} is not in the image" for name in sorted(set(want) - set(have))]
    errors += [f"filters: {FILTERS_DIR}/{name} is in the image, but `init filters` does not write it"
               for name in sorted(set(have) - set(want))]
    for name in sorted(set(want) & set(have)):
        e = have[name]
        if e.kind != "file" or e.content() != want[name]:
            errors.append(f"filters: {FILTERS_DIR}/{name} is not what the image's init compiles from its init.toml")
    return errors


def check_secrets(entries, public_keys=(), origins=None):
    """No private key and no token. public_keys is images/public-keys.toml:
    private keys a Debian package publishes, such as a library's self-test
    keys. One is let through only in the file it lists, unchanged from the
    package it names, and only that many of them."""
    out = []
    listed = {k["path"]: k for k in public_keys}
    for e in entries:
        if e.kind != "file":
            continue
        data = e.content()
        for pat in SECRET_PATTERNS:
            found = len(pat.findall(data))
            known = listed.get(e.path) if pat is PRIVATE_KEY else None
            if known is None:
                if found:
                    out.append(f"secret: {e.path} matches {pat.pattern[:30]!r}")
                continue
            o = (origins or {}).get(e.path, {})
            if (o.get("origin"), o.get("package"), o.get("sha256")) != ("deb", known["package"], e.sha256()):
                out.append(f"secret: {e.path} is in images/public-keys.toml, but is not {known['package']}'s file")
            elif found != known["keys"]:
                out.append(f"secret: {e.path} holds {found} private keys, images/public-keys.toml says {known['keys']}")
    out += [f"secret: {p} is in images/public-keys.toml and not in the image"
            for p in sorted(set(listed) - {e.path for e in entries if e.kind == "file"})]
    return out


def check_cmdline(line: str, expected: str, policy) -> list[str]:
    out = []
    if line != expected:
        out.append(f"cmdline: the UKI's line is not the expected one\n  have {line}\n  want {expected}")
    out += [f"cmdline policy: {e}" for e in kc.check_cmdline(line, policy)]
    return out


def check_esp(files: list[str], uki: bytes, expected_uki: bytes, efi_boot: str = "BOOTX64.EFI"):
    out = []
    want = {"EFI", "EFI/BOOT", f"EFI/BOOT/{efi_boot}"}
    got = {f.strip("/") for f in files}
    if {g.upper() for g in got} != {w.upper() for w in want}:
        out.append(f"ESP: holds {sorted(got)}, expected exactly {sorted(want)}")
    if uki != expected_uki:
        out.append(f"ESP: {efi_boot} is not the built UKI")
    return out


def check_esp_sector(boot_sector: bytes):
    """The FAT's sector size must be the disk's 512, or the firmware cannot read the ESP and boots nothing."""
    if len(boot_sector) < 512 or boot_sector[510:512] != b"\x55\xaa":
        return ["ESP: no FAT boot sector"]
    size = struct.unpack_from("<H", boot_sector, 11)[0]
    return [] if size == 512 else [f"ESP: the FAT has {size}-byte sectors, the disk 512 (firmware would not mount it)"]


def check_budget(sizes: dict[str, int], budget: dict):
    out = []
    for k, limit in budget.items():
        v = sizes.get(k)
        if v is None:
            out.append(f"budget: no size measured for {k}")
        elif limit and v > limit:
            out.append(f"budget: {k} is {v} bytes, over the limit {limit}")
        elif limit and v > limit * 0.9:
            print(f"warning: {k} is at {100 * v // limit}% of its budget", file=sys.stderr)
    return out


# ---------------------------------------------------------------------------
# The data partition's filesystem (docs/components/data.md)

# Exactly these features, so one that a newer e2fsprogs or a profile change
# adds fails the build instead of reaching the kernel's ext4 parser unseen.
EXT4_COMPAT = 0x3C        # has_journal, ext_attr, resize_inode, dir_index
EXT4_INCOMPAT = 0x2C2     # filetype, extent, 64bit, flex_bg
EXT4_RO_COMPAT = 0x256B   # sparse_super, large_file, huge_file, dir_nlink, extra_isize, quota, metadata_csum, project
EXT4_ERRORS_REMOUNT_RO = 2


def check_data_fs(sb: bytes, target: dict, sde: int) -> list[str]:
    """The 1024-byte ext4 superblock at byte 1024 of the data partition, against what image_assemble.py writes."""
    if len(sb) < 1024 or struct.unpack_from("<H", sb, 0x38)[0] != 0xEF53:
        return ["data: the data partition holds no ext4 filesystem"]
    import uuid
    u16 = lambda o: struct.unpack_from("<H", sb, o)[0]  # noqa: E731
    u32 = lambda o: struct.unpack_from("<I", sb, o)[0]  # noqa: E731
    arch = target["architecture"]
    out = []
    block = 1024 << u32(0x18)
    blocks = u32(0x04) | (u32(0x150) << 32)
    if block != asm.BLOCK or blocks * block != target["sizes"]["data_mib"] * (1 << 20):
        out.append(f"data: {blocks} blocks of {block} bytes, expected {target['sizes']['data_mib']} MiB in {asm.BLOCK}-byte blocks")
    for name, off, want in (("compat", 0x5C, EXT4_COMPAT), ("incompat", 0x60, EXT4_INCOMPAT), ("ro_compat", 0x64, EXT4_RO_COMPAT)):
        if u32(off) != want:
            out.append(f"data: {name} features are {u32(off):#x}, expected {want:#x}")
    if u16(0x3A) != 1:
        out.append("data: the filesystem is not marked clean")
    if u16(0x3C) != EXT4_ERRORS_REMOUNT_RO:
        out.append("data: errors behavior is not remount-ro")
    if u32(0x100) != 0:
        out.append("data: the superblock carries default mount options")
    if u16(0x58) != 256:
        out.append(f"data: inodes are {u16(0x58)} bytes, project ids need 256")
    if u32(0x26C) == 0:
        out.append("data: no project quota inode")
    if sb[0x78:0x88].rstrip(b"\0") != asm.DATA_LABEL.encode():
        out.append(f"data: label is {sb[0x78:0x88]!r}, expected {asm.DATA_LABEL}")
    if str(uuid.UUID(bytes=sb[0x68:0x78])) != asm.derived_uuid(target["disk_seed"], arch, "data"):
        out.append("data: the filesystem UUID is not derived from the target's disk seed")
    if str(uuid.UUID(bytes=sb[0xEC:0xFC])) != asm.derived_uuid(target["disk_seed"], arch, "data", "hash-seed"):
        out.append("data: the directory hash seed is not derived from the target's disk seed")
    if u32(0x108) != sde or u32(0x30) != sde or u32(0x2C) != 0:
        out.append("data: the creation or write time is not SOURCE_DATE_EPOCH, or the filesystem was mounted")
    return out


# ---------------------------------------------------------------------------
# Reading the finished disk


def read_gpt(path: pathlib.Path) -> list[dict]:
    with path.open("rb") as f:
        f.seek(512)
        hdr = f.read(92)
        if hdr[:8] != b"EFI PART":
            raise ValueError("no GPT header")
        entries_lba, n, size = struct.unpack_from("<QII", hdr, 72)
        f.seek(entries_lba * 512)
        raw = f.read(n * size)
    import uuid
    out = []
    for i in range(n):
        e = raw[i * size:(i + 1) * size]
        if e[:16] == b"\0" * 16:
            continue
        first, last = struct.unpack_from("<QQ", e, 32)
        out.append({"type": str(uuid.UUID(bytes_le=e[:16])), "uuid": str(uuid.UUID(bytes_le=e[16:32])),
                    "name": e[56:128].decode("utf-16-le").rstrip("\0"), "offset": first * 512, "size": (last - first + 1) * 512})
    return out


def config_bytes(path: pathlib.Path, part: dict) -> bytes:
    with path.open("rb") as f:
        f.seek(part["offset"])
        return f.read(part["size"])


def cut(path: pathlib.Path, part: dict, dest: pathlib.Path, limit: int | None = None) -> None:
    with path.open("rb") as f, dest.open("wb") as o:
        f.seek(part["offset"])
        left = part["size"] if limit is None else min(limit, part["size"])
        while left:
            chunk = f.read(min(left, 1 << 24))
            o.write(chunk)
            left -= len(chunk)


def check_gpt(parts: list[dict], sizes: dict, config_is_zero: bool, arch: str = "x86_64", volumes: bool = False,
              variant: str = "production"):
    """Names, types and the sizes the design fixes: ESP 256 MiB, each
    provisioning partition 1 MiB, A and B slots alike; for a profile with
    volumes, the volumes partition at the target's size and the empty one
    right after it, at least 1% of it (docs/components/volumes-partition.md).
    config_is_zero: every provisioning partition reads all zeros."""
    names = [p["name"] for p in parts]
    layout = gpt_partitions(arch, volumes, variant)
    want = [n for n, _ in layout]
    if names != want:
        return [f"GPT: partitions are {names}, expected {want}"]
    out = []
    for p, (n, t) in zip(parts, layout):
        if p["type"] != t:
            out.append(f"GPT: {n} has type {p['type']}, expected {t}")
    by = {p["name"]: p for p in parts}
    for name, mib in (("esp", sizes["esp_mib"]),
                      *((n, sizes["config_mib"]) for n, _ in asm.provisioning_partitions(variant))):
        if by[name]["size"] != mib * (1 << 20):
            out.append(f"GPT: {name} is {by[name]['size']} bytes, the design fixes {mib} MiB")
    if by["ninelives-root-a"]["size"] != by["ninelives-root-b"]["size"] or by["ninelives-verity-a"]["size"] != by["ninelives-verity-b"]["size"]:
        out.append("GPT: the B slot is not the size of the A slot")
    if by["ninelives-data"]["size"] < sizes["data_mib"] * (1 << 20):
        out.append("GPT: the data partition is smaller than the image's minimum")
    if not config_is_zero:
        out.append("GPT: a provisioning partition is not all zeros")
    if volumes:
        vol, sums = by[asm.VOLUMES_LABEL], by[asm.SUMS_LABEL]
        want_vol, want_sums = ic.volumes_sizes({"sizes": sizes})
        if vol["size"] != want_vol * (1 << 20):
            out.append(f"GPT: {asm.VOLUMES_LABEL} is {vol['size']} bytes, the target says {want_vol} MiB")
        if sums["size"] != want_sums * (1 << 20) or sums["size"] * 100 < vol["size"]:
            out.append(f"GPT: {asm.SUMS_LABEL} is {sums['size']} bytes, expected {want_sums} MiB, 1% of the volumes partition")
        if vol["offset"] % asm.BLOCK:
            out.append(f"GPT: {asm.VOLUMES_LABEL} starts at byte {vol['offset']}, not on a {asm.BLOCK}-byte sector")
        if sums["offset"] != vol["offset"] + vol["size"]:
            out.append(f"GPT: {asm.SUMS_LABEL} does not start where {asm.VOLUMES_LABEL} ends")
    return out


# ---------------------------------------------------------------------------
# The volumes partition (docs/components/volumes-partition.md)

# Exactly these features, so a newer xfsprogs or a changed option fails the
# build instead of reaching the kernel's XFS parser unseen (scripts/volumes_templates.py
# names every one).
XFS_VERSIONNUM = 0xBCA5   # v5, with the bits every v5 file system has
XFS_FEATURES2 = 0x18A     # lazy counters, attr2, project ids of 32 bits, checksums
XFS_COMPAT = 0x0
XFS_RO_COMPAT = 0xF       # free inode btree, reverse mapping, reflink, inode btree counters
XFS_INCOMPAT = 0x2B       # ftype, sparse inodes, bigtime, large extent counters
XFS_LOG_INCOMPAT = 0x0


def check_volumes_disk(head: bytes, rest_is_zero: bool, sums_is_zero: bool) -> list[str]:
    """The volumes partition holds the marker and zeros, the one after it zeros."""
    out = []
    if head != asm.VOLUMES_MARKER:
        out.append(f"volumes: the first sector of {asm.VOLUMES_LABEL} is not the marker")
    if not rest_is_zero:
        out.append(f"volumes: {asm.VOLUMES_LABEL} holds more than the marker")
    if not sums_is_zero:
        out.append(f"volumes: {asm.SUMS_LABEL} is not all zeros")
    return out


def check_volumes_template(name: str, data: bytes, fs_uuid: str) -> list[str]:
    """One template, as init/src/volumes.rs reads it, and its superblock as
    volumes_templates.py makes it."""
    import uuid
    where = f"volumes: {name}"
    m = re.fullmatch(r"(\d+)\.tpl", name)
    if not m or not vt.SMALLEST <= int(m.group(1)) <= vt.LARGEST:
        return [f"{where}: not a template's name"]
    if len(data) < 24 or data[:8] != vt.MAGIC:
        return [f"{where}: no template header"]
    size, nranges, nblocks = struct.unpack_from("<QII", data, 8)
    head = 24 + 16 * nranges + 8 * nblocks
    if size != 1 << int(m.group(1)) or len(data) != head + nblocks * vt.BLOCK or nblocks == 0:
        return [f"{where}: its size or length is not what its name and counts say"]
    total = size // vt.BLOCK
    ranges = [struct.unpack_from("<QQ", data, 24 + 16 * i) for i in range(nranges)]
    blocks = struct.unpack_from(f"<{nblocks}Q", data, 24 + 16 * nranges)
    out = []
    if any(n == 0 or first + n > total for first, n in ranges):
        out.append(f"{where}: a zeroed range is outside the file system")
    if blocks[0] != 0 or any(b <= a for a, b in zip(blocks, blocks[1:])) or blocks[-1] >= total:
        out.append(f"{where}: the blocks are not ascending from 0 inside the file system")
    if any(first <= b < first + n for b in blocks for first, n in ranges):
        out.append(f"{where}: a block is inside a zeroed range")
    sb = data[head:head + vt.BLOCK]
    be16 = lambda o: struct.unpack_from(">H", sb, o)[0]  # noqa: E731
    be32 = lambda o: struct.unpack_from(">I", sb, o)[0]  # noqa: E731
    if sb[:4] != b"XFSB":
        return out + [f"{where}: block 0 is not an XFS superblock"]
    zeroed = bytearray(sb)
    zeroed[224:228] = bytes(4)
    if struct.unpack_from("<I", sb, 224)[0] != vt.crc32c(bytes(zeroed)):
        out.append(f"{where}: the superblock's checksum is wrong")
    if be32(4) != vt.BLOCK or be16(102) != vt.BLOCK or struct.unpack_from(">Q", sb, 8)[0] != total:
        out.append(f"{where}: not {vt.BLOCK}-byte blocks and sectors over {size} bytes")
    if be32(88) != vt.agcount(size):
        out.append(f"{where}: {be32(88)} allocation groups, expected {vt.agcount(size)}")
    if sb[126] != 0:
        out.append(f"{where}: the superblock says the file system is still being made")
    if sb[108:120].rstrip(b"\0") != vt.LABEL.encode():
        out.append(f"{where}: label is {sb[108:120]!r}, expected {vt.LABEL}")
    if str(uuid.UUID(bytes=sb[32:48])) != fs_uuid:
        out.append(f"{where}: the file system UUID is not derived from the target's disk seed")
    for what, off, size_, want in (("versionnum", 100, 2, XFS_VERSIONNUM), ("features2", 200, 4, XFS_FEATURES2),
                                   ("compat", 208, 4, XFS_COMPAT), ("ro_compat", 212, 4, XFS_RO_COMPAT),
                                   ("incompat", 216, 4, XFS_INCOMPAT), ("log_incompat", 220, 4, XFS_LOG_INCOMPAT)):
        got = be16(off) if size_ == 2 else be32(off)
        if got != want:
            out.append(f"{where}: {what} is {got:#x}, expected {want:#x}")
    return out


def check_seal_switch(entries, seal: bool) -> list[str]:
    """The file that asks PID 1 to seal the volumes partition (0037) is there,
    as the build writes it, exactly when the profile says seal."""
    found = [e for e in entries if e.path == ic.SEAL_SWITCH]
    if not seal:
        return [f"volumes: {e.path} in an image whose profile does not seal" for e in found]
    if [(e.kind, e.mode) for e in found] != [("file", 0o444)] or found[0].content() != ic.SEAL_TEXT:
        return [f"volumes: {ic.SEAL_SWITCH} is not the build's file for a profile that seals"]
    return []


def check_volumes_templates(entries, volumes: bool, fs_uuid: str) -> list[str]:
    """A profile with volumes has exactly the 14 templates; any other none."""
    found = {e.path: e for e in entries if posixpath.dirname(e.path) == ic.VOLUMES_DIR}
    mount = [e for e in entries if e.path == ic.VOLUMES_MOUNT]
    if not volumes:
        return ([f"volumes: {p} in an image whose profile has no volumes partition" for p in sorted(found)]
                + [f"volumes: {e.path} in an image whose profile has no volumes partition" for e in mount])
    want = {f"{ic.VOLUMES_DIR}/{p}.tpl" for p in range(vt.SMALLEST, vt.LARGEST + 1)}
    out = [f"volumes: {p} is missing" for p in sorted(want - set(found))]
    if [e.kind for e in mount] != ["dir"] or any(e.path.startswith(ic.VOLUMES_MOUNT + "/") for e in entries):
        out.append(f"volumes: {ic.VOLUMES_MOUNT} is not an empty directory for the mount")
    out += [f"volumes: {p} is not a template's name" for p in sorted(set(found) - want)]
    for path in sorted(want & set(found)):
        e = found[path]
        if e.kind != "file":
            out.append(f"volumes: {path} is a {e.kind}")
            continue
        out += check_volumes_template(posixpath.basename(path), e.content(), fs_uuid)
    return out


def zero_range(path: pathlib.Path, offset: int, size: int) -> bool:
    with path.open("rb") as f:
        f.seek(offset)
        left = size
        while left:
            chunk = f.read(min(left, 1 << 24))
            if not chunk or chunk.count(0) != len(chunk):
                return False
            left -= len(chunk)
    return True


def pe_sections(data: bytes) -> dict[str, bytes]:
    if data[:2] != b"MZ":
        raise ValueError("not a PE file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no PE header")
    nsec, = struct.unpack_from("<H", data, pe + 6)
    optsize, = struct.unpack_from("<H", data, pe + 20)
    out = {}
    table = pe + 24 + optsize
    for i in range(nsec):
        s = data[table + i * 40:table + (i + 1) * 40]
        name = s[:8].rstrip(b"\0").decode("ascii")
        vsize, _, rawsize, rawptr = struct.unpack_from("<IIII", s, 8)
        if name in out:
            # A second .cmdline or .linux would be dropped by a dict, and the stub may read the other.
            raise ValueError(f"UKI: section {name} appears twice")
        out[name] = data[rawptr:rawptr + min(vsize, rawsize)] if vsize else data[rawptr:rawptr + rawsize]
    return out


UKI_REQUIRED = {".linux", ".cmdline", ".osrel", ".sbat", ".splash"}
# What the systemd stub itself carries, plus .uname which ukify adds from --uname.
UKI_STUB = {".text", ".data", ".rdata", ".rodata", ".reloc", ".pdata", ".sdmagic", ".uname"}


def check_uki_sections(sections: dict[str, bytes], kernel_sha256: str, splash: bytes):
    """Exactly the sections the build puts in, the kernel is the one the kernel job built,
    and the splash is boot/splash.bmp byte for byte."""
    import hashlib

    out = []
    for name in sorted(UKI_REQUIRED - set(sections)):
        out.append(f"UKI: missing section {name}")
    for name in sorted(set(sections) - UKI_REQUIRED - UKI_STUB):
        out.append(f"UKI: unexpected section {name} (no initrd, microcode, devicetree or profile is allowed)")
    if ".linux" in sections and hashlib.sha256(sections[".linux"]).hexdigest() != kernel_sha256:
        out.append("UKI: .linux is not the kernel artifact of this run")
    if ".splash" in sections and sections[".splash"] != splash:
        out.append("UKI: .splash is not boot/splash.bmp")
    return out


def dm_create(line: str) -> dict:
    """Pull the verity parameters out of the dm-mod.create word."""
    words = shlex.split(line)
    create = next(w for w in words if w.startswith("dm-mod.create="))[len("dm-mod.create="):]
    f = create.split(",", 4)[4].split()
    # 0 <sectors> verity 1 <data> <hash> <bs> <bs> <blocks> <start> sha256 <roothash> <salt> ...
    return {"sectors": int(f[1]), "blocks": int(f[8]), "roothash": f[11], "salt": f[12]}


def propose_executables(entries) -> str:
    groups: dict[str, list[str]] = {}
    for e in entries:
        if e.kind == "file" and is_exec_candidate(e):
            groups.setdefault(posixpath.dirname(e.path), []).append(e.path)
    lines = ["# Proposed from the built image. Review each entry, then add origin and requirement.", ""]
    for d, paths in sorted(groups.items()):
        exts = {posixpath.splitext(p)[1] for p in paths}
        if len(paths) > 8 and len(exts) == 1:
            patterns = [f"{d}/*{exts.pop()}"]
        else:
            patterns = sorted(paths)
        for p in patterns:
            lines += ["[[executable]]", f'path = "{p}"', 'origin = "TODO"', 'requirement = "S1"', ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", type=pathlib.Path, required=True)
    ap.add_argument("--meta", type=pathlib.Path, required=True)
    ap.add_argument("--target", type=pathlib.Path, default=None)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--kernel", type=pathlib.Path, required=True, help="the kernel artifact directory")
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--propose-executables", action="store_true")
    ap.add_argument("--variant", default="production", choices=ic.VARIANTS)
    args = ap.parse_args()

    base = str(args.image)[:-len(".raw")]
    target = ic.load_toml(args.target or ic.target_path())
    profile = ic.target_profile()
    arch = target["architecture"]
    origins = json.loads((args.meta / "origins.json").read_text())
    stage = json.loads((args.meta / "stage.json").read_text())
    lock = ic.load_toml(ic.lock_path(arch))
    keep = ic.variant_packages(args.variant, arch=arch)
    users = ic.variant_users(args.variant)
    range_errors = ic.uid_range_problems(users, tomllib.loads(ic.variant_init_config(args.variant, arch=arch).decode("utf-8")))
    removals = ic.variant_removals(args.variant, ic.load_removals(ic.ROOT / "rootfs" / "removals.toml", arch=arch), arch=arch)
    execs = ic.for_arch(ic.variant_executables(args.variant, target), arch)
    shell_paths, shell_packages = (frozenset(x) for x in ic.variant_shells(args.variant, target))
    links = {l["path"]: l["target"] for l in (ic.load_toml(ic.IMAGES / "symlinks.toml").get("symlink", [])
                                              if (ic.IMAGES / "symlinks.toml").exists() else [])}
    public_keys = ic.public_keys(target, profile)
    budget = ic.budget_for(arch, profile)

    errors: list[str] = list(range_errors)
    parts = read_gpt(args.image)
    sizes_cfg = target["sizes"]
    by_name = {p["name"]: p for p in parts}
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        erofs, verity, esp = d / "root.erofs", d / "root.verity", d / "esp.img"
        uki_path = pathlib.Path(base + ".efi")
        zero = all(set(config_bytes(args.image, by_name[n])) <= {0}
                   for n, _ in asm.provisioning_partitions(args.variant) if n in by_name)
        errors += check_gpt(parts, sizes_cfg, zero, arch, profile["volumes"], args.variant)
        vol_part, sums_part = by_name.get(asm.VOLUMES_LABEL), by_name.get(asm.SUMS_LABEL)
        if profile["volumes"] and vol_part and sums_part:
            head = config_bytes(args.image, {"offset": vol_part["offset"], "size": 512})
            errors += check_volumes_disk(head, zero_range(args.image, vol_part["offset"] + 512, vol_part["size"] - 512),
                                         zero_range(args.image, sums_part["offset"], sums_part["size"]))
        data_part = by_name.get("ninelives-data")
        if data_part:
            errors += check_data_fs(config_bytes(args.image, {"offset": data_part["offset"] + 1024, "size": 1024}),
                                    target, args.source_date_epoch)
        try:
            sections = pe_sections(uki_path.read_bytes())
        except ValueError as e:
            print(e, file=sys.stderr)
            print("1 violations")
            return 1
        _, splash, splash_meta = ic.read_splash()
        errors += ic.splash_problems(splash, splash_meta)
        errors += check_uki_sections(sections, ic.sha256_file(args.kernel / target["kernel_file"]), splash)
        line = sections[".cmdline"].rstrip(b"\0").decode("ascii")
        dm = dm_create(line)
        sizes = dm["sectors"] * 512
        # The partition is padded to a MiB; the table covers the file's own length.
        cut(args.image, by_name["ninelives-root-a"], erofs, sizes)
        cut(args.image, by_name["ninelives-verity-a"], verity)
        cut(args.image, by_name["esp"], esp)
        if ic.sha256_file(erofs) != ic.sha256_file(pathlib.Path(base + ".root.erofs")):
            errors.append("disk: the root partition is not the built root.erofs")
        if dm["blocks"] * asm.BLOCK != sizes:
            errors.append("cmdline: the verity table's block count does not match its sector count")

        espdir = d / "espfiles"
        espdir.mkdir()
        subprocess.run(["mcopy", "-s", "-n", "-i", str(esp), "::", str(espdir)], check=False)
        esp_files = sorted(os.path.relpath(os.path.join(dp, n), espdir) for dp, dn, fn in os.walk(espdir) for n in dn + fn)
        esp_uki = next((espdir / f for f in esp_files if f.upper() == f"EFI/BOOT/{target['efi_boot']}".upper()), None)
        errors += check_esp_sector(esp.read_bytes()[:512])
        errors += check_esp(esp_files, esp_uki.read_bytes() if esp_uki else b"", uki_path.read_bytes(), target["efi_boot"])

        policy = kc.load_policy(kc.KERNEL / "policy.toml", arch, profile["kernel"])
        expected = asm.cmdline(target, policy, dm["sectors"], dm["blocks"], dm["roothash"], dm["salt"])
        errors += check_cmdline(line, expected, policy)
        if dm["salt"] != asm.verity_salt(args.commit):
            errors.append("cmdline: the verity salt is not derived from this commit")
        v = subprocess.run(["veritysetup", "verify", "--no-superblock", "--hash=sha256", f"--data-block-size={asm.BLOCK}",
                            f"--hash-block-size={asm.BLOCK}", f"--data-blocks={dm['blocks']}", f"--salt={dm['salt']}",
                            str(erofs), str(verity), dm["roothash"]], capture_output=True, text=True)
        if v.returncode != 0:
            errors.append(f"verity: veritysetup verify failed: {v.stdout.strip()} {v.stderr.strip()}")
        os_rel = sections.get(".osrel", b"").decode("utf-8", "replace")
        if f"VARIANT_ID={args.variant}\n" not in os_rel:
            errors.append(f"UKI: os-release does not say VARIANT_ID={args.variant}")
        said = re.findall(r"^NINELIVES_PROFILE=(.*)$", os_rel, re.M)
        if said != ([] if profile["profile"] == "base" else [profile["profile"]]):
            errors.append(f"UKI: os-release names the profile {said}, the build's is {profile['profile']}")

        fsck = subprocess.run(["fsck.erofs", str(erofs)], capture_output=True, text=True)
        if fsck.returncode != 0:
            errors.append(f"erofs: fsck.erofs failed: {fsck.stdout.strip()} {fsck.stderr.strip()}")
        try:
            entries = read_tree(erofs)
        except er.ErofsError as e:
            print(f"erofs: {e}", file=sys.stderr)
            print("1 violations")
            return 1
        if args.propose_executables:
            print(propose_executables(entries))
            return 0
        errors += check_setuid(entries) + check_times(entries, args.source_date_epoch) + check_xattrs(entries) + check_ownership(entries)
        errors += check_special(entries, links) + check_users(entries, users)
        errors += check_executables(entries, execs, shell_paths) + check_elf(entries) + check_needed(entries, execs) + check_needed_resolve(entries)
        errors += check_packages(stage, keep, removals, lock, shell_packages) + check_origins(entries, origins) + check_faketime(entries)
        errors += check_secrets(entries, public_keys, origins)
        errors += check_modules(entries) + check_chrony(entries)
        errors += check_volumes_templates(entries, profile["volumes"], asm.derived_uuid(target["disk_seed"], arch, "volumes"))
        errors += check_seal_switch(entries, profile["seal"])
        initdir = d / "init"
        initdir.mkdir()
        errors += check_init_config(entries, initdir, variant=args.variant)
        errors += check_filters(entries, initdir)
        files = [{"path": e.path, "type": e.kind, "mode": e.mode, "uid": e.uid, "gid": e.gid, "size": e.size,
                  **({"sha256": e.sha256()} if e.kind == "file" else {}), **({"link": e.link} if e.link else {})}
                 for e in entries]
        # The volumes partitions are zeros at the target's fixed size (checked
        # above) and compress to nothing, so the budget counts the rest.
        raw_size = args.image.stat().st_size - sum(p["size"] for p in (vol_part, sums_part) if p and profile["volumes"])
        errors += check_budget({"root_erofs": sizes, "uki": uki_path.stat().st_size,
                                "esp_files": sum(p.stat().st_size for p in espdir.rglob("*") if p.is_file()), "raw": raw_size}, budget)
    pathlib.Path(base + ".files.json").write_text(json.dumps(files, indent=1) + "\n", encoding="utf-8")
    for e in errors:
        print(e, file=sys.stderr)
    print(f"{len(errors)} violations")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
