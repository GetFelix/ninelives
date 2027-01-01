"""Shared helpers for the image build scripts (docs/components/image.md).

Debian metadata parsing, dpkg version order, and checking a signed InRelease
with gpgv against the keys pinned in images/keys/debian/. Standard library
only: the fetch phase runs before anything else is trusted.
"""
import hashlib
import ipaddress
import os
import pathlib
import posixpath
import re
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_kernel_config  # noqa: E402  (policy.toml's sysctls)
import fetch_kernel  # noqa: E402  (key and gpgv status helpers)
import image_seccomp  # noqa: E402  (the services' seccomp profiles)

ROOT = pathlib.Path(__file__).resolve().parents[1]
IMAGES = ROOT / "images"
SHA256 = re.compile(r"[0-9a-f]{64}")
GIT_COMMIT = re.compile(r"[0-9a-f]{40}")

dearmor = fetch_kernel.dearmor
valid_signers = fetch_kernel.valid_signers
load_fingerprints = fetch_kernel.load_fingerprints


def load_toml(path: pathlib.Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))



# The variants one config builds (image.md, "Variants"). Only production is
# published. The test variant adds the files under images/test/: services
# appended to the init's config, their users, and the seccomp program they
# name. The development variant adds images/development/'s serial shell: one
# `console` service, its user, its seccomp program, and the shell's package
# and executable, the only shell any image may hold (S24). The issuer
# variant is an issuer machine's image (issuer.md, "Where it runs"):
# images/issuer/'s provisioning and serving services, their user, the
# nl-issuer binary, and `machine.role = "issuer"`, which the build writes
# into the base config's [machine] table, since a variant's own init.toml
# holds only services.
VARIANTS = ("production", "test", "development", "issuer")
TEST_DIR = IMAGES / "test"
DEV_DIR = IMAGES / "development"
ISSUER_DIR = IMAGES / "issuer"
# Where the issuer variant installs nl-issuer; images/issuer/init.toml and
# executables.toml name the same path.
ISSUER_BIN = "/usr/lib/ninelives/nl-issuer"
# nl-people, the People CA beside the issuer (issuer.md, "`nl-people` beside
# the issuer"), from the same crate: init-build.sh build --issuer leaves it
# beside nl-issuer, and the issuer variant installs it from there.
PEOPLE_BIN = "/usr/lib/ninelives/nl-people"
PEOPLE_FILE = "nl-people"
# The join's programs (join/Cargo.toml's bins), built from this commit with
# the init's pins (scripts/init-build.sh build --join) and installed beside
# the init in every variant: nl-join (the first-boot join, #5), nl-tpm (the
# cluster key's signer, #268), nl-renew (the renewal helper, #63) and nl-form
# (the cluster tenant's maker, #6). images/executables.toml names the same
# paths.
JOIN_BINS = ("nl-join", "nl-tpm", "nl-renew", "nl-form")
JOIN_DIR = "/usr/lib/ninelives"
# The network service's program (docs/components/network.md), built from
# network/ with the init's pins (scripts/init-build.sh build --network) into
# the same directory as the join's and installed beside them, in JOIN_DIR,
# in every variant. images/executables.toml and images/init.toml name the
# same path.
NETWORK_BINS = ("nl-network",)
# The programs that aren't in every image, each built from its own crate with
# the init's pins (scripts/init-build.sh build --plugins) into the same
# directory as the join's, and installed in JOIN_DIR like them: those a
# profile may install (its `programs`), and those every profile's
# production image has (PRODUCTION_PROGRAMS). The executables.toml and
# init.toml of whichever installs one name the same path.
PROGRAMS = {
    "nl-credentials": "system/credentials-service",
    "nl-links": "system/links",
    "nl-figures": "system/figures-service",
    "nl-security-relay": "security-relay",
    "nl-net-bridge": "plugins/net-bridge",
    "nl-guest-dhcp": "plugins/guest-dhcp",
    "nl-vm-driver": "plugins/vm-driver",
    "nl-storage-local": "plugins/storage-local-driver",
    "nl-storage-replicated": "plugins/storage-replicated-driver",
    "nl-disk-relay": "plugins/storage-replicated-driver",
    "nl-storage-box": "plugins/storage-box-driver",
    "nl-backup": "plugins/vm-backup",
    "nl-tunnel": "system/tunnel",
    "nl-guest": "plugins/vm-guest",
    "nl-vm-console": "plugins/vm-console",
}
# The features of its crate that a program is built with.
PROGRAM_FEATURES = {"nl-backup": "host", "nl-guest": "felix", "nl-vm-console": "felix"}
# What a joined machine runs in every profile, and nothing else does: the
# production variant's (images/production/), since only that one joins.
PRODUCTION_PROGRAMS = ("nl-credentials", "nl-links", "nl-figures", "nl-security-relay")
# The issuer's seccomp program: allow-all until nl-issuer has a profile of
# its own in images/seccomp/ (#272). Its user, Landlock and its empty
# capability set are what hold it until then.
ISSUER_SECCOMP = "/usr/lib/ninelives/seccomp/issuer.bpf"
# The one line the issuer variant adds to [machine] (init.md, "A fixed role").
ISSUER_ROLE = b'role = "issuer"\n'
# One classic BPF instruction, BPF_RET | BPF_K with SECCOMP_RET_ALLOW: the
# program the test image's probe services name. Its smoke services run
# Felix and felixd under their own profiles (images/seccomp/).
ALLOW_ALL = bytes([0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF, 0x7F])
TEST_SECCOMP = "/usr/lib/ninelives/seccomp/test-allow.bpf"
# The time service's program: allow-all, since chronyd loads its own filter
# (-F 1) and that one limits it, until a profile from #49's traces.
TIME_SECCOMP = "/usr/lib/ninelives/seccomp/time.bpf"
# chronyd's config, in every variant (images/chrony.conf, #59).
CHRONY_CONF = "/etc/chrony/chrony.conf"
# The reviewed kernel config, kernel/resolved/qemu-<arch>.config, where the
# test image's inspector compares /proc/config.gz with it (kernel.md, K4);
# init/src/probe/kernel.rs names the same path, and a unit test keeps them
# equal.
TEST_KERNEL_CONFIG = "/usr/lib/ninelives/test/kernel.config"
RESOLVED = ROOT / "kernel" / "resolved"
# The sysctls kernel/policy.toml sets for the architecture, one
# "name = value" line each, where the test image's inspector reads each back
# from /proc/sys (kernel.md, K6); init/src/probe/kernel.rs names the same path.
TEST_SYSCTLS = "/usr/lib/ninelives/test/sysctl.conf"
POLICY = ROOT / "kernel" / "policy.toml"
# The development shell's program: allow-all too. The shell is a person at
# the serial console of a machine that is never published; its user, group,
# Landlock and the no-root rule are what hold it.
DEV_SECCOMP = "/usr/lib/ninelives/seccomp/dev-shell.bpf"


# Deployment profiles (decision 0015; docs/plugins.md, "Deployment profiles").
# `base` has no file and is today's image byte for byte. Any other profile is
# images/profiles/<name>.toml: the kernel profile it is built with
# (kernel/profiles/<kernel>.toml) and whether the disk has the volumes
# partition and its checksums' room (docs/components/volumes-partition.md).
# NL_PROFILE picks it, base if unset. The host parts of plugins come with the
# plugin bundles; until then a profile names nothing else.
PROFILES_DIR = IMAGES / "profiles"
BASE_PROFILE = {"profile": "base", "kernel": None, "volumes": False, "seal": False, "arch": ["x86_64", "aarch64"],
                "programs": []}
PROFILE_NAME = re.compile(r"[a-z][a-z0-9-]{0,30}")
# The root's templates of the volumes partition's empty XFS, one per size
# (scripts/volumes_templates.py; init/src/volumes.rs reads them there).
VOLUMES_DIR = "/usr/lib/ninelives/volumes"
# Where PID 1 mounts the volumes partition: an empty directory in the root of
# a profile with volumes (init/src/volumes.rs, MOUNT_DIR).
VOLUMES_MOUNT = "/var/lib/ninelives-volumes"
# A profile with seal = true asks PID 1 to seal the volumes partition at the
# first boot (0037; init/src/sealed.rs, SWITCH): this file in the root, with
# SEAL_TEXT.
SEAL_SWITCH = "/usr/lib/ninelives/volumes-sealed"
SEAL_TEXT = b"sealed from the first boot (0037)\n"


def load_profile(name: str, profiles: pathlib.Path = PROFILES_DIR) -> dict:
    """A profile's settings, every key present; base needs no file."""
    if not PROFILE_NAME.fullmatch(name):
        raise ValueError(f"profile {name!r}: lowercase letters, digits and dashes, starting with a letter")
    if name == "base":
        if (profiles / "base.toml").exists():
            raise ValueError("images/profiles/base.toml: base has no file, it is the image with no profile")
        return dict(BASE_PROFILE)
    path = profiles / f"{name}.toml"
    if not path.exists():
        raise ValueError(f"no profile {name!r}: images/profiles/{name}.toml does not exist")
    data = load_toml(path)
    unknown = set(data) - set(BASE_PROFILE)
    if unknown:
        raise ValueError(f"{path.name}: unknown keys {sorted(unknown)}")
    if data.get("profile") != name:
        raise ValueError(f"{path.name}: profile is {data.get('profile')!r}, the file's name says {name!r}")
    kernel = data.get("kernel")
    if kernel is not None and not (ROOT / "kernel" / "profiles" / f"{kernel}.toml").exists():
        raise ValueError(f"{path.name}: kernel profile {kernel!r} has no kernel/profiles/{kernel}.toml")
    if not isinstance(data.get("volumes", False), bool):
        raise ValueError(f"{path.name}: volumes is true or false")
    if not isinstance(data.get("seal", False), bool):
        raise ValueError(f"{path.name}: seal is true or false")
    if data.get("seal", False) and not data.get("volumes", False):
        raise ValueError(f"{path.name}: seal is for a profile with volumes")
    programs = data.get("programs", [])
    own = set(PROGRAMS) - set(PRODUCTION_PROGRAMS)
    if not isinstance(programs, list) or set(programs) - own or len(set(programs)) != len(programs):
        raise ValueError(f"{path.name}: programs lists each of {sorted(own)} it installs at most once")
    arch = data.get("arch", BASE_PROFILE["arch"])
    if not isinstance(arch, list) or not arch or set(arch) - set(BASE_PROFILE["arch"]):
        raise ValueError(f"{path.name}: arch lists the architectures it is built for, of {BASE_PROFILE['arch']}")
    return {**BASE_PROFILE, **data}


def variant_programs(variant: str, profile: dict | None = None) -> list[str]:
    """Which of PROGRAMS an image installs: the production variant's, then
    the profile's (NL_PROFILE's if None), which all its variants have."""
    check_variant(variant)
    profile = profile if profile is not None else target_profile()
    return [*(PRODUCTION_PROGRAMS if variant == "production" else ()), *profile["programs"]]


def profile_dir(profile: dict | None = None, images: pathlib.Path = IMAGES) -> pathlib.Path | None:
    """images/profiles/<name>/, the lists a profile adds to the image's, if
    it has any (base never has): init.toml (services, and [guest]),
    users.toml, production/init.toml and production/users.toml (the
    production variant's only), packages.toml, executables.toml, removals.toml, prune.toml
    and public-keys.toml."""
    profile = profile if profile is not None else target_profile()
    if profile["profile"] == "base":
        return None
    d = images / "profiles" / profile["profile"]
    return d if d.is_dir() else None


def public_keys(target: dict, profile: dict | None = None, images: pathlib.Path = IMAGES) -> list[dict]:
    """images/public-keys.toml's files, and the profile's own public-keys.toml's:
    those its packages bring, which the base image doesn't hold."""
    out = load_for_target(images / "public-keys.toml", target).get("file", [])
    pdir = profile_dir(profile, images)
    if pdir is not None and (pdir / "public-keys.toml").exists():
        out = out + load_for_target(pdir / "public-keys.toml", target).get("file", [])
    return out


def target_profile() -> dict:
    """The profile of this build: NL_PROFILE, base if unset. A profile not
    built for NL_ARCH is refused."""
    try:
        profile = load_profile(os.environ.get("NL_PROFILE") or "base", PROFILES_DIR)
    except ValueError as e:
        raise SystemExit(f"NL_PROFILE: {e}") from None
    if target_arch() not in profile["arch"]:
        raise SystemExit(f"NL_PROFILE: {profile['profile']} is built for {profile['arch']}, not {target_arch()}")
    return profile


def parse_lan_guests(raw: str) -> list[str]:
    """Parse comma-separated IPv4 CIDRs for [lan].guests (off when empty).

    Matches init/src/config.rs (`Net::read` and `parse_nets`): canonical IPv4
    networks of /8 to /32 with no host bits set and no duplicates.
    """
    text = raw.strip()
    if not text:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in text.split(","):
        item = part.strip()
        if not item:
            raise ValueError("empty entry in guest LAN CIDR list")
        if "/" not in item:
            raise ValueError(f"`{item}` is not an IPv4 network of /8 to /32 with no bits after its prefix")
        _, prefix_str = item.split("/", 1)
        if not prefix_str.isascii() or not prefix_str.isdigit() or (len(prefix_str) > 1 and prefix_str.startswith("0")):
            raise ValueError(f"`{item}` is not an IPv4 network of /8 to /32 with no bits after its prefix")
        try:
            net = ipaddress.IPv4Network(item, strict=True)
        except ValueError:
            raise ValueError(
                f"`{item}` is not an IPv4 network of /8 to /32 with no bits after its prefix"
            ) from None
        if not (8 <= net.prefixlen <= 32) or str(net) != item:
            raise ValueError(f"`{item}` is not an IPv4 network of /8 to /32 with no bits after its prefix")
        if item in seen:
            raise ValueError(f"`{item}` listed twice")
        seen.add(item)
        out.append(item)
    return out


def target_lan_guests() -> list[str]:
    """Optional guest LAN ranges from NL_LAN_GUESTS (off/empty by default, #583)."""
    try:
        return parse_lan_guests(os.environ.get("NL_LAN_GUESTS", ""))
    except ValueError as e:
        raise SystemExit(f"NL_LAN_GUESTS: {e}") from None


def volumes_sizes(target: dict) -> tuple[int, int]:
    """The volumes partition and the empty one after it, in MiB: the target's
    volumes_mib, at least 512 (the smallest template), and 1% of it rounded
    up to a MiB, the room for dm-integrity's checksums later (0033)."""
    mib = target["sizes"].get("volumes_mib")
    if not isinstance(mib, int) or mib < 512:
        raise ValueError(f"the target's volumes_mib is {mib!r}, at least 512 for the smallest template")
    return mib, -(-mib // 100)


def budget_for(arch: str, profile: dict, budget: dict | None = None) -> dict[str, int]:
    """images/budget.toml's limits for arch, with the profile's own table
    ([<arch>.<profile>]) over them where it has one: a profile with a kernel
    of its own has a larger kernel image."""
    table = (budget if budget is not None else load_toml(IMAGES / "budget.toml"))[arch]
    limits = {k: v for k, v in table.items() if not isinstance(v, dict)}
    own = table.get(profile["profile"], {})
    if not isinstance(own, dict) or set(own) - set(limits):
        raise ValueError(f"budget.toml: [{arch}.{profile['profile']}] may only change {sorted(limits)}")
    return {**limits, **own}


def kernel_resolved(arch: str, profile: dict, resolved: pathlib.Path | None = None) -> pathlib.Path:
    """The reviewed kernel config a profile's image is built from."""
    resolved = resolved or RESOLVED
    kernel = profile["kernel"]
    return resolved / (f"qemu-{arch}.config" if kernel is None else f"qemu-{kernel}-{arch}.config")


def check_variant(variant: str) -> None:
    if variant not in VARIANTS:
        raise ValueError(f"unknown variant {variant!r}, not one of {', '.join(VARIANTS)}")


def variant_dir(variant: str, images: pathlib.Path = IMAGES) -> pathlib.Path | None:
    """The directory of a variant's additions: images/<variant>/. The
    production image's are what a machine that joins runs (the join, #5)."""
    check_variant(variant)
    return images / variant


# The roles of a service that runs on every machine the join makes.
EVERY_ROLE = b'roles = ["core", "storage", "worker"]'


def fix_issuer_role(config: bytes) -> bytes:
    """config with `role = "issuer"` as the first key of its [machine]
    table, which must hold no role already: the issuer variant's fixed role
    (init.md, "A fixed role")."""
    lines = config.splitlines(keepends=True)
    heads = [i for i, line in enumerate(lines) if line.strip() == b"[machine]"]
    if len(heads) != 1:
        raise ValueError(f"images/init.toml has {len(heads)} [machine] tables, not one")
    if "role" in tomllib.loads(config.decode("utf-8"))["machine"]:
        raise ValueError("images/init.toml's [machine] already has a role")
    # The base config's services run on every machine, so on the issuer's
    # they run on its one role, which the init requires of every service
    # there (init.md, "A fixed role").
    for i, line in enumerate(lines):
        if line.startswith(b"roles = ") and line.strip() != EVERY_ROLE:
            raise ValueError(f"images/init.toml: a service with {line.strip().decode()} cannot run on the issuer; "
                             f"the base config's services are for every role")
        if line.strip() == EVERY_ROLE:
            lines[i] = b'roles = ["issuer"]\n'
    lines.insert(heads[0] + 1, ISSUER_ROLE)
    return b"".join(lines)


# Per-architecture UEFI firmware directory, substituted into profile init.toml
# Landlock paths (`{firmware_dir}`).
FIRMWARE_DIRS = {"x86_64": "/usr/share/OVMF", "aarch64": "/usr/share/AAVMF"}


def with_lan_guests(config: bytes, guests: list[str]) -> bytes:
    """Append `[lan]` with `guests` to an init config when enabled (#583).

    Returns `config` unchanged when `guests` is empty (off by default). When
    `[guest]` is also present, every range must lie inside `guest.machines`,
    matching init/src/config.rs (`check_network`).
    """
    if not guests:
        return config
    parsed_guests = parse_lan_guests(",".join(guests))
    doc = tomllib.loads(config.decode("utf-8"))
    if "lan" in doc:
        raise ValueError("init config already has a [lan] table")
    guest = doc.get("guest")
    if isinstance(guest, dict) and "machines" in guest:
        machines = [ipaddress.IPv4Network(m, strict=True) for m in guest["machines"]]
        for item in parsed_guests:
            net = ipaddress.IPv4Network(item, strict=True)
            if not any(net.subnet_of(m) for m in machines):
                raise ValueError(f"{item} is no part of a network that `guest.machines` lists")
    items = ", ".join(f'"{g}"' for g in parsed_guests)
    block = f"\n# Guests on the machines' own network (volumes-and-networks.md, \"LAN: how\").\n[lan]\nguests = [{items}]\n".encode()
    return config.rstrip(b"\n") + b"\n" + block


def variant_init_config(variant: str, images: pathlib.Path = IMAGES, profile: dict | None = None,
                        arch: str | None = None, lan_guests: list[str] | None = None) -> bytes:
    """The init's config for a variant: images/init.toml, and for the test,
    development and issuer variants their own init.toml after it, which may
    hold only services. Then the profile's (NL_PROFILE's if None), which may
    hold services and the guests' [guest] table, and for the production
    variant its production/init.toml. Only the development variant may have a `console`
    service, and it must have exactly one. The issuer variant's machine
    also has the fixed role `issuer`. When `lan_guests` (or `NL_LAN_GUESTS`
    when None) is non-empty, appends `[lan].guests` (off by default, #583)."""
    arch = arch or target_arch()
    extra_dir = variant_dir(variant, images)
    config = (images / "init.toml").read_bytes()
    if variant == "issuer":
        config = fix_issuer_role(config)
    if extra_dir is not None:
        extra = (extra_dir / "init.toml").read_bytes()
        keys = set(tomllib.loads(extra.decode("utf-8")))
        if keys - {"service"}:
            raise ValueError(f"images/{variant}/init.toml may hold only [[service]] tables, not {sorted(keys - {'service'})}")
        config = config.rstrip(b"\n") + b"\n\n" + extra
    pdir = profile_dir(profile, images)
    # The profile's own, for every variant ([guest] and services), then its
    # production/ ones for the production variant only: a joined machine's
    # services, which need the join's role and values.
    for f in ([] if pdir is None else [pdir / "init.toml"] + ([pdir / "production" / "init.toml"] if variant == "production" else [])):
        if not f.exists():
            continue
        extra = (f.read_bytes()
                 .replace(b"{arch}", arch.encode("ascii"))
                 .replace(b"{firmware_dir}", FIRMWARE_DIRS[arch].encode("ascii")))
        keys = set(tomllib.loads(extra.decode("utf-8")))
        if keys - {"service", "guest"}:
            raise ValueError(f"{f.relative_to(images)} may hold only [[service]] and [guest], not {sorted(keys - {'service', 'guest'})}")
        # A service of the profile's with the name of one already there takes
        # its place, as nl-figures' on a compute worker does the base worker's.
        names = [s.get("name") for s in tomllib.loads(extra.decode("utf-8")).get("service", [])]
        config = without_services(config, [n for n in names if n is not None])
        config = config.rstrip(b"\n") + b"\n\n" + extra
    config = with_lan_guests(config, target_lan_guests() if lan_guests is None else lan_guests)
    config = with_join_env(config)
    consoles = [s.get("name") for s in tomllib.loads(config.decode("utf-8")).get("service", [])
                if s.get("console", False) is not False]
    if variant != "development" and consoles:
        # The serial shell's service (init.md, "The config").
        raise ValueError(f"a {variant} image may have no `console` service, not {consoles}")
    if variant == "development" and len(consoles) != 1:
        raise ValueError(f"a development image has exactly one `console` service, not {consoles}")
    # PID 1 refuses init.toml files larger than 65536 bytes (init/src/config.rs
    # MAX_BYTES). Source TOML files carry extensive documentation comments, so
    # drop comment-only lines when an assembled profile exceeds that cap and
    # verify the parsed config is unchanged.
    if len(config) > 65536:
        before = tomllib.loads(config.decode("utf-8"))
        compact = b"\n".join(
            line for line in config.split(b"\n")
            if line.strip() and not line.lstrip().startswith(b"#")
        ) + b"\n"
        if tomllib.loads(compact.decode("utf-8")) != before:
            raise ValueError("stripping comments changed the parsed init.toml")
        config = compact
    return config


def without_services(config: bytes, names: list[str]) -> bytes:
    """config without the [[service]] tables of those names that it has, each
    with the comment above it, its [service.*] tables and the blank lines
    after it. A table is cut from its header to the next header; the comment
    lines right above a header are that table's. Anything else is refused:
    the cut must leave the same config less exactly those services."""
    lines = config.split(b"\n")
    heads = [i for i, line in enumerate(lines) if line.startswith(b"[")]
    # Where each table starts, its comment included.
    starts = []
    for h in heads:
        s = h
        while s > 0 and lines[s - 1].startswith(b"#"):
            s -= 1
        starts.append(s)
    drop = set()
    for n, h in enumerate(heads):
        if lines[h].strip() != b"[[service]]":
            continue
        end = len(lines)
        for m in range(n + 1, len(heads)):
            if not lines[heads[m]].startswith(b"[service."):
                end = starts[m]
                break
        text = b"\n".join(lines[h:end]).decode("utf-8")
        name = tomllib.loads(text).get("service", [{}])[0].get("name")
        if name in names:
            drop.update(range(starts[n], end))
    kept = b"\n".join(line for i, line in enumerate(lines) if i not in drop)
    before = tomllib.loads(config.decode("utf-8")).get("service", [])
    after = tomllib.loads(kept.decode("utf-8")).get("service", [])
    if [s for s in before if s.get("name") not in names] != after:
        raise ValueError(f"the services {names} could not be cut out of the config by themselves")
    return kept


JOIN_ENV_FLAG = "--join-env"


def with_join_env(config: bytes) -> bytes:
    """config with the join's `--join-env` as the union of the services'
    join_env, in byte order, as init check holds it to (init.md, "The
    config"). A profile's services take names the variant's own may not,
    so the join's list is written from the whole config. A config whose
    join takes no --join-env, or with no join, is returned as it is."""
    services = tomllib.loads(config.decode("utf-8")).get("service", [])
    joins = [s for s in services if s.get("first_boot")]
    if len(joins) != 1 or JOIN_ENV_FLAG not in joins[0].get("exec", []):
        return config
    exec_ = joins[0]["exec"]
    old = exec_[exec_.index(JOIN_ENV_FLAG) + 1]
    names = sorted({n for s in services for n in s.get("join_env", [])}, key=str.encode)
    new = ",".join(names)
    if new == old:
        return config
    needle = f'"{JOIN_ENV_FLAG}", "{old}"'.encode()
    if config.count(needle) != 1:
        raise ValueError(f"the join's {JOIN_ENV_FLAG} list is not written once as {needle.decode()!r}")
    return config.replace(needle, f'"{JOIN_ENV_FLAG}", "{new}"'.encode())


def variant_users(variant: str, images: pathlib.Path = IMAGES, profile: dict | None = None) -> dict:
    """images/users.toml, and for the other variants their
    own users.toml's users and groups after its own, then the profile's,
    and for the production variant the profile's production/users.toml."""
    users = load_toml(images / "users.toml")
    pdir = profile_dir(profile, images)
    pdirs = [] if pdir is None else [pdir] + ([pdir / "production"] if variant == "production" else [])
    for d in (variant_dir(variant, images), *pdirs):
        if d is None or not (d / "users.toml").exists():
            continue
        extra = load_toml(d / "users.toml")
        if set(extra) - {"user", "group", "uid_range"}:
            raise ValueError(f"{d.name}/users.toml may hold only [[user]], [[group]] and [[uid_range]] tables")
        users["user"] = users["user"] + extra.get("user", [])
        users["group"] = users["group"] + extra.get("group", [])
        users["uid_range"] = users.get("uid_range", []) + extra.get("uid_range", [])
    return users


# A child pool's uids (decision 0017; init/src/config/pool.rs): above every
# named user and below 2^31, and its group named for its service.
POOL_UID_MIN = 65_536
POOL_UID_MAX = 0x7FFF_FFFF
POOL_GROUP_SUFFIX = "-pool"
UID_RANGE_KEYS = {"first", "count", "gid", "service", "requirement"}


def uid_range_problems(users: dict, config: dict) -> list[str]:
    """users.toml's [[uid_range]] entries against themselves, the named
    users and the init config's pools (image.md, "Only allowed users and
    groups"): well formed, apart, holding no named user, with a group named
    for the service, and one range for each pool with the same numbers."""
    out = []
    ranges = users.get("uid_range", [])
    groups = {g["gid"]: g["name"] for g in users.get("group", [])}
    seen: list[tuple[int, int, str]] = []
    for i, r in enumerate(ranges):
        at = f"users: uid_range {r.get('service', i)}"
        if set(r) != UID_RANGE_KEYS:
            out.append(f"{at} must have exactly {sorted(UID_RANGE_KEYS)}")
            continue
        first, count = r["first"], r["count"]
        if not (isinstance(first, int) and isinstance(count, int) and 1 <= count
                and POOL_UID_MIN <= first and first + count - 1 <= POOL_UID_MAX):
            out.append(f"{at} must lie within {POOL_UID_MIN} to {POOL_UID_MAX}")
            continue
        for start, end, other in seen:
            if first < end and start < first + count:
                out.append(f"{at} overlaps {other}'s")
        seen.append((first, first + count, r["service"]))
        for u in users.get("user", []):
            if first <= u["uid"] < first + count:
                out.append(f"{at} holds the named user {u['name']}")
        want = r["service"] + POOL_GROUP_SUFFIX
        if groups.get(r["gid"]) != want:
            out.append(f"{at}: gid {r['gid']} must be the group {want}")
        if not str(r["requirement"]).strip():
            out.append(f"{at} needs a requirement")
    pools = {s["name"]: s["children"] for s in config.get("service", []) if "children" in s}
    by_service = {r.get("service"): r for r in ranges}
    for name, pool in pools.items():
        r = by_service.get(name)
        uids = pool.get("uids", {})
        if r is None:
            out.append(f"users: service {name} has a pool and no uid_range")
        elif (r.get("first"), r.get("count"), r.get("gid")) != (uids.get("first"), uids.get("count"), pool.get("gid")):
            out.append(f"users: uid_range {name} is not its pool's uids and gid in the init config")
    for name in by_service:
        if name not in pools:
            out.append(f"users: uid_range {name} is for no service's pool")
    return out


def variant_files(variant: str, arch: str | None = None, resolved: pathlib.Path = RESOLVED,
                  images: pathlib.Path = IMAGES, profile: dict | None = None) -> dict[str, bytes]:
    """The files a variant adds to the root beyond the init's config and the
    users, by path, for arch (the build's if None): the seccomp program of
    every service whose `seccomp` names one of images/seccomp/'s profiles,
    compiled for arch (init.md, "Service profiles"). The test image adds
    its probes' allow-all program, and the reviewed kernel config of the
    profile (base if None) and policy.toml's sysctls for arch."""
    check_variant(variant)
    arch = arch or target_arch()
    profile = profile if profile is not None else target_profile()
    config = tomllib.loads(variant_init_config(variant, images, profile, arch=arch).decode("utf-8"))
    files = image_seccomp.programs_for(config, arch, images / "seccomp")
    if variant == "test":
        kernel_config = kernel_resolved(arch, profile, resolved)
        files |= {TEST_SECCOMP: ALLOW_ALL, TEST_KERNEL_CONFIG: kernel_config.read_bytes(),
                  TEST_SYSCTLS: policy_sysctls(arch)}
    files |= {"development": {DEV_SECCOMP: ALLOW_ALL}, "issuer": {ISSUER_SECCOMP: ALLOW_ALL}}.get(variant, {})
    files |= {TIME_SECCOMP: ALLOW_ALL, CHRONY_CONF: (images / "chrony.conf").read_bytes()}
    return files


def policy_sysctls(arch: str, policy: pathlib.Path = POLICY) -> bytes:
    """kernel/policy.toml's sysctls for arch, common and the architecture's
    own, as "name = value" lines in name order."""
    sysctl = check_kernel_config.load_policy(policy, arch).sysctl
    for name, value in sysctl.items():
        if not re.fullmatch(r"[a-z0-9_]+(\.[a-z0-9_]+)+", name) or not re.fullmatch(r"[0-9]+", value):
            raise ValueError(f"{policy}: sysctl {name!r} = {value!r} is not a dotted name and a number")
    return "".join(f"{k} = {v}\n" for k, v in sorted(sysctl.items())).encode()


def _variant_list(variant: str, name: str, table: str, images: pathlib.Path, target: dict | None,
                  profile: dict | None = None) -> list[dict]:
    """A list from images/NAME, then the variant's own NAME's, if it has one,
    each filled in for the target if one is given. The development variant
    adds packages and executables (the shell), the issuer and production ones
    executables only (nl-issuer, PRODUCTION_PROGRAMS), which are no packages;
    the test image's services run the init itself."""
    check_variant(variant)
    load = (lambda p: load_for_target(p, target)) if target is not None else load_toml
    out = load(images / name).get(table, []) if (images / name).exists() else []
    adds = {"development": ("packages.toml", "executables.toml"), "issuer": ("packages.toml", "executables.toml"),
            "production": ("executables.toml",)}
    if name in adds.get(variant, ()) and (images / variant / name).exists():
        extra = load(images / variant / name)
        if set(extra) - {table}:
            raise ValueError(f"images/{variant}/{name} may hold only [[{table}]] tables")
        out = out + extra.get(table, [])
    pdir = profile_dir(profile, images)
    if pdir is not None and (pdir / name).exists():
        extra = load(pdir / name)
        if set(extra) - {table}:
            raise ValueError(f"{pdir.name}/{name} may hold only [[{table}]] tables")
        out = out + extra.get(table, [])
    return out


def variant_packages(variant: str, images: pathlib.Path = IMAGES, profile: dict | None = None,
                     arch: str | None = None) -> list[dict]:
    """The packages a variant's root keeps for arch (the build's if None):
    images/packages.toml, the development shell's, and the profile's (NL_PROFILE's if None)."""
    return for_arch(_variant_list(variant, "packages.toml", "package", images, None, profile), arch or target_arch())


def all_profiles(images: pathlib.Path = IMAGES) -> list[dict]:
    """base and every profile in images/profiles/."""
    names = sorted(p.stem for p in (images / "profiles").glob("*.toml")) if (images / "profiles").is_dir() else []
    return [dict(BASE_PROFILE)] + [load_profile(n, images / "profiles") for n in names]


def every_root_package(arch: str | None = None, images: pathlib.Path = IMAGES) -> list[dict]:
    """Every package any variant of any profile built for arch (the build's
    if None) keeps, each name once: the roots that architecture's lock
    resolves the root's set from."""
    arch = arch or target_arch()
    seen: dict[str, dict] = {}
    for profile in (p for p in all_profiles(images) if arch in p["arch"]):
        for variant in VARIANTS:
            for p in variant_packages(variant, images, profile, arch=arch):
                seen.setdefault(p["name"], p)
    return list(seen.values())


def variant_executables(variant: str, target: dict, images: pathlib.Path = IMAGES, profile: dict | None = None) -> list[dict]:
    """The executables a variant's root may hold, for the target."""
    return _variant_list(variant, "executables.toml", "executable", images, target, profile)


def variant_removals(variant: str, removals: dict[str, str], images: pathlib.Path = IMAGES,
                     profile: dict | None = None, arch: str | None = None) -> dict[str, str]:
    """rootfs/removals.toml's packages, and the profile's own removals.toml's
    (what its packages pull in and its root doesn't need), less the ones the
    variant or the profile keeps: the development image keeps dash, which
    every other image removes, and the compute image keeps libraries QEMU
    links that the base image removes."""
    arch = arch or target_arch()
    pdir = profile_dir(profile, images)
    if pdir is not None and (pdir / "removals.toml").exists():
        removals = {**removals, **load_removals(pdir / "removals.toml", arch=arch)}
    kept = {p["name"] for p in variant_packages(variant, images, profile, arch=arch)}
    return {n: r for n, r in removals.items() if n not in kept}


def profile_prune(target: dict, profile: dict | None = None, images: pathlib.Path = IMAGES) -> list[dict]:
    """The profile's own prune.toml: files of its packages its root doesn't
    need, in rootfs/prune.toml's format."""
    pdir = profile_dir(profile, images)
    if pdir is None or not (pdir / "prune.toml").exists():
        return []
    return load_for_target(pdir / "prune.toml", target).get("prune", [])


def variant_shells(variant: str, target: dict, images: pathlib.Path = IMAGES) -> tuple[set[str], set[str]]:
    """The shell's executable paths and packages that a variant may hold
    despite the ban on shells: those marked `shell = true`, which only the
    development variant's lists may do."""
    paths = {e["path"] for e in variant_executables(variant, target, images) if e.get("shell") is True}
    packages = {p["name"] for p in variant_packages(variant, images, arch=target.get("architecture")) if p.get("shell") is True}
    if variant != "development" and (paths or packages):
        raise ValueError(f"only the development variant may mark a shell, not {variant}: {sorted(paths | packages)}")
    return paths, packages

# The architectures the image builds for, and Debian's name for each.
DEB_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}


def target_arch() -> str:
    """The architecture of this build: NL_ARCH, x86_64 if unset.

    Builds are native, so it is also the architecture of the machine the
    scripts run on (the kernel is the exception: it is cross-built on x86_64).
    """
    arch = os.environ.get("NL_ARCH") or "x86_64"
    if arch not in DEB_ARCH:
        raise SystemExit(f"NL_ARCH={arch!r}: not one of {sorted(DEB_ARCH)}")
    return arch


def lock_path(arch: str | None = None) -> pathlib.Path:
    """images/debian.lock for x86_64, images/debian-ARCH.lock for the others."""
    arch = arch or target_arch()
    return IMAGES / ("debian.lock" if arch == "x86_64" else f"debian-{arch}.lock")


def target_path(arch: str | None = None) -> pathlib.Path:
    return IMAGES / f"qemu-{arch or target_arch()}" / "target.toml"


def arch_section(section: dict, arch: str) -> dict:
    """A pin section as one architecture sees it.

    The keys directly in the section are x86_64's; a sub-table named for
    another architecture overrides them.
    """
    base = {k: v for k, v in section.items() if k not in DEB_ARCH}
    return {**base, **section.get(arch, {})} if arch != "x86_64" else base


def for_arch(entries: list[dict], arch: str) -> list[dict]:
    """The entries of an allowlist that apply to this architecture (no `arches` means all)."""
    return [e for e in entries if arch in e.get("arches", DEB_ARCH)]


def load_for_target(path: pathlib.Path, target: dict) -> dict:
    """An allowlist whose paths hold {triplet} and {ld_so}, filled in for the target."""
    text = path.read_text(encoding="utf-8").replace("{triplet}", target["triplet"]).replace("{ld_so}", target["ld_so"])
    return tomllib.loads(text)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# The boot splash (docs/components/image.md, "The boot splash"). The stub
# draws it centred and unscaled, and draws nothing if it is larger than the
# display mode, so it must fit the smallest mode firmware offers.
SPLASH = ROOT / "boot" / "splash.bmp"
SPLASH_META = ROOT / "boot" / "splash.toml"
SPLASH_MAX = (640, 480)


def read_splash() -> tuple[pathlib.Path, bytes, dict]:
    """boot/splash.bmp, its bytes and boot/splash.toml."""
    return SPLASH, SPLASH.read_bytes(), load_toml(SPLASH_META)


def splash_problems(data: bytes, meta: dict) -> list[str]:
    """Why these bytes are not the recorded splash, or not a BMP the stub
    draws exactly: 24 bits, uncompressed, bottom-up, no palette or extras."""
    out = []
    if hashlib.sha256(data).hexdigest() != meta["sha256"]:
        out.append(f"splash: SHA-256 is not the one in {SPLASH_META.relative_to(ROOT)}")
    if len(data) < 54 or data[:2] != b"BM":
        return out + ["splash: not a BMP file"]
    size, _, _, offbits = struct.unpack_from("<IHHI", data, 2)
    hsize, w, h, planes, bpp, comp, isize, xppm, yppm, used, important = struct.unpack_from("<IiiHHIIiiII", data, 14)
    stride = (w * 3 + 3) & ~3 if w > 0 else 0
    if (hsize, planes, bpp, comp, xppm, yppm, used, important, offbits) != (40, 1, 24, 0, 0, 0, 0, 0, 54):
        out.append("splash: not a plain 24-bit uncompressed BMP with a BITMAPINFOHEADER")
    if (w, h) != (meta["width"], meta["height"]):
        out.append(f"splash: {w} x {h} pixels, not the recorded {meta['width']} x {meta['height']}")
    if not (0 < w <= SPLASH_MAX[0] and 0 < h <= SPLASH_MAX[1]):
        out.append(f"splash: {w} x {h} does not fit a {SPLASH_MAX[0]} x {SPLASH_MAX[1]} display, where the stub would draw nothing")
    if size != len(data) or isize != stride * abs(h) or len(data) != 54 + stride * abs(h):
        out.append("splash: the BMP's sizes do not match its length")
    return out


def download(url: str, dest: pathlib.Path, attempts: int = 5) -> None:
    """Fetch url to dest. The caller verifies the bytes; nothing here trusts them."""
    if not url.startswith("https://") and not url.startswith("http://snapshot.debian.org/"):
        raise ValueError(f"refusing to download {url}")
    dest.parent.mkdir(parents=True, exist_ok=True)
    part = dest.with_name(dest.name + ".part")
    for n in range(attempts):
        try:
            with urllib.request.urlopen(url, timeout=120) as r, part.open("wb") as f:
                while chunk := r.read(1 << 20):
                    f.write(chunk)
            part.rename(dest)
            return
        except OSError:
            if n == attempts - 1:
                raise
            time.sleep(2 * (n + 1))


# ---------------------------------------------------------------------------
# Debian metadata


def parse_deb822(text: str) -> list[dict[str, str]]:
    """Paragraphs of a control-style file. Continuation lines are joined with newlines."""
    out, cur, key = [], {}, None
    for line in text.split("\n"):
        if not line.strip():
            if cur:
                out.append(cur)
            cur, key = {}, None
        elif line[0] in " \t":
            if key is None:
                raise ValueError("continuation line before a field")
            cur[key] += "\n" + line.strip()
        else:
            key, _, value = line.partition(":")
            cur[key] = value.strip()
    if cur:
        out.append(cur)
    return out


def verify_inrelease(path: pathlib.Path, keys: pathlib.Path, fprs: set[str]) -> str:
    """The signed text of an InRelease, only if a pinned key signed it.

    The text comes from gpgv's own output, so what is parsed is exactly what
    was signed and not whatever surrounds the signature block.
    """
    with tempfile.TemporaryDirectory() as d:
        keyring = pathlib.Path(d) / "keyring.gpg"
        keyring.write_bytes(b"".join(dearmor(p.read_text(encoding="ascii")) for p in sorted(keys.glob("*.asc"))))
        out = pathlib.Path(d) / "release"
        r = subprocess.run(
            ["gpgv", "--status-fd", "1", "--keyring", str(keyring), "--output", str(out), str(path)],
            capture_output=True, text=True,
        )
        signers, bad = valid_signers(r.stdout)
        # InRelease carries several signatures; some are by keys that are not
        # pinned (the previous release's). Those are ignored. A bad signature
        # by any key, or no valid one from a pinned key, fails.
        bad = [b for b in bad if b.split()[1] not in ("NO_PUBKEY", "ERRSIG")]
        if bad:
            raise ValueError(f"{path.name}: gpgv reported {' | '.join(bad)}")
        if not signers & fprs:
            raise ValueError(f"{path.name}: signed by {sorted(signers)}, none of them pinned in images/keys/debian/fingerprints")
        if not out.exists():
            raise ValueError(f"{path.name}: gpgv wrote no signed text ({r.stderr.strip()})")
        return out.read_text(encoding="utf-8")


def release_hashes(release_text: str) -> dict[str, tuple[str, int]]:
    """path -> (sha256, size) from a Release file's SHA256 block."""
    para = parse_deb822(release_text)[0]
    hashes = {}
    for line in para.get("SHA256", "").split("\n"):
        parts = line.split()
        if len(parts) == 3:
            hashes[parts[2]] = (parts[0], int(parts[1]))
    return hashes


def parse_packages(text: str) -> dict[str, dict[str, str]]:
    """Name -> stanza. Two stanzas for one name keep the higher version."""
    out: dict[str, dict[str, str]] = {}
    for p in parse_deb822(text):
        name = p["Package"]
        if name not in out or vercmp(p["Version"], out[name]["Version"]) > 0:
            out[name] = p
    return out


def _order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _vercmp_part(a: str, b: str) -> int:
    while a or b:
        i = 0
        # Non-digit prefix.
        while (i < len(a) and not a[i].isdigit()) or (i < len(b) and not b[i].isdigit()):
            ca = _order(a[i]) if i < len(a) and not a[i].isdigit() else 0
            cb = _order(b[i]) if i < len(b) and not b[i].isdigit() else 0
            if ca != cb:
                return -1 if ca < cb else 1
            i += 1
        a, b = a[i:], b[i:]
        i = j = 0
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        na, nb = int(a[:i] or 0), int(b[:j] or 0)
        if na != nb:
            return -1 if na < nb else 1
        a, b = a[i:], b[j:]
    return 0


def _split_version(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, v = v.split(":", 1)
        epoch = int(e)
    rev = ""
    if "-" in v:
        v, rev = v.rsplit("-", 1)
    return epoch, v, rev


def vercmp(a: str, b: str) -> int:
    """dpkg's version order: -1, 0 or 1."""
    ea, ua, ra = _split_version(a)
    eb, ub, rb = _split_version(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _vercmp_part(ua, ub) or _vercmp_part(ra, rb)


def dep_alternatives(field: str) -> list[list[str]]:
    """'a (>= 1) | b, c:any' -> [['a', 'b'], ['c']]: package names only."""
    out = []
    for group in field.split(","):
        names = []
        for alt in group.split("|"):
            m = re.match(r"\s*([a-z0-9][a-z0-9+.-]*)", alt)
            if m:
                names.append(m.group(1))
        if names:
            out.append(names)
    return out


def provides(stanza: dict[str, str]) -> list[str]:
    return [m.group(1) for part in stanza.get("Provides", "").split(",") if (m := re.match(r"\s*([a-z0-9][a-z0-9+.-]*)", part))]


# ---------------------------------------------------------------------------
# .deb files and ELF files


class Member:
    """One path a package or archive puts in the root."""

    def __init__(self, path: str, kind: str, mode: int, sha256: str = "", link: str = ""):
        self.path, self.kind, self.mode, self.sha256, self.link = path, kind, mode, sha256, link

    def as_dict(self) -> dict:
        d = {"type": self.kind, "mode": self.mode}
        if self.sha256:
            d["sha256"] = self.sha256
        if self.link:
            d["link"] = self.link
        return d


def read_ar(data: bytes) -> dict[str, bytes]:
    if data[:8] != b"!<arch>\n":
        raise ValueError("not an ar archive")
    out, pos = {}, 8
    while pos < len(data):
        header = data[pos:pos + 60]
        if len(header) < 60 or header[58:60] != b"`\n":
            raise ValueError("bad ar header")
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        pos += 60
        out[name] = data[pos:pos + size]
        pos += size + (size & 1)
    return out


def deb_copyright(path: pathlib.Path, name: str) -> tuple[str | None, str | None]:
    """A .deb's usr/share/doc/NAME/copyright as text, or where that directory links.

    Returns (text, None) when the package has its own copyright file, (None,
    target) when its doc directory is a symlink (many library packages share
    their source package's), and (None, None) when it has neither. The image
    keeps no documentation (rootfs/mkosi.conf, WithDocs=no), so the license
    record comes from the verified .deb, not the root.
    """
    import io
    import tarfile

    data = read_ar(path.read_bytes()).get("data.tar.xz")
    if data is None:
        raise ValueError(f"{path.name}: no data.tar.xz member")
    doc, copyright_ = f"/usr/share/doc/{name}", f"/usr/share/doc/{name}/copyright"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tar:
        for m in tar:
            p = posixpath.normpath("/" + m.name)
            if p == doc and m.issym():
                return None, posixpath.basename(posixpath.normpath(m.linkname))
            if p == copyright_ and m.isreg():
                return tar.extractfile(m).read().decode("utf-8", "replace"), None
    return None, None


def dep5_licenses(text: str) -> list[str]:
    """The License expressions of a machine-readable Debian copyright file's Files paragraphs.

    A file that is not in the machine-readable format gives [], so its
    licenses are recorded as unknown rather than guessed.
    """
    try:
        paras = parse_deb822("\n".join(ln for ln in text.replace("\r", "").split("\n") if not ln.startswith("#")))
    except ValueError:
        return []
    if not paras or "copyright-format" not in paras[0].get("Format", ""):
        return []
    out = {p["License"].split("\n")[0].strip() for p in paras if "Files" in p and p.get("License", "").strip()}
    return sorted(out)


def deb_members(path: pathlib.Path) -> list[Member]:
    """Every path in a .deb's data archive with its type and SHA-256.

    Only xz-compressed data archives are read: Debian 13 ships those, and
    anything else is not what the lock was made from.
    """
    import io
    import tarfile

    parts = read_ar(path.read_bytes())
    data = parts.get("data.tar.xz")
    if data is None:
        raise ValueError(f"{path.name}: no data.tar.xz member (found {sorted(parts)})")
    out: dict[str, Member] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:xz") as tar:
        for m in tar:
            p = posixpath.normpath("/" + m.name)
            mode = m.mode & 0o7777
            if m.isdir():
                out[p] = Member(p, "dir", mode)
            elif m.isreg():
                out[p] = Member(p, "file", mode, hashlib.sha256(tar.extractfile(m).read()).hexdigest())
            elif m.issym():
                out[p] = Member(p, "symlink", 0o777, link=m.linkname)
            elif m.islnk():
                target = posixpath.normpath("/" + m.linkname)
                src = out.get(target)
                if src is None or src.kind != "file":
                    raise ValueError(f"{path.name}: hard link {m.name} to {m.linkname} has no file before it")
                out[p] = Member(p, "file", src.mode, src.sha256)
            else:
                raise ValueError(f"{path.name}: {m.name} is a device, FIFO or other special file")
    return list(out.values())


class Elf:
    """Just enough of an ELF64 file for the image checks."""

    PT_LOAD, PT_DYNAMIC, PT_GNU_STACK = 1, 2, 0x6474E551

    def __init__(self, data: bytes):
        import struct

        if data[:4] != b"\x7fELF":
            raise ValueError("not ELF")
        if data[4] != 2 or data[5] != 1:
            raise ValueError("not 64-bit little-endian ELF")
        self.type, self.machine = struct.unpack_from("<HH", data, 16)
        phoff = struct.unpack_from("<Q", data, 32)[0]
        phentsize, phnum = struct.unpack_from("<HH", data, 54)
        self.segments = []
        for i in range(phnum):
            p_type, p_flags, p_off, _va, _pa, p_filesz, _memsz, _al = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
            self.segments.append((p_type, p_flags, p_off, p_filesz, _va))
        self.executable_stack = any(s[0] == self.PT_GNU_STACK and s[1] & 1 for s in self.segments)
        self.writable_executable = any(s[0] == self.PT_LOAD and s[1] & 1 and s[1] & 2 for s in self.segments)
        self.needed = self._needed(data, struct)

    def _needed(self, data: bytes, struct) -> list[str]:
        dyn = next((s for s in self.segments if s[0] == self.PT_DYNAMIC), None)
        if dyn is None:
            return []
        shoff = struct.unpack_from("<Q", data, 40)[0]
        shentsize, shnum = struct.unpack_from("<HH", data, 58)
        strtab_off = None
        # DT_STRTAB is a virtual address; map it through the PT_LOAD segments.
        entries = []
        off = dyn[2]
        while off + 16 <= len(data):
            tag, val = struct.unpack_from("<qQ", data, off)
            if tag == 0:
                break
            entries.append((tag, val))
            off += 16
        strtab_va = next((v for t, v in entries if t == 5), None)
        if strtab_va is None:
            return []
        for s in self.segments:
            if s[0] == self.PT_LOAD and s[4] <= strtab_va < s[4] + s[3]:
                strtab_off = s[2] + (strtab_va - s[4])
        if strtab_off is None:
            raise ValueError("DT_STRTAB is outside every segment")
        names = []
        for tag, val in entries:
            if tag == 1:
                start = strtab_off + val
                names.append(data[start:data.index(b"\0", start)].decode("ascii"))
        return names


def load_removals(path: pathlib.Path, arch: str | None = None) -> dict[str, str]:
    """package -> reason, from rootfs/removals.toml, filtered for arch (the build's if None)."""
    out = {}
    for r in for_arch(load_toml(path).get("remove", []), arch or target_arch()):
        if not r.get("reason"):
            raise ValueError("rootfs/removals.toml: an entry has no reason")
        for n in r["names"]:
            out[n] = r["reason"]
    return out


def package_set_errors(installed: set[str], keep: set[str], removals: dict[str, str]) -> list[str]:
    """The installed set has to be exactly the kept packages plus the reviewed removals."""
    errors = [f"package: {n} is installed and in neither packages.toml nor rootfs/removals.toml" for n in sorted(installed - keep - set(removals))]
    errors += [f"package: {n} is in packages.toml and not installed" for n in sorted(keep - installed)]
    errors += [f"package: {n} is in rootfs/removals.toml and not installed" for n in sorted(set(removals) - installed)]
    errors += [f"package: {n} is in both packages.toml and rootfs/removals.toml" for n in sorted(keep & set(removals))]
    return errors
