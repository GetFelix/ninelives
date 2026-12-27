#!/usr/bin/env python3
"""Turn mkosi's package tree into the root that gets sealed.

Runs as root on the tree mkosi wrote, offline, after the build's package
install (docs/components/image.md, "Building the root", steps 2 to 5):

  1. remove the packages that are installed but not in images/packages.toml,
     using dpkg's own file lists, then delete dpkg's database
  2. unpack Felix and felixd from the verified archives, refusing anything
     but regular files, and install them 0:0 mode 0555
  3. add the init, its config from images/init.toml, the filters the init
     compiles from that config (`init filters`: its own seccomp filter, the
     launchers' prefixes and a packet filter per scope), /etc/passwd and
     /etc/group from images/users.toml, and os-release with the variant;
     the test variant adds images/test/'s services and users and the
     seccomp program they name, and the issuer variant images/issuer/'s and
     the nl-issuer binary; every variant gets the join's programs
     (nl-join, nl-tpm, nl-renew, nl-form), which the production variant's
     services run, and the network service's (nl-network)
  4. normalise: owner 0:0 when run as root (an unprivileged build leaves it to
     mkfs.erofs --all-root), no write bits, no setuid or setgid, no extended
     attributes, timestamps at SOURCE_DATE_EPOCH
  5. write origins.json, which says where every path in the root came from;
     check_image.py holds the finished image to it

stage.json records every installed package with its licenses, read from the
copyright file in its verified .deb, for the inventory and the SBOM.

  image_stage.py --root DIR --store DIR --init FILE --commit SHA \
      --source-date-epoch N --meta DIR [--variant production|test|development|issuer]
      --join DIR [--felixd FILE --felixd-commit SHA] [--issuer FILE]

--join DIR (every variant needs it) installs DIR/nl-join, DIR/nl-tpm,
DIR/nl-renew and DIR/nl-form, built from this commit (scripts/init-build.sh build --join),
and, for a profile that lists them, its `programs` (scripts/init-build.sh build --plugins),
and DIR/nl-network (scripts/init-build.sh build --network), in
/usr/lib/ninelives, as the init is installed.

--issuer (the issuer variant, which needs it) installs FILE, nl-issuer built
from this commit (scripts/init-build.sh build --issuer), at
/usr/lib/ninelives/nl-issuer, as the init is installed, and nl-people, which
that build leaves beside it, at /usr/lib/ninelives/nl-people.

--volumes-templates DIR (a profile with volumes, which needs it) installs
DIR's templates of the volumes partition's empty XFS (scripts/volumes_templates.py)
in /usr/lib/ninelives/volumes, where PID 1 reads them, and the empty
/var/lib/ninelives-volumes PID 1 mounts the partition at. NL_PROFILE picks the
profile (base if unset): its name goes into os-release, and the test
variant's reviewed kernel config is the profile's.

--felixd (test variant only; #51) installs FILE, a felixd built from its
main branch, in place of the pinned release's, for the nightly test against
felixd main. stage.json then lists felixd at that commit, with its source
and the binary's digest, so the inventory and SBOM say what the image holds.
"""
import argparse
import hashlib
import json
import os
import pathlib
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import image_common as ic  # noqa: E402

# Runtime mount points the init mounts over (init design): present as empty
# directories, 0555 in the image. The last is images/init.toml's data_mount,
# where the init mounts the data partition; a unit test keeps them equal.
MOUNT_POINTS = ["/proc", "/sys", "/dev", "/run", "/tmp", "/var/lib/ninelives"]
# Left by mkosi and dpkg; the root has no use for any of it.
# Each is left by a maintainer script or by mkosi, and nothing in the root uses it.
RESIDUE = [
    # mkosi and dpkg themselves
    "/var/lib/dpkg", "/var/lib/apt", "/var/cache", "/var/log", "/etc/apt", "/etc/dpkg",
    "/var/lib/systemd", "/etc/machine-id", "/etc/hostname", "/etc/resolv.conf", "/boot/loader",
    "/lib32", "/libx32",
    # update-alternatives, pam, shells, login: for packages that are gone
    "/etc/alternatives", "/etc/pam.d", "/etc/security", "/var/lib/pam", "/etc/shells", "/var/lib/shells.state",
    "/etc/subuid", "/etc/subgid", "/etc/.pwd.lock", "/usr/bin/awk", "/usr/bin/nawk", "/usr/bin/pager",
    "/usr/bin/which", "/usr/sbin/rmt",
    # base-files' shell and login skeleton
    "/etc/profile", "/etc/environment", "/etc/motd", "/etc/update-motd.d", "/root/.bashrc", "/root/.profile",
    # timers and docs from removed packages, and links into /run that nothing writes
    "/etc/systemd", "/usr/share/info", "/usr/local", "/usr/lib/clock-epoch", "/var/spool/mail",
    # chrony's postinst: the `_chrony` home it makes (the image's own users.toml
    # names the user) and ucf's record of the config the image prunes
    "/var/lib/chrony", "/var/lib/ucf",
    # what the packages chrony brings leave behind: the start links of init
    # scripts that are gone, tzdata's link to a zone that is gone (the image's
    # time is UTC), and adduser's and passwd's shadow files and backups
    "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d", "/etc/rcS.d",
    "/etc/localtime", "/etc/timezone", "/etc/passwd-", "/etc/group-", "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
]
# Links into /run, the init's tmpfs, that base-files makes in its postinst.
RUN_LINKS = {"/var/run": "/run", "/var/lock": "/run/lock"}
# The resolver's config: the network service writes the DNS servers of its
# lease to /run/resolv/resolv.conf (network.md), in the init's directory on
# its tmpfs; the root links to it (images/symlinks.toml). The package's own
# file is pruned above.
RESOLV_LINK = ("/etc/resolv.conf", "/run/resolv/resolv.conf")
# Name lookups: local files, then DNS. libnss_files and libnss_dns are the two NSS modules the image keeps.
NSSWITCH = "passwd: files\ngroup: files\nhosts: files dns\n"
LD_SO_CONF = "include /etc/ld.so.conf.d/*.conf\n"
TOP_LEVEL_LINKS = {"/bin": "usr/bin", "/sbin": "usr/sbin", "/lib": "usr/lib", "/lib64": "usr/lib64"}
INSTALL_MODE = 0o555
# Where the init reads the filters it compiled at build time (init.md,
# "Filters compiled at build time").
FILTERS_DIR = "/usr/lib/ninelives/filters"
# Where the rebuild puts libfaketime for the package install (scripts/image-build.sh).
# It is not in any package, so it must be gone before the root is sealed (I3).
FAKETIME_DIR = "usr/lib/ninelives-faketime"


def remove_faketime(root: pathlib.Path) -> None:
    """Take the preloaded clock library out of the root; fail if any copy is left."""
    shutil.rmtree(root / FAKETIME_DIR, ignore_errors=True)
    left = [str(p) for p in root.rglob("libfaketime*")]
    if left:
        raise SystemExit(f"libfaketime is still in the root: {', '.join(left)}")


def installed_packages(root: pathlib.Path) -> dict[str, str]:
    """name -> version from dpkg's status file."""
    status = (root / "var/lib/dpkg/status").read_text(encoding="utf-8")
    out = {}
    for st in ic.parse_deb822(status):
        if st.get("Status", "").endswith(" installed"):
            out[st["Package"]] = st["Version"]
    return out


def package_files(root: pathlib.Path, name: str) -> list[str]:
    info = root / "var/lib/dpkg/info"
    for cand in (info / f"{name}.list", *info.glob(f"{name}:*.list")):
        if cand.exists():
            return [ln for ln in cand.read_text(encoding="utf-8").splitlines() if ln]
    return []


def remove_packages(root: pathlib.Path, keep: set[str]) -> list[str]:
    removed = []
    installed = installed_packages(root)
    kept_paths: set[str] = set()
    for name in installed:
        if name in keep:
            kept_paths.update(package_files(root, name))
    for name in sorted(set(installed) - keep):
        removed.append(name)
        for p in package_files(root, name):
            if p in kept_paths or p == "/.":
                continue
            target = root / p.lstrip("/")
            if target.is_symlink() or target.is_file():
                target.unlink()
    # Directories only a removed package owned, deepest first.
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        rel = "/" + os.path.relpath(dirpath, root)
        if rel in ("/.", "/") or rel in kept_paths or rel in MOUNT_POINTS:
            continue
        if not os.listdir(dirpath) and not os.path.islink(dirpath):
            os.rmdir(dirpath)
    return removed


def prune_files(root: pathlib.Path, rules: list[dict]) -> None:
    for rule in rules:
        if not rule.get("reason"):
            raise SystemExit("rootfs/prune.toml: an entry has no reason")
        for path in [*([rule["path"]] if "path" in rule else []), *rule.get("paths", [])]:
            t = root / path.lstrip("/")
            if t.is_symlink() or t.is_file():
                t.unlink()
            elif t.is_dir():
                shutil.rmtree(t)
            else:
                raise SystemExit(f"rootfs/prune.toml: {path} is not in the root")


def safe_unpack(archive: pathlib.Path, wanted: dict[str, str], root: pathlib.Path) -> dict[str, str]:
    """Take only the named members, each a regular file. Returns dest -> sha256."""
    import hashlib

    got = {}
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        for m in members:
            if m.name.startswith("/") or ".." in pathlib.PurePosixPath(m.name).parts:
                raise SystemExit(f"{archive.name}: {m.name} is an absolute path or has ..")
            if not (m.isreg() or m.isdir()):
                raise SystemExit(f"{archive.name}: {m.name} is a link, device or other special file")
        for member, dest in wanted.items():
            matches = [m for m in members if m.isreg() and pathlib.PurePosixPath(m.name).parts[1:] == (member,)]
            if len(matches) != 1:
                raise SystemExit(f"{archive.name}: expected exactly one {member}, found {len(matches)}")
            data = tar.extractfile(matches[0]).read()
            target = root / dest.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
            os.chmod(target, INSTALL_MODE)
            got[dest] = hashlib.sha256(data).hexdigest()
    return got


def passwd_group(users: dict) -> tuple[str, str]:
    passwd = "".join(f"{u['name']}:x:{u['uid']}:{u['gid']}:{u['name']}:{u['home']}:{u['shell']}\n" for u in users["user"])
    group = "".join(f"{g['name']}:x:{g['gid']}:\n" for g in users["group"])
    return passwd, group


def os_release(variant: str, commit: str, profile: dict | None = None) -> str:
    text = (
        'NAME="NineLives"\nID=ninelives\nPRETTY_NAME="NineLives"\n'
        f'VARIANT_ID={variant}\nBUILD_ID={commit[:12]}\n'
        'HOME_URL="https://github.com/GetFelix/ninelives"\n'
    )
    # A profile other than base says so; the base image stays as it was.
    if profile is not None and profile["profile"] != "base":
        text += f'NINELIVES_PROFILE={profile["profile"]}\n'
    return text


def volumes_templates(directory: pathlib.Path) -> dict[str, bytes]:
    """The volumes partition's templates by their path in the root: exactly
    one file per size from 2^29 to 2^42 bytes, as volumes_templates.py
    writes them, each starting with its magic."""
    want = {f"{p}.tpl" for p in range(29, 43)}
    found = {f.name for f in directory.iterdir()}
    if found != want:
        raise SystemExit(f"{directory}: the templates are {sorted(found)}, expected 29.tpl to 42.tpl")
    out = {}
    for name in sorted(want, key=lambda n: int(n.split(".")[0])):
        data = (directory / name).read_bytes()
        if not data.startswith(b"NLXFS1\0\0"):
            raise SystemExit(f"{directory / name}: not a template")
        out[f"{ic.VOLUMES_DIR}/{name}"] = data
    return out


def write_file(root: pathlib.Path, path: str, data: str | bytes, mode: int = 0o444) -> None:
    target = root / path.lstrip("/")
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.is_symlink() or target.exists():
        target.unlink()
    target.write_bytes(data.encode() if isinstance(data, str) else data)
    os.chmod(target, mode)


def compile_filters(init: pathlib.Path, config: pathlib.Path) -> dict[str, bytes]:
    """The filters `init filters` compiles from config, by the path the init
    reads each from. init is the copy installed in the root, run here as
    check_image.py runs it; it compiles nothing once installed."""
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([str(init), "filters", str(config), tmp], check=True, stdout=subprocess.DEVNULL, timeout=60)
        return {f"{FILTERS_DIR}/{f.name}": f.read_bytes() for f in sorted(pathlib.Path(tmp).iterdir())}


def normalise(root: pathlib.Path, sde: int) -> None:
    paths = [root]
    for dirpath, dirnames, filenames in os.walk(root):
        paths += [pathlib.Path(dirpath) / n for n in dirnames + filenames]
    for p in paths:
        st = os.lstat(p)
        if os.geteuid() == 0:
            os.lchown(p, 0, 0)  # unprivileged, mkfs.erofs --all-root makes the owners 0:0
        if not stat.S_ISLNK(st.st_mode):
            # No write bit for anyone. setuid and setgid stay: the checks must see them.
            os.chmod(p, stat.S_IMODE(st.st_mode) & ~0o222)
        try:
            for attr in os.listxattr(p, follow_symlinks=False):
                os.removexattr(p, attr, follow_symlinks=False)
        except OSError:
            pass
        os.utime(p, (sde, sde), follow_symlinks=False)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--root", type=pathlib.Path, required=True)
    ap.add_argument("--store", type=pathlib.Path, required=True)
    ap.add_argument("--init", type=pathlib.Path, required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--variant", default="production", choices=ic.VARIANTS)
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--meta", type=pathlib.Path, required=True)
    ap.add_argument("--felixd", type=pathlib.Path, help="test variant only: this felixd instead of the release's")
    ap.add_argument("--felixd-commit", help="the felixd commit --felixd was built from")
    ap.add_argument("--issuer", type=pathlib.Path, help="the issuer variant's nl-issuer, with nl-people beside it, which it needs")
    ap.add_argument("--volumes-templates", type=pathlib.Path,
                    help="the volumes partition's templates, which a profile with volumes needs")
    ap.add_argument("--join", type=pathlib.Path, required=True,
                    help="the directory with nl-join, nl-tpm, nl-renew, nl-form and nl-network, which every variant installs")
    args = ap.parse_args()
    if args.felixd is not None and (args.variant != "test" or not args.felixd_commit):
        raise SystemExit("--felixd is for the test variant and needs --felixd-commit")
    if (args.issuer is not None) != (args.variant == "issuer"):
        raise SystemExit("--issuer is for the issuer variant, which needs it")
    profile = ic.target_profile()
    if (args.volumes_templates is not None) != profile["volumes"]:
        raise SystemExit("--volumes-templates is for a profile with volumes, which needs it")
    root, store = args.root, args.store

    arch = ic.target_arch()
    target = ic.load_toml(ic.target_path(arch))
    lock = ic.load_toml(ic.lock_path(arch))
    keep_cfg = ic.variant_packages(args.variant)
    keep = {p["name"] for p in keep_cfg}
    locked = {p["name"]: p for p in lock["root"]["package"]}
    snapshot = lock["snapshot"]

    remove_faketime(root)
    installed = installed_packages(root)
    for name, version in installed.items():
        if name not in locked or locked[name]["version"] != version:
            raise SystemExit(f"installed {name} {version} is not what debian.lock pins")
    removals = ic.variant_removals(args.variant, ic.load_removals(ic.ROOT / "rootfs" / "removals.toml"))
    errors = ic.package_set_errors(set(installed), keep, removals)
    if errors:
        raise SystemExit("\n".join(errors))

    # Origins come from the verified .deb files, read before dpkg's database goes.
    origins: dict[str, dict] = {}
    for name in sorted(keep):
        p = locked[name]
        deb = deb_path(store, snapshot, p)
        if ic.sha256_file(deb) != p["sha256"]:
            raise SystemExit(f"{deb.name} is not the locked file")
        for m in ic.deb_members(deb):
            origins.setdefault(m.path, {**m.as_dict(), "origin": "deb", "package": name})

    # Everything installed, recorded before anything is removed.
    licenses = package_licenses(store, snapshot, locked, set(installed))
    inventory = [{**{k: locked[n][k] for k in ("name", "version", "sha256", "source", "architecture")}, "kept": n in keep,
                  "licenses": licenses[n]}
                 for n in sorted(installed)]
    removed = remove_packages(root, keep)
    prune_files(root, ic.for_arch(ic.load_for_target(ic.ROOT / "rootfs" / "prune.toml", target).get("prune", [])
                                  + ic.profile_prune(target), arch))
    write_file(root, "/etc/ld.so.conf", LD_SO_CONF)
    subprocess.run(["ldconfig", "-r", str(root)], check=True)
    for r in RESIDUE:
        t = root / r.lstrip("/")
        if t.is_symlink() or t.is_file():
            t.unlink()
        elif t.is_dir():
            shutil.rmtree(t)
    for doc in (root / "usr/share/doc").rglob("*") if (root / "usr/share/doc").is_dir() else []:
        if doc.is_symlink() and not doc.exists():
            doc.unlink()

    components = ic.load_toml(ic.IMAGES / "components.toml")["component"]
    install = ic.load_toml(ic.ROOT / "rootfs" / "components.toml")
    comp_inv = []
    for c in components:
        # A component with no build for this architecture is left out of its
        # image (Felix's server has none for aarch64, felix#2797).
        art = c["artifacts"].get(arch)
        if art is None:
            continue
        if c["name"] == "felixd" and args.felixd is not None:
            data = args.felixd.read_bytes()
            (dest,) = install["felixd"].values()
            write_file(root, dest, data, INSTALL_MODE)
            digest = hashlib.sha256(data).hexdigest()
            origins[dest] = {"type": "file", "mode": INSTALL_MODE, "sha256": digest, "origin": "component", "package": "felixd"}
            comp_inv.append({"name": "felixd", "version": f"main@{args.felixd_commit}", "sha256": digest,
                             "license": c["license"], "source": f"{c['source']}/commit/{args.felixd_commit}"})
            continue
        archive = store / "components" / art["url"].rsplit("/", 1)[1]
        if ic.sha256_file(archive) != art["sha256"]:
            raise SystemExit(f"{archive.name} is not the pinned file")
        for dest, digest in safe_unpack(archive, install[c["name"]], root).items():
            origins[dest] = {"type": "file", "mode": INSTALL_MODE, "sha256": digest, "origin": "component", "package": c["name"]}
        comp_inv.append({"name": c["name"], "version": c["version"], "sha256": art["sha256"], "license": c["license"],
                         "source": c["source"]})

    init_data = args.init.read_bytes()
    write_file(root, "/usr/lib/ninelives/init", init_data, INSTALL_MODE)
    origins["/usr/lib/ninelives/init"] = {"type": "file", "mode": INSTALL_MODE, "sha256": hashlib.sha256(init_data).hexdigest(),
                                         "origin": "generated", "package": "ninelives-init"}
    if args.issuer is not None:
        for path, source in ((ic.ISSUER_BIN, args.issuer), (ic.PEOPLE_BIN, args.issuer.parent / ic.PEOPLE_FILE)):
            data = source.read_bytes()
            write_file(root, path, data, INSTALL_MODE)
            origins[path] = {"type": "file", "mode": INSTALL_MODE, "sha256": hashlib.sha256(data).hexdigest(),
                             "origin": "generated", "package": "ninelives-issuer"}
    for name in ic.JOIN_BINS:
        data = (args.join / name).read_bytes()
        path = f"{ic.JOIN_DIR}/{name}"
        write_file(root, path, data, INSTALL_MODE)
        origins[path] = {"type": "file", "mode": INSTALL_MODE, "sha256": hashlib.sha256(data).hexdigest(),
                         "origin": "generated", "package": "ninelives-join"}
    for name in ic.NETWORK_BINS:
        data = (args.join / name).read_bytes()
        path = f"{ic.JOIN_DIR}/{name}"
        write_file(root, path, data, INSTALL_MODE)
        origins[path] = {"type": "file", "mode": INSTALL_MODE, "sha256": hashlib.sha256(data).hexdigest(),
                         "origin": "generated", "package": "ninelives-network"}
    # The production variant's own programs and the plugins' the profile lists
    # (its `programs`), from the same directory, built from their crates
    # (init-build.sh --plugins).
    for name in ic.variant_programs(args.variant):
        data = (args.join / name).read_bytes()
        path = f"{ic.JOIN_DIR}/{name}"
        write_file(root, path, data, INSTALL_MODE)
        origins[path] = {"type": "file", "mode": INSTALL_MODE, "sha256": hashlib.sha256(data).hexdigest(),
                         "origin": "generated", "package": "ninelives-" + ic.PROGRAMS[name].rsplit("/", 1)[1]}
    # The init's config (docs/components/init.md, "The config"). The init
    # refuses to boot without it. The test variant's services follow the
    # image's own (images/test/).
    config = ic.variant_init_config(args.variant)
    write_file(root, "/usr/lib/ninelives/init.toml", config)
    origins["/usr/lib/ninelives/init.toml"] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(config).hexdigest(),
                                              "origin": "generated", "package": "ninelives-image"}
    for path, data in compile_filters(root / "usr/lib/ninelives/init", root / "usr/lib/ninelives/init.toml").items():
        write_file(root, path, data)
        origins[path] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(data).hexdigest(),
                         "origin": "generated", "package": "ninelives-init"}

    for path, data in ic.variant_files(args.variant, profile=profile).items():
        write_file(root, path, data)
        origins[path] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(data).hexdigest(),
                         "origin": "generated", "package": "ninelives-image"}
    if args.volumes_templates is not None:
        for path, data in volumes_templates(args.volumes_templates).items():
            write_file(root, path, data)
            origins[path] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(data).hexdigest(),
                             "origin": "generated", "package": "ninelives-volumes"}
    if profile["seal"]:
        write_file(root, ic.SEAL_SWITCH, ic.SEAL_TEXT)
        origins[ic.SEAL_SWITCH] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(ic.SEAL_TEXT).hexdigest(),
                                   "origin": "generated", "package": "ninelives-volumes"}

    users = ic.variant_users(args.variant)
    passwd, group = passwd_group(users)
    generated = {"/etc/passwd": passwd, "/etc/group": group, "/etc/nsswitch.conf": NSSWITCH, "/usr/lib/os-release": os_release(args.variant, args.commit, profile)}
    for path, text in generated.items():
        write_file(root, path, text)
        origins[path] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                         "origin": "generated", "package": "ninelives-image"}
    for path in ("/etc/ld.so.conf", "/etc/ld.so.cache"):
        data = (root / path.lstrip("/")).read_bytes()
        origins[path] = {"type": "file", "mode": 0o444, "sha256": hashlib.sha256(data).hexdigest(), "origin": "generated",
                         "package": "ninelives-image"}
    osr = root / "etc/os-release"
    if not osr.is_symlink():
        osr.unlink(missing_ok=True)
        osr.symlink_to("../usr/lib/os-release")
    origins["/etc/os-release"] = {"type": "symlink", "mode": 0o777, "link": "../usr/lib/os-release", "origin": "generated", "package": "ninelives-image"}
    resolv, resolv_target = RESOLV_LINK
    (root / resolv.lstrip("/")).unlink(missing_ok=True)
    (root / resolv.lstrip("/")).symlink_to(resolv_target)
    origins[resolv] = {"type": "symlink", "mode": 0o777, "link": resolv_target, "origin": "generated", "package": "ninelives-image"}
    for link, target in RUN_LINKS.items():
        if os.readlink(root / link.lstrip("/")) != target:
            raise SystemExit(f"{link} does not point to {target}")
        origins[link] = {"type": "symlink", "mode": 0o777, "link": target, "origin": "generated", "package": "ninelives-image"}
    for link, target in TOP_LEVEL_LINKS.items():
        origins[link] = {"type": "symlink", "mode": 0o777, "link": target, "origin": "generated", "package": "ninelives-image"}
    mount_points = MOUNT_POINTS + ([ic.VOLUMES_MOUNT] if profile["volumes"] else [])
    for mp in mount_points:
        (root / mp.lstrip("/")).mkdir(parents=True, exist_ok=True)
        origins[mp] = {"type": "dir", "mode": 0o555, "origin": "generated", "package": "ninelives-image"}

    normalise(root, args.source_date_epoch)
    for mp in mount_points:
        os.chmod(root / mp.lstrip("/"), 0o555)

    args.meta.mkdir(parents=True, exist_ok=True)
    (args.meta / "origins.json").write_text(json.dumps(origins, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    (args.meta / "stage.json").write_text(json.dumps({
        "removed_packages": removed,
        "installed": inventory,
        "components": comp_inv,
        "snapshot": snapshot,
    }, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"staged: kept {len(keep)} packages, removed {len(removed)}, {len(origins)} origins")
    return 0


def package_licenses(store: pathlib.Path, snapshot: str, locked: dict[str, dict], installed: set[str]) -> dict[str, list[str]]:
    """Each installed package's licenses, from the copyright file in its verified .deb.

    A package whose doc directory links to another installed package's (the
    way Debian's library packages share their source package's) takes that
    package's licenses. [] means no machine-readable copyright file: unknown.
    """
    def read(name: str) -> tuple[str | None, str | None]:
        deb = deb_path(store, snapshot, locked[name])
        if ic.sha256_file(deb) != locked[name]["sha256"]:
            raise SystemExit(f"{deb.name} is not the locked file")
        return ic.deb_copyright(deb, name)

    out = {}
    for name in sorted(installed):
        text, link = read(name)
        if text is None and link and link != name and link in installed:
            text, _ = read(link)
        out[name] = ic.dep5_licenses(text) if text else []
    return out


def deb_path(store: pathlib.Path, snapshot: str, p: dict) -> pathlib.Path:
    return store / "mirror" / "archive" / p["archive"] / snapshot / p["filename"]


if __name__ == "__main__":
    sys.exit(main())
