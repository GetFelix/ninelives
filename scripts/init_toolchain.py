#!/usr/bin/env python3
"""The inputs of the init build: the Rust toolchain and the crates, all pinned.

  init_toolchain.py fetch --out DIR     download the toolchain archives and the crates
                                        into DIR, each checked against its pin
  init_toolchain.py install --store DIR --prefix DIR
                                        unpack the checked archives into a toolchain
  init_toolchain.py vendor --store DIR  with the pinned cargo on PATH: the crates of the
                                        plugins' programs into DIR/vendor-plugins, and
                                        DIR/vendor-plugins.toml, the config that builds
                                        from them offline
  init_toolchain.py check               each crate's rust-toolchain.toml and images/tools.toml
                                        name the same Rust version

The archives are pinned by SHA-256 in images/tools.toml ([rust]) because rustup
does not enforce signatures; scripts/pin_toolchain.py checks the published
signatures once, when a bump writes the pins. The crates are the ones in
init/Cargo.lock, issuer/Cargo.lock (nl-issuer, built with the same pins
for the issuer image), join/Cargo.lock (nl-join, nl-tpm, nl-renew and nl-form, for
every image) and network/Cargo.lock (nl-network, the network service, for
every image), each checked against the checksum there and laid
out as one cargo directory source, so each build runs with `--locked
--offline` (docs/components/image.md, "Inputs"). Standard library only: this runs in the
bootstrap container before anything else is trusted.

The production image's own program and the plugins' (PLUGINS, for a profile's
`programs`) take felixd's
driver crates from git, which a directory of .crate files cannot hold, so
`vendor` has the pinned cargo lay out their crates (`cargo vendor --locked`),
once the toolchain is installed and checked. Before it runs, every package of
their Cargo.lock files must be a crates.io package with a checksum, which cargo
checks each download against, or come from a git source images/tools.toml
pins ([[plugins.git]]): one repository at one commit, which git checks every
object against.
"""
import argparse
import json
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import image_common as ic  # noqa: E402

CRATES_URL = "https://static.crates.io/crates/{name}/{name}-{version}.crate"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
COMPONENTS = ("rustc", "cargo", "rust-std")
TRIPLE = {"x86_64": "x86_64-unknown-linux-gnu", "aarch64": "aarch64-unknown-linux-gnu"}
DIST = "https://static.rust-lang.org/dist"
# The crates built with these pins, each with its own Cargo.lock and
# rust-toolchain.toml.
CRATES = ("init", "issuer", "join", "network")
# The crates of the programs that aren't in every image, by directory
# (image_common.PROGRAMS), vendored by `vendor`.
PLUGINS = ("system/credentials-service", "system/links", "system/figures-service", "security-relay", "plugins/net-bridge", "plugins/guest-dhcp", "plugins/vm-driver",
           "plugins/storage-local-driver", "plugins/storage-replicated-driver", "plugins/storage-box-driver", "plugins/vm-backup", "system/tunnel",
           "plugins/vm-guest", "plugins/vm-console")
VENDOR_PLUGINS = "vendor-plugins"


class PinError(Exception):
    pass


def rust_pin(tools: dict, arch: str) -> dict:
    """The toolchain pin as one architecture sees it: version, triple, components."""
    pin = ic.arch_section(tools["rust"], arch)
    got = [c["name"] for c in pin.get("component", [])]
    if got != list(COMPONENTS):
        raise PinError(f"tools.toml: rust components for {arch} are {got}, expected {list(COMPONENTS)}")
    for c in pin["component"]:
        want = f"{DIST}/{c['name']}-{pin['version']}-{pin['triple']}.tar.xz"
        if c["url"] != want:
            raise PinError(f"tools.toml: {c['name']} url for {arch} is {c['url']}, expected {want}")
        if not ic.SHA256.fullmatch(c["sha256"]):
            raise PinError(f"tools.toml: {c['name']} sha256 for {arch} is not 64 lowercase hex digits")
    if pin["triple"] != TRIPLE[arch]:
        raise PinError(f"tools.toml: rust triple for {arch} is {pin['triple']}, expected {TRIPLE[arch]}")
    return pin


def check_versions(tools: dict, toolchain_file: pathlib.Path) -> list[str]:
    """The channel in rust-toolchain.toml is the version tools.toml pins, for every architecture."""
    channel = ic.load_toml(toolchain_file)["toolchain"]["channel"]
    errors = []
    for arch in ic.DEB_ARCH:
        try:
            pin = rust_pin(tools, arch)
        except PinError as e:
            errors.append(str(e))
            continue
        if pin["version"] != channel:
            errors.append(f"{toolchain_file.name} names Rust {channel}, tools.toml pins {pin['version']} for {arch}")
    return errors


def fetch_checked(url: str, sha256: str, dest: pathlib.Path) -> None:
    """Download url to dest and check its SHA-256. A bad file is removed, never kept."""
    dest.unlink(missing_ok=True)
    ic.download(url, dest)
    digest = ic.sha256_file(dest)
    if digest != sha256:
        dest.unlink()
        raise PinError(f"{dest.name}: downloaded {digest}, pinned {sha256}")


def fetch_toolchain(pin: dict, store: pathlib.Path) -> list[pathlib.Path]:
    out = []
    for c in pin["component"]:
        dest = store / "rust" / c["url"].rsplit("/", 1)[1]
        fetch_checked(c["url"], c["sha256"], dest)
        out.append(dest)
    return out


def install_toolchain(pin: dict, store: pathlib.Path, prefix: pathlib.Path) -> None:
    """Unpack each archive and run its own installer into prefix. Checks the hash again first."""
    for c in pin["component"]:
        archive = store / "rust" / c["url"].rsplit("/", 1)[1]
        if ic.sha256_file(archive) != c["sha256"]:
            raise PinError(f"{archive.name} is not the pinned archive")
        with tempfile.TemporaryDirectory() as d, tarfile.open(archive, "r:xz") as tar:
            tar.extractall(d, filter="data")
            (src,) = pathlib.Path(d).iterdir()
            subprocess.run(["sh", str(src / "install.sh"), f"--prefix={prefix}", "--disable-ldconfig"],
                           check=True, stdout=subprocess.DEVNULL)


def locked_crates(lock_text: str) -> list[dict]:
    """The registry packages of a Cargo.lock: name, version, checksum. Anything else is refused."""
    out = []
    for p in tomllib.loads(lock_text).get("package", []):
        source = p.get("source")
        if source is None:
            continue  # the workspace's own crate
        if source != REGISTRY or not ic.SHA256.fullmatch(p.get("checksum", "")):
            raise PinError(f"Cargo.lock: {p['name']} {p['version']} is not a crates.io package with a checksum")
        out.append({"name": p["name"], "version": p["version"], "checksum": p["checksum"]})
    return out


def git_pins(tools: dict) -> set[str]:
    """The git sources the plugins' locks may name, as Cargo.lock spells them."""
    out = set()
    for g in tools.get("plugins", {}).get("git", []):
        url, rev = g.get("url", ""), g.get("rev", "")
        if set(g) != {"url", "rev"} or not url.startswith("https://") or not ic.GIT_COMMIT.fullmatch(rev):
            raise PinError(f"tools.toml: [[plugins.git]] needs an https url and a full commit id, not {g}")
        out.add(f"git+{url}?rev={rev}#{rev}")
    return out


def plugin_sources(lock_text: str, pins: set[str]) -> set[str]:
    """The git sources of a plugin's Cargo.lock, every one pinned; every
    other package is the workspace's own or a crates.io one with a checksum."""
    used = set()
    for p in tomllib.loads(lock_text).get("package", []):
        source = p.get("source")
        if source is None:
            continue
        if source.startswith("git+"):
            if source not in pins:
                raise PinError(f"Cargo.lock: {p['name']} {p['version']} comes from {source}, "
                               f"which images/tools.toml does not pin ([[plugins.git]])")
            used.add(source)
        elif source != REGISTRY or not ic.SHA256.fullmatch(p.get("checksum", "")):
            raise PinError(f"Cargo.lock: {p['name']} {p['version']} is not a crates.io package with a checksum")
    return used


def vendor_config(printed: str, used: set[str], vendor: pathlib.Path) -> str:
    """The config `cargo vendor` printed, checked to replace crates.io and
    exactly the pinned git sources the locks use with vendor, and nothing
    else, written back in a fixed order."""
    config = tomllib.loads(printed)
    sources = config.get("source", {})
    if set(config) != {"source"} or sources.get("crates-io") != {"replace-with": "vendored-sources"} \
            or sources.get("vendored-sources") != {"directory": str(vendor)}:
        raise PinError(f"cargo vendor printed a config that is not the vendored crates': {printed!r}")
    git = {k: v for k, v in sources.items() if k not in ("crates-io", "vendored-sources")}
    want = {}
    for s in sorted(used):
        url, rev = s[len("git+"):].split("#", 1)[0].split("?rev=", 1)
        want[s[:s.index("#")]] = {"git": url, "rev": rev, "replace-with": "vendored-sources"}
    if git != want:
        raise PinError(f"cargo vendor replaced {sorted(git)}, the locks use {sorted(want)}")
    out = ['[source.crates-io]\nreplace-with = "vendored-sources"\n']
    for key, v in sorted(want.items()):
        out.append(f'[source."{key}"]\ngit = "{v["git"]}"\nrev = "{v["rev"]}"\nreplace-with = "vendored-sources"\n')
    out.append(f'[source.vendored-sources]\ndirectory = "{vendor}"\n')
    return "\n".join(out)


def vendor_plugins(tools: dict, store: pathlib.Path, root: pathlib.Path | None = None) -> int:
    """The plugins' crates into store/vendor-plugins with the cargo on PATH,
    each lock checked first, and the config to build from them offline."""
    root = root or ic.ROOT
    pins = git_pins(tools)
    used = set()
    for c in PLUGINS:
        used |= plugin_sources((root / c / "Cargo.lock").read_text(encoding="utf-8"), pins)
    vendor = store / VENDOR_PLUGINS
    if vendor.exists():
        subprocess.run(["rm", "-rf", "--", str(vendor)], check=True)
    cmd = ["cargo", "vendor", "--locked", "--versioned-dirs",
           "--manifest-path", str(root / PLUGINS[0] / "Cargo.toml")]
    for c in PLUGINS[1:]:
        cmd += ["--sync", str(root / c / "Cargo.toml")]
    printed = subprocess.run(cmd + [str(vendor)], check=True, stdout=subprocess.PIPE, text=True).stdout
    printed = printed[printed.index("[source"):] if "[source" in printed else printed
    (store / f"{VENDOR_PLUGINS}.toml").write_text(vendor_config(printed, used, vendor), encoding="utf-8")
    return sum(1 for _ in vendor.iterdir())


def unpack_crate(crate: pathlib.Path, vendor: pathlib.Path, name: str, version: str, checksum: str) -> None:
    """Lay one .crate out as a cargo directory source. Cargo checks `package` against Cargo.lock."""
    dest = vendor / f"{name}-{version}"
    prefix = f"{name}-{version}/"
    with tarfile.open(crate, "r:gz") as tar:
        for m in tar.getmembers():
            if not m.name.startswith(prefix):
                raise PinError(f"{crate.name}: {m.name} is outside {prefix}")
            if m.isdir():
                continue
            if not m.isfile() or ".." in pathlib.PurePosixPath(m.name).parts:
                raise PinError(f"{crate.name}: {m.name} is not a plain file")
            target = dest / m.name[len(prefix):]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(m).read())
            target.chmod(0o755 if m.mode & 0o100 else 0o644)
    (dest / ".cargo-checksum.json").write_text(json.dumps({"files": {}, "package": checksum}), encoding="utf-8")


def fetch_crates(lock_texts: list[str], store: pathlib.Path) -> int:
    """Every registry package of the lockfiles, once each: a version two
    lockfiles share must have the same checksum in both."""
    seen: dict[tuple[str, str], str] = {}
    crates = []
    for text in lock_texts:
        for c in locked_crates(text):
            key = (c["name"], c["version"])
            if key in seen:
                if seen[key] != c["checksum"]:
                    raise PinError(f"Cargo.lock: {c['name']} {c['version']} has two checksums")
                continue
            seen[key] = c["checksum"]
            crates.append(c)
    vendor = store / "vendor"
    for c in crates:
        name, version = c["name"], c["version"]
        crate = store / "crates" / f"{name}-{version}.crate"
        fetch_checked(CRATES_URL.format(name=name, version=version), c["checksum"], crate)
        unpack_crate(crate, vendor, name, version, c["checksum"])
    return len(crates)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--out", type=pathlib.Path, required=True)
    i = sub.add_parser("install")
    i.add_argument("--store", type=pathlib.Path, required=True)
    i.add_argument("--prefix", type=pathlib.Path, required=True)
    v = sub.add_parser("vendor")
    v.add_argument("--store", type=pathlib.Path, required=True)
    sub.add_parser("check")
    args = parser.parse_args()
    tools = ic.load_toml(ic.IMAGES / "tools.toml")
    arch = ic.target_arch()
    try:
        errors = [e for c in CRATES + PLUGINS for e in check_versions(tools, ic.ROOT / c / "rust-toolchain.toml")]
        if args.cmd == "check":
            for e in errors:
                print(e, file=sys.stderr)
            return 1 if errors else 0
        if errors:
            raise PinError("; ".join(errors))
        if args.cmd == "vendor":
            n = vendor_plugins(tools, args.store.resolve())
            print(f"vendored {n} crates of the plugins' programs into {args.store / VENDOR_PLUGINS}")
            return 0
        pin = rust_pin(tools, arch)
        if args.cmd == "fetch":
            fetch_toolchain(pin, args.out)
            n = fetch_crates([(ic.ROOT / c / "Cargo.lock").read_text(encoding="utf-8") for c in CRATES], args.out)
            print(f"fetched Rust {pin['version']} ({arch}) and {n} crates into {args.out}")
        else:
            install_toolchain(pin, args.store, args.prefix)
            print(f"installed Rust {pin['version']} into {args.prefix}")
    except PinError as e:
        print(f"init_toolchain: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
