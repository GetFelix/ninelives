#!/usr/bin/env python3
"""Move one component in images/components.toml to a new release (#52).

  bump_component.py NAME VERSION [--out DIR] [--body FILE]

Every URL, the signature identity and the version move from the old tag to
the new one. The new release's SHA256SUMS and its Sigstore bundle are
downloaded and verified with the pinned cosign against the pinned trusted
root, exactly as the image build does (fetch_image.py); each artifact's new
SHA-256 is then taken from the verified SHA256SUMS. Nothing is taken from the
caller but the name and the version, and both must match a known component
and an exact release version.

The file is edited as text, so its comments stay, and the result must pass
check_components.py before it is written. The artifacts themselves are not
downloaded here: the image build in the pull request downloads them and
checks them against these hashes.

--body writes the pull request description, which says to update the
component's contract page where it has one (docs/felixd-contract.md).

A component with a [component.source_archive] (S12, #100) gets the new
tag's archive pinned too: GitHub's archive of v<VERSION> is downloaded and
hashed, the tag is fetched from the component's repository, and the
archive must hold exactly what `git archive` of the tag's commit holds,
member for member, or the bump is refused. --pin-source does the same for
the version the manifest already pins, adding the table if there is none.

Exit 0 with the manifest changed, 3 if it already pins VERSION (and, with
--pin-source, that version's archive), 1 on any other refusal.
"""
import argparse
import gzip
import hashlib
import io
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_components  # noqa: E402
import image_common as ic  # noqa: E402
import sigstore_verify as sv  # noqa: E402

MANIFEST = ic.ROOT / "images" / "components.toml"
UNCHANGED = 3


class BumpError(Exception):
    pass


def parse_version(v: str) -> tuple:
    """A sort key for an exact release version: a pre-release sorts before
    its release, and numeric pre-release parts compare as numbers."""
    if not check_components.VERSION.fullmatch(v):
        raise BumpError(f"{v!r} is not an exact release version")
    core, _, pre = v.partition("-")
    nums = tuple(int(n) for n in core.split("."))
    if not pre:
        return nums, (1,)
    parts = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return nums, (0, parts)


def retag(value: str, old: str, new: str) -> str:
    """Move a URL or identity from tag v<old> to v<new>. Only whole tags
    move: v0.1.0 in v0.1.0/ or -v0.1.0- but not in v0.1.00."""
    pattern = re.compile(r"(?<![\w.])v" + re.escape(old) + r"(?![\w.])")
    moved, count = pattern.subn("v" + new, value)
    if count == 0:
        raise BumpError(f"{value} does not name tag v{old}")
    return moved


def block_span(text: str, name: str) -> tuple[int, int]:
    """Where in the manifest the [[component]] named name starts and ends."""
    starts = [m.start() for m in re.finditer(r"^\[\[component\]\]$", text, re.M)]
    for i, start in enumerate(starts):
        end = starts[i + 1] if i + 1 < len(starts) else len(text)
        if re.search(r'^name = "%s"$' % re.escape(name), text[start:end], re.M):
            return start, end
    raise BumpError(f"no component named {name!r}")


def rewrite(text: str, name: str, new: str, hashes: dict[str, str]) -> str:
    """The manifest with component name at version new and the given
    SHA-256 per architecture. Every other byte is kept."""
    start, end = block_span(text, name)
    block = text[start:end]
    old = tomllib.loads(text)
    comp = next(c for c in old["component"] if c["name"] == name)
    old_version = comp["version"]

    def replace_value(block: str, section: str | None, key: str, value: str) -> str:
        # A key = "value" line in this table (the component's own, or one
        # sub-table), found by walking the table headers.
        lines = block.split("\n")
        current = None
        hits = 0
        for i, line in enumerate(lines):
            h = re.fullmatch(r"\[(?:\[)?([\w.]+)\]?\]", line.strip())
            if h:
                current = None if h.group(1) == "component" else h.group(1)
                continue
            if current == section and re.match(r"%s\s*=" % re.escape(key), line):
                m = re.fullmatch(r'(%s\s*=\s*)"[^"]*"(\s*(#.*)?)' % re.escape(key), line)
                if not m:
                    raise BumpError(f"{name}: cannot rewrite {line!r}")
                lines[i] = f'{m.group(1)}"{value}"{m.group(2)}'
                hits += 1
        if hits != 1:
            raise BumpError(f"{name}: {section or 'component'}.{key} found {hits} times")
        return "\n".join(lines)

    block = replace_value(block, None, "version", new)
    sig = comp["signature"]
    for key in ("checksums", "bundle", "identity"):
        block = replace_value(block, "component.signature", key, retag(sig[key], old_version, new))
    for arch, art in comp["artifacts"].items():
        if arch not in hashes:
            raise BumpError(f"{name}: no new SHA-256 for {arch}")
        section = f"component.artifacts.{arch}"
        block = replace_value(block, section, "url", retag(art["url"], old_version, new))
        block = replace_value(block, section, "sha256", hashes[arch])
    return text[:start] + block + text[end:]


def archive_differences(ours: bytes, theirs: bytes) -> list[str]:
    """What differs between two tar streams, member by member: name, type,
    mode, link target and content. Empty when they hold the same files,
    whatever their headers' times and owners say. A name held twice always
    differs, since a reader may take either."""
    if ours == theirs:
        return []

    def members(data: bytes) -> dict[str, list[tuple]]:
        out = {}
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
            for m in t.getmembers():
                content = t.extractfile(m).read() if m.isfile() else b""
                out.setdefault(m.name.rstrip("/"), []).append(
                    (m.type, m.mode & 0o777, m.linkname, hashlib.sha256(content).hexdigest()))
        return out

    a, b = members(ours), members(theirs)
    differ = [f"{n}: only in GitHub's archive" for n in sorted(set(a) - set(b))]
    differ += [f"{n}: only in the tag" for n in sorted(set(b) - set(a))]
    differ += [f"{n}: differs" for n in sorted(set(a) & set(b)) if a[n] != b[n] or len(a[n]) > 1]
    return differ


def source_pin(comp: dict, version: str, out: pathlib.Path) -> dict[str, str]:
    """The source_archive table for tag v<version>: GitHub's archive of the
    tag, its SHA-256, and the commit the tag names, once the archive has
    been compared with `git archive` of that commit."""
    name, source = comp["name"], comp["source"].rstrip("/")
    url = f"{source}/archive/refs/tags/v{version}.tar.gz"
    path = out / f"{name}-v{version}-source.tar.gz"
    path.unlink(missing_ok=True)
    ic.download(url, path)
    data = path.read_bytes()
    repo = out / f"{name}-v{version}.git"
    shutil.rmtree(repo, ignore_errors=True)

    def git(*args: str) -> bytes:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout

    try:
        subprocess.run(["git", "init", "-q", "--bare", str(repo)], check=True, capture_output=True)
        git("fetch", "-q", "--depth", "1", source, f"refs/tags/v{version}:refs/tags/v{version}")
        commit = git("rev-parse", f"v{version}^{{commit}}").decode("ascii").strip()
        # GitHub names the top directory after the repository and the tag
        # without its v.
        prefix = f"{source.rsplit('/', 1)[1]}-{version}/"
        tar = git("archive", "--format=tar", f"--prefix={prefix}", f"v{version}")
    except (subprocess.CalledProcessError, UnicodeDecodeError) as e:
        raise BumpError(f"{name} v{version}: fetching the tag failed: {e}") from e
    try:
        differ = archive_differences(gzip.decompress(data), tar)
    except (OSError, EOFError, tarfile.TarError) as e:
        raise BumpError(f"{name} v{version}: the source archive does not read: {e}") from e
    if differ:
        raise BumpError(f"{name} v{version}: GitHub's archive is not the tag's tree: " + "; ".join(differ[:10]))
    return {"url": url, "sha256": hashlib.sha256(data).hexdigest(), "commit": commit}


def set_source_archive(text: str, name: str, pin: dict[str, str]) -> str:
    """The manifest with component name's [component.source_archive] set to
    pin: its three values rewritten where the table exists, else the table
    added in front of the component's first sub-table."""
    start, end = block_span(text, name)
    block = text[start:end]
    header = "[component.source_archive]"
    lines = block.split("\n")
    if header in (line.strip() for line in lines):
        at = next(i for i, line in enumerate(lines) if line.strip() == header)
        seen = set()
        for i in range(at + 1, len(lines)):
            if lines[i].startswith("["):
                break
            m = re.fullmatch(r'(url|sha256|commit)(\s*=\s*)"[^"]*"(\s*(#.*)?)', lines[i])
            if m:
                lines[i] = f'{m.group(1)}{m.group(2)}"{pin[m.group(1)]}"{m.group(3)}'
                seen.add(m.group(1))
        if seen != {"url", "sha256", "commit"}:
            raise BumpError(f"{name}: cannot rewrite its source_archive table")
        return text[:start] + "\n".join(lines) + text[end:]
    at = next((i for i, line in enumerate(lines) if i > 0 and line.startswith("[")), None)
    if at is None:
        raise BumpError(f"{name}: no sub-table to put source_archive in front of")
    # In front of the sub-table and any comment lines that lead into it.
    while at > 0 and lines[at - 1].startswith("#"):
        at -= 1
    table = [header, f'url = "{pin["url"]}"', f'sha256 = "{pin["sha256"]}"', f'commit = "{pin["commit"]}"', ""]
    lines[at:at] = table
    return text[:start] + "\n".join(lines) + text[end:]


def new_filenames(comp: dict, new: str) -> dict[str, str]:
    """Each architecture's artifact file name at the new version."""
    return {arch: retag(a["url"], comp["version"], new).rsplit("/", 1)[1] for arch, a in comp["artifacts"].items()}


def verified_sums(comp: dict, new: str, out: pathlib.Path) -> dict[str, str]:
    """The new release's SHA256SUMS, downloaded and verified."""
    import fetch_image  # needs the network only from here on

    sig = comp["signature"]
    if sig.get("kind") != "sigstore":
        raise BumpError(f"{comp['name']} is not signed; bump it by hand")
    tools = ic.load_toml(ic.IMAGES / "tools.toml")
    cosign, root = fetch_image.fetch_verifier(tools, out, ic.target_arch())
    sums, bundle = out / "SHA256SUMS", out / "SHA256SUMS.sigstore.json"
    for key, path in (("checksums", sums), ("bundle", bundle)):
        path.unlink(missing_ok=True)
        ic.download(retag(sig[key], comp["version"], new), path)
    signed = sums.read_bytes()
    identity = retag(sig["identity"], comp["version"], new)
    try:
        sv.verify_bundle(cosign, root, bundle, sums, identity, sig["issuer"])
        if sums.read_bytes() != signed:
            raise sv.VerifyError("SHA256SUMS changed during verification")
        return sv.parse_sums(signed.decode("utf-8"))
    except (sv.VerifyError, UnicodeDecodeError) as e:
        raise BumpError(f"{comp['name']} v{new}: {e}") from e


def body(comp: dict, new: str, hashes: dict[str, str]) -> str:
    name, old = comp["name"], comp["version"]
    lines = [
        f"Before: the image ships {name} {old}.",
        "",
        f"After: it ships {name} {new}, from {comp['source']}/releases/tag/v{new}.",
        "",
        "The release's SHA256SUMS was verified with the pinned cosign against the pinned "
        f"Sigstore root, signed by `{retag(comp['signature']['identity'], old, new)}`. "
        "The hashes below are its lines; the image build in this pull request downloads "
        "each artifact and checks it again.",
        "",
    ]
    lines += [f"- {arch}: `{digest}`" for arch, digest in sorted(hashes.items())]
    if comp.get("source_archive"):
        lines += ["", f"The source archive of tag v{new} is pinned too, after it matched `git archive` "
                  "of the tag's commit member for member (S12)."]
    if name in check_components.REBUILT:
        lines += ["", f"The bump workflow opens this only after {name}, rebuilt from tag v{new}, "
                  "matched the release byte for byte (S23)."]
    else:
        lines += ["", f"Not rebuilt from source: {check_components.NOT_REBUILT[name]}."]
    if comp.get("contract"):
        lines += [
            "",
            f"Before merging, check every property in `{comp['contract']}` against {name} {new} "
            "and update the page in this pull request. The boot and integration tests "
            "cover only part of it.",
        ]
    lines += ["", "Opened by `.github/workflows/bump.yml` (#52)."]
    return "\n".join(lines) + "\n"


def bump(name: str, new: str, manifest: pathlib.Path, out: pathlib.Path, fetch=verified_sums,
         source=source_pin) -> tuple[str, dict]:
    """The new manifest text and the component as it was. fetch is the
    verified SHA256SUMS source and source the source archive's pin, both
    replaced in tests."""
    text = manifest.read_text(encoding="utf-8")
    data = tomllib.loads(text)
    comp = next((c for c in data.get("component", []) if c.get("name") == name), None)
    if comp is None:
        raise BumpError(f"no component named {name!r}")
    if parse_version(new) == parse_version(comp["version"]):
        return text, comp
    if parse_version(new) < parse_version(comp["version"]):
        raise BumpError(f"{name} is at {comp['version']}; {new} is older")
    sums = fetch(comp, new, out)
    hashes = {}
    for arch, filename in new_filenames(comp, new).items():
        if filename not in sums:
            raise BumpError(f"the signed SHA256SUMS of {name} v{new} does not list {filename}")
        hashes[arch] = sums[filename]
    result = rewrite(text, name, new, hashes)
    if comp.get("source_archive") is not None:
        result = set_source_archive(result, name, source(comp, new, out))
    return checked(result, manifest), comp


def pin_source(name: str, version: str, manifest: pathlib.Path, out: pathlib.Path,
               source=source_pin) -> tuple[str, bool]:
    """The manifest with the source archive of the version it already pins
    for name, and whether that changed anything."""
    text = manifest.read_text(encoding="utf-8")
    comp = next((c for c in tomllib.loads(text).get("component", []) if c.get("name") == name), None)
    if comp is None:
        raise BumpError(f"no component named {name!r}")
    parse_version(version)
    if comp["version"] != version:
        raise BumpError(f"{name} is at {comp['version']}, not {version}; bump it first")
    result = set_source_archive(text, name, source(comp, version, out))
    return checked(result, manifest), result != text


def checked(result: str, manifest: pathlib.Path) -> str:
    """result, once it passes check_components against manifest."""
    with tempfile.TemporaryDirectory() as d:
        candidate = pathlib.Path(d) / "components.toml"
        candidate.write_text(result, encoding="utf-8")
        errors = check_components.check(candidate) + check_components.check_against_base(candidate, manifest)
    if errors:
        raise BumpError("the result fails check_components: " + "; ".join(errors))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name")
    parser.add_argument("version")
    parser.add_argument("--manifest", type=pathlib.Path, default=MANIFEST)
    parser.add_argument("--out", type=pathlib.Path, help="work directory for downloads")
    parser.add_argument("--body", type=pathlib.Path, help="write the pull request description here")
    parser.add_argument("--pin-source", action="store_true",
                        help="pin the source archive of VERSION, which the manifest already pins")
    args = parser.parse_args()
    if args.pin_source:
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = args.out or pathlib.Path(tmp)
                out.mkdir(parents=True, exist_ok=True)
                result, changed = pin_source(args.name, args.version, args.manifest, out)
        except (BumpError, OSError) as e:
            print(f"bump_component: {e}", file=sys.stderr)
            return 1
        if not changed:
            print(f"bump_component: {args.name} {args.version}'s source archive is already pinned")
            return UNCHANGED
        args.manifest.write_text(result, encoding="utf-8")
        print(f"bump_component: pinned {args.name} {args.version}'s source archive")
        return 0
    try:
        with tempfile.TemporaryDirectory() as tmp:
            out = args.out or pathlib.Path(tmp)
            out.mkdir(parents=True, exist_ok=True)
            result, comp = bump(args.name, args.version, args.manifest, out)
    except (BumpError, OSError) as e:
        print(f"bump_component: {e}", file=sys.stderr)
        return 1
    if comp["version"] == args.version:
        print(f"bump_component: {args.name} is already at {args.version}")
        return UNCHANGED
    args.manifest.write_text(result, encoding="utf-8")
    if args.body:
        new = {c["name"]: c for c in tomllib.loads(result)["component"]}[args.name]
        hashes = {arch: a["sha256"] for arch, a in new["artifacts"].items()}
        args.body.write_text(body(comp, args.version, hashes), encoding="utf-8")
    print(f"bump_component: {args.name} {comp['version']} -> {args.version}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
