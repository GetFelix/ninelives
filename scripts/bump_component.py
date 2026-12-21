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

Exit 0 with the manifest changed, 3 if it already pins VERSION, 1 on any
other refusal.
"""
import argparse
import pathlib
import re
import sys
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


def bump(name: str, new: str, manifest: pathlib.Path, out: pathlib.Path, fetch=verified_sums) -> tuple[str, dict]:
    """The new manifest text and the component as it was. fetch is the
    verified SHA256SUMS source, replaced in tests."""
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
    with tempfile.TemporaryDirectory() as d:
        candidate = pathlib.Path(d) / "components.toml"
        candidate.write_text(result, encoding="utf-8")
        errors = check_components.check(candidate) + check_components.check_against_base(candidate, manifest)
    if errors:
        raise BumpError("the result fails check_components: " + "; ".join(errors))
    return result, comp


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("name")
    parser.add_argument("version")
    parser.add_argument("--manifest", type=pathlib.Path, default=MANIFEST)
    parser.add_argument("--out", type=pathlib.Path, help="work directory for downloads")
    parser.add_argument("--body", type=pathlib.Path, help="write the pull request description here")
    args = parser.parse_args()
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
