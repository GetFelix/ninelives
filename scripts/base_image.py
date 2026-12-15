#!/usr/bin/env python3
"""Keep the pinned base container as a verified OCI layout (#102).

The image build runs in the container that images/tools.toml pins by the
digest of its multi-architecture index. An engine that pulls by that digest
checks it, but keeps nothing a later rebuild could use if the registry
dropped the image. This script fetches the image for one architecture into an
OCI image layout and checks every blob against the pin, so CI can keep the
layout as an artifact and tools/image.sh --base can load it instead of
pulling.

  base_image.py --out DIR --arch x86_64|aarch64             fetch what DIR lacks, verify all
  base_image.py --out DIR --arch x86_64|aarch64 --offline   verify DIR only, never download

What is checked, in order: the index blob's SHA-256 is the pinned digest;
exactly one of its entries is linux on the architecture (attestations and
other platforms are skipped); that manifest, its config and each layer have
the SHA-256 and the size the entry above names. Nothing in DIR is trusted
before it is checked, and index.json and manifest.json (the layout's entry
for containerd's image store and docker's classic one) are written here every
time, never read. On success it prints the platform manifest's digest and the config's
digest, one per line: the engine reports one of them as the loaded image's id.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

SCRIPTS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
import image_common as ic  # noqa: E402

REGISTRY = "https://registry-1.docker.io"
INDEX_TYPES = ("application/vnd.oci.image.index.v1+json",
               "application/vnd.docker.distribution.manifest.list.v2+json")
MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")
PLATFORMS = {"x86_64": ("amd64", {None}), "aarch64": ("arm64", {None, "v8"})}
DIGEST = re.compile(r"sha256:([0-9a-f]{64})")
# Manifests are small; a layer of the slim image is about 30 MB.
MAX_MANIFEST = 4 << 20
MAX_BLOB = 1 << 30
# The name tools/image.sh finds the loaded image under, besides its id.
REF = "docker.io/library/ninelives-base:kept"


class Bad(Exception):
    pass


def pinned(tools: dict) -> tuple[str, str]:
    """The repository and digest of [bootstrap] image, e.g. library/debian."""
    image = tools["bootstrap"]["image"]
    m = re.fullmatch(r"([a-z0-9]+(?:[._/-][a-z0-9]+)*)@(sha256:[0-9a-f]{64})", image)
    if not m:
        raise Bad(f"bootstrap image {image!r} is not name@sha256:digest")
    name = m.group(1)
    return (name if "/" in name else f"library/{name}"), m.group(2)


class Registry:
    """Anonymous pulls from a v2 registry, with its bearer token if it asks."""

    def __init__(self, base: str, repo: str):
        self.base, self.repo, self.token = base, repo, None

    def _open(self, url: str, accept: str | None):
        req = urllib.request.Request(url)
        if accept:
            req.add_header("Accept", accept)
        if self.token:
            # Not sent on to a redirect: blobs are served from a CDN with
            # their own signed URL.
            req.add_unredirected_header("Authorization", f"Bearer {self.token}")
        return urllib.request.urlopen(req, timeout=120)

    def _authenticate(self, challenge: str) -> None:
        if not challenge.startswith("Bearer "):
            raise Bad(f"registry asks for {challenge.split(' ', 1)[0]} authentication")
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = fields.pop("realm", "")
        if not realm.startswith("https://"):
            raise Bad(f"token realm {realm!r} is not https")
        query = urllib.parse.urlencode({k: v for k, v in fields.items() if k in ("service", "scope")})
        with urllib.request.urlopen(f"{realm}?{query}", timeout=60) as r:
            body = json.load(r)
        self.token = body.get("token") or body.get("access_token")
        if not self.token:
            raise Bad("token endpoint returned no token")

    def get(self, kind: str, digest: str, limit: int, accept: str | None = None) -> bytes:
        url = f"{self.base}/v2/{self.repo}/{kind}/{digest}"
        for attempt in range(2):
            try:
                with self._open(url, accept) as r:
                    data = r.read(limit + 1)
                break
            except urllib.error.HTTPError as e:
                if e.code == 401 and attempt == 0:
                    self._authenticate(e.headers.get("WWW-Authenticate", ""))
                    continue
                raise Bad(f"{url}: HTTP {e.code}") from None
        if len(data) > limit:
            raise Bad(f"{digest}: larger than {limit} bytes")
        return data


def blob_path(out: pathlib.Path, digest: str) -> pathlib.Path:
    m = DIGEST.fullmatch(digest)
    if not m:
        raise Bad(f"{digest!r} is not a sha256 digest")
    return out / "blobs" / "sha256" / m.group(1)


def take(out: pathlib.Path, fetch, kind: str, digest: str, size: int | None, limit: int) -> bytes:
    """The blob for digest, from out if it is there, else fetched; checked either way."""
    path = blob_path(out, digest)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise Bad(f"{path}: not a regular file")
    if path.exists():
        if path.stat().st_size > limit:
            raise Bad(f"{digest}: larger than {limit} bytes")
        data = path.read_bytes()
    elif fetch is None:
        raise Bad(f"{digest}: not in {out} and --offline")
    else:
        data = fetch(kind, digest, limit)
    got = "sha256:" + hashlib.sha256(data).hexdigest()
    if got != digest:
        raise Bad(f"{digest}: content is {got}")
    if size is not None and len(data) != size:
        raise Bad(f"{digest}: {len(data)} bytes, the descriptor says {size}")
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        part = path.with_name(path.name + ".part")
        part.write_bytes(data)
        part.rename(path)
    return data


def platform_entry(index: dict, arch: str) -> dict:
    if index.get("mediaType") not in INDEX_TYPES:
        raise Bad(f"pinned digest is a {index.get('mediaType')!r}, not an index")
    want, variants = PLATFORMS[arch]
    found = [m for m in index.get("manifests", [])
             if m.get("mediaType") in MANIFEST_TYPES
             and m.get("platform", {}).get("os") == "linux"
             and m.get("platform", {}).get("architecture") == want
             and m.get("platform", {}).get("variant") in variants]
    if len(found) != 1:
        raise Bad(f"the index has {len(found)} linux/{want} manifests, not one")
    return found[0]


def keep(out: pathlib.Path, arch: str, digest: str, fetch) -> tuple[str, str]:
    """Fetch (unless fetch is None) and verify; returns (manifest, config) digests."""
    index = json.loads(take(out, fetch, "manifests", digest, None, MAX_MANIFEST))
    entry = platform_entry(index, arch)
    manifest = json.loads(take(out, fetch, "manifests", entry["digest"], entry.get("size"), MAX_MANIFEST))
    if manifest.get("mediaType", entry["mediaType"]) != entry["mediaType"]:
        raise Bad(f"{entry['digest']}: media type {manifest.get('mediaType')!r}, the index says {entry['mediaType']!r}")
    config = manifest.get("config", {})
    layers = manifest.get("layers", [])
    if not layers:
        raise Bad(f"{entry['digest']}: no layers")
    for blob in (config, *layers):
        if not isinstance(blob.get("size"), int):
            raise Bad(f"{entry['digest']}: a descriptor has no size")
        take(out, fetch, "blobs", blob.get("digest", ""), blob["size"], MAX_BLOB)
    (out / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    target = {k: entry[k] for k in ("mediaType", "digest", "size", "platform")}
    target["annotations"] = {"io.containerd.image.name": REF,
                             "org.opencontainers.image.ref.name": REF.rsplit(":", 1)[1]}
    (out / "index.json").write_text(json.dumps(
        {"schemaVersion": 2, "mediaType": INDEX_TYPES[0], "manifests": [target]}, indent=2) + "\n")
    # docker's classic image store loads only the docker-archive format's
    # manifest.json, from the same blobs, as `docker save` itself writes both.
    path = lambda d: blob_path(pathlib.Path("."), d).as_posix()  # noqa: E731
    (out / "manifest.json").write_text(json.dumps([{
        "Config": path(config["digest"]), "RepoTags": [REF.removeprefix("docker.io/library/")],
        "Layers": [path(layer["digest"]) for layer in layers]}], indent=2) + "\n")
    return entry["digest"], config["digest"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--arch", choices=sorted(PLATFORMS), required=True)
    parser.add_argument("--offline", action="store_true", help="verify only, never download")
    args = parser.parse_args()
    try:
        repo, digest = pinned(ic.load_toml(ic.IMAGES / "tools.toml"))
        fetch = None
        if not args.offline:
            registry = Registry(REGISTRY, repo)
            accept = ", ".join(INDEX_TYPES + MANIFEST_TYPES)
            fetch = lambda kind, d, limit: registry.get(kind, d, limit, accept)  # noqa: E731
        args.out.mkdir(parents=True, exist_ok=True)
        manifest, config = keep(args.out, args.arch, digest, fetch)
    except (Bad, OSError, ValueError, KeyError) as e:
        print(f"base_image: {e}", file=sys.stderr)
        return 1
    print(manifest)
    print(config)
    return 0


if __name__ == "__main__":
    sys.exit(main())
