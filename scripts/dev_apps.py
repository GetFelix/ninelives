#!/usr/bin/env python3
"""Pull, flatten, and upload NineLives Library container app images (dev clusters).

Discovers every `kind = "container"` entry in `library/entries/getfelix/*.toml`
(OpenBao, PostgreSQL, Forgejo, Caddy, and any future entries), pulls the exact
multi-arch Linux OCI image (`arm64` or `amd64`) directly from its upstream
registry over HTTPS using Python's standard library (zero Docker required),
flattens it into a deterministic EROFS disk via `fx image flatten`, and uploads
it into the cluster's image library (`system/app-<name>`).

Standard library only (Python 3.9+, macOS and Linux).
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import pathlib
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

OCI_ACCEPT = ", ".join((
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
))

INDEX_TYPES = {
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
}

MANIFEST_TYPES = {
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
}

# Stable upstream tags for dev-cluster seeding when a Library entry holds a
# development placeholder digest or when pulling a fresh tag.
DEFAULT_TAGS: dict[str, str] = {
    "openbao": "2",
    "postgres": "17",
    "forgejo": "11",
    "caddy": "2",
}

CHUNK_SIZE = 1 << 20  # 1 MiB


@dataclasses.dataclass(frozen=True)
class ContainerApp:
    """One container image advertised in `library/entries/`."""

    entry_id: str
    entry_name: str
    container_name: str
    library_image: str
    oci_image: str
    registry: str
    repository: str
    digest: str | None


def parse_oci_ref(image: str) -> tuple[str, str, str | None]:
    """Split `<registry>/<repo>[@sha256:<hex> | :<tag>]` into `(registry, repo, digest)`."""
    digest: str | None = None
    ref = image.strip()
    if "@sha256:" in ref:
        ref, digest_hex = ref.split("@sha256:", 1)
        digest = f"sha256:{digest_hex}"
    elif ":" in ref.rsplit("/", 1)[-1]:
        ref = ref.rsplit(":", 1)[0]

    parts = ref.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0] or parts[0] == "localhost"):
        registry, repo = parts[0], parts[1]
    else:
        registry, repo = "docker.io", ref

    if registry in ("docker.io", "index.docker.io"):
        registry = "registry-1.docker.io"
        if "/" not in repo:
            repo = f"library/{repo}"
    return registry, repo, digest


def _parse_entry_fallback(text: str) -> dict:
    """Minimal TOML reader for Python 3.9/3.10 covering Library container entries."""
    entry: dict = {"program": []}
    current_prog: dict | None = None
    current_container: dict | None = None
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[[") and line.endswith("]]"):
            section = line[2:-2].strip()
            if section == "program":
                current_prog = {"container": []}
                entry["program"].append(current_prog)
                current_container = None
            elif section == "program.container" and current_prog is not None:
                current_container = {}
                current_prog["container"].append(current_container)
            else:
                current_container = None
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            current_container = None
            continue
        m = re.match(r'^([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"', line)
        if not m:
            continue
        k, v = m.group(1), m.group(2)
        if section == "":
            entry[k] = v
        elif section == "program" and current_prog is not None:
            current_prog[k] = v
        elif section == "program.container" and current_container is not None:
            current_container[k] = v
    return entry


def _load_toml(path: pathlib.Path) -> dict:
    raw = path.read_bytes()
    if tomllib is not None:
        return tomllib.loads(raw.decode("utf-8"))
    return _parse_entry_fallback(raw.decode("utf-8"))


def discover_library_apps(repo_root: pathlib.Path) -> list[ContainerApp]:
    """Return every advertised `kind = "container"` app image in `library/entries/`."""
    entries_dir = repo_root / "library" / "entries"
    apps: list[ContainerApp] = []
    seen: set[str] = set()
    if not entries_dir.is_dir():
        return apps
    for toml_path in sorted(entries_dir.rglob("*.toml")):
        data = _load_toml(toml_path)
        entry_id = str(data.get("id") or "")
        entry_name = str(data.get("name") or toml_path.stem)
        for prog in data.get("program", []):
            if prog.get("kind") != "container":
                continue
            for container in prog.get("container", []):
                cname = str(container.get("name") or "")
                image = str(container.get("image") or "")
                if not cname or not image:
                    continue
                lib_image = f"system/app-{cname}"
                if lib_image in seen:
                    continue
                seen.add(lib_image)
                registry, repo, digest = parse_oci_ref(image)
                apps.append(
                    ContainerApp(
                        entry_id=entry_id,
                        entry_name=entry_name,
                        container_name=cname,
                        library_image=lib_image,
                        oci_image=image,
                        registry=registry,
                        repository=repo,
                        digest=digest,
                    )
                )
    return apps


def _ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    # macOS Homebrew / system Python sometimes lacks CA paths unless explicitly loaded.
    if not ctx.get_ca_certs():
        for ca in ("/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt"):
            if os.path.isfile(ca):
                ctx.load_verify_locations(cafile=ca)
                break
    return ctx


class _StripAuthOnRedirect(urllib.request.HTTPRedirectHandler):
    """Drop registry `Authorization` header when redirected to a CDN/S3 blob host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None:
            orig_host = urllib.parse.urlsplit(req.full_url).netloc
            new_host = urllib.parse.urlsplit(newurl).netloc
            if orig_host != new_host:
                for hdr in ("Authorization", "authorization"):
                    new_req.headers.pop(hdr, None)
                    new_req.unredirected_hdrs.pop(hdr, None)
        return new_req


def _parse_www_authenticate(header: str) -> dict[str, str]:
    params: dict[str, str] = {}
    if not header.lower().startswith("bearer "):
        return params
    for m in re.finditer(r'([A-Za-z0-9_-]+)="([^"]*)"', header[7:]):
        params[m.group(1).lower()] = m.group(2)
    return params


class OciClient:
    """Minimal OCI Distribution Spec v2 pull client (anonymous Bearer auth)."""

    def __init__(self, scheme: str = "https", ssl_context: ssl.SSLContext | None = None, timeout: float = 60.0):
        self.scheme = scheme
        self.timeout = timeout
        self._ctx = ssl_context if ssl_context is not None else (_ssl_context() if scheme == "https" else None)
        handlers: list = [_StripAuthOnRedirect()]
        if self._ctx is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self._ctx))
        self._opener = urllib.request.build_opener(*handlers)
        self._tokens: dict[tuple[str, str], str] = {}

    def _fetch_token(self, challenge: str) -> str | None:
        params = _parse_www_authenticate(challenge)
        realm = params.get("realm")
        if not realm:
            return None
        query = {}
        if params.get("service"):
            query["service"] = params["service"]
        if params.get("scope"):
            query["scope"] = params["scope"]
        url = realm
        if query:
            sep = "&" if "?" in realm else "?"
            url = f"{realm}{sep}{urllib.parse.urlencode(query)}"
        req = urllib.request.Request(url, headers={"User-Agent": "ninelives-dev-apps/1"})
        with self._opener.open(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return payload.get("token") or payload.get("access_token")

    def _open(self, registry: str, repo: str, url: str, accept: str | None = None):
        headers = {"User-Agent": "ninelives-dev-apps/1"}
        if accept:
            headers["Accept"] = accept
        token = self._tokens.get((registry, repo))
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            return self._opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            if e.code != 401:
                raise
            challenge = e.headers.get("WWW-Authenticate", "")
            e.close()
            new_token = self._fetch_token(challenge)
            if not new_token:
                raise
            self._tokens[(registry, repo)] = new_token
            headers["Authorization"] = f"Bearer {new_token}"
            retry = urllib.request.Request(url, headers=headers)
            return self._opener.open(retry, timeout=self.timeout)

    def get_manifest(self, registry: str, repo: str, reference: str) -> tuple[bytes, str]:
        url = f"{self.scheme}://{registry}/v2/{repo}/manifests/{reference}"
        with self._open(registry, repo, url, accept=OCI_ACCEPT) as resp:
            body = resp.read()
            media_type = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip()
        return body, media_type

    def download_blob(
        self,
        registry: str,
        repo: str,
        digest: str,
        dest: pathlib.Path,
        expected_size: int | None = None,
    ) -> int:
        if not digest.startswith("sha256:"):
            raise ValueError(f"unsupported digest algorithm: {digest}")
        want_hex = digest.split(":", 1)[1]
        if dest.is_file():
            h = hashlib.sha256()
            size = 0
            with dest.open("rb") as f:
                while chunk := f.read(CHUNK_SIZE):
                    h.update(chunk)
                    size += len(chunk)
            if h.hexdigest() == want_hex and (expected_size is None or size == expected_size):
                return size

        dest.parent.mkdir(parents=True, exist_ok=True)
        url = f"{self.scheme}://{registry}/v2/{repo}/blobs/{digest}"
        tmp = dest.with_name(f".{dest.name}.part")
        h = hashlib.sha256()
        total = 0
        try:
            with self._open(registry, repo, url) as resp, tmp.open("wb") as out:
                while chunk := resp.read(CHUNK_SIZE):
                    out.write(chunk)
                    h.update(chunk)
                    total += len(chunk)
            if h.hexdigest() != want_hex:
                tmp.unlink(missing_ok=True)
                raise ValueError(f"blob digest mismatch for {digest}: got sha256:{h.hexdigest()}")
            if expected_size is not None and total != expected_size:
                tmp.unlink(missing_ok=True)
                raise ValueError(f"blob size mismatch for {digest}: expected {expected_size}, got {total}")
            tmp.replace(dest)
            return total
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    def pull_oci_layout(
        self,
        registry: str,
        repo: str,
        references: list[str],
        oci_arch: str,
        out_dir: pathlib.Path,
    ) -> str:
        """Pull a Linux `<oci_arch>` image into an OCI layout directory, returning manifest digest."""
        raw: bytes | None = None
        media_type = ""
        last_err: Exception | None = None
        for ref in references:
            try:
                raw, media_type = self.get_manifest(registry, repo, ref)
                break
            except urllib.error.HTTPError as e:
                last_err = e
                if e.code in (401, 403, 404):
                    continue
                raise
        if raw is None:
            raise RuntimeError(f"could not fetch manifest for {registry}/{repo} ({references}): {last_err}")

        doc = json.loads(raw.decode("utf-8"))
        doc_media = doc.get("mediaType") or media_type

        if doc_media in INDEX_TYPES or "manifests" in doc:
            chosen = _select_platform_manifest(doc.get("manifests", []), oci_arch)
            if chosen is None:
                raise RuntimeError(f"{registry}/{repo} has no linux/{oci_arch} manifest")
            raw, media_type = self.get_manifest(registry, repo, chosen["digest"])
            doc = json.loads(raw.decode("utf-8"))
            doc_media = doc.get("mediaType") or media_type or chosen.get("mediaType", "")
            got_digest = f"sha256:{hashlib.sha256(raw).hexdigest()}"
            if got_digest != chosen["digest"]:
                raise ValueError(f"manifest digest mismatch: expected {chosen['digest']}, got {got_digest}")

        if doc_media not in MANIFEST_TYPES:
            doc_media = "application/vnd.oci.image.manifest.v1+json"

        manifest_hex = hashlib.sha256(raw).hexdigest()
        manifest_digest = f"sha256:{manifest_hex}"
        blobs_dir = out_dir / "blobs" / "sha256"
        blobs_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n', encoding="utf-8")
        (blobs_dir / manifest_hex).write_bytes(raw)

        config = doc["config"]
        self.download_blob(
            registry, repo, config["digest"],
            blobs_dir / config["digest"].split(":", 1)[1],
            expected_size=config.get("size"),
        )
        for layer in doc.get("layers", []):
            self.download_blob(
                registry, repo, layer["digest"],
                blobs_dir / layer["digest"].split(":", 1)[1],
                expected_size=layer.get("size"),
            )

        index = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": doc_media,
                    "digest": manifest_digest,
                    "size": len(raw),
                }
            ],
        }
        (out_dir / "index.json").write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
        return manifest_digest


def _select_platform_manifest(manifests: list[dict], oci_arch: str) -> dict | None:
    """Pick the best `linux/<oci_arch>` manifest from an OCI index / Docker manifest list."""
    candidates = []
    for m in manifests:
        annotations = m.get("annotations") or {}
        if annotations.get("vnd.docker.reference.type") == "attestation-manifest":
            continue
        plat = m.get("platform") or {}
        if plat.get("os") != "linux" or plat.get("architecture") != oci_arch:
            continue
        candidates.append(m)
    if not candidates:
        return None
    if oci_arch == "arm64":
        for c in candidates:
            if (c.get("platform") or {}).get("variant") in (None, "", "v8"):
                return c
    return candidates[0]


def oci_arch_for(host_arch: str) -> str:
    return {"aarch64": "arm64", "arm64": "arm64", "x86_64": "amd64", "amd64": "amd64"}[host_arch]


def references_for_app(app: ContainerApp, tag_overrides: dict[str, str] | None = None) -> list[str]:
    """Ordered list of manifest references to try for `app`."""
    refs: list[str] = []
    if tag_overrides and app.container_name in tag_overrides:
        refs.append(tag_overrides[app.container_name])
    default_tag = DEFAULT_TAGS.get(app.container_name)
    if default_tag and default_tag not in refs:
        refs.append(default_tag)
    if "latest" not in refs:
        refs.append("latest")
    return refs


def ensure_erofs(
    app: ContainerApp,
    oci_arch: str,
    cache_dir: pathlib.Path,
    fx_bin: pathlib.Path,
    fx_env: dict[str, str] | None = None,
    client: OciClient | None = None,
    tag_overrides: dict[str, str] | None = None,
    force: bool = False,
    log=None,
) -> pathlib.Path:
    """Pull and flatten `app` to a cached EROFS disk, returning its path."""
    say = log or (lambda msg: print(msg, flush=True))
    erofs_dir = cache_dir / "erofs"
    erofs_dir.mkdir(parents=True, exist_ok=True)
    erofs_path = erofs_dir / f"app-{app.container_name}-{oci_arch}.erofs"
    meta_path = erofs_dir / f"app-{app.container_name}-{oci_arch}.json"

    if not force and erofs_path.is_file() and meta_path.is_file():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("size") == erofs_path.stat().st_size and meta.get("size", 0) > 0:
                return erofs_path
        except (OSError, ValueError):
            pass

    oci = client or OciClient()
    refs = references_for_app(app, tag_overrides)
    say(f"    pulling {app.registry}/{app.repository}:{refs[0]} (linux/{oci_arch})…")
    oci_root = cache_dir / "oci" / f"{app.container_name}-{oci_arch}"
    oci_root.mkdir(parents=True, exist_ok=True)
    manifest_digest = oci.pull_oci_layout(app.registry, app.repository, refs, oci_arch, oci_root)

    say(f"    flattening {app.container_name} into EROFS…")
    tmp_erofs = erofs_path.with_suffix(".erofs.new")
    tmp_erofs.unlink(missing_ok=True)
    done = subprocess.run(
        [str(fx_bin), "image", "flatten", str(oci_root), str(tmp_erofs), "--arch", oci_arch],
        env=fx_env,
        capture_output=True,
        text=True,
    )
    if done.returncode != 0:
        tmp_erofs.unlink(missing_ok=True)
        detail = (done.stderr or done.stdout).strip()
        raise RuntimeError(f"fx image flatten failed for {app.container_name}: {detail[-400:]}")
    tmp_erofs.replace(erofs_path)
    meta_path.write_text(
        json.dumps(
            {
                "entry_id": app.entry_id,
                "library_image": app.library_image,
                "manifest_digest": manifest_digest,
                "arch": oci_arch,
                "size": erofs_path.stat().st_size,
            },
            indent=2,
        ) + "\n",
        encoding="utf-8",
    )
    # Free the unpacked OCI blobs once the EROFS disk is built.
    shutil.rmtree(oci_root, ignore_errors=True)
    return erofs_path
