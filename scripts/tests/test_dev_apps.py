"""Tests for scripts/dev_apps.py: Library container discovery and OCI v2 puller."""
from __future__ import annotations

import hashlib
import http.server
import json
import pathlib
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import dev_apps  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent.parent


class TestDiscoverLibraryApps(unittest.TestCase):
    def test_discovers_all_advertised_container_apps(self) -> None:
        apps = dev_apps.discover_library_apps(REPO)
        names = [a.container_name for a in apps]
        self.assertEqual(names, ["caddy", "forgejo", "openbao", "postgres"])
        by_name = {a.container_name: a for a in apps}
        self.assertEqual(by_name["openbao"].library_image, "system/app-openbao")
        self.assertEqual(by_name["openbao"].registry, "ghcr.io")
        self.assertEqual(by_name["openbao"].repository, "openbao/openbao")
        self.assertEqual(by_name["postgres"].library_image, "system/app-postgres")
        self.assertEqual(by_name["postgres"].registry, "registry-1.docker.io")
        self.assertEqual(by_name["postgres"].repository, "library/postgres")
        self.assertEqual(by_name["forgejo"].library_image, "system/app-forgejo")
        self.assertEqual(by_name["forgejo"].registry, "codeberg.org")
        self.assertEqual(by_name["forgejo"].repository, "forgejo/forgejo")
        self.assertEqual(by_name["caddy"].library_image, "system/app-caddy")
        self.assertEqual(by_name["caddy"].registry, "registry-1.docker.io")
        self.assertEqual(by_name["caddy"].repository, "library/caddy")

    def test_fallback_toml_parser_matches_tomllib(self) -> None:
        raw = (REPO / "library/entries/getfelix/openbao.toml").read_text(encoding="utf-8")
        parsed = dev_apps._parse_entry_fallback(raw)
        self.assertEqual(parsed["id"], "getfelix/openbao")
        self.assertEqual(parsed["name"], "OpenBao")
        self.assertEqual(parsed["program"][0]["kind"], "container")
        self.assertEqual(parsed["program"][0]["container"][0]["name"], "openbao")


class TestOciPuller(unittest.TestCase):
    def setUp(self) -> None:
        self.config_bytes = json.dumps({"architecture": "arm64", "os": "linux"}).encode()
        self.config_digest = f"sha256:{hashlib.sha256(self.config_bytes).hexdigest()}"
        self.layer_bytes = b"fake-tar-layer-bytes" * 64
        self.layer_digest = f"sha256:{hashlib.sha256(self.layer_bytes).hexdigest()}"

        self.arm64_manifest = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": self.config_digest,
                "size": len(self.config_bytes),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": self.layer_digest,
                    "size": len(self.layer_bytes),
                }
            ],
        }).encode()
        self.arm64_digest = f"sha256:{hashlib.sha256(self.arm64_manifest).hexdigest()}"

        self.index_bytes = json.dumps({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": [
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + "0" * 64,
                    "size": 100,
                    "platform": {"os": "linux", "architecture": "amd64"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": "sha256:" + "1" * 64,
                    "size": 100,
                    "platform": {"os": "linux", "architecture": "arm64"},
                    "annotations": {"vnd.docker.reference.type": "attestation-manifest"},
                },
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": self.arm64_digest,
                    "size": len(self.arm64_manifest),
                    "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"},
                },
            ],
        }).encode()

        self.cdn_saw_auth = False
        parent = self

        class CdnHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.headers.get("Authorization"):
                    parent.cdn_saw_auth = True
                if self.path == "/cdn-layer":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(parent.layer_bytes)))
                    self.end_headers()
                    self.wfile.write(parent.layer_bytes)
                else:
                    self.send_response(404)
                    self.end_headers()

        self.cdn = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CdnHandler)
        self.cdn_port = self.cdn.server_address[1]
        self.cdn_thread = threading.Thread(target=self.cdn.serve_forever, daemon=True)
        self.cdn_thread.start()

        class RegistryHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path.startswith("/token"):
                    body = json.dumps({"token": "test-bearer-token"}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.headers.get("Authorization") != "Bearer test-bearer-token":
                    self.send_response(401)
                    self.send_header(
                        "WWW-Authenticate",
                        f'Bearer realm="http://127.0.0.1:{parent.reg_port}/token",'
                        'service="mock-reg",scope="repository:demo/app:pull"',
                    )
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if self.path == "/v2/demo/app/manifests/2":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.oci.image.index.v1+json")
                    self.send_header("Content-Length", str(len(parent.index_bytes)))
                    self.end_headers()
                    self.wfile.write(parent.index_bytes)
                elif self.path == f"/v2/demo/app/manifests/{parent.arm64_digest}":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/vnd.oci.image.manifest.v1+json")
                    self.send_header("Content-Length", str(len(parent.arm64_manifest)))
                    self.end_headers()
                    self.wfile.write(parent.arm64_manifest)
                elif self.path == f"/v2/demo/app/blobs/{parent.config_digest}":
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(parent.config_bytes)))
                    self.end_headers()
                    self.wfile.write(parent.config_bytes)
                elif self.path == f"/v2/demo/app/blobs/{parent.layer_digest}":
                    # Redirect to a different host:port CDN to verify Authorization stripping!
                    self.send_response(302)
                    self.send_header("Location", f"http://localhost:{parent.cdn_port}/cdn-layer")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

        self.reg = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RegistryHandler)
        self.reg_port = self.reg.server_address[1]
        self.reg_thread = threading.Thread(target=self.reg.serve_forever, daemon=True)
        self.reg_thread.start()

    def tearDown(self) -> None:
        self.reg.shutdown()
        self.reg.server_close()
        self.cdn.shutdown()
        self.cdn.server_close()
        self.reg_thread.join(timeout=5)
        self.cdn_thread.join(timeout=5)

    def test_pull_oci_layout_bearer_index_and_cdn_redirect(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "oci"
            client = dev_apps.OciClient(scheme="http")
            digest = client.pull_oci_layout(
                f"127.0.0.1:{self.reg_port}",
                "demo/app",
                ["missing-tag", "2"],
                "arm64",
                out,
            )
            self.assertEqual(digest, self.arm64_digest)
            self.assertFalse(self.cdn_saw_auth, "Authorization header leaked across CDN redirect")
            self.assertEqual(json.loads((out / "oci-layout").read_text())["imageLayoutVersion"], "1.0.0")
            idx = json.loads((out / "index.json").read_text())
            self.assertEqual(len(idx["manifests"]), 1)
            self.assertEqual(idx["manifests"][0]["digest"], self.arm64_digest)
            blobs = out / "blobs" / "sha256"
            self.assertEqual((blobs / self.config_digest.split(":")[1]).read_bytes(), self.config_bytes)
            self.assertEqual((blobs / self.layer_digest.split(":")[1]).read_bytes(), self.layer_bytes)


if __name__ == "__main__":
    unittest.main()
