"""Unit tests for scripts/base_image.py (the kept base container, #102).

Run from the repository root: python3 -m unittest discover -s scripts/tests
No network: a fake registry serves blobs from a dict.
"""
import email.message
import hashlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import base_image as bi  # noqa: E402
import image_common as ic  # noqa: E402

OCI_INDEX, OCI_MANIFEST = bi.INDEX_TYPES[0], bi.MANIFEST_TYPES[0]


def digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


class Image:
    """A two-platform index with an attestation, as Docker Hub serves Debian."""

    def __init__(self):
        self.blobs: dict[str, bytes] = {}
        self.manifests = {}
        entries = []
        for arch, variant in (("amd64", None), ("arm64", "v8")):
            config = self.add(json.dumps({"architecture": arch}).encode())
            layer = self.add(f"layer for {arch}".encode())
            manifest = self.add(json.dumps({
                "schemaVersion": 2, "mediaType": OCI_MANIFEST,
                "config": {"mediaType": "application/vnd.oci.image.config.v1+json",
                           "digest": config, "size": len(self.blobs[config])},
                "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                            "digest": layer, "size": len(self.blobs[layer])}]}).encode())
            platform = {"architecture": arch, "os": "linux"}
            if variant:
                platform["variant"] = variant
            entries.append({"mediaType": OCI_MANIFEST, "digest": manifest,
                            "size": len(self.blobs[manifest]), "platform": platform})
            self.manifests[arch] = (manifest, config, layer)
        attestation = self.add(b'{"attestation": true}')
        entries.append({"mediaType": OCI_MANIFEST, "digest": attestation, "size": 21,
                        "platform": {"architecture": "unknown", "os": "unknown"}})
        self.entries = entries
        self.index = self.set_index(entries)
        self.calls: list[str] = []

    def add(self, data: bytes) -> str:
        d = digest(data)
        self.blobs[d] = data
        return d

    def set_index(self, entries: list[dict]) -> str:
        self.index = self.add(json.dumps({"schemaVersion": 2, "mediaType": OCI_INDEX,
                                          "manifests": entries}).encode())
        return self.index

    def fetch(self, kind: str, d: str, limit: int) -> bytes:
        self.calls.append(d)
        return self.blobs[d]


class Keep(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.out = pathlib.Path(self.tmp.name)
        self.image = Image()

    def keep(self, arch="x86_64", fetch=True):
        return bi.keep(self.out, arch, self.image.index, self.image.fetch if fetch else None)

    def test_fetches_one_platform_and_writes_the_layout(self):
        manifest, config, layer = self.image.manifests["amd64"]
        self.assertEqual(self.keep(), (manifest, config))
        names = {p.name for p in (self.out / "blobs" / "sha256").iterdir()}
        self.assertEqual(names, {d.split(":")[1] for d in (self.image.index, manifest, config, layer)})
        index = json.loads((self.out / "index.json").read_text())
        self.assertEqual([m["digest"] for m in index["manifests"]], [manifest])
        self.assertEqual(index["manifests"][0]["annotations"]["io.containerd.image.name"], bi.REF)
        docker = json.loads((self.out / "manifest.json").read_text())
        self.assertEqual(docker, [{"Config": f"blobs/sha256/{config.split(':')[1]}",
                                   "RepoTags": ["ninelives-base:kept"],
                                   "Layers": [f"blobs/sha256/{layer.split(':')[1]}"]}])

    def test_aarch64_takes_the_v8_entry(self):
        self.assertEqual(self.keep("aarch64")[0], self.image.manifests["arm64"][0])

    def test_offline_reuses_what_is_kept_and_fetches_nothing(self):
        self.keep()
        self.image.calls.clear()
        self.assertEqual(self.keep(fetch=False), self.image.manifests["amd64"][:2])
        self.assertEqual(self.image.calls, [])

    def test_offline_fails_on_a_missing_blob(self):
        self.keep()
        layer = self.image.manifests["amd64"][2]
        bi.blob_path(self.out, layer).unlink()
        with self.assertRaisesRegex(bi.Bad, "not in .* and --offline"):
            self.keep(fetch=False)

    def test_a_kept_blob_is_checked_again(self):
        self.keep()
        layer = self.image.manifests["amd64"][2]
        bi.blob_path(self.out, layer).write_bytes(b"swapped")
        with self.assertRaisesRegex(bi.Bad, "content is"):
            self.keep(fetch=False)

    def test_a_kept_link_is_refused(self):
        self.keep()
        path = bi.blob_path(self.out, self.image.manifests["amd64"][2])
        data = path.read_bytes()
        path.unlink()
        (self.out / "elsewhere").write_bytes(data)
        path.symlink_to(self.out / "elsewhere")
        with self.assertRaisesRegex(bi.Bad, "not a regular file"):
            self.keep(fetch=False)

    def test_a_registry_answer_with_other_content_is_refused(self):
        layer = self.image.manifests["amd64"][2]
        self.image.blobs[layer] = b"something else"
        with self.assertRaisesRegex(bi.Bad, "content is"):
            self.keep()
        self.assertFalse(bi.blob_path(self.out, layer).exists())

    def test_a_size_other_than_the_descriptor_is_refused(self):
        manifest, config, layer = self.image.manifests["amd64"]
        body = json.loads(self.image.blobs[manifest])
        body["layers"][0]["size"] += 1
        new = self.image.add(json.dumps(body).encode())
        self.image.entries[0] = dict(self.image.entries[0], digest=new, size=len(self.image.blobs[new]))
        self.image.set_index(self.image.entries)
        with self.assertRaisesRegex(bi.Bad, "the descriptor says"):
            self.keep()

    def test_none_or_two_matching_platforms_are_refused(self):
        for entries in (self.image.entries[1:], [self.image.entries[0]] * 2):
            with self.subTest(n=len(entries)):
                self.image.set_index(entries)
                with self.assertRaisesRegex(bi.Bad, "linux/amd64 manifests, not one"):
                    self.keep()

    def test_a_pin_that_is_not_an_index_is_refused(self):
        self.image.index = self.image.manifests["amd64"][0]
        with self.assertRaisesRegex(bi.Bad, "not an index"):
            self.keep()

    def test_a_bad_digest_never_becomes_a_path(self):
        for bad in ("sha256:../../x", "sha512:" + "0" * 128, "sha256:" + "A" * 64):
            with self.subTest(bad=bad), self.assertRaises(bi.Bad):
                bi.blob_path(self.out, bad)


class Answer(io.BytesIO):
    """What urlopen returns: a readable body that is its own context."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def refusal(code: int, retry_after: str | None = None) -> urllib.error.HTTPError:
    headers = email.message.Message()
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return urllib.error.HTTPError("https://r/x", code, "no", headers, io.BytesIO())


class Retries(unittest.TestCase):
    """Docker Hub's 429, its 5xx answers and a dropped connection are tried
    again with a growing wait, or the one Retry-After asks for, within a
    total budget (#480). Anything else fails at once, as before."""

    def registry(self, answers):
        sleeps = []
        reg = bi.Registry("https://r", "library/debian", sleep=sleeps.append, clock=lambda: 1_000_000.0)
        it = iter(answers)

        def urlopen(req, timeout):
            a = next(it)
            if isinstance(a, BaseException):
                raise a
            return Answer(a)
        return reg, sleeps, mock.patch("urllib.request.urlopen", urlopen), mock.patch("sys.stderr")

    def test_429_and_5xx_and_a_reset_are_tried_again_with_growing_waits(self):
        reg, sleeps, opener, quiet = self.registry(
            [refusal(429), refusal(503), ConnectionResetError(), urllib.error.URLError("timed out"), b"blob"])
        with opener, quiet:
            self.assertEqual(reg.get("blobs", "sha256:x", 10), b"blob")
        self.assertEqual(sleeps, [2.0, 4.0, 8.0, 16.0])

    def test_retry_after_is_honoured_and_capped(self):
        reg, sleeps, opener, quiet = self.registry([refusal(429, "7"), refusal(429, "3600"), b"blob"])
        with opener, quiet:
            self.assertEqual(reg.get("blobs", "sha256:x", 10), b"blob")
        self.assertEqual(sleeps, [7.0, bi.RETRY_WAIT_MAX])

    def test_a_retry_after_of_nothing_still_waits_and_ends(self):
        reg, sleeps, opener, quiet = self.registry([refusal(429, "0")] * 50)
        with opener, quiet, self.assertRaises(bi.Bad):
            reg.get("blobs", "sha256:x", 10)
        self.assertEqual(sleeps[:4], [2.0, 4.0, 8.0, 16.0])
        self.assertLessEqual(sum(sleeps), bi.RETRY_TOTAL)

    def test_retry_after_as_a_date(self):
        self.assertEqual(bi.retry_after("Mon, 12 Jan 1970 13:46:50 GMT", 1_000_000.0), 10.0)
        self.assertIsNone(bi.retry_after("soon", 0.0))
        self.assertEqual(bi.retry_after("Thu, 01 Jan 1970 00:00:00 GMT", 5.0), 0.0)

    def test_the_budget_ends_it_with_the_last_refusal_named(self):
        reg, sleeps, opener, quiet = self.registry([refusal(429)] * 50)
        with opener, quiet, self.assertRaises(bi.Bad) as caught:
            reg.get("blobs", "sha256:x", 10)
        self.assertIn("HTTP 429", str(caught.exception))
        self.assertLessEqual(sum(sleeps), bi.RETRY_TOTAL)
        self.assertGreater(sum(sleeps) + bi.RETRY_WAIT_MAX, bi.RETRY_TOTAL)

    def test_other_errors_fail_at_once(self):
        for code in (403, 404):
            reg, sleeps, opener, quiet = self.registry([refusal(code), b"never"])
            with opener, quiet, self.assertRaises(bi.Bad) as caught:
                reg.get("blobs", "sha256:x", 10)
            self.assertIn(f"HTTP {code}", str(caught.exception))
            self.assertEqual(sleeps, [])

    def test_a_401_still_fetches_a_token_once(self):
        challenge = email.message.Message()
        challenge["WWW-Authenticate"] = 'Bearer realm="https://auth/token",service="registry",scope="repository:x:pull"'
        unauthorized = urllib.error.HTTPError("https://r/x", 401, "no", challenge, io.BytesIO())
        reg, sleeps, opener, quiet = self.registry(
            [unauthorized, refusal(503), json.dumps({"token": "t"}).encode(), b"blob"])
        with opener, quiet:
            self.assertEqual(reg.get("blobs", "sha256:x", 10), b"blob")
        self.assertEqual(reg.token, "t")
        self.assertEqual(sleeps, [2.0])


class Pin(unittest.TestCase):
    def test_the_repository_pin_names_docker_hub_library_debian(self):
        repo, d = bi.pinned(ic.load_toml(ic.IMAGES / "tools.toml"))
        self.assertEqual(repo, "library/debian")
        self.assertRegex(d, r"^sha256:[0-9a-f]{64}$")

    def test_a_tag_is_not_a_pin(self):
        with self.assertRaises(bi.Bad):
            bi.pinned({"bootstrap": {"image": "debian:trixie"}})


if __name__ == "__main__":
    unittest.main()
