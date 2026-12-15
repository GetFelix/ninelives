"""Unit tests for scripts/base_image.py (the kept base container, #102).

Run from the repository root: python3 -m unittest discover -s scripts/tests
No network: a fake registry serves blobs from a dict.
"""
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest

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
