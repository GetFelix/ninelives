"""Unit tests for scripts/image_sbom.py."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import image_sbom as sb  # noqa: E402

INV = {
    "commit": "c" * 40,
    "source_date_epoch": 1765670400,
    "snapshot": "20261201T000000Z",
    "packages": [
        {"name": "libc6", "version": "2.41-12+deb13u1", "sha256": "a" * 64, "source": "glibc", "architecture": "amd64",
         "kept": True, "licenses": ["GPL-2+", "LGPL-2.1+"]},
        {"name": "libstdc++6", "version": "1:14.2.0-19", "sha256": "b" * 64, "source": "gcc-14", "architecture": "amd64",
         "kept": True, "licenses": ["GPL-3+ with GCC-exception"]},
        {"name": "perl-base", "version": "5.40.1-6", "sha256": "d" * 64, "source": "perl", "architecture": "amd64",
         "kept": True, "licenses": ["GPL-1+ or Artistic"]},
        {"name": "builder", "version": "1", "sha256": "e" * 64, "source": "builder", "architecture": "amd64",
         "kept": False, "licenses": []},
    ],
    "components": [{"name": "felixd", "version": "0.1.0", "sha256": "f" * 64, "license": "MIT",
                    "source": "https://github.com/GetFelix/felixd"}],
    "kernel": {"version": "6.18.64", "tarball_sha256": "1" * 64, "image_sha256": "2" * 64, "config_sha256": "3" * 64,
               "url": "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.18.64.tar.xz"},
    "init": {"sha256": "4" * 64},
}


class Licenses(unittest.TestCase):
    def test_debian_names(self):
        self.assertEqual(sb.license_id("GPL-2+"), "GPL-2.0-or-later")
        self.assertEqual(sb.license_id("GPL-2"), "GPL-2.0-only")
        self.assertEqual(sb.license_id("GPL-2.0+"), "GPL-2.0-or-later")
        self.assertEqual(sb.license_id("LGPL-2.1+"), "LGPL-2.1-or-later")
        self.assertEqual(sb.license_id("Expat"), "MIT")
        self.assertEqual(sb.license_id("BSD-3-clause"), "BSD-3-Clause")
        self.assertEqual(sb.license_id("Apache-2.0"), "Apache-2.0")
        self.assertIsNone(sb.license_id("Apache-2.0+"))
        self.assertIsNone(sb.license_id("public-domain"))

    def test_expressions(self):
        self.assertEqual(sb.spdx_expression("GPL-1+ or Artistic"), "GPL-1.0-or-later OR Artistic-1.0-Perl")
        self.assertEqual(sb.spdx_expression("Expat and ISC"), "MIT AND ISC")
        for bad in ("GPL-3+ with GCC-exception", "GPL-2+ or", "or GPL-2+", "GPL-2+ ISC", "", "public-domain"):
            self.assertIsNone(sb.spdx_expression(bad), bad)

    def test_declared_needs_every_name(self):
        self.assertEqual(sb.declared(["GPL-2+", "LGPL-2.1+"]), "GPL-2.0-or-later AND LGPL-2.1-or-later")
        self.assertEqual(sb.declared(["GPL-1+ or Artistic", "Zlib"]), "(GPL-1.0-or-later OR Artistic-1.0-Perl) AND Zlib")
        self.assertEqual(sb.declared(["Zlib", "Zlib"]), "Zlib")
        self.assertEqual(sb.declared(["Zlib", "public-domain"]), "NOASSERTION")
        self.assertEqual(sb.declared([]), "NOASSERTION")


class Document(unittest.TestCase):
    def setUp(self):
        self.doc = sb.sbom(INV, "ninelives-dev-x", "9" * 64)
        self.by_id = {p["SPDXID"]: p for p in self.doc["packages"]}

    def test_document_fields(self):
        d = self.doc
        self.assertEqual(d["spdxVersion"], "SPDX-2.3")
        self.assertEqual(d["dataLicense"], "CC0-1.0")
        self.assertEqual(d["documentNamespace"], "https://github.com/GetFelix/ninelives/spdx/ninelives-dev-x-" + "9" * 64)
        self.assertEqual(d["creationInfo"]["created"], "2025-12-14T00:00:00Z")

    def test_only_what_the_image_holds(self):
        self.assertEqual(set(self.by_id), {"SPDXRef-Image", "SPDXRef-deb-libc6", "SPDXRef-deb-libstdc-6", "SPDXRef-deb-perl-base",
                                           "SPDXRef-component-felixd", "SPDXRef-kernel", "SPDXRef-init"})
        contained = {r["relatedSpdxElement"] for r in self.doc["relationships"] if r["relationshipType"] == "CONTAINS"}
        self.assertEqual(contained, set(self.by_id) - {"SPDXRef-Image"})
        self.assertIn({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Image"},
                      self.doc["relationships"])

    def test_debian_package(self):
        p = self.by_id["SPDXRef-deb-libstdc-6"]
        self.assertEqual(p["checksums"], [{"algorithm": "SHA256", "checksumValue": "b" * 64}])
        self.assertEqual(p["externalRefs"][0]["referenceLocator"], "pkg:deb/debian/libstdc++6@1%3A14.2.0-19?arch=amd64")
        self.assertEqual(p["licenseDeclared"], "NOASSERTION")
        self.assertEqual(p["licenseComments"], "Debian copyright file: GPL-3+ with GCC-exception")
        self.assertEqual(self.by_id["SPDXRef-deb-libc6"]["licenseDeclared"], "GPL-2.0-or-later AND LGPL-2.1-or-later")

    def test_kernel_init_component(self):
        self.assertEqual(self.by_id["SPDXRef-kernel"]["licenseDeclared"], "GPL-2.0-only WITH Linux-syscall-note")
        self.assertEqual(self.by_id["SPDXRef-kernel"]["downloadLocation"], INV["kernel"]["url"])
        self.assertEqual(self.by_id["SPDXRef-init"]["downloadLocation"], "git+https://github.com/GetFelix/ninelives@" + "c" * 40)
        self.assertEqual(self.by_id["SPDXRef-component-felixd"]["licenseDeclared"], "MIT")
        self.assertEqual(self.by_id["SPDXRef-Image"]["checksums"][0]["checksumValue"], "9" * 64)

    def test_the_join_s_programs_are_listed_each_with_its_hash(self):
        join = {"nl-join": {"sha256": "1" * 64}, "nl-tpm": {"sha256": "2" * 64}, "nl-renew": {"sha256": "3" * 64},
                "nl-form": {"sha256": "4" * 64}}
        doc = sb.sbom({**INV, "join": join}, "ninelives-dev-x", "9" * 64)
        by_id = {p["SPDXID"]: p for p in doc["packages"]}
        for name, item in join.items():
            ref = sb.spdx_ref("join", name)
            self.assertEqual(by_id[ref]["name"], name)
            self.assertEqual(by_id[ref]["checksums"], [{"algorithm": "SHA256", "checksumValue": item["sha256"]}])
            self.assertEqual(by_id[ref]["licenseDeclared"], "MIT")
            self.assertIn({"spdxElementId": "SPDXRef-Image", "relationshipType": "CONTAINS", "relatedSpdxElement": ref},
                          doc["relationships"])

    def test_the_issuer_images_nl_people_is_listed(self):
        self.assertNotIn("SPDXRef-people", self.by_id)
        doc = sb.sbom({**INV, "issuer": {"sha256": "5" * 64}, "people": {"sha256": "6" * 64}}, "ninelives-dev-x", "9" * 64)
        people = {p["SPDXID"]: p for p in doc["packages"]}["SPDXRef-people"]
        self.assertEqual(people["name"], "nl-people")
        self.assertEqual(people["checksums"], [{"algorithm": "SHA256", "checksumValue": "6" * 64}])
        self.assertIn({"spdxElementId": "SPDXRef-Image", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-people"},
                      doc["relationships"])

    def test_the_issuer_images_nl_issuer_is_listed(self):
        self.assertNotIn("SPDXRef-issuer", self.by_id)
        doc = sb.sbom({**INV, "issuer": {"sha256": "5" * 64}}, "ninelives-dev-x", "9" * 64)
        issuer = {p["SPDXID"]: p for p in doc["packages"]}["SPDXRef-issuer"]
        self.assertEqual(issuer["name"], "ninelives-issuer")
        self.assertEqual(issuer["checksums"], [{"algorithm": "SHA256", "checksumValue": "5" * 64}])
        self.assertEqual(issuer["licenseDeclared"], "MIT")
        self.assertIn({"spdxElementId": "SPDXRef-Image", "relationshipType": "CONTAINS", "relatedSpdxElement": "SPDXRef-issuer"},
                      doc["relationships"])

    def test_identifiers_are_spdx_idstrings(self):
        for p in self.doc["packages"]:
            self.assertRegex(p["SPDXID"], r"^SPDXRef-[A-Za-z0-9.-]+$")

    def test_two_names_with_one_identifier_are_refused(self):
        inv = json.loads(json.dumps(INV))
        inv["packages"].append({**inv["packages"][1], "name": "libstdc+6"})
        with self.assertRaises(SystemExit):
            sb.sbom(inv, "x", "9" * 64)

    def test_the_file_is_the_same_bytes_every_time(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            (d / "x.inventory.json").write_text(json.dumps(INV))
            (d / "x.raw").write_bytes(b"disk")
            outs = []
            for n in ("a", "b"):
                subprocess.run([sys.executable, "-I", str(SCRIPTS / "image_sbom.py"), "--inventory", str(d / "x.inventory.json"),
                                "--image", str(d / "x.raw"), "--name", "x", "--output", str(d / n)], check=True, capture_output=True)
                outs.append((d / n).read_bytes())
            self.assertEqual(outs[0], outs[1])
            self.assertIn("spdx/x-" + hashlib.sha256(b"disk").hexdigest(), outs[0].decode())


if __name__ == "__main__":
    unittest.main()
