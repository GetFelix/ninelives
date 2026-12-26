"""fx's volumes, networks and VMs on a broker: what the script sets up."""
import hashlib
import pathlib
import re
import sys
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import fx_e2e as e2e  # noqa: E402


class Versions(unittest.TestCase):
    def test_a_release_comes_after_its_previews(self):
        self.assertLess(e2e.version("0.2.0-preview.6"), e2e.version("0.2.0"))
        self.assertLess(e2e.version("0.2.0-preview.5"), e2e.version("0.2.0-preview.6"))
        self.assertLess(e2e.version("0.2.0"), e2e.version("0.10.0"))
        self.assertEqual(e2e.version("v0.2.0-preview.6"), e2e.version("0.2.0-preview.6"))
        self.assertIsNone(e2e.version("0.2"))
        self.assertIsNone(e2e.version("0.2.0-rc.1"))

    def test_the_test_needs_preview_6_or_later(self):
        for old in ("0.1.2", "0.2.0-preview.3", "0.2.0-preview.5"):
            self.assertIn("0.2.0-preview.6 or later", e2e.too_old(old), old)
        for new in ("0.2.0-preview.6", "0.2.0-preview.7", "0.2.0", "0.3.0"):
            self.assertIsNone(e2e.too_old(new), new)
        self.assertIn("not a version", e2e.too_old("main"))

    def test_the_pins_are_read(self):
        pins = e2e.pins(REPO / "images" / "components.toml")
        self.assertEqual(set(pins), {"felix", "felixd"})
        for pin in pins.values():
            self.assertIsNotNone(e2e.version(pin["version"]), pin["version"])
            self.assertRegex(pin["artifacts"]["x86_64"]["sha256"], r"^[0-9a-f]{64}$")


class Drivers(unittest.TestCase):
    def test_the_principal_is_the_one_vm_placement_takes_a_drivers_word_from(self):
        code = (REPO / "plugins" / "vm-placement" / "src" / "controller.rs").read_text()
        self.assertIn('let subject = format!("{issuer}|nl/{host}/{incarnation}/{plugin}");', code)
        self.assertIn("Sha256::digest(subject.as_bytes())", code)
        got = e2e.driver_principal("https://i.example", "h1", "0" * 32, "vm-qemu")
        self.assertEqual(got, hashlib.sha256(f"https://i.example|nl/h1/{'0' * 32}/vm-qemu".encode()).hexdigest())

    def test_the_machine_is_one_vm_placement_reads(self):
        self.assertRegex(e2e.MACHINE, r"^[a-z0-9][a-z0-9-]{0,63}$")
        self.assertRegex(e2e.INCARNATION, r"^[0-9a-f]{32}$")
        self.assertEqual(set(e2e.FACTS), {"vm-qemu", "storage-local"})

    def test_each_driver_is_in_its_plugins_role(self):
        groupings = e2e.driver_groupings(e2e.ISSUER)
        self.assertEqual({g["role"] for g in groupings},
                         {"role:felixd.system.driver-vm-qemu", "role:felixd.system.driver-storage-local"})
        for g in groupings:
            self.assertRegex(g["user"], r"^[0-9a-f]{64}$")


class Grants(unittest.TestCase):
    def test_each_grant_is_one_of_admissions(self):
        rules = "".join(p.read_text() for p in (REPO / "system" / "admission" / "src").glob("*.rs"))
        doc = (REPO / "docs" / "components" / "admission.md").read_text()
        for grant in e2e.GRANTS + e2e.IMAGE_GRANTS:
            self.assertIn(f'"{grant}"', rules, grant)
            self.assertIn(f"`{grant}`", doc, grant)

    def test_grants_reach_only_names_that_begin_with_the_prefix(self):
        for policy in e2e.grant_policies("p:dev"):
            self.assertEqual(policy["action"], "stream.publish")
            self.assertRegex(policy["object"], r"^stream:dev/system\.sys/ask\.[a-z.]+=e2e[-_]\.\*$")
        init = e2e.tenant_init(e2e.ISSUER)
        self.assertTrue(all(p in init["policies"] for p in e2e.grant_policies("p:dev")))
        self.assertTrue(all(g in init["groupings"] for g in e2e.driver_groupings(e2e.ISSUER)))


class Specs(unittest.TestCase):
    def test_the_controllers_specs_are_the_readmes(self):
        readme = (REPO / "system" / "controllers" / "README.md").read_text()
        cells = lambda name: re.search(rf"^\| {name}\| (.*) \|$", readme, re.M).group(1).split(" | ")  # noqa: E731
        quoted = lambda cell: re.findall(r"`([^`]+)`", cell)  # noqa: E731
        names = [quoted(cell)[0] for cell in cells("")]
        inputs, views = ([quoted(cell) for cell in cells(name)] for name in ("Inputs ", "View "))
        for argv in e2e.specs(pathlib.Path("/w")):
            at = names.index(argv[1])
            ins, view = inputs[at], views[at]
            given = [argv[i + 1] for i, a in enumerate(argv) if a == "--input"]
            self.assertEqual(given, ins, argv[1])
            self.assertEqual([argv[argv.index("--view") + 1]], view, argv[1])
        self.assertEqual([a[1] for a in e2e.specs(pathlib.Path("/w"))], ["ipam", "images", "vm-placement"])


if __name__ == "__main__":
    unittest.main()
