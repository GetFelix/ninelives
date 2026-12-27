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
    def test_each_grant_is_one_of_admissions_and_fx_grants(self):
        rules = "".join(p.read_text() for p in (REPO / "system" / "admission" / "src").glob("*.rs"))
        doc = (REPO / "docs" / "components" / "admission.md").read_text()
        fx = (REPO / "tools" / "fx" / "src" / "grants.rs").read_text()
        for grant in e2e.GRANTS:
            self.assertIn(f'"{grant}"', rules, grant)
            self.assertIn(f"`{grant}`", doc, grant)
        for grant in (*e2e.GRANTS, *e2e.IMAGE_GRANTS):
            self.assertRegex(fx, rf'(action|in_namespace)\("{re.escape(grant)}"', grant)

    def test_grants_reach_only_names_that_begin_with_the_prefix(self):
        policies = e2e.grant_policies("p:dev")
        self.assertEqual(len(policies), len(e2e.GRANTS) + len(e2e.IMAGE_GRANTS))
        for policy in policies:
            self.assertEqual(policy["action"], "stream.publish")
            self.assertRegex(policy["object"], r"^stream:dev/system\.sys/ask\.[a-z.]+=e2e[-_]\.\*$")
        # An image's key is <namespace>_<name>: its grants are on the namespace e2e.
        images = [p["object"] for p in policies if "ask.image." in p["object"]]
        self.assertEqual(len(images), len(e2e.IMAGE_GRANTS))
        self.assertTrue(all(o.endswith("=e2e_.*") for o in images), images)
        init = e2e.tenant_init(e2e.ISSUER)
        self.assertTrue(all(p in init["policies"] for p in policies))
        self.assertTrue(all(g in init["groupings"] for g in e2e.driver_groupings(e2e.ISSUER)))


class Person(unittest.TestCase):
    def test_the_person_is_named_as_fx_login_prints_a_principal(self):
        got = e2e.person_principal(e2e.ISSUER, e2e.PERSON)
        self.assertEqual(got, hashlib.sha256(f"{e2e.ISSUER}|{e2e.PERSON}".encode()).hexdigest())
        # fx grant takes 64 lowercase hex digits (tools/fx/src/grants.rs, subject).
        self.assertRegex(got, r"^[0-9a-f]{64}$")

    def test_the_person_may_ask_and_hear_back_and_holds_no_grant(self):
        who = e2e.person_principal(e2e.ISSUER, e2e.PERSON)
        policies = e2e.person_policies(who)
        self.assertEqual({(p["action"], p["object"]) for p in policies}, {
            ("stream.publish", "stream:dev/system.sys/sys.intake"),
            ("stream.subscribe", "stream:dev/system/wl.admission.out"),
            ("stream.subscribe", "stream:dev/system/wl.vm-placement.out"),
            ("stream.subscribe", "stream:dev/system/wl.ipam.out"),
        })
        init = e2e.tenant_init(e2e.ISSUER)
        theirs = [p for p in init["policies"] if p["subject"] == who]
        self.assertEqual(theirs, policies)
        self.assertFalse(any("/ask." in p["object"] for p in theirs))
        self.assertFalse(any(g["user"] == who for g in init["groupings"]))


class Specs(unittest.TestCase):
    def test_the_programs_are_started_as_fx_cluster_init_starts_them(self):
        code = (REPO / "tools" / "fx" / "src" / "cluster" / "programs.rs").read_text()
        table = code[code.index("pub(crate) const PROGRAMS"):code.index("impl Program")]
        programs = []
        for block in re.split(r"\n    Program \{", table)[1:]:
            programs.append({
                "id": re.search(r'id: "([^"]+)"', block).group(1),
                "inputs": re.findall(r'"([^"]+)"', re.search(r"inputs: &\[(.*?)\]", block, re.S).group(1)),
                "settings": re.findall(r'\("([^"]+)", Setting::', block),
                "views": re.findall(r'"([^"]+)"', re.search(r"views: &\[(.*?)\]", block, re.S).group(1)),
            })
        given = []
        for argv in e2e.specs(pathlib.Path("/w")):
            flag = lambda f: [argv[i + 1] for i, a in enumerate(argv) if a == f]  # noqa: E731
            given.append({"id": flag("--id")[0], "inputs": flag("--input"),
                          "settings": [s.split("=", 1)[0] for s in flag("--set")], "views": flag("--view")})
            self.assertEqual(argv[-1], f"/w/{flag('--id')[0]}.wasm")
        self.assertEqual(given, programs)

    def test_the_controllers_specs_are_the_readmes(self):
        readme = (REPO / "system" / "controllers" / "README.md").read_text()
        # The table's columns: ipam, vm-placement, volume-copies, vm-ha, images, tunnel, apps.
        row = lambda name: re.search(rf"^\| {name} \|(.*)\|$", readme, re.M).group(1).split("|")  # noqa: E731
        inputs = [re.findall(r"`([^`]+)`", c) for c in row("Inputs")]
        views = [re.findall(r"`([^`]+)`", c) for c in row("View")]
        for (argv, ins, view) in zip(e2e.specs(pathlib.Path("/w")), inputs, views):
            given = [argv[i + 1] for i, a in enumerate(argv) if a == "--input"]
            self.assertEqual(given, ins, argv[1])
            self.assertEqual([argv[argv.index("--view") + 1]], view, argv[1])
        self.assertEqual([a[1] for a in e2e.specs(pathlib.Path("/w"))],
                         ["ipam", "vm-placement", "volume-copies", "vm-ha", "images", "vm-backup", "tunnel"])


if __name__ == "__main__":
    unittest.main()
