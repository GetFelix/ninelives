"""What scripts/vm_cluster_test.py reads of fx's listings."""

import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import vm_cluster_test as t  # noqa: E402

VMS = """/vm/  computed: vm-qemu's vms
pair/  wants on; running on worker-2 (acted on desired version 79)
web/  wants on; stopped on worker-1 (acted on desired version 31)
"""
VOLUMES = """/vol/  computed: vm-placement's volumes
pair-os/  attached: 4 GiB, of ann, in VM pair, 2 copies: worker-1 ({}), worker-2 ({}), made by decision 70, id v46
web-os/  attached: 4 GiB, of ann, in VM web on worker-1, made by decision 68, id v44
"""


class Listings(unittest.TestCase):
    def test_a_vms_line_says_where_it_runs(self):
        self.assertTrue(t.is_running(t.vm_line(VMS, "pair")))
        self.assertEqual(t.runs_on(t.vm_line(VMS, "pair")), "worker-2")
        self.assertFalse(t.is_running(t.vm_line(VMS, "web")))
        self.assertIsNone(t.runs_on(t.vm_line(VMS, "web")))
        self.assertIsNone(t.runs_on(t.vm_line(VMS, "none")))

    def test_copies_are_ready_once_both_have_every_write(self):
        for one, two, ready in (("in use, up to date", "up to date", True), ("in use, up to date", "behind", False),
                                ("behind", "up to date", False)):
            self.assertEqual(t.copies_ready(VOLUMES.format(one, two), "pair-os"), ready)
        self.assertFalse(t.copies_ready(VOLUMES, "web-os"))
        self.assertFalse(t.copies_ready("", "pair-os"))

    def test_an_address_is_the_vms_own(self):
        leases = "10.20.0.10  card 0 of VM web, x\n10.20.0.11  card 0 of VM pair, y\n"
        self.assertEqual(t.lease_address(leases, "pair"), "10.20.0.11")
        self.assertIsNone(t.lease_address(leases, "pai"))


class Arguments(unittest.TestCase):
    def test_every_argument_the_formation_run_reads_is_here(self):
        scripts = pathlib.Path(t.__file__).resolve().parent
        reads = set(re.findall(r"self\.args\.(\w+)", (scripts / "formation_test.py").read_text()))
        mine = (scripts / "vm_cluster_test.py").read_text()
        given = {flag.replace("-", "_") for flag in re.findall(r'"--([\w-]+)"', mine)}
        given |= set(re.findall(r"\bargs\.(\w+)(?=[^\n()]* = )", mine))
        self.assertIn("image", reads)
        self.assertEqual(reads - given, set())
