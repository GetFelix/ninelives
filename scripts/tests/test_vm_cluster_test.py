"""What scripts/vm_cluster_test.py reads of fx's listings."""

import json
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
        leases = (
            "10.20.0.10  card 0 of VM web, x\n"
            "10.20.0.11  card 0 of VM pair, y\n"
            "10.30.0.10  card 1 of VM remote, z\n"
        )
        self.assertEqual(t.lease_address(leases, "pair"), "10.20.0.11")
        self.assertIsNone(t.lease_address(leases, "pai"))
        self.assertEqual(t.lease_address(leases, "remote", card=1), "10.30.0.10")
        self.assertIsNone(t.lease_address(leases, "remote", card=0))

    def test_vlan_reachability_parsing(self):
        healthy = (
            "/net/  computed: the address controller's networks\n"
            "office/  private, VLAN 120, 10.20.0.0/24, pool 10.20.0.10 to 10.20.0.18, "
            "2 cards, made by wl.admission.out@4, VLAN 120 reachable across 2 machines\n"
        )
        self.assertTrue(t.vlan_reachable(healthy, "office", machines=2))
        self.assertFalse(t.vlan_reachable(healthy, "office", machines=3))
        self.assertEqual(t.vlan_unheard(healthy), [])

        dir_ok = (
            "/net/office/  computed: network office\n"
            "leases  2 cards, 2 with an address\n"
            "reachability  all 2 machines hear each other on VLAN 120\n"
        )
        self.assertTrue(t.vlan_reachable(dir_ok, "office", machines=2))

        broken = (
            "/net/  computed: the address controller's networks\n"
            "office/  private, VLAN 120, 10.20.0.0/24, pool 10.20.0.10 to 10.20.0.18, "
            "2 cards, made by wl.admission.out@4; WARNING: node-3 does not hear node-1 "
            "and node-2 on VLAN 120: allow it on their switch ports\n"
        )
        self.assertFalse(t.vlan_reachable(broken, "office", machines=2))
        self.assertEqual(
            t.vlan_unheard(broken),
            ["node-3 does not hear node-1 and node-2 on VLAN 120: allow it on their switch ports"],
        )

    def test_why_reaches_request_and_reconfigure_helpers(self):
        why = (
            "/net/office/leases/10.20.0.10  its record, the address controller's out output lease/web/0\n"
            "  <- wl.vm-placement.out@12\n"
            "  <- wl.admission.out@7\n"
            "  <- sys.intake@4 ninelives:vm/create@1 web\n"
        )
        self.assertTrue(t.why_reaches_request(why, "web"))
        self.assertFalse(t.why_reaches_request(why, "other"))
        self.assertFalse(t.why_reaches_request("only wl.ipam.out@3 web", "web"))

        intake_req = json.dumps(
            {
                "body": {
                    "cloud_init": {"host_name": "web", "ssh_authorized_keys": ["ssh-ed25519 " + "A" * 80]},
                    "disks": [{"boot": True, "volume": "web-os"}],
                    "memory_mib": 1024,
                    "nics": [{"network": "office"}],
                    "vcpus": 1,
                },
                "format": 2,
                "key": "web",
                "type": "ninelives:vm/create@1",
            },
            sort_keys=True,
        )
        why_json = json.dumps(
            {
                "path": "/net/office/leases/10.20.0.10",
                "hops": [
                    {"at": "wl.ipam.out@12", "is": {"step": {}}},
                    {"at": "sys.intake@4", "is": {"source": {"payload": {"text": intake_req, "len": len(intake_req)}}}},
                ],
                "end": {"reached": "source"},
            }
        )
        self.assertTrue(t.why_reaches_request(why_json, "web"))
        self.assertFalse(t.why_reaches_request(why_json, "other"))
        stopped_json = json.dumps({"hops": [], "end": {"stopped": "trimmed"}})
        self.assertFalse(t.why_reaches_request(stopped_json, "web"))

        body = {
            "vcpus": 1,
            "memory_mib": 1024,
            "disks": [{"volume": "web-os", "boot": True}],
            "nics": [{"network": "office"}],
        }
        attached = t.with_volume(body, "shared-data", True)
        self.assertEqual(attached["disks"], [{"volume": "web-os", "boot": True}, {"volume": "shared-data"}])
        self.assertEqual(len(body["disks"]), 1)
        detached = t.with_volume(attached, "shared-data", False)
        self.assertEqual(detached["disks"], [{"volume": "web-os", "boot": True}])

        with_priv = t.with_network(body, "priv-a", True)
        self.assertEqual(with_priv["nics"], [{"network": "office"}, {"network": "priv-a"}])
        without_priv = t.with_network(with_priv, "priv-a", False)
        self.assertEqual(without_priv["nics"], [{"network": "office"}])

    def test_backup_list_schedule_and_ids(self):
        listing = """backups, from the backup controller's records on wl.vm-backup.out in system, offsets 0 to 12
web  every 1h, keeps last 2 (wl.vm-backup.out:1)
  b-0001  2026-04-10T00:00:00Z (wl.vm-backup.out:5)
  b-0002  2026-04-10T01:00:00Z (wl.vm-backup.out:9)
  the last one, b-0003, was not taken at 2026-04-10T02:00:00Z: busy (wl.vm-backup.out:10)
  under way: s-1  backup b-0004 on worker-1, asked, not started yet, within 1h (wl.vm-backup.out:11)
db  no schedule, 0 backups
"""
        self.assertTrue(t.backup_schedule_active(listing, "web"))
        self.assertFalse(t.backup_schedule_active(listing, "db"))
        self.assertFalse(t.backup_schedule_active(listing, "other"))
        self.assertEqual(t.backup_ids(listing, "web"), ["b-0001", "b-0002"])
        self.assertEqual(t.backup_ids(listing, "db"), [])
        self.assertIn("vm.backup", t.GRANTS)

    def test_restore_preview_parser(self):
        preview = """backup restore preview: web backup b-0002 (2026-04-10T01:00:00Z) -> web-restored [new VM]
what changes:
  target VM: (none) -> create new VM web-restored
  disk 0 (boot): (new volume) -> web-restored-r-b-0002-d0 (4 GiB, 1 copy, from backup web/b-0002)
requests (2):
  1. ninelives:volume/create@1 web-restored-r-b-0002-d0 — create restored volume
  2. ninelives:vm/create@1 web-restored — create restored VM
dry run: nothing was sent (fx backup restore web b-0002 --as web-restored)
"""
        self.assertTrue(t.restore_preview_ok(preview, "web", "web-restored", "b-0002"))
        self.assertFalse(t.restore_preview_ok(preview, "web", "other-vm", "b-0002"))
        self.assertFalse(t.restore_preview_ok(preview, "web", "web-restored", "b-9999"))


class Arguments(unittest.TestCase):
    def test_every_argument_the_formation_run_reads_is_here(self):
        scripts = pathlib.Path(t.__file__).resolve().parent
        reads = set(re.findall(r"self\.args\.(\w+)", (scripts / "formation_test.py").read_text()))
        mine = (scripts / "vm_cluster_test.py").read_text()
        given = {flag.replace("-", "_") for flag in re.findall(r'"--([\w-]+)"', mine)}
        given |= set(re.findall(r"\bargs\.(\w+)(?=[^\n()]* = )", mine))
        self.assertIn("image", reads)
        self.assertEqual(reads - given, set())
