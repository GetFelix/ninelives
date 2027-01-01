"""The multi-machine smoke test's parsing, and what it plants against the test image's config."""
import pathlib
import sys
import tempfile
import tomllib
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import boot_image as bi  # noqa: E402
import smoke_cluster as sc  # noqa: E402

TEST_CONFIG = SCRIPTS.parent / "images" / "test" / "init.toml"
# As felixd 0.1.0's crates/felixd/src/ps.rs prints it.
PS = """\
WORKLOAD  STATE    HOLDER  EPOCH  OUTPUTS  INPUT  NEXT  TAIL  LAG
counter   running  node-2  3      1        in     184   184   0
counter: degraded (transient) on node-1: the input stream closed

NODE    UP   LEASES  MAX  VERSION  DRAINING
node-1  no   0       -    -        no
node-2  yes  1       8    0.1.0    no
node-3  yes  0       8    0.1.0    pending
"""


class Parsing(unittest.TestCase):
    def test_holder(self):
        self.assertEqual(sc.holder(PS), "node-2")
        self.assertEqual(sc.holder(PS.replace("node-2  3", "node-3 (draining)  3")), "node-3")
        self.assertIsNone(sc.holder(PS.replace("node-2  3", "-  3")))
        self.assertIsNone(sc.holder(""))
        self.assertIsNone(sc.holder("error: connection refused\n"))

    def test_fleet_ready(self):
        enabled = ["atomic_commit", "majority_ack"]
        # preview.1: the brokers' features wait to be finalized.
        self.assertTrue(sc.fleet_ready({"supported": enabled, "enabled": [], "serving_nodes": 3}))
        # preview.4: a new cluster finalized them on the first registration.
        self.assertTrue(sc.fleet_ready({"supported": [], "enabled": enabled, "serving_nodes": 3}))
        self.assertFalse(sc.fleet_ready({"supported": [], "enabled": [], "serving_nodes": 3}))
        self.assertFalse(sc.fleet_ready({"supported": [], "enabled": enabled, "serving_nodes": 2}))
        self.assertFalse(sc.fleet_ready(None))
        self.assertTrue(sc.fleet_ready({"unreadable": 403, "body": ""}))

    def test_nodes_up(self):
        self.assertEqual(sc.nodes_up(PS), {"node-2", "node-3"})
        self.assertEqual(sc.nodes_up("WORKLOAD STATE HOLDER\n"), set())

    def test_holder_with_a_scheduler(self):
        ps = "WORKLOAD STATE HOLDER ASSIGNED EPOCH OUTPUTS INPUT NEXT TAIL LAG\ncounter running node-1 node-1 1 1 in 9 9 0\n"
        self.assertEqual(sc.holder(ps), "node-1")

    def test_records(self):
        self.assertEqual(sc.records("wl.counter.out: 183 records, ok, from in\n"), 183)
        self.assertIsNone(sc.records("wl.counter.out: 183 records, gap at 40\n"))
        self.assertEqual(sc.records("wl.counter.out: 9 records, ok, from in, checked after the snapshot of input in\n"), 9)
        self.assertIsNone(sc.records("error: timed out\n"))

    def test_holder_for_names(self):
        ps = PS.replace(
            "counter   running  node-2  3      1        in     184   184   0\n",
            "counter   running  node-2  3      1        in     184   184   0\n"
            "names     running  node-3  1      2        sys.names.in  2  2  0\n",
        )
        self.assertEqual(sc.holder(ps), "node-2")
        self.assertEqual(sc.holder(ps, sc.NAMES_WORKLOAD), "node-3")
        self.assertIsNone(sc.holder(PS, sc.NAMES_WORKLOAD))

    def test_bind_request_and_names_entries(self):
        self.assertEqual(
            sc.bind_request("/svc/before", stream="in"),
            '{"format":1,"op":"bind","view":"own","path":"/svc/before","target":{"stream":"in"}}',
        )
        self.assertEqual(
            sc.bind_request("/svc/after", workload="counter"),
            '{"format":1,"op":"bind","view":"own","path":"/svc/after","target":{"workload":"counter"}}',
        )
        rendered = (
            "at input 1 (sys.names.in), from snapshot 3\n"
            '{"format":1,"entries":{"u:p_3adev:/svc/before":{"target":{"stream":"in"},"bound_by":"p:dev","request":0}}}\n'
        )
        entries = sc.names_entries(rendered)
        self.assertEqual(entries[f"{sc.NAMES_VIEW}:/svc/before"]["target"], {"stream": "in"})
        self.assertIsNone(sc.names_entries("error: no snapshot yet\n"))
        self.assertIsNone(sc.names_entries('{"format":2,"entries":{}}\n'))

    def test_names_tree_invokes_positional_felixd_at(self):
        calls: list[tuple[str, ...]] = []
        smoke = object.__new__(sc.Run)

        def fake_felixd(*argv: str, timeout: float = 60) -> tuple[int, str]:
            calls.append(argv)
            rendered = (
                '{"format":1,"entries":{"u:p_3adev:/svc/before":{"target":{"stream":"in"},"bound_by":"p:dev","request":0}}}\n'
                "workload names: the state after input 0, from the snapshot at wl.names.snap:0\n"
            )
            return 0, rendered

        smoke.felixd = fake_felixd  # type: ignore[method-assign]
        entries = smoke.names_tree()
        self.assertEqual(calls, [("at", sc.NAMES_WORKLOAD)])
        self.assertEqual(entries[f"{sc.NAMES_VIEW}:/svc/before"]["target"], {"stream": "in"})

    def test_machine_of(self):
        self.assertEqual(sc.machine_of("node-3"), 3)
        for node in (None, "node-4", "node-", "broker-1", "node-x"):
            self.assertIsNone(sc.machine_of(node))

    def test_project_id_is_the_inits(self):
        # init/src/data/tests.rs, project_ids_are_fixed_and_distinct.
        self.assertEqual(sc.project_id("a"), 0xE40C292C)
        self.assertEqual(sc.project_id("foobar"), 0xBF9CF968)

    def test_addresses_and_macs_agree(self):
        # The bridge's DHCP server leases MAC ...:XX the address 10.77.0.<XX>.
        for n in sc.MACHINES:
            self.assertEqual(sc.addr(n), f"{sc.NETWORK}.{10 + n}")
            self.assertEqual(sc.mac(n), f"52:54:00:4e:4c:{10 + n:02x}")
        self.assertEqual(sc.leases(), {bytes.fromhex(f"5254004e4c{10 + n:02x}"): sc.addr(n) for n in sc.MACHINES})
        cmd = bi.qemu_command("qemu", "kvm", pathlib.Path("d.raw"), pathlib.Path("c.fd"), pathlib.Path("v.fd"),
                              pathlib.Path("s.log"), snapshot=False, nic=(sc.tap(2), 12), memory_mib=sc.MEMORY_MIB)
        self.assertIn("virtio-net-pci,netdev=net0,mac=52:54:00:4e:4c:0c", cmd)
        self.assertIn("tap,id=net0,ifname=nltap12,script=no,downscript=no", cmd)
        self.assertEqual(cmd[cmd.index("-m") + 1], "2048")


class Planting(unittest.TestCase):
    """Each smoke service of images/test/init.toml finds what the host plants for it."""

    @classmethod
    def setUpClass(cls):
        cls.services = {s["name"]: s for s in tomllib.loads(TEST_CONFIG.read_text())["service"]
                        if s["name"] in sc.UIDS}
        cls.tmp = tempfile.TemporaryDirectory()
        root = pathlib.Path(cls.tmp.name)
        pki, tokens = root / "pki", root / "tokens"
        pki.mkdir()
        tokens.mkdir()
        for name in ("ca", *(f"broker-{n}" for n in sc.MACHINES), "client-facing"):
            (pki / f"{name}.pem").write_text(name)
            (pki / f"{name}-key.pem").write_text(name + " key")
        for name in sc.TOKENS:
            (tokens / f"{name}.jwt").write_text(name)
            if name.startswith("node-"):
                (tokens / f"{name}-refresh.jwt").write_text(name + " refresh")
        cls.plants = sc.plants(2, pki, tokens, "p" * 48)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_smoke_service_is_in_the_test_image(self):
        self.assertEqual(set(self.services), set(sc.UIDS))
        for name, uid in sc.UIDS.items():
            self.assertEqual(self.services[name]["uid"], uid)
            self.assertEqual(self.services[name]["state_dir"], name)

    def test_planted_names_are_what_the_service_takes(self):
        for name, service in self.services.items():
            probe, file, names = service["exec"][2:5]
            self.assertEqual(probe, "planted")
            self.assertEqual(file, f"{sc.DATA}/{name}/planted/env")
            env = dict(self.plants[name])["env"].decode()
            planted = [line.partition("=")[0] for line in env.splitlines()]
            self.assertEqual(planted, names.split(","))
            # Nothing planted is also set in the config, which the probe refuses.
            self.assertFalse(set(planted) & set(service.get("env", {})))

    def test_every_planted_file_the_config_names_is_planted(self):
        for name, service in self.services.items():
            prefix = f"{sc.DATA}/{name}/planted/"
            wanted = {v[len(prefix):] for v in service.get("env", {}).values() if v.startswith(prefix)}
            self.assertLessEqual(wanted, set(dict(self.plants[name])), name)

    def test_machine_values(self):
        env = lambda name: dict(  # noqa: E731
            line.split("=", 1) for line in dict(self.plants[name])["env"].decode().splitlines())
        self.assertEqual(env(sc.CONTROLPLANE)["FELIX_RAFT_NODE_ID"], "2")
        self.assertEqual(env(sc.CONTROLPLANE)["FELIX_RAFT_BIND_ADDR"], "10.77.0.12:9444")
        self.assertEqual(env(sc.CONTROLPLANE)["FELIX_RAFT_PEER_TOKEN"], "p" * 48)
        self.assertEqual(env(sc.BROKER)["FELIX_NODE_ID"], "broker-2")
        self.assertEqual(env(sc.BROKER)["FELIX_CLIENT_ADVERTISE_ADDR"], "10.77.0.12:5000")
        self.assertEqual(env(sc.FELIXD)["FELIXD_NODE_ID"], "node-2")
        broker = dict(self.plants[sc.BROKER])
        self.assertEqual(broker["internal.pem"], b"broker-2")
        self.assertEqual(broker["node.jwt"], b"node-2")

    def test_the_config_matches_the_cluster(self):
        cp = self.services[sc.CONTROLPLANE]["env"]
        self.assertEqual(cp["FELIX_RAFT_PEERS"], sc.peers())
        self.assertEqual(cp["FELIX_RAFT_CLUSTER_ID"], sc.CLUSTER_ID)
        felixd = self.services[sc.FELIXD]
        self.assertEqual(felixd["env"]["FELIX_BROKERS"],
                         ",".join(f"{sc.addr(n)}:{sc.CLIENT_PORT}" for n in sc.MACHINES))
        self.assertEqual(felixd["env"]["FELIX_AUTH_TENANT"], sc.TENANT)
        self.assertIn(str(sc.LEASE_TTL_MS), felixd["exec"])


class Pins(unittest.TestCase):
    def test_what_runs_beside_the_image_is_the_releases_it_ships(self):
        components = {c["name"]: c for c in
                      tomllib.loads((SCRIPTS.parent / "images" / "components.toml").read_text())["component"]}
        pins = sc.pins()
        self.assertEqual(pins["felixd_tag"], f"v{components['felixd']['version']}")
        self.assertRegex(pins["felixd_commit"], r"^[0-9a-f]{40}$")
        image, _, digest = pins["felixctl"].partition("@sha256:")
        self.assertRegex(digest, r"^[0-9a-f]{64}$")
        self.assertEqual(image.rpartition(":")[2], components["felix"]["version"])


if __name__ == "__main__":
    unittest.main()
