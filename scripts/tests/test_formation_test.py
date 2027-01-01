"""The formation test's pieces (scripts/formation_test.py): its machines and
their addresses, what it reads from consoles, its checks, and the VM
supervisor's protocol with a stand-in for qemu."""
import hashlib
import json
import pathlib
import ssl
import sys
import tempfile
import threading
import time
import tomllib
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
REPO = SCRIPTS.parent
sys.path.insert(0, str(SCRIPTS))
import formation_test as ft  # noqa: E402
from test_join_test import gpt_disk  # noqa: E402

FP = "0123 4567 89ab cdef 0f1e 2d3c 4b5a 6978"


def rec(**fields) -> str:
    return "ninelives-init " + json.dumps(fields, separators=(",", ":"))


def console(*lines: str) -> list[dict]:
    return ft.records("\n".join(lines) + "\n")


BLOCK = ["nl-issuer provisioning block v1", "A" * 64, "B" * 64, "CCCC",
         "fingerprint 0123-4567-89ab-cdef-0123-4567-89ab-cdef"]


def block_records(lines=BLOCK) -> list[str]:
    return [rec(service="nl-issuer", step="provisioning", line=n, block=text) for n, text in enumerate(lines, 1)]


def good_env(m: ft.Machine, ms: list[ft.Machine], listener: str = "on", core_workloads: str = "deny") -> str:
    founders = [c for c in ms if c.role == "core"]
    env = {
        "FELIXD_NODE_ID": m.name, "FELIX_NODE_ID": m.name,
        "FELIX_NODE_ADVERTISE_ADDR": f"{m.address}:5001",
        "FELIX_BROKERS": ",".join(f"{s.address}:5000" for s in ms if s.role == "storage"),
        "NINELIVES_ISSUERS": "10.77.0.2:7443", "NINELIVES_ISSUER_NAME": ft.ISSUER_NAME, "NINELIVES_ATTESTED": "0",
        "NINELIVES_BOOTSTRAP_LISTENER": listener,
        **ft.cluster_env(ms),
    }
    if m.role == "core":
        env.update({
            ft.FELIXD_CLAIMS: ft.FELIXD_CLAIMS_FOR[core_workloads],
            "FELIX_RAFT_NODE_ID": str(founders.index(m) + 1),
            "FELIX_RAFT_PEERS": ",".join(f"{n}={c.address}:9444" for n, c in enumerate(founders, 1)),
            "FELIX_RAFT_INITIAL_CLUSTER_STATE": "new",
            "FELIX_BOOTSTRAP_TOKEN": "ab" * 32,
        })
    else:
        env["FELIX_CLIENT_ADVERTISE_ADDR"] = f"{m.address}:5000"
    return "".join(f"{k}={v}\n" for k, v in sorted(env.items()))


NO_GRANTS = ('the control plane answered 403: {"code":"forbidden","message":"no permissions","request_id":null}')


def registered_line(m: ft.Machine) -> str:
    # tracing's default format with its colours, as a pipe still gets them.
    return (f"2026-12-25T10:00:00.000Z \x1b[32m INFO\x1b[0m felix_broker_service::cluster::membership: "
            f"registered with the control plane \x1b[3mnode_id\x1b[0m\x1b[2m=\x1b[0m{m.name} "
            f"\x1b[3madvertise_addr\x1b[0m\x1b[2m=\x1b[0m{m.address}:5001 incarnation=1\n")


def good_run(ms: list[ft.Machine], listener: str = "on", core_workloads: str = "deny"):
    consoles, approvals, data, zeroed = {}, {}, {}, {}
    made = False
    for m in ms:
        lines = [rec(service="join", state="exited", code=75), rec(service="join", state="backoff"),
                 rec(service="join", state="exited", code=0)]
        if m.role == "core":
            lines.insert(1, rec(service="join", step="approval", fingerprint=FP))
            lines += [rec(service="form", state="exited", code=75), rec(service="form", state="exited", code=0)]
            approvals[m.name] = "done"
        consoles[m.name] = console(*lines)
        # A founder's felixd waits out its backoff after `felixd init`; a
        # storage machine's joins after it and exchanges.
        felixd = NO_GRANTS if m.role == "core" else ft.EXCHANGED
        outputs = {ft.BROKER[m.role]: "starting\n" + registered_line(m),
                   "renew-broker": f"nl-renew broker: {ft.EXCHANGED}\n",
                   "renew-felixd": f"nl-renew felixd: {felixd}\n"}
        formed = None
        if m.role == "core":
            formed = (ft.EXISTS if made else ft.MADE) + "\n"
            made = True
        off = "NINELIVES_BOOTSTRAP_LISTENER=off\n" if m.role == "core" and listener == "off" else None
        data[m.name] = {"env": good_env(m, ms, listener, core_workloads), "formed": formed, "bootstrap_off": off,
                        "outputs": outputs}
        zeroed[m.name] = True
    return consoles, approvals, data, zeroed


class Machines(unittest.TestCase):
    def test_the_smallest_cluster_is_one_founder_and_one_storage_machine(self):
        ms = ft.machines(1, 1)
        self.assertEqual([(m.name, m.role, m.address) for m in ms],
                         [("core-1", "core", "10.77.0.11"), ("storage-1", "storage", "10.77.0.21")])
        self.assertEqual(ms[0].tap, "nltap11")
        self.assertEqual(ms[1].mac, "52:54:00:4e:4c:15")

    def test_founders_are_one_three_or_five_and_a_storage_machine_is_needed(self):
        self.assertEqual([m.name for m in ft.machines(3, 2)], ["core-1", "core-2", "core-3", "storage-1", "storage-2"])
        for founders, storage in ((2, 1), (0, 1), (1, 0), (5, 10)):
            with self.assertRaises(ValueError):
                ft.machines(founders, storage)

    def test_each_mac_is_leased_its_own_address_the_issuer_included(self):
        ms = ft.machines(3, 1)
        got = ft.leases(ms)
        self.assertEqual(len(got), 5)
        self.assertEqual(got[bytes.fromhex("5254004e4c02")], "10.77.0.2")
        self.assertEqual(got[bytes.fromhex("5254004e4c0d")], "10.77.0.13")

    def test_the_request_names_the_issuers_address_the_client_port_and_the_env_in_order(self):
        args = ft.request_args(ft.machines(3, 1))
        self.assertEqual(args[:6], ["--issuer-name", ft.ISSUER_NAME, "--address", "10.77.0.2:7443",
                                    "--broker-port", "5000"])
        env = [args[i + 1] for i, a in enumerate(args) if a == "--env"]
        self.assertEqual(env, sorted(env))
        self.assertIn("FELIX_CONTROLPLANE_URL=https://10.77.0.11:8443", env)
        self.assertIn(f"FELIX_SERVER_NAME=broker.{ft.ISSUER_NAME}", env)
        self.assertFalse(any(e.startswith("NINELIVES_BOOTSTRAP_LISTENER=") for e in env))

    def test_the_request_asks_for_the_bootstrap_listener_off_only_when_told(self):
        ms = ft.machines(3, 1)
        self.assertEqual(ft.request_args(ms, "on"), ft.request_args(ms))
        args = ft.request_args(ms, "off")
        env = [args[i + 1] for i, a in enumerate(args) if a == "--env"]
        self.assertEqual(env, sorted(env))
        self.assertIn("NINELIVES_BOOTSTRAP_LISTENER=off", env)
        with self.assertRaises(ValueError):
            ft.request_args(ms, "yes")

    def test_the_request_asks_for_core_workloads_allow_only_when_told(self):
        ms = ft.machines(3, 1)
        self.assertEqual(ft.request_args(ms, "on", "deny"), ft.request_args(ms))
        self.assertNotIn("--core-workloads", ft.request_args(ms))
        args = ft.request_args(ms, "on", "allow")
        idx = args.index("--core-workloads")
        self.assertEqual(args[idx + 1], "allow")
        with self.assertRaises(ValueError):
            ft.request_args(ms, "on", "yes")

    def test_a_tokens_line_gives_its_role_id_and_node(self):
        said = "made core token 00112233445566778899aabbccddeeff for node core-1; its join config is in /w/core-1"
        self.assertEqual(ft.token_line(said), ("core", "00112233445566778899aabbccddeeff", "core-1"))
        with self.assertRaises(ValueError):
            ft.token_line("nl-test-ceremony: refused")


class TheImages(unittest.TestCase):
    """The test's ports and env are the images' own."""

    def setUp(self):
        with (REPO / "images" / "production" / "init.toml").open("rb") as f:
            self.services = {s["name"]: s for s in tomllib.load(f)["service"]}

    def test_the_brokers_bind_the_ports_the_test_gives_the_issuer(self):
        env = self.services["broker-storage"]["env"]
        self.assertTrue(env["FELIX_QUIC_BIND"].endswith(f":{ft.CLIENT_PORT}"))
        self.assertTrue(env["FELIX_INTERNAL_BIND"].endswith(f":{ft.INTERNAL_PORT}"))
        self.assertIn(f"udp/{ft.CLIENT_PORT}", self.services["broker-storage"]["listen"])
        self.assertTrue(self.services["control-plane"]["env"]["FELIX_CONTROLPLANE_BIND"].endswith(f":{ft.API_PORT}"))

    def test_what_a_broker_answered_is_on_disk(self):
        for name in ("broker", "broker-storage"):
            self.assertEqual(self.services[name]["env"]["FELIX_DURABLE_FSYNC_MODE"], "on_commit", name)

    def test_the_join_takes_every_env_name_the_issuer_sends(self):
        join = self.services["join"]["exec"]
        names = join[join.index("--join-env") + 1].split(",")
        for name in [*ft.cluster_env(ft.machines(1, 1)), ft.BOOTSTRAP_LISTENER, ft.FELIXD_CLAIMS]:
            self.assertIn(name, names)

    def test_felixd_claims_is_for_core_tenant_felixd_only(self):
        # 0018 (#72) & 0019 (#273): felixd-core takes FELIXD_CLAIMS on core
        # machines; worker/storage felixd and core's felixd-system do not.
        core = self.services["felixd-core"]
        self.assertEqual(core["roles"], ["core"])
        self.assertEqual(core["role_variant_of"], "felixd")
        self.assertIn(ft.FELIXD_CLAIMS, core["join_env"])
        non_core = self.services["felixd"]
        self.assertEqual(non_core["roles"], ["storage", "worker"])
        self.assertNotIn(ft.FELIXD_CLAIMS, non_core["join_env"])
        system = self.services["felixd-system"]
        self.assertEqual(system["roles"], ["core"])
        self.assertEqual(system["env"]["FELIX_NAMESPACE"], "system")
        self.assertNotIn(ft.FELIXD_CLAIMS, system["join_env"])

    def test_the_name_and_the_record_are_the_joins(self):
        answer = (REPO / "join" / "src" / "answer.rs").read_text()
        formation = (REPO / "join" / "src" / "formation.rs").read_text()
        self.assertIn(f'BOOTSTRAP_LISTENER_ENV: &str = "{ft.BOOTSTRAP_LISTENER}"', answer)
        self.assertIn(f'FELIXD_CLAIMS_ENV: &str = "{ft.FELIXD_CLAIMS}"', answer)
        self.assertIn(f'BOOTSTRAP_OFF: &str = "{ft.BOOTSTRAP_OFF}"', formation)

    def test_form_takes_the_choice_and_its_record_is_the_control_planes_env_unless(self):
        self.assertIn(ft.BOOTSTRAP_LISTENER, self.services["form"]["join_env"])
        unless = self.services["control-plane"]["env_unless"]
        self.assertEqual(unless["file"], f"/var/lib/ninelives/{ft.BOOTSTRAP_OFF}")
        self.assertEqual(sorted(unless["drop"]),
                         ["FELIX_BOOTSTRAP_ENABLED", "FELIX_BOOTSTRAP_TOKEN"])

    def test_the_issuer_serves_on_the_port_in_the_request(self):
        with (REPO / "images" / "issuer" / "init.toml").open("rb") as f:
            serve = next(s for s in tomllib.load(f)["service"] if s["name"] == ft.SERVE)
        self.assertEqual(serve["listen"], [f"tcp/{ft.ISSUER_PORT}"])

    def test_the_services_it_reads_are_the_images(self):
        for name in (ft.JOIN, ft.FORM, *ft.BROKER.values(), *{h for hs in ft.EXCHANGERS.values() for h in hs}):
            self.assertIn(name, self.services)

    def test_nl_people_is_the_issuer_images_and_serves_on_its_port(self):
        with (REPO / "images" / "issuer" / "init.toml").open("rb") as f:
            issuer = {s["name"]: s for s in tomllib.load(f)["service"]}
        self.assertIn(ft.PEOPLE, issuer)
        self.assertEqual(issuer[ft.PEOPLE].get("partition_label"), ft.PEOPLE_PARTITION)
        self.assertEqual(issuer[ft.PEOPLE_SERVE]["listen"], [f"tcp/{ft.PEOPLE_PORT}"])

    def test_only_the_api_and_brokers_client_listeners_read_the_people_bundle(self):
        # The I7 split the handshakes check: the API takes the bundle, Raft
        # and the brokers' internal listeners their own roots.
        readers = {(name, key) for name, s in self.services.items()
                   for key, value in s.get("env", {}).items() if value.endswith("/trust/client-ca.pem")}
        self.assertEqual(readers, {("control-plane", "FELIX_CONTROLPLANE_TLS_CLIENT_CA"),
                                   ("broker", "FELIX_TLS_CLIENT_CA"),
                                   ("broker-storage", "FELIX_TLS_CLIENT_CA")})
        cp = self.services["control-plane"]["env"]
        self.assertTrue(cp["FELIX_CONTROLPLANE_BIND"].endswith(f":{ft.API_PORT}"))
        self.assertTrue(cp["FELIX_RAFT_BIND_ADDR"].endswith(f":{ft.RAFT_PORT}"))
        self.assertTrue(cp["FELIX_RAFT_TLS_CA"].endswith("/trust/raft.pem"))


class Partitions(unittest.TestCase):
    def test_a_request_lands_on_its_named_partition_only(self):
        with tempfile.TemporaryDirectory() as d:
            disk = pathlib.Path(d) / "disk.raw"
            gpt_disk(disk, [("ninelives-config", 34, 2048), ("ninelives-people", 2082, 2048)])
            ft.write_partition(disk, ft.PEOPLE_PARTITION, b"people request")
            raw = disk.read_bytes()
            self.assertEqual(raw[2082 * 512:2082 * 512 + 14], b"people request")
            self.assertFalse(any(raw[2082 * 512 + 14:2082 * 512 + (1 << 20)]))
            self.assertFalse(any(raw[34 * 512:2082 * 512]))

    def test_no_single_1_mib_partition_of_that_name_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            disk = pathlib.Path(d) / "disk.raw"
            for parts in ([("ninelives-config", 34, 2048)],
                          [("ninelives-people", 34, 2047)],
                          [("ninelives-people", 34, 2048), ("ninelives-people", 2082, 2048)]):
                gpt_disk(disk, parts)
                with self.assertRaises(ValueError):
                    ft.write_partition(disk, ft.PEOPLE_PARTITION, b"x")
            gpt_disk(disk, [("ninelives-people", 34, 2048)])
            with self.assertRaises(ValueError):
                ft.write_partition(disk, ft.PEOPLE_PARTITION, bytes((1 << 20) + 1))


class Consoles(unittest.TestCase):
    def test_the_block_is_read_back_from_its_records(self):
        recs = console(rec(service="nl-issuer", state="exited", code=75), *block_records())
        self.assertEqual(ft.block_text(recs), "".join(f"{l}\n" for l in BLOCK))

    def test_the_newest_whole_block_wins_and_a_broken_one_is_skipped(self):
        newer = BLOCK[:1] + ["D" * 64] + BLOCK[4:]
        torn = block_records()[:3]
        recs = console(*block_records(), *torn, *block_records(newer))
        self.assertEqual(ft.block_text(recs), "".join(f"{l}\n" for l in newer))
        self.assertIsNone(ft.block_text(console(*torn)))
        # A line out of order is not a block.
        gap = block_records()
        del gap[2]
        self.assertIsNone(ft.block_text(console(*gap)))
        # Another service's lines are never read as the block.
        other = [r.replace('"nl-issuer"', '"join"') for r in block_records()]
        self.assertIsNone(ft.block_text(console(*other)))

    def test_nl_peoples_block_is_read_under_its_own_service_and_header(self):
        people = ["nl-people provisioning block v1", *BLOCK[1:]]
        lines = [rec(service="nl-people", step="provisioning", line=n, block=text) for n, text in enumerate(people, 1)]
        recs = console(*block_records(), *lines)
        self.assertEqual(ft.block_text(recs, ft.PEOPLE, ft.PEOPLE_HEADER), "".join(f"{l}\n" for l in people))
        self.assertEqual(ft.block_text(recs), "".join(f"{l}\n" for l in BLOCK))
        # The issuer's block is never read as nl-people's.
        self.assertIsNone(ft.block_text(console(*block_records()), ft.PEOPLE, ft.PEOPLE_HEADER))

    def test_nl_people_serves_once_its_provisioning_exits_zero(self):
        done = [rec(service="nl-people", state="exited", code=0), rec(service="nl-people-serve", state="running")]
        self.assertTrue(ft.provisioned(console(*done), ft.PEOPLE, ft.PEOPLE_SERVE))
        self.assertFalse(ft.provisioned(console(*done)))

    def test_a_held_joins_fingerprint_becomes_approves_digits(self):
        recs = console(rec(service="join", step="approval", fingerprint="ffff " * 7 + "ffff"),
                       rec(service="join", step="approval", fingerprint=FP))
        self.assertEqual(ft.fingerprint(recs), FP.replace(" ", ""))
        self.assertIsNone(ft.fingerprint(console(rec(service="join", step="approval", result="fingerprint malformed"))))
        self.assertIsNone(ft.fingerprint(console(rec(service="join", step="approval", fingerprint="0123 4567"))))
        self.assertIsNone(ft.fingerprint(console(rec(service="renew-broker", step="approval", fingerprint=FP))))

    def test_serving_needs_provisioning_to_exit_zero_and_serve_to_run(self):
        waiting = [rec(service="nl-issuer", state="exited", code=75)]
        self.assertFalse(ft.provisioned(console(*waiting)))
        done = waiting + [rec(service="nl-issuer", state="exited", code=0), rec(service="nl-issuer-serve", state="running")]
        self.assertTrue(ft.provisioned(console(*done)))
        self.assertFalse(ft.provisioned(console(*done[:2])))

    def test_a_once_service_that_exits_78_or_is_marked_failed_has_failed(self):
        self.assertTrue(ft.failed(console(rec(service="join", state="exited", code=78)), "join"))
        self.assertTrue(ft.failed(console(rec(service="join", state="failed")), "join"))
        self.assertFalse(ft.failed(console(rec(service="join", state="exited", code=75)), "join"))
        self.assertTrue(ft.exited_zero(console(rec(service="form", state="exited", code=75),
                                               rec(service="form", state="exited", code=0)), "form"))


class Checks(unittest.TestCase):
    def test_a_run_that_did_everything_passes(self):
        for founders in (1, 3):
            ms = ft.machines(founders, 1)
            self.assertEqual(ft.verdict(ms, *good_run(ms)), [])

    def test_a_run_with_the_bootstrap_listener_off_passes(self):
        for founders in (1, 3):
            ms = ft.machines(founders, 1)
            self.assertEqual(ft.verdict(ms, *good_run(ms, "off"), listener="off"), [])

    def test_the_bootstrap_listener_choice_is_checked_on_every_machine(self):
        ms = ft.machines(3, 1)
        # A run told off whose machines kept it on: no record on any core
        # machine, and every join/env says on.
        errors = ft.verdict(ms, *good_run(ms), listener="off")
        for m in ms:
            self.assertIn(f"{m.name}: join/env has NINELIVES_BOOTSTRAP_LISTENER='on', not 'off'", errors)
        for m in ms[:3]:
            self.assertTrue(any(e.startswith(f"{m.name}: no form/bootstrap-off") for e in errors), errors)
        self.assertFalse(any(e.startswith("storage-1: no form/bootstrap-off") for e in errors), errors)
        # A run left on whose core machines wrote the record anyway.
        consoles, approvals, data, zeroed = good_run(ms)
        data["core-2"]["bootstrap_off"] = "NINELIVES_BOOTSTRAP_LISTENER=off\n"
        self.assertEqual(ft.verdict(ms, consoles, approvals, data, zeroed),
                         ["core-2: form/bootstrap-off is there, though the cluster kept the listener on"])
        # A record that says something else.
        self.assertEqual(ft.bootstrap_errors({"core-1": "on\n"}, "off"),
                         ["core-1: form/bootstrap-off says 'on'"])
        # A join/env without the choice: the join wrote no default.
        consoles, approvals, data, zeroed = good_run(ms)
        data["storage-1"]["env"] = data["storage-1"]["env"].replace("NINELIVES_BOOTSTRAP_LISTENER=on\n", "")
        self.assertEqual(ft.verdict(ms, consoles, approvals, data, zeroed),
                         ["storage-1: join/env has NINELIVES_BOOTSTRAP_LISTENER=None, not 'on'"])

    def test_core_machines_default_to_felixd_claims_system_and_non_core_has_none(self):
        ms = ft.machines(3, 1)
        # Default deny -> core gets FELIXD_CLAIMS=system; allow -> FELIXD_CLAIMS=all.
        self.assertEqual(ft.verdict(ms, *good_run(ms, core_workloads="deny"), core_workloads="deny"), [])
        self.assertEqual(ft.verdict(ms, *good_run(ms, core_workloads="allow"), core_workloads="allow"), [])
        # Core missing FELIXD_CLAIMS or getting all under default deny fails.
        core, storage = ms[0], ms[3]
        missing = good_env(core, ms).replace("FELIXD_CLAIMS=system\n", "")
        self.assertEqual(ft.env_errors(core, ms, missing),
                         ["core-1: join/env has FELIXD_CLAIMS=None, not 'system'"])
        wrong = good_env(core, ms, core_workloads="allow")
        self.assertEqual(ft.env_errors(core, ms, wrong),
                         ["core-1: join/env has FELIXD_CLAIMS='all', not 'system'"])
        # Non-core machine carrying FELIXD_CLAIMS fails.
        leaked = good_env(storage, ms) + "FELIXD_CLAIMS=all\n"
        self.assertIn("storage-1: a storage machine has FELIXD_CLAIMS",
                      ft.env_errors(storage, ms, leaked))

    def test_one_founder_makes_the_tenant_and_the_others_find_it(self):
        self.assertEqual(ft.form_errors({"core-1": ft.EXISTS, "core-2": ft.MADE + "\n", "core-3": ft.EXISTS}), [])
        self.assertTrue(ft.form_errors({"core-1": ft.MADE, "core-2": ft.MADE}))
        self.assertTrue(ft.form_errors({"core-1": ft.EXISTS}))
        self.assertTrue(ft.form_errors({"core-1": ft.MADE, "core-2": None}))
        self.assertTrue(ft.form_errors({"core-1": "the cluster tenant was made on an earlier start"}))

    def test_a_join_that_failed_or_a_partition_left_unzeroed_fails(self):
        ms = ft.machines(1, 1)
        consoles, approvals, data, zeroed = good_run(ms)
        consoles["storage-1"] = console(rec(service="join", state="exited", code=78))
        zeroed["core-1"] = False
        errors = ft.verdict(ms, consoles, approvals, data, zeroed)
        self.assertTrue(any("storage-1: join's last exit was 78" in e for e in errors), errors)
        self.assertTrue(any("core-1: the config partition is not zeroed" in e for e in errors), errors)

    def test_a_core_join_needs_its_approval_and_its_form(self):
        ms = ft.machines(1, 1)
        consoles, approvals, data, zeroed = good_run(ms)
        approvals["core-1"] = "nl-test-ceremony approve: the issuer answered Refused"
        consoles["core-1"] = [r for r in consoles["core-1"] if r.get("service") != "form"]
        errors = ft.verdict(ms, consoles, approvals, data, zeroed)
        self.assertTrue(any("not approved" in e and "Refused" in e for e in errors), errors)
        self.assertIn("core-1: form never exited", errors)

    def test_join_env_must_give_each_broker_its_tokens_address(self):
        ms = ft.machines(3, 1)
        for m in ms:
            self.assertEqual(ft.env_errors(m, ms, good_env(m, ms)), [])
        core, storage = ms[1], ms[3]
        wrong = good_env(core, ms).replace("10.77.0.12:5001", "10.77.0.99:5001")
        self.assertEqual(ft.env_errors(core, ms, wrong),
                         ["core-2: join/env has FELIX_NODE_ADVERTISE_ADDR='10.77.0.99:5001', not '10.77.0.12:5001'"])
        leaked = good_env(storage, ms) + "FELIX_BOOTSTRAP_TOKEN=" + "cd" * 32 + "\n"
        self.assertIn("storage-1: a storage machine has a bootstrap token", ft.env_errors(storage, ms, leaked))
        no_client = good_env(storage, ms).replace("FELIX_CLIENT_ADVERTISE_ADDR=10.77.0.21:5000\n", "")
        self.assertTrue(ft.env_errors(storage, ms, no_client))
        self.assertTrue(ft.env_errors(core, ms, good_env(core, ms) + "FELIX_CLIENT_ADVERTISE_ADDR=10.77.0.12:5000\n"))
        self.assertEqual(ft.env_errors(core, ms, None), ["core-2: no join/env"])

    def test_felix_brokers_lists_storage_brokers_only_and_a_storage_machine_its_own(self):
        ms = ft.machines(1, 2)
        core, storage = ms[0], ms[1]
        # A core machine issued before any storage machine joined has none.
        early = good_env(core, ms).replace("FELIX_BROKERS=10.77.0.21:5000,10.77.0.22:5000", "FELIX_BROKERS=")
        self.assertEqual(ft.env_errors(core, ms, early), [])
        # By node id, which nothing resolves before Felix runs (#580).
        by_id = good_env(core, ms).replace("10.77.0.21:5000", "storage-1:5000")
        self.assertTrue(ft.env_errors(core, ms, by_id))
        for core_broker in ("core-1:5000", "10.77.0.11:5000"):
            with_core = good_env(core, ms).replace("FELIX_BROKERS=", f"FELIX_BROKERS={core_broker},")
            self.assertTrue(ft.env_errors(core, ms, with_core), core_broker)
        not_own = good_env(storage, ms).replace("FELIX_BROKERS=10.77.0.21:5000,10.77.0.22:5000",
                                                "FELIX_BROKERS=10.77.0.22:5000")
        self.assertEqual(ft.env_errors(storage, ms, not_own),
                         ["storage-1: join/env's FELIX_BROKERS does not list its own broker"])

    def test_a_broker_registered_at_its_own_address(self):
        m = ft.machines(1, 1)[1]
        self.assertEqual(ft.registered_errors(m, registered_line(m)), [])
        as_json = json.dumps({"fields": {"message": ft.REGISTERED, "node_id": m.name,
                                         "advertise_addr": f"{m.address}:5001"}})
        self.assertEqual(ft.registered_errors(m, as_json + "\n"), [])
        elsewhere = registered_line(m).replace("10.77.0.21:5001", "10.77.0.22:5001")
        self.assertEqual(ft.registered_errors(m, elsewhere), ["storage-1: broker-storage registered, but not at 10.77.0.21:5001"])
        self.assertEqual(ft.registered_errors(m, "starting\n"),
                         ["storage-1: broker-storage never registered with the control plane"])

    def test_every_broker_must_register_a_storage_one_included(self):
        ms = ft.machines(1, 1)
        consoles, approvals, data, zeroed = good_run(ms)
        refused = "ERROR registration failed: 403 missing node.manage on node:storage-1 or cluster:*\n"
        data["storage-1"]["outputs"]["broker-storage"] = refused
        self.assertEqual(ft.verdict(ms, consoles, approvals, data, zeroed),
                         ["storage-1: broker-storage was refused for want of node.manage over its node"])
        data["storage-1"]["outputs"]["broker-storage"] = registered_line(ms[1])
        data["core-1"]["outputs"]["broker"] = "starting\n"
        self.assertEqual(ft.verdict(ms, consoles, approvals, data, zeroed),
                         ["core-1: broker never registered with the control plane"])

    def test_both_renewal_helpers_exchanged(self):
        m = ft.machines(1, 1)[0]
        self.assertEqual(ft.exchange_errors(m, {"renew-broker": ft.EXCHANGED, "renew-felixd": ft.EXCHANGED}), [])
        self.assertEqual(ft.exchange_errors(m, {"renew-broker": "started\nrefused: retry\n"}),
                         ["core-1: renew-broker never exchanged an assertion for Felix tokens; it last said: refused: retry",
                          "core-1: renew-felixd never exchanged an assertion for Felix tokens; it last said: nothing"])

    def test_only_a_founders_felixd_may_lack_its_grants(self):
        storage = ft.machines(1, 1)[1]
        self.assertEqual(len(ft.exchange_errors(storage, {"renew-broker": ft.EXCHANGED, "renew-felixd": NO_GRANTS})), 1)
        m = ft.machines(1, 1)[0]
        self.assertEqual(ft.exchange_errors(m, {"renew-broker": ft.EXCHANGED, "renew-felixd": NO_GRANTS}), [])
        self.assertEqual(len(ft.exchange_errors(m, {"renew-broker": NO_GRANTS, "renew-felixd": NO_GRANTS})), 1)
        for other in ("the control plane answered 401: invalid token",
                      'the control plane answered 403: {"code":"forbidden","message":"issuer not allowed"}'):
            with self.subTest(other):
                self.assertEqual(len(ft.exchange_errors(m, {"renew-broker": ft.EXCHANGED, "renew-felixd": other})), 1)

    def test_tokens_in_a_services_output_never_reach_the_log(self):
        jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"
        said = f"\x1b[31mgot {jwt} with {'ab' * 32}; fingerprint {'cd' * 16}\x1b[0m\n"
        self.assertEqual(ft.scrubbed(said), f"got (redacted) with (redacted); fingerprint {'cd' * 16}\n")

    def test_the_bootstrap_token_never_reaches_the_logs(self):
        text = "FELIXD_NODE_ID=core-1\nFELIX_BOOTSTRAP_TOKEN=" + "ab" * 32 + "\n"
        self.assertEqual(ft.redacted_env(text), "FELIXD_NODE_ID=core-1\nFELIX_BOOTSTRAP_TOKEN=(redacted)\n")

    def test_only_the_founders_felixd_is_left_waiting(self):
        self.assertEqual(len(ft.WAITING), 1)
        self.assertIn("founders' felixd", ft.WAITING[0])


class AMachineCannotGrant(unittest.TestCase):
    def test_it_tries_a_cluster_rule_the_operators_role_and_system_node_role(self):
        attempts = ft.grant_attempts("storage-1")
        self.assertEqual([a[1] for a in attempts], ["rbac/policies", "rbac/groupings", "rbac/groupings"])
        self.assertEqual(attempts[0][2], {"subject": "role:node-storage-1", "object": "cluster:*",
                                          "action": "rbac.policy.manage"})
        self.assertEqual(attempts[1][2], {"user": f"group:{ft.ISSUER_NAME}#node-storage-1",
                                          "role": "role:ninelives.operator"})
        self.assertEqual(attempts[2][2], {"user": f"group:{ft.ISSUER_NAME}#felixd",
                                          "role": ft.SYSTEM_NODE_ROLE})

    def test_only_403_for_all_passes(self):
        m = ft.machines(1, 1)[1]
        self.assertEqual(
            ft.refusal_errors(m, {"a rule": "403", "a grouping": "403", "a system node grouping": "403"}),
            [],
        )
        errors = ft.refusal_errors(m, {"a rule": "204", "a grouping": "401", "a system node grouping": "201"})
        self.assertEqual(len(errors), 3)
        self.assertIn("a rule at the control plane got 204", errors[0])
        self.assertIn("got 401", errors[1])
        self.assertIn("a system node grouping at the control plane got 201", errors[2])
        self.assertIn("not tried", ft.refusal_errors(m, {})[0])
        self.assertEqual(ft.refusal_errors(m, {"read": "credentials/broker/node-refresh.jwt is missing"}),
                         ["storage-1: its own token was not tried: credentials/broker/node-refresh.jwt is missing"])

    def attempts(self, answers):
        """What `try_grants` sent and got from a control plane that gives
        `answers`, a status and a body for each request."""
        sent = []

        class Conn:
            def __init__(self, host, port, context=None, timeout=None):
                self.to = (host, port)

            def request(self, method, path, body=None, headers=None):
                sent.append((self.to, method, path, json.loads(body), headers.get("Authorization")))

            def getresponse(self):
                status, body = answers[len(sent) - 1]
                return mock.Mock(status=status, read=lambda: body)

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ft.http.client, "HTTPSConnection", Conn), \
                mock.patch.object(ft.ssl, "create_default_context") as ctx:
            got = ft.try_grants(ft.machines(1, 1)[1], "formation-test", "https://10.77.0.11:8443", "chain\n",
                                pathlib.Path(d, "c"), pathlib.Path(d, "k"), pathlib.Path(d, "ca"))
        ctx.return_value.load_cert_chain.assert_called_once()
        return got, sent

    def test_each_attempt_is_a_post_with_the_machines_refreshed_token(self):
        got, sent = self.attempts([
            (200, b'{"felix_token": "tok", "refresh_token": "next"}'),
            (403, b""),
            (403, b""),
            (403, b""),
        ])
        self.assertEqual(got, {"a rule": "403", "a grouping": "403", "a system node grouping": "403"})
        to = ("10.77.0.11", 8443)
        tenant = "/v1/tenants/formation-test/"
        self.assertEqual(sent[0], (to, "POST", tenant + "token/refresh",
                                   {"refresh_token": "chain", "audience": "felix-controlplane"}, None))
        self.assertEqual([(s[0], s[1], s[2], s[4]) for s in sent[1:]],
                         [(to, "POST", tenant + "rbac/policies", "Bearer tok"),
                          (to, "POST", tenant + "rbac/groupings", "Bearer tok"),
                          (to, "POST", tenant + "rbac/groupings", "Bearer tok")])

    def test_a_machine_that_gets_no_token_shows_nothing(self):
        for answer in [(401, b""), (200, b"{}"), (200, b"x"), (200, b"[]")]:
            got, sent = self.attempts([answer])
            self.assertEqual(len(sent), 1)
            self.assertIn("not tried", ft.refusal_errors(ft.machines(1, 1)[1], got)[0])

    def test_the_credentials_it_reads_are_the_brokers_in_the_image(self):
        init = (REPO / "images" / "production" / "init.toml").read_text()
        for rel in (ft.MACHINE_REFRESH, ft.MACHINE_CERT, ft.MACHINE_KEY, ft.CLUSTER_CA):
            self.assertIn(f"/var/lib/ninelives/{rel}", init)


class SystemNamespaceIsolation(unittest.TestCase):
    """0019 (#273): only core's felixd-system is a node of `system`, and
    workers/storage hold no lease, epoch, node or wl.*.out writes there."""

    def good_rbac(self):
        iss = ft.ISSUER_NAME
        policies = [
            {"subject": "role:ninelives.vm-qemu", "object": f"stream:{ft.CLUSTER}/system/obs.vm-qemu",
             "action": "stream.publish"},
            {"subject": "role:ninelives.vm-qemu", "object": f"stream:{ft.CLUSTER}/system/wl.vm-placement.out",
             "action": "stream.subscribe"},
            {"subject": "role:felixd.system.node", "object": f"cache:{ft.CLUSTER}/system/leases",
             "action": "cache.write"},
            {"subject": "role:felixd.system.node", "object": f"cache:{ft.CLUSTER}/system/epochs",
             "action": "cache.write"},
            {"subject": "role:felixd.system.node", "object": f"stream:{ft.CLUSTER}/system/wl.*",
             "action": "stream.publish"},
            {"subject": "role:felixd.system.admission", "object": f"stream:{ft.CLUSTER}/system.sys/sys.specs",
             "action": "stream.publish"},
        ]
        groupings = [
            {"user": f"group:{iss}#felixd", "role": "role:felixd.default.node"},
            {"user": f"group:{iss}#felixd-core", "role": ft.SYSTEM_NODE_ROLE},
            {"user": f"group:{iss}#felixd-system", "role": ft.SYSTEM_ADMISSION_ROLE},
            {"user": f"group:{iss}#vm-qemu", "role": "role:ninelives.vm-qemu"},
            {"user": f"group:{iss}#node-storage-1", "role": "role:node-storage-1"},
        ]
        return policies, groupings

    def test_clean_seed_rbac_passes(self):
        policies, groupings = self.good_rbac()
        self.assertEqual(ft.system_rbac_errors(policies, groupings), [])
        self.assertEqual(ft.system_rbac_errors(policies, groupings, require_system_roles=True), [])

    def test_pre_system_init_omitted_system_groupings_pass_unless_required(self):
        # Before `felixd init --namespace system`, Felix's GET /rbac/groupings
        # omits roles that have no policies yet (visible_roles filter).
        policies, groupings = self.good_rbac()
        policies = [p for p in policies if not p["subject"].startswith("role:felixd.system.")]
        groupings = [g for g in groupings if not g["role"].startswith("role:felixd.system.")]
        self.assertEqual(ft.system_rbac_errors(policies, groupings), [])
        errors = ft.system_rbac_errors(policies, groupings, require_system_roles=True)
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(any("role:felixd.system.node holders" in e for e in errors), errors)
        self.assertTrue(any("role:felixd.system.admission holders" in e for e in errors), errors)

    def test_missing_holder_fails_once_system_role_has_policy(self):
        policies, groupings = self.good_rbac()
        groupings = [g for g in groupings if g["role"] != ft.SYSTEM_NODE_ROLE]
        errors = ft.system_rbac_errors(policies, groupings)
        self.assertTrue(any("role:felixd.system.node holders" in e for e in errors), errors)

    def test_unexpected_system_role_holder_fails_even_before_system_init(self):
        policies, groupings = self.good_rbac()
        policies = [p for p in policies if not p["subject"].startswith("role:felixd.system.")]
        groupings = [g for g in groupings if not g["role"].startswith("role:felixd.system.")]
        groupings.append({"user": f"group:{ft.ISSUER_NAME}#felixd", "role": ft.SYSTEM_NODE_ROLE})
        errors = ft.system_rbac_errors(policies, groupings)
        self.assertTrue(any("unexpected holders" in e for e in errors), errors)

    def test_worker_or_tenant_felixd_holding_system_node_role_fails(self):
        policies, groupings = self.good_rbac()
        groupings.append({"user": f"group:{ft.ISSUER_NAME}#felixd", "role": ft.SYSTEM_NODE_ROLE})
        errors = ft.system_rbac_errors(policies, groupings, require_system_roles=True)
        self.assertTrue(any("role:felixd.system.node holders" in e for e in errors), errors)
        self.assertTrue(any("group:" in e and "system/leases" in e for e in errors), errors)
        self.assertTrue(any("system/epochs" in e for e in errors), errors)
        self.assertTrue(any("wl.vm-placement.out" in e for e in errors), errors)

    def test_worker_driver_with_direct_write_on_system_output_or_leases_fails(self):
        for action, obj in (
            ("cache.write", f"cache:{ft.CLUSTER}/system/leases"),
            ("cache.write", f"cache:{ft.CLUSTER}/system.sys/epochs"),
            ("stream.publish", f"stream:{ft.CLUSTER}/system/wl.*.out"),
        ):
            policies, groupings = self.good_rbac()
            policies.append({"subject": "role:ninelives.vm-qemu", "object": obj, "action": action})
            errors = ft.system_rbac_errors(policies, groupings)
            self.assertTrue(errors, f"{action} {obj}")

    def test_operator_errors_reports_system_rbac_failures(self):
        ms = ft.machines(1, 1)
        good = {"grants": {"storage-1": []}, "registered": {"storage-1": 200}, "init": 0,
                "felixd": "written", "record": "read back", "system_rbac": []}
        self.assertEqual(ft.operator_errors(ms, good), [])
        bad = dict(good, system_rbac=["role:felixd.system.node holders are []"])
        self.assertEqual(ft.operator_errors(ms, bad), ["role:felixd.system.node holders are []"])
def alert(reason: str) -> ssl.SSLError:
    e = ssl.SSLError(1, reason.lower())
    e.reason = reason
    return e


class PeopleHandshakes(unittest.TestCase):
    def test_the_listeners_are_the_issuers_ports_and_each_founders_api_and_raft(self):
        ms = ft.machines(3, 2)
        got = {name: (address, port, takes) for name, address, port, takes, _ in ft.people_listeners(ms)}
        self.assertEqual(got["issuer (Renew)"], ("10.77.0.2", ft.ISSUER_PORT, False))
        self.assertEqual(got["nl-people"], ("10.77.0.2", ft.PEOPLE_PORT, False))
        for m in ms:
            if m.role == "core":
                self.assertEqual(got[f"{m.name} control-plane API"], (m.address, ft.API_PORT, True))
                self.assertEqual(got[f"{m.name} control-plane Raft"], (m.address, ft.RAFT_PORT, False))
        # Only the API takes it: the storage machines' brokers are QUIC.
        self.assertEqual(len(got), 2 + 2 * 3)
        self.assertEqual([n for n, (_, _, takes) in got.items() if takes], [f"core-{i}" + " control-plane API" for i in (1, 2, 3)])

    def test_an_alert_for_the_certificate_is_a_refusal_and_nothing_else_is(self):
        for reason in ("TLSV1_ALERT_UNKNOWN_CA", "SSLV3_ALERT_BAD_CERTIFICATE", "SSLV3_ALERT_CERTIFICATE_UNKNOWN",
                       "TLSV1_ALERT_ACCESS_DENIED"):
            self.assertEqual(ft.outcome(alert(reason), False), "refused", reason)
        # Not about the certificate: no ALPN, no answer, nothing listening.
        self.assertTrue(ft.outcome(alert("TLSV1_ALERT_NO_APPLICATION_PROTOCOL"), False).startswith("other"))
        self.assertTrue(ft.outcome(ConnectionRefusedError(111, "refused"), False).startswith("other"))
        self.assertTrue(ft.outcome(TimeoutError("timed out"), False).startswith("other"))
        self.assertEqual(ft.outcome(None, True), "accepted")
        self.assertTrue(ft.outcome(None, False).startswith("other"))

    def test_i7_holds_only_when_the_api_takes_it_and_every_other_listener_refuses_it(self):
        good = {"issuer (Renew)": (False, "refused"), "core-1 control-plane API": (True, "accepted"),
                "core-1 control-plane Raft": (False, "refused")}
        self.assertEqual(ft.people_errors(good), [])
        self.assertEqual(ft.people_errors({}), [])
        bad = dict(good, **{"core-1 control-plane Raft": (False, "accepted")})
        self.assertEqual(ft.people_errors(bad), ["core-1 control-plane Raft did not refuse the People certificate"
                                                 " for its CA (accepted): I7"])
        bad = dict(good, **{"core-1 control-plane API": (True, "refused")})
        self.assertIn("lacks the People root", ft.people_errors(bad)[0])
        # A listener that could not be reached shows neither.
        bad = dict(good, **{"issuer (Renew)": (False, "other: TimeoutError: timed out")})
        self.assertEqual(len(ft.people_errors(bad)), 1)

    def test_a_partition_is_written_whole_by_name(self):
        with tempfile.TemporaryDirectory() as d:
            disk = pathlib.Path(d) / "disk"
            disk.write_bytes(bytes(4 << 20))
            part = {"name": ft.PEOPLE_PARTITION, "offset": 1 << 20, "size": 1 << 20}
            with mock.patch.object(ft.ci, "read_gpt", return_value=[part]):
                ft.write_partition(disk, ft.PEOPLE_PARTITION, b"NLPEOA01")
                data = disk.read_bytes()
                self.assertEqual(data[1 << 20:(1 << 20) + 8], b"NLPEOA01")
                self.assertFalse(any(data[(1 << 20) + 8:2 << 20]))
                with self.assertRaises(ValueError):
                    ft.write_partition(disk, "ninelives-config", b"x")
                with self.assertRaises(ValueError):
                    ft.write_partition(disk, ft.PEOPLE_PARTITION, bytes((1 << 20) + 1))


class Supervisor(unittest.TestCase):
    """vms() with a stand-in for qemu that runs until it is killed: no QMP
    socket, so the power button fails and the kill after the wait ends it."""

    def test_boot_stop_and_quit_through_ctl(self):
        with tempfile.TemporaryDirectory() as d:
            work, out = pathlib.Path(d, "work"), pathlib.Path(d, "out")
            work.mkdir()
            qemu = pathlib.Path(d, "qemu")
            qemu.write_text("#!/bin/sh\nexec sleep 600\n")
            qemu.chmod(0o755)
            for f in ("code.fd", "vars.fd", "disk-core-1.raw"):
                pathlib.Path(d, f).write_bytes(b"")
            (work / "disk-core-1.raw").write_bytes(b"")
            args = mock.Mock(work=work, out=out, qemu=str(qemu), ovmf_code=pathlib.Path(d, "code.fd"),
                             ovmf_vars=pathlib.Path(d, "vars.fd"), arch="x86_64")
            ctl = work / "ctl"
            with mock.patch.object(ft, "POWER_OFF_WAIT", 0.5):
                t = threading.Thread(target=ft.vms, args=(args,), daemon=True)
                t.start()

                def wait_for(path: pathlib.Path) -> None:
                    end = time.monotonic() + 20
                    while not path.exists():
                        self.assertLess(time.monotonic(), end, f"{path.name} never came")
                        time.sleep(0.05)

                wait_for(ctl / "ready")
                req = {"name": "core-1", "disk": "disk-core-1.raw", "tap": "nltap11", "byte": 11, "memory": 2048}
                (ctl / "boot-core-1-1").write_text(json.dumps(req))
                wait_for(ctl / "started-core-1-1")
                (ctl / "stop-core-1-1").write_text("")
                wait_for(ctl / "exited-core-1-1")
                # A second run of the same machine, then quit with it running.
                (ctl / "boot-core-1-2").write_text(json.dumps(req))
                wait_for(ctl / "started-core-1-2")
                (ctl / "quit").write_text("")
                t.join(20)
                self.assertFalse(t.is_alive())
                self.assertTrue((ctl / "exited-core-1-2").exists())
                self.assertTrue((work / "vars-core-1.fd").exists())


if __name__ == "__main__":
    unittest.main()


class TheOperatorsSteps(unittest.TestCase):
    def test_the_cluster_root_is_read_from_the_provisioning_answer(self):
        body = b"".join(t.to_bytes(2, "big") + len(c).to_bytes(2, "big") + c
                        for t, c in ((1, b"code"), (ft.ANSWER_CLUSTER_ROOT, b"root-der"), (13, b"people")))
        head = ft.ANSWER_MAGIC + (1).to_bytes(2, "big") + bytes(2) + len(body).to_bytes(4, "big") + body
        data = head + hashlib.sha256(head).digest()
        data += bytes((1 << 20) - len(data))
        self.assertEqual(ft.framed_records(data, ft.ANSWER_MAGIC)[ft.ANSWER_CLUSTER_ROOT], [b"root-der"])
        with self.assertRaises(ValueError):
            ft.framed_records(data, b"NLJOIN01")
        broken = bytearray(data)
        broken[20] ^= 1
        with self.assertRaises(ValueError):
            ft.framed_records(bytes(broken), ft.ANSWER_MAGIC)

    def test_pem_wraps_at_64(self):
        text = ft.pem(bytes(100), "CERTIFICATE")
        lines = text.splitlines()
        self.assertEqual(lines[0], "-----BEGIN CERTIFICATE-----")
        self.assertEqual(lines[-1], "-----END CERTIFICATE-----")
        self.assertEqual([len(x) for x in lines[1:-1]], [64, 64, 8])

    def test_make_tokens_grant_must_be_the_nodes_rule_and_grouping_alone(self):
        m = ft.machines(1, 1)[1]
        good = ("granted node.manage over node:storage-1 to role:node-storage-1, and role:node-storage-1 to "
                f"group:{ft.ISSUER_NAME}#node-storage-1 at the control plane\n"
                "made storage token " + "ab" * 16 + " for node storage-1; its config is in /x\n")
        self.assertEqual(ft.grant_errors(m, good), [])
        self.assertEqual(ft.token_line(good), ("storage", "ab" * 16, "storage-1"))
        self.assertTrue(ft.grant_errors(m, good.replace("node:storage-1", "cluster:*")))
        self.assertTrue(ft.grant_errors(m, good + "granted node.manage over node:storage-2 to x\n"))
        self.assertIn("no grant line", ft.grant_errors(m, "made storage token\n")[0])

    def test_felixctl_is_the_operator_at_the_storage_brokers_and_the_first_control_plane(self):
        ms = ft.machines(3, 2)
        env = ft.felixctl_env(ms, "/operator", "formation-check")
        self.assertEqual(env["FELIX_BROKERS"], "10.77.0.21:5000,10.77.0.22:5000")
        self.assertEqual(env["FELIX_CONTROLPLANE_URL"], "https://10.77.0.11:8443")
        self.assertEqual(env["FELIX_SERVER_NAME"], f"broker.{ft.ISSUER_NAME}")
        self.assertEqual(env["FELIX_NAMESPACE"], "formation-check")
        for name in ("FELIX_CLIENT_CERT_FILE", "FELIX_CONTROLPLANE_CLIENT_CERT"):
            self.assertEqual(env[name], "/operator/operator.pem")
        for value in env.values():
            self.assertNotIn("eyJ", value)

    def test_every_step_must_hold(self):
        ms = ft.machines(1, 1)
        good = {"grants": {"storage-1": []}, "registered": {"storage-1": 200}, "init": 0,
                "felixd": "written", "record": "read back"}
        self.assertEqual(ft.operator_errors(ms, good), [])
        self.assertEqual(len(ft.operator_errors(ms, {})), 5)
        bad = dict(good, registered={"storage-1": 404}, init="fx cluster init: exit 2", stopped="RuntimeError: x")
        errors = ft.operator_errors(ms, bad)
        self.assertEqual(len(errors), 3)
        self.assertIn("does not answer for its node (404)", errors[1])

    def test_felixctl_is_pinned_by_digest(self):
        self.assertIn("@sha256:", ft.felixctl_pin())


class RefusedJoins(unittest.TestCase):
    """Step 9: S20's refused joins (join.md, "Test plan")."""

    def test_each_case_has_its_own_machine_and_address(self):
        import vm_cluster_test as vt
        ms = ft.refusers()
        self.assertEqual([m.name for m in ms], ["refused-reused", "refused-expired", "refused-unknown",
                                                 "refused-wrong-ca"])
        # The VM test brings up the same network with workers of its own.
        taken = {m.address for m in [*ft.machines(5, 9), ft.issuer_machine(), vt.WORKER, vt.SECOND]}
        self.assertFalse({m.address for m in ms} & taken)
        self.assertTrue(all(m.role in ft.MEMORY_MIB for m in ms))

    def test_a_retagged_config_changes_one_record_and_still_reads(self):
        from test_join_test import config
        original = config()
        changed = ft.retagged(original, ft.CONFIG_ISSUER_ROOT, b"\x99" * 40)
        self.assertEqual(len(changed), ft.jt.PARTITION)
        before, after = ft.config_records(original), ft.config_records(changed)
        self.assertEqual([t for t, _ in before], [t for t, _ in after])
        self.assertEqual(dict(after)[ft.CONFIG_ISSUER_ROOT], b"\x99" * 40)
        self.assertEqual({t: v for t, v in before if t != ft.CONFIG_ISSUER_ROOT},
                         {t: v for t, v in after if t != ft.CONFIG_ISSUER_ROOT})
        # Its digest is made again, as the join checks it.
        n = int.from_bytes(changed[12:16], "big")
        self.assertEqual(changed[16 + n:48 + n], hashlib.sha256(changed[:16 + n]).digest())
        self.assertFalse(any(changed[48 + n:]))
        # The pins as join_test reads them: only the issuer's moved.
        self.assertEqual(ft.jt.pins(changed)["issuer"], b"\x99" * 40)
        self.assertEqual(ft.jt.pins(changed)["cluster"], ft.jt.pins(original)["cluster"])
        with self.assertRaises(ValueError):
            ft.retagged(original, 12, b"x")

    def test_the_issuers_lines_are_found_by_peer(self):
        log = "nl-issuer: ::ffff:10.77.0.31: Join(Refused(Reused))\nnl-issuer: ::ffff:10.77.0.310: Join(Issued)\nnl-issuer: ::ffff:10.77.0.21: Join(Issued)\n"
        self.assertEqual(ft.peer_lines(log, "10.77.0.31"), ["Join(Refused(Reused))"])

    def refused(self, code=78):
        return console(rec(service="join", state="exited", code=75), rec(service="join", state="exited", code=code))

    def test_a_refused_token_fails_for_good_twice_with_one_refusal(self):
        log = "nl-issuer: ::ffff:10.77.0.31: Join(Refused(Reused))\n"
        runs = [self.refused(), self.refused()]
        self.assertEqual(ft.refusal_join_errors("reused", "10.77.0.31", runs, log), [])
        # The second boot asked again, or a second refusal is in the output.
        again = log + "nl-issuer: ::ffff:10.77.0.31: Join(Refused(Reused))\n"
        self.assertTrue(ft.refusal_join_errors("reused", "10.77.0.31", runs, again))
        self.assertTrue(ft.refusal_join_errors("reused", "10.77.0.31", runs[:1], log))
        self.assertTrue(ft.refusal_join_errors("reused", "10.77.0.31", [runs[0], self.refused(75)], log))
        # Refused for another reason than the case's.
        other = "nl-issuer: ::ffff:10.77.0.31: Join(Refused(Expired))\n"
        self.assertTrue(ft.refusal_join_errors("reused", "10.77.0.31", runs, other))
        joined = console(rec(service="join", state="exited", code=0))
        self.assertEqual(ft.refusal_join_errors("unknown", "10.77.0.33", [joined], ""),
                         ["unknown: the join exited 0"])

    def test_under_another_root_the_join_only_retries_and_sends_nothing(self):
        retrying = console(rec(service="join", state="exited", code=75), rec(service="join", state="running"))
        dropped = "nl-issuer: ::ffff:10.77.0.34: Dropped(UnexpectedEof)\n"
        self.assertEqual(ft.refusal_join_errors("wrong-ca", "10.77.0.34", [retrying], dropped), [])
        heard = dropped + "nl-issuer: ::ffff:10.77.0.34: Join(Refused(Reused))\n"
        self.assertTrue(ft.refusal_join_errors("wrong-ca", "10.77.0.34", [retrying], heard))
        self.assertTrue(ft.refusal_join_errors("wrong-ca", "10.77.0.34", [self.refused()], dropped))
        self.assertTrue(ft.refusal_join_errors("wrong-ca", "10.77.0.34", [], dropped))


class CleanShutdown(unittest.TestCase):
    """Step 10 (#48): a clean shutdown keeps every acknowledged record."""

    acked = [f"run-{n}" for n in range(6)]

    def after(self, result="clean"):
        return console(rec(step="previous shutdown", result=result, boot_count=3))

    def test_clean_and_all_read_back_passes(self):
        read = "\n".join(self.acked) + "\n"
        self.assertEqual(ft.shutdown_errors(self.acked, self.after(), read, None), [])

    def test_a_lost_record_a_forced_shutdown_or_too_few_records_fail(self):
        read = "\n".join(self.acked[:-1]) + "\n"
        self.assertTrue(any("1 of 6 acknowledged records are gone" in e
                            for e in ft.shutdown_errors(self.acked, self.after(), read, None)))
        full = "\n".join(self.acked)
        self.assertTrue(ft.shutdown_errors(self.acked, self.after("forced"), full, None))
        self.assertTrue(ft.shutdown_errors(self.acked, [], full, None))
        self.assertTrue(ft.shutdown_errors(self.acked[:2], self.after(), full, None))
        many = [f"run-{n}" for n in range(12)]
        self.assertTrue(any("1 of 12" in e for e in ft.shutdown_errors(
            many, self.after(), "\n".join(x for x in many if x != "run-1"), None)))
        self.assertEqual(ft.shutdown_errors(self.acked, self.after(), full, "no records acknowledged"),
                         ["clean shutdown: no records acknowledged"])


class Renewals(unittest.TestCase):
    """The renewal run (#63): every helper renews before its certificate expires."""

    def setUp(self):
        with open(ft.REPO / "images" / "production" / "init.toml", "rb") as f:
            self.helpers = ft.renewers(tomllib.load(f))
        self.ms = ft.machines(1, 1)

    def outputs(self, say=lambda name: f"nl-renew {name[6:]}: renewed\n"):
        return {m.name: {"outputs": {h: say(h) for h in self.helpers[m.role]}} for m in self.ms}

    def test_the_image_has_helpers_for_both_roles(self):
        for role in ("core", "storage"):
            self.assertIn("renew-broker", self.helpers[role])
            self.assertIn("renew-felixd", self.helpers[role])
        self.assertIn("renew-controlplane", self.helpers["core"])

    def test_every_helper_renewed_passes(self):
        self.assertEqual(ft.renewal_errors(self.ms, self.outputs(), self.helpers), [])

    def test_a_helper_that_never_renewed_or_let_it_expire_fails(self):
        data = self.outputs()
        core = next(m for m in self.ms if m.role == "core")
        data[core.name]["outputs"]["renew-broker"] = "nl-renew broker: no storage broker yet\n"
        errors = ft.renewal_errors(self.ms, data, self.helpers)
        self.assertEqual(len(errors), 1)
        self.assertIn("renew-broker never renewed", errors[0])
        self.assertIn("no storage broker yet", errors[0])
        data = self.outputs(lambda name: f"nl-renew x: {ft.NO_LONGER}\nnl-renew x: renewed\n")
        self.assertTrue(all("expire" in e for e in ft.renewal_errors(self.ms, data, self.helpers)))
        del data[core.name]
        self.assertTrue(any(f"{core.name}: renew-controlplane never renewed" in e
                            for e in ft.renewal_errors(self.ms, data, self.helpers)))

    def test_the_verdict_skips_approvals_only_when_told(self):
        core = next(m for m in self.ms if m.role == "core")
        with_approval = ft.verdict(self.ms, {}, {}, {}, {})
        without = ft.verdict(self.ms, {}, {}, {}, {}, approved=False)
        self.assertTrue(any(e.startswith(f"{core.name}: its join was not approved") for e in with_approval))
        self.assertFalse(any("was not approved" in e for e in without))


class SupervisorVtpm(unittest.TestCase):
    """#268: vms() starts swtpm beside qemu when `vtpm` is true, appends the
    QEMU vTPM flags, keeps persistent tpm-<name> state, and stops swtpm on exit."""

    def test_vtpm_boot_passes_qemu_args_and_cleans_up_swtpm(self):
        with tempfile.TemporaryDirectory() as d:
            work, out = pathlib.Path(d, "work"), pathlib.Path(d, "out")
            work.mkdir()
            qemu_args = pathlib.Path(d, "qemu.args")
            swtpm_pid = pathlib.Path(d, "swtpm.pid")
            qemu = pathlib.Path(d, "qemu")
            qemu.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {qemu_args}\nexec sleep 600\n")
            qemu.chmod(0o755)
            swtpm = pathlib.Path(d, "swtpm")
            # Create the socket path passed in --ctrl type=unixio,path=... then wait.
            swtpm.write_text(
                "#!/bin/sh\n"
                f"echo $$ > {swtpm_pid}\n"
                "for arg in \"$@\"; do\n"
                "  case \"$arg\" in type=unixio,path=*) sock=${arg#type=unixio,path=} ;; esac\n"
                "done\n"
                "[ -n \"$sock\" ] && touch \"$sock\"\n"
                "exec sleep 600\n"
            )
            swtpm.chmod(0o755)
            for f in ("code.fd", "vars.fd"):
                pathlib.Path(d, f).write_bytes(b"")
            (work / "disk-core-1.raw").write_bytes(b"")
            args = mock.Mock(
                work=work, out=out, qemu=str(qemu), ovmf_code=pathlib.Path(d, "code.fd"),
                ovmf_vars=pathlib.Path(d, "vars.fd"), arch="x86_64",
                swtpm=str(swtpm), swtpm_setup="/nonexistent/swtpm_setup",
            )
            ctl = work / "ctl"
            with mock.patch.object(ft, "POWER_OFF_WAIT", 0.5):
                t = threading.Thread(target=ft.vms, args=(args,), daemon=True)
                t.start()

                def wait_for(path: pathlib.Path) -> None:
                    end = time.monotonic() + 20
                    while not path.exists():
                        self.assertLess(time.monotonic(), end, f"{path.name} never came")
                        time.sleep(0.05)

                wait_for(ctl / "ready")
                req = {"name": "core-1", "disk": "disk-core-1.raw", "tap": "nltap11",
                       "byte": 11, "memory": 2048, "vtpm": True}
                (ctl / "boot-core-1-1").write_text(json.dumps(req))
                wait_for(ctl / "started-core-1-1")
                wait_for(qemu_args)
                (ctl / "quit").write_text("")
                t.join(20)
                self.assertFalse(t.is_alive())
                self.assertTrue((ctl / "exited-core-1-1").exists())
                self.assertTrue((work / "tpm-core-1").is_dir())
                argv = qemu_args.read_text().splitlines()
                self.assertIn("tpm-crb,tpmdev=tpm0", argv)
                self.assertIn(f"socket,id=chrtpm,path={work / 'tpm-core-1.sock'}", argv)
                self.assertFalse((work / "tpm-core-1.sock").exists())
                # Verify swtpm process was terminated cleanly.
                import os
                pid = int(swtpm_pid.read_text().strip())
                with self.assertRaises(ProcessLookupError):
                    os.kill(pid, 0)


class AttestedJoin(unittest.TestCase):
    """#268: attested core join & renewal checks, plus wrong-TPM refusal."""

    def good_data(self, ms):
        data = {}
        for m in ms:
            env = good_env(m, ms)
            if m.role == "core":
                env = env.replace("NINELIVES_ATTESTED=0", "NINELIVES_ATTESTED=1")
            data[m.name] = {
                "env": env,
                "cluster_key": m.role == "core",
                "outputs": {
                    "nl-tpm": "nl-tpm: serving /run/ninelives/tpm.sock\n",
                    "renew-broker": "nl-renew broker: renewed\n",
                },
            }
        return data

    def test_attested_core_join_and_wrong_tpm_refusal_pass(self):
        ms = ft.machines(1, 1)
        data = self.good_data(ms)
        log = f"nl-issuer: ::ffff:10.77.0.{ft.WRONG_TPM_BYTE}: Join(Refused(EkMismatch))\n"
        self.assertEqual(
            ft.attested_errors(ms, data, renewed=True,
                               wrong_tpm_log=log, wrong_tpm_address=ft.addr(ft.WRONG_TPM_BYTE)),
            [],
        )

    def test_missing_attested_env_cluster_key_or_tpm_errors_fail(self):
        ms = ft.machines(1, 1)
        data = self.good_data(ms)
        data["core-1"]["env"] = good_env(ms[0], ms)  # NINELIVES_ATTESTED=0
        data["core-1"]["cluster_key"] = False
        data["core-1"]["outputs"]["nl-tpm"] = "nl-tpm: no TPM device\n"
        data["core-1"]["outputs"]["renew-broker"] = "nl-renew broker: waiting\n"
        errors = ft.attested_errors(
            ms, data, renewed=True,
            wrong_tpm_log="nl-issuer: ::ffff:10.77.0.45: Join(Issued)\n",
            wrong_tpm_address="10.77.0.45",
        )
        self.assertEqual(len(errors), 5, errors)
        self.assertTrue(any("NINELIVES_ATTESTED" in e for e in errors))
        self.assertTrue(any("tpm/cluster-key" in e for e in errors))
        self.assertTrue(any("nl-tpm logged" in e for e in errors))
        self.assertTrue(any("renewed under TPM" in e for e in errors))
        self.assertTrue(any("EkMismatch" in e for e in errors))


class UniqueCredentials(unittest.TestCase):
    """S19 (#63): every machine has its own certs, keys, serials, and principals."""

    def make_cert(self, serial_byte: int, key_byte: int, principal_hex: str) -> bytes:
        from test_join_test import spki_for, tlv
        name = tlv(0x30, tlv(0x31, tlv(0x30, tlv(0x06, b"\x55\x04\x03") + tlv(0x0C, b"node"))))
        alg = tlv(0x30, tlv(0x06, b"\x2a\x86\x48\xce\x3d\x04\x03\x02"))
        validity = tlv(0x30, tlv(0x17, b"260101000000Z") + tlv(0x17, b"360101000000Z"))
        san_uri = tlv(0x86, f"felix:principal:{principal_hex}".encode("ascii"))
        ext = tlv(0x30, tlv(0x06, b"\x55\x1d\x11") + tlv(0x04, tlv(0x30, san_uri)))
        tbs = tlv(
            0x30,
            tlv(0xA0, tlv(0x02, b"\x02"))
            + tlv(0x02, bytes([serial_byte]))
            + alg + name + validity + name
            + spki_for(key_byte)
            + tlv(0xA3, tlv(0x30, ext)),
        )
        return tlv(0x30, tbs + alg + tlv(0x03, b"\x00" + b"\x30" * 70))

    def test_distinct_machines_pass_and_shared_credentials_fail(self):
        c1 = self.make_cert(1, 1, "11" * 32)
        c2 = self.make_cert(2, 2, "22" * 32)
        c3 = self.make_cert(3, 3, "33" * 32)
        self.assertEqual(ft.cert_serial(c1), b"\x01")
        self.assertEqual(ft.cert_principal(c1), "11" * 32)
        good = {
            "core-1": {ft.MACHINE_CERT: c1},
            "storage-1": {ft.MACHINE_CERT: c2},
            "storage-2": {ft.MACHINE_CERT: c3},
        }
        self.assertEqual(ft.unique_credentials_errors(good), [])
        # Shared leaf cert across machines fails.
        shared_leaf = dict(good, **{"storage-2": {ft.MACHINE_CERT: c2}})
        self.assertTrue(any("shares a leaf certificate" in e for e in ft.unique_credentials_errors(shared_leaf)))
        # Shared public key with different serial/principal fails.
        shared_key = dict(good, **{"storage-2": {ft.MACHINE_CERT: self.make_cert(4, 2, "44" * 32)}})
        self.assertTrue(any("shares a public key" in e for e in ft.unique_credentials_errors(shared_key)))
        # Shared serial with different key/principal fails.
        shared_serial = dict(good, **{"storage-2": {ft.MACHINE_CERT: self.make_cert(2, 5, "55" * 32)}})
        self.assertTrue(any("shares a certificate serial" in e for e in ft.unique_credentials_errors(shared_serial)))
        # Shared Felix principal fails.
        shared_principal = dict(good, **{"storage-2": {ft.MACHINE_CERT: self.make_cert(6, 6, "22" * 32)}})
        self.assertTrue(any("shares Felix principal" in e for e in ft.unique_credentials_errors(shared_principal)))


class StolenTokenWithoutCert(unittest.TestCase):
    """S19 (#63): a stolen token without its machine's client certificate (or
    with another machine's certificate) is refused."""

    def test_no_cert_tls_refusal_and_other_cert_401_pass(self):
        victim = ft.machines(1, 2)[1]
        calls = []

        class Conn:
            def __init__(self, host, port, context=None, timeout=None):
                self.ctx = context

            def request(self, method, path, body=None, headers=None):
                calls.append((method, path, self.ctx.load_cert_chain.called))
                if not self.ctx.load_cert_chain.called:
                    raise ssl.SSLError("TLSV1_ALERT_CERTIFICATE_REQUIRED")

            def getresponse(self):
                return mock.Mock(status=401, read=lambda: b"unauthorized")

            def close(self):
                pass

        def make_ctx(*a, **kw):
            return mock.Mock()

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ft.http.client, "HTTPSConnection", Conn), \
                mock.patch.object(ft.ssl, "create_default_context", side_effect=make_ctx):
            got = ft.try_stolen_token(
                victim, ft.CLUSTER, "https://10.77.0.11:8443", "refresh-tok\n",
                pathlib.Path(d, "ca"), access_token="access-tok",
                other_cert=pathlib.Path(d, "other.pem"), other_key=pathlib.Path(d, "other.key"),
            )
        self.assertEqual(got, {
            "no_cert_refresh": "tls-refused",
            "no_cert_access": "tls-refused",
            "other_cert_refresh": "401",
            "other_cert_access": "401",
        })
        self.assertEqual(ft.stolen_token_errors(victim, got, checked_other=True, checked_access=True), [])

    def test_accepted_stolen_token_fails(self):
        victim = ft.machines(1, 1)[1]
        bad = {"no_cert_refresh": "200", "other_cert_refresh": "200"}
        errors = ft.stolen_token_errors(victim, bad, checked_other=True)
        self.assertEqual(len(errors), 2)
        self.assertIn("no_cert_refresh got '200'", errors[0])
        self.assertIn("other_cert_refresh got '200'", errors[1])
        self.assertTrue(ft.stolen_token_errors(victim, {"read": "missing"}))


class ThreeMachineRevocation(unittest.TestCase):
    """S19 (#63): revoke 1 of 3 machines; revoked machine is cut off while
    the surviving 2 keep working."""

    def test_revocation_target_and_survivors(self):
        # 1 founder + 2 storage -> revokes storage-2, keeps core-1 + storage-1.
        ms_1_2 = ft.machines(1, 2)
        target = ft.revocation_target(ms_1_2)
        self.assertEqual(target.name, "storage-2")
        self.assertEqual([m.name for m in ft.surviving_machines(ms_1_2, target)], ["core-1", "storage-1"])
        # 3 founders + 1 storage -> revokes core-3, keeps quorum (core-1, core-2) + storage-1.
        ms_3_1 = ft.machines(3, 1)
        target3 = ft.revocation_target(ms_3_1)
        self.assertEqual(target3.name, "core-3")
        self.assertEqual([m.name for m in ft.surviving_machines(ms_3_1, target3)], ["core-1", "core-2", "storage-1"])
        # < 3 machines is refused.
        with self.assertRaises(ValueError):
            ft.revocation_target(ft.machines(1, 1))

    def test_try_revoked_access_and_revocation_errors(self):
        ms = ft.machines(1, 2)
        target = ft.revocation_target(ms)
        survivors = ft.surviving_machines(ms, target)

        class Conn:
            def __init__(self, host, port, context=None, timeout=None):
                pass

            def request(self, method, path, body=None, headers=None):
                self.path = path

            def getresponse(self):
                return mock.Mock(status=401, read=lambda: b"revoked")

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(ft.http.client, "HTTPSConnection", Conn), \
                mock.patch.object(ft.ssl, "create_default_context"):
            probe = ft.try_revoked_access(
                target, ft.CLUSTER, "https://10.77.0.11:8443", "refresh\n",
                pathlib.Path(d, "c"), pathlib.Path(d, "k"), pathlib.Path(d, "ca"),
            )
        self.assertEqual(probe, {"revoked_refresh": "401", "revoked_cp_read": "401"})

        good = {
            "issuer_revoke": "done",
            "cp_revoke": 200,
            "revoked_refresh": "401",
            "revoked_renew": "refused",
            "survivor_nodes": {"storage-1": 200},
            "survivor_record": "read back",
        }
        self.assertEqual(ft.revocation_errors(target, survivors, good), [])

        bad = {
            "issuer_revoke": "failed",
            "cp_revoke": 500,
            "revoked_refresh": "200",
            "revoked_renew": "accepted",
            "survivor_nodes": {"storage-1": 503},
            "survivor_record": "felixctl pub: exit 1",
        }
        errors = ft.revocation_errors(target, survivors, bad)
        self.assertEqual(len(errors), 6, errors)
        self.assertTrue(ft.revocation_errors(target, survivors, {}))
        self.assertTrue(ft.revocation_errors(target, survivors, {"stopped": "boom"}))

