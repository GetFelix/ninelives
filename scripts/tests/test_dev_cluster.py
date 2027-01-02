"""The development cluster (scripts/dev_cluster.py): what it puts on disks,
reads off consoles and starts, without a machine. Its readers are held to the
formation test's, which CI runs on real images."""
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import dev_cluster as dc  # noqa: E402
import formation_test as ft  # noqa: E402
import join_test as jt  # noqa: E402


def disk(folder: str, *names: str) -> pathlib.Path:
    """A disk with a partition table and a 1 MiB partition for each name."""
    path = pathlib.Path(folder) / "disk.raw"
    table = b""
    for i, name in enumerate(names):
        first = 2048 * (i + 1)
        table += struct.pack("<16s16sQQQ72s", b"t" * 16, bytes([i + 1]) * 16, first, first + 2047, 0, name.encode("utf-16-le"))
    with path.open("wb") as f:
        f.seek(512)
        f.write(struct.pack("<8s64xQII", b"EFI PART", 2, 128, 128))
        f.seek(1024)
        f.write(table)
        f.truncate(2048 * 512 * (len(names) + 2))
    return path


def rec(**values) -> str:
    return "ninelives-init " + json.dumps(values)


class Disks(unittest.TestCase):
    def test_a_partition_is_found_and_written_as_the_formation_test_does(self):
        with tempfile.TemporaryDirectory() as folder:
            path = disk(folder, "root", dc.CONFIG_PARTITION, dc.PEOPLE_PARTITION)
            self.assertEqual(dc.partition(path, dc.PEOPLE_PARTITION), ft.partition(path, ft.PEOPLE_PARTITION)["offset"])
            dc.write_partition(path, dc.CONFIG_PARTITION, b"\xff" * dc.PARTITION)
            dc.write_partition(path, dc.CONFIG_PARTITION, b"answer")
            data = path.read_bytes()
            at = dc.partition(path, dc.CONFIG_PARTITION)
            self.assertEqual(data[at:at + dc.PARTITION], b"answer".ljust(dc.PARTITION, b"\0"))
            with self.assertRaises(dc.Stop):
                dc.partition(path, "ninelives-data")

    def test_a_copy_grows_and_leaves_the_image_as_it_was(self):
        with tempfile.TemporaryDirectory() as folder:
            image, copy = disk(folder, "root"), pathlib.Path(folder) / "copy.raw"
            before = image.read_bytes()
            dc.copy_image(image, copy, 1)
            self.assertEqual((copy.stat().st_size, copy.stat().st_mode & 0o777), (1 << 30, 0o600))
            self.assertLess(copy.stat().st_blocks * 512, 64 << 20)
            self.assertEqual(image.read_bytes(), before)

    def test_a_join_config_is_read_as_the_join_test_reads_it(self):
        body = struct.pack("!HH", dc.ISSUER_ROOT, 32) + b"r" * 32 + struct.pack("!HH", 9, 2) + b"xy"
        head = jt.MAGIC + b"\0\x01\0\0" + len(body).to_bytes(4, "big") + body
        config = (head + hashlib.sha256(head).digest()).ljust(jt.PARTITION, b"\0")
        self.assertEqual(dc.framed(config, dc.JOIN_MAGIC), jt.config_records(config))
        self.assertEqual((dc.JOIN_MAGIC, dc.ISSUER_ROOT, dc.PARTITION, dc.PERMANENT),
                         (jt.MAGIC, jt.ISSUER_ROOT, jt.PARTITION, jt.PERMANENT))
        self.assertEqual((dc.ANSWER_MAGIC, dc.ANSWER_CLUSTER_ROOT), (ft.ANSWER_MAGIC, ft.ANSWER_CLUSTER_ROOT))
        with self.assertRaises(dc.Stop):
            dc.framed(config.replace(b"xy", b"xz"), dc.JOIN_MAGIC)


class Consoles(unittest.TestCase):
    BLOCK = [rec(service="nl-issuer", step="provisioning", line=n, block=text) for n, text in
             enumerate(["nl-issuer provisioning block v1", "key abc", "fingerprint 1234"], 1)]

    def both(self, log: str, service: str):
        ours, theirs = dc.block(dc.records(log), service), ft.block_text(ft.records(log), service)
        self.assertEqual(ours, theirs)
        return ours

    def test_the_newest_whole_block(self):
        whole = "nl-issuer provisioning block v1\nkey abc\nfingerprint 1234\n"
        self.assertEqual(self.both("\n".join(self.BLOCK), "nl-issuer"), whole)
        self.assertIsNone(self.both("\n".join(self.BLOCK[:2]), "nl-issuer"))
        self.assertIsNone(self.both("\n".join([self.BLOCK[0], self.BLOCK[2]]), "nl-issuer"))
        newer = [line.replace("1234", "9999") for line in self.BLOCK]
        self.assertIn("9999", self.both("\n".join([*self.BLOCK, *newer, self.BLOCK[0]]), "nl-issuer"))

    def test_the_fingerprint_and_the_exits(self):
        shown = rec(service="join", step="approval", fingerprint="0123 4567 89ab cdef 0123 4567 89ab cdef")
        self.assertEqual(dc.fingerprint(dc.records(shown)), ft.fingerprint(ft.records(shown)))
        log = dc.records("\n".join([rec(service="join", state="exited", code=75), "ninelives-init {cut",
                                    rec(service="join", state="exited", code=0), rec(service="felixd", state="running")]))
        self.assertEqual((dc.last_exit(log, "join"), dc.last_exit(log, "form")), (0, None))
        self.assertTrue(dc.is_running(log, "felixd"))


class Listings(unittest.TestCase):
    def test_the_machines_that_fx_lists(self):
        # As tools/fx/src/computed/tests.rs has it.
        text = ("/node: computed from the nodes cache\n\nnode-a/  felixd 0.2.0-preview.4, holds 1 of 8, 1 lease\n"
                "node-b/  felixd 0.2.0-preview.4, holds 1 of 8, 0 leases, draining\n")
        self.assertEqual(dc.listed(text), {"node-a": "felixd 0.2.0-preview.4, holds 1 of 8, 1 lease",
                                           "node-b": "felixd 0.2.0-preview.4, holds 1 of 8, 0 leases, draining"})


class Machines(unittest.TestCase):
    def test_every_machine_has_its_own_address_and_mac(self):
        ms = dc.every_machine()
        self.assertEqual(len({m.address for m in ms}), len(ms))
        self.assertEqual(len({m.mac for m in ms}), len(ms))
        self.assertEqual([m.name for m in dc.machines(3, 0, 2) if m.compute], ["compute-1", "compute-2"])
        with self.assertRaises(dc.Stop):
            dc.machines(3, 9)
        with self.assertRaises(dc.Stop):
            dc.machines(3, 0, 9)
        with self.assertRaises(dc.Stop):
            dc.machines(2, 0)

    def test_qemu_s_command(self):
        p = pathlib.Path
        for accel, cpu in (("hvf", "host"), ("tcg", "neoverse-n1")):
            with mock.patch.object(dc, "arch", return_value="aarch64"):
                cmd = dc.qemu_command("qemu", accel, dc.machines(3, 0)[1], p("d.raw"), p("c"), p("v"), p("h"), p("s"), p("q"),
                                      p("log"), True)
            self.assertEqual(cmd[cmd.index("-machine") + 1], f"virt,accel={accel}")
            self.assertEqual(cmd[cmd.index("-cpu") + 1], cpu)
            self.assertEqual(cmd[cmd.index("-smp") + 1], "2")
            self.assertIn("virtio-blk-pci,drive=voucher0,serial=ninelives-host-clock", cmd)
            # The machines' one way out is the switch: no user network, and no port of this computer's.
            nets = [a for before, a in zip(cmd, cmd[1:]) if before == "-netdev"]
            self.assertEqual(nets, ["stream,id=net0,server=off,addr.type=unix,addr.path=s,reconnect-ms=1000"])

    def test_compute_machine_nested_virtualization_command(self):
        p = pathlib.Path
        compute = [m for m in dc.machines(3, 0, 1) if m.compute][0]
        # Apple silicon M3/M4 (HVF + EL2 + QEMU 11.1+): enable GICv3, EL2 virtualization, highmem.
        with mock.patch.object(dc, "arch", return_value="aarch64"):
            cmd = dc.qemu_command("qemu", "hvf", compute, p("d.raw"), p("c"), p("v"), p("h"), p("s"), p("q"),
                                  p("log"), True, nested=True)
        self.assertEqual(cmd[cmd.index("-machine") + 1], "virt,accel=hvf,gic-version=3,virtualization=on,highmem=on")
        self.assertEqual(cmd[cmd.index("-cpu") + 1], "host")
        self.assertEqual(cmd[cmd.index("-smp") + 1], "4")
        self.assertEqual(cmd[cmd.index("-m") + 1], "4096")

        # Apple silicon without HVF EL2 opt-in: compute worker runs under TCG EL2 so UEFI boots with /dev/kvm.
        with mock.patch.object(dc, "arch", return_value="aarch64"):
            cmd_no_el2 = dc.qemu_command("qemu", "hvf", compute, p("d.raw"), p("c"), p("v"), p("h"), p("s"), p("q"),
                                         p("log"), True, nested=False)
        self.assertEqual(cmd_no_el2[cmd_no_el2.index("-machine") + 1], "virt,accel=tcg,gic-version=3,virtualization=on,highmem=on")
        self.assertEqual(cmd_no_el2[cmd_no_el2.index("-cpu") + 1], "neoverse-n1")

        # Linux x86_64 KVM: q35 with -cpu host passes VMX/SVM when nested KVM is enabled.
        with mock.patch.object(dc, "arch", return_value="x86_64"):
            cmd_x86 = dc.qemu_command("qemu", "kvm", compute, p("d.raw"), p("c"), p("v"), p("h"), p("s"), p("q"),
                                      p("log"), True, nested=True)
        self.assertEqual(cmd_x86[cmd_x86.index("-machine") + 1], "q35,accel=kvm")
        self.assertEqual(cmd_x86[cmd_x86.index("-cpu") + 1], "host")
        self.assertEqual(cmd_x86[cmd_x86.index("-smp") + 1], "4")
        self.assertEqual(cmd_x86[cmd_x86.index("-m") + 1], "4096")

    def test_nested_virtualization_detection_and_qemu_version_gate(self):
        with mock.patch.object(dc, "arch", return_value="aarch64"), \
                mock.patch.object(dc, "macos_el2_supported", return_value=True):
            # Default on macOS aarch64: HVF EL2 is off unless NINELIVES_HVF_NESTED=1.
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("NINELIVES_HVF_NESTED", None)
                self.assertFalse(dc.nested_virtualization("hvf", (11, 2)))
            with mock.patch.dict(os.environ, {"NINELIVES_HVF_NESTED": "1"}):
                self.assertTrue(dc.nested_virtualization("hvf", (11, 1)))
                self.assertTrue(dc.nested_virtualization("hvf", (11, 2)))
                self.assertFalse(dc.nested_virtualization("hvf", (10, 2)))
        with mock.patch.object(dc, "arch", return_value="aarch64"), \
                mock.patch.object(dc, "macos_el2_supported", return_value=False), \
                mock.patch.dict(os.environ, {"NINELIVES_HVF_NESTED": "1"}):
            self.assertFalse(dc.nested_virtualization("hvf", (11, 2)))
        with mock.patch.object(dc, "linux_kvm_nested", return_value=True):
            self.assertTrue(dc.nested_virtualization("kvm", (9, 2)))
        with mock.patch.object(dc, "linux_kvm_nested", return_value=False):
            self.assertFalse(dc.nested_virtualization("kvm", (9, 2)))
        self.assertFalse(dc.nested_virtualization("tcg", (11, 2)))

        # When NINELIVES_HVF_NESTED=1 on M3/M4 with QEMU < 11.1, check_nested refuses with brew upgrade hint.
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="hvf"), \
                mock.patch.object(dc, "arch", return_value="aarch64"), \
                mock.patch.object(dc, "macos_el2_supported", return_value=True), \
                mock.patch.object(dc, "qemu_version", return_value=(10, 2)), \
                mock.patch.dict(os.environ, {"NINELIVES_HVF_NESTED": "1"}):
            cluster = dc.Cluster(pathlib.Path(folder))
            with self.assertRaisesRegex(dc.Stop, "brew upgrade qemu"):
                cluster.check_nested("qemu-system-aarch64")

    def test_the_script_runs_on_the_python_that_macos_has(self):
        # 3.9: no match statement, no tomllib, and annotations left unread.
        for name in ("dev_cluster.py", "dev_switch.py", "dev_s3.py", "dhcp_server.py"):
            text = (ROOT / "scripts" / name).read_text()
            compile(text, name, "exec", dont_inherit=True)
            self.assertIn("from __future__ import annotations", text)
            self.assertNotRegex(text, r"(?m)^\s*(match .*:|import tomllib)$")


class Firmware(unittest.TestCase):
    """qemu's files as Homebrew installs them, of 11.1 and of 11.2."""

    def found(self, version: str, machine: str, *files: str):
        with tempfile.TemporaryDirectory() as folder:
            cellar = pathlib.Path(folder).resolve()
            share = cellar / "share" / "qemu"
            share.mkdir(parents=True)
            for f in files:
                (share / f).touch()
            said = subprocess.CompletedProcess([], 0, stdout=f"QEMU emulator version {version}\n")
            with mock.patch.object(dc.shutil, "which", return_value=str(cellar / "bin" / f"qemu-system-{machine}")), \
                    mock.patch.object(dc.subprocess, "run", return_value=said), \
                    mock.patch.object(dc, "arch", return_value=machine):
                _, code, variables, _ = dc.find_qemu()
            return code.name, variables.name

    def test_the_template_has_another_name_from_qemu_11_2_on(self):
        self.assertEqual(self.found("11.1.4", "aarch64", "edk2-aarch64-code.fd", "edk2-arm-code.fd", "edk2-arm-vars.fd"),
                         ("edk2-aarch64-code.fd", "edk2-arm-vars.fd"))
        self.assertEqual(self.found("11.2.0", "aarch64", "edk2-aarch64-code.fd", "edk2-aarch64-vars.fd"),
                         ("edk2-aarch64-code.fd", "edk2-aarch64-vars.fd"))

    def test_x86_64_has_a_template_of_qemus_until_11_2_and_then_the_systems(self):
        self.assertEqual(self.found("11.1.4", "x86_64", "edk2-x86_64-code.fd", "edk2-i386-vars.fd"),
                         ("edk2-x86_64-code.fd", "edk2-i386-vars.fd"))
        if pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd").exists():
            self.assertEqual(self.found("11.2.0", "x86_64", "edk2-x86_64-code.fd"), ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd"))
        else:
            with self.assertRaisesRegex(dc.Stop, "no UEFI firmware for x86_64"):
                self.found("11.2.0", "x86_64", "edk2-x86_64-code.fd")


class CommandLine(unittest.TestCase):
    def test_what_follows_fx_and_shop_goes_on_as_it_is(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"NINELIVES_DEV": folder}), \
                mock.patch.object(dc, "accelerator", return_value="tcg"), \
                mock.patch.object(dc.Cluster, "shop", return_value=0) as shop, \
                mock.patch.object(dc.Cluster, "fx_command", return_value=0) as fx:
            dc.main(["shop", "--order", "1450"])
            dc.main(["fx", "why", "/proc/order-check@2", "--help"])
            dc.main(["shop"])
        self.assertEqual([c.args[0] for c in shop.call_args_list], [["--order", "1450"], []])
        fx.assert_called_once_with(["why", "/proc/order-check@2", "--help"])

    def test_up_vms_and_compute_flags(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.dict(os.environ, {"NINELIVES_DEV": folder}), \
                mock.patch.object(dc, "accelerator", return_value="tcg"), \
                mock.patch.object(dc.Cluster, "up", return_value=None) as up:
            dc.main(["up", "--vms"])
            dc.main(["up", "--compute", "2"])
        self.assertEqual([c.kwargs["compute"] for c in up.call_args_list], [1, 2])


class Accelerator(unittest.TestCase):
    def test_a_kvm_that_is_not_ours_to_use_is_said_and_not_worked_around(self):
        for there, ours, what in ((True, True, "kvm"), (False, False, "tcg"), (True, False, None)):
            with mock.patch.object(dc, "MAC", False), mock.patch.object(dc.os, "access", return_value=ours), \
                    mock.patch.object(dc.os.path, "exists", return_value=there):
                if what:
                    self.assertEqual(dc.accelerator(), what)
                else:
                    with self.assertRaisesRegex(dc.Stop, "usermod -aG kvm"):
                        dc.accelerator()


class Kits(unittest.TestCase):
    def test_a_file_that_changed_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            kit = dc.Kit(pathlib.Path(folder))
            self.assertEqual(len(kit.missing()), len(dc.Kit.FILES))
            for f in dc.Kit.FILES.values():
                (kit.root / f).parent.mkdir(exist_ok=True)
                (kit.root / f).write_text(f)
            sums = subprocess.run(["sha256sum", *dc.Kit.FILES.values()], cwd=folder, capture_output=True, text=True).stdout
            (kit.root / "SHA256SUMS").write_text(sums)
            kit.check()
            (kit.root / "bin/fx").write_text("another")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / "bin/fx").write_text("bin/fx")
            kit.check()
            # A kit from before the sample shop, name service or compute image is whole; ones present are checked.
            self.assertEqual((kit.missing(), kit.shop(), kit.names(), kit.compute()), ([], None, None, None))
            (kit.root / dc.Kit.SHOP).write_text("a shop that no list has")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / dc.Kit.SHOP).unlink()
            (kit.root / dc.Kit.WEB).write_text("unlisted nl-web")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / dc.Kit.WEB).unlink()
            (kit.root / dc.Kit.NAMES).write_text("unlisted names module")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / dc.Kit.NAMES).unlink()
            (kit.root / dc.Kit.COMPUTE).write_text("unlisted compute image")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / dc.Kit.COMPUTE).unlink()
            (kit.root / dc.Kit.LIBRARY).mkdir()
            (kit.root / dc.Kit.LIBRARY / "unlisted.wasm").write_text("x")
            with self.assertRaises(dc.Stop):
                kit.check()
            (kit.root / dc.Kit.LIBRARY / "unlisted.wasm").unlink()
            (kit.root / dc.Kit.PROGRAMS).mkdir()
            (kit.root / dc.Kit.PROGRAMS / "unlisted.wasm").write_text("x")
            with self.assertRaises(dc.Stop):
                kit.check()

    def test_the_kit_s_pins_are_the_images_own(self):
        text = (ROOT / "scripts" / "dev_kit.sh").read_text()
        components = (ROOT / "images" / "components.toml").read_text()
        for sha in re.findall(r"(?:felixd|felix)_sha=([0-9a-f]{64}) ;;|felix_sha=([0-9a-f]{64})", text):
            sha = "".join(sha)
            if f"aarch64-apple-darwin felixd_sha={sha}" not in text:  # felixd's Mac build is in no image
                self.assertIn(sha, components)


class Programs(unittest.TestCase):
    def test_a_pid_that_is_another_program_s_now_is_not_ours(self):
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder)
            programs = dc.Programs(path, path)
            pid = programs.start("sleeper", ["sleep", "60"])
            self.assertEqual(programs.pid("sleeper"), pid)
            (path / "other.pid").write_text(f"{os.getpid()}\nMon Jan  1 00:00:00 2024\n")
            self.assertIsNone(programs.pid("other"))
            programs.end("sleeper")
            self.assertIsNone(programs.pid("sleeper"))
            self.assertFalse(dc.alive(pid))


class Fetching(unittest.TestCase):
    @unittest.skipUnless(shutil.which("jq"), "no jq")
    def test_a_pull_request_s_kit_is_never_taken(self):
        runs = [{"databaseId": 3, "event": "pull_request"}, {"databaseId": 2, "event": "schedule"},
                {"databaseId": 1, "event": "workflow_dispatch"}]
        for of, want in ((runs, "2"), (runs[:1], ""), (runs[2:], "1"), ([], "")):
            got = subprocess.run(["jq", dc.NEWEST_KIT], input=json.dumps(of), capture_output=True, text=True, check=True)
            self.assertEqual(got.stdout.strip(), want)

    def test_a_file_of_a_release_is_checked_against_its_sums(self):
        good = hashlib.sha256(b"kit").hexdigest()
        for sums, fine in ((f"{'0' * 64}  other\n{good}  k.tar.gz\n", True), (f"{'0' * 64}  k.tar.gz\n", False), ("", False)):
            def curl(argv, **_):
                out = pathlib.Path(argv[argv.index("--output") + 1])
                self.assertTrue(argv[-1].startswith("https://github.com/GetFelix/ninelives/releases/download/v0.1.0-preview.1/"))
                out.write_bytes(sums.encode() if out.name == "SHA256SUMS" else b"kit")
                return subprocess.CompletedProcess(argv, 0)
            with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc.subprocess, "run", curl):
                if fine:
                    dc.Cluster.from_release("v0.1.0-preview.1", "k.tar.gz", pathlib.Path(folder))
                else:
                    with self.assertRaisesRegex(dc.Stop, "not the file"):
                        dc.Cluster.from_release("v0.1.0-preview.1", "k.tar.gz", pathlib.Path(folder))

    def test_release_checkout_refreshes_a_cached_kit_from_an_older_commit(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            kit = cluster.kit.root
            for rel in dc.Kit.FILES.values():
                p = kit / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(rel)
            (kit / "COMMIT").write_text("old-commit\n")
            fetched = []
            with mock.patch.object(dc, "release_here", return_value="v0.1.0-preview.1"), \
                 mock.patch.object(dc, "commit_here", return_value="new-commit"), \
                 mock.patch.object(cluster, "fetch_kit", side_effect=lambda r=None: fetched.append(r)), \
                 mock.patch.object(cluster.kit, "check"):
                cluster.take_kit(None, None)
                self.assertEqual(fetched, ["v0.1.0-preview.1"])
            fetched.clear()
            (kit / "COMMIT").write_text("new-commit\n")
            with mock.patch.object(dc, "release_here", return_value="v0.1.0-preview.1"), \
                 mock.patch.object(dc, "commit_here", return_value="new-commit"), \
                 mock.patch.object(cluster, "fetch_kit", side_effect=lambda r=None: fetched.append(r)), \
                 mock.patch.object(cluster.kit, "check"):
                cluster.take_kit(None, None)
                self.assertEqual(fetched, [])


class FormationOrder(unittest.TestCase):
    def test_default_and_system_init_run_before_worker_admission(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cluster.save(cores=1, workers=0, compute=2)
            for rel in (*dc.Kit.FILES.values(), dc.Kit.COMPUTE, f"{dc.Kit.PROGRAMS}/vm-placement.wasm"):
                p = cluster.kit.root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(rel)
            cluster.ceremony_dir.mkdir(parents=True, exist_ok=True)
            for name in ("request", "people-request", "answer", "people-answer"):
                (cluster.ceremony_dir / name).write_bytes(b"blob")
            events: list[str] = []

            def fake_ceremony(*argv):
                if argv[0] == "make-token":
                    out = pathlib.Path(argv[argv.index("--out") + 1])
                    out.write_bytes(b"cfg")
                    node = argv[argv.index("--node") + 1]
                    return f"made core token {'a' * 32} for node {node};"
                return ""

            def fake_fx(*argv, **_):
                if argv[:2] == ("cluster", "init"):
                    ns = argv[argv.index("--namespace") + 1]
                    has_programs = "--programs" in argv
                    events.append(f"init:{ns}:programs={has_programs}")
                return "ok"

            with mock.patch.object(dc, "copy_image"), \
                 mock.patch.object(dc, "write_partition"), \
                 mock.patch.object(cluster, "ceremony", side_effect=fake_ceremony), \
                 mock.patch.object(cluster, "boot"), \
                 mock.patch.object(cluster, "power_off"), \
                 mock.patch.object(cluster, "wait_for", return_value="0123456789abcdef"), \
                 mock.patch.object(cluster, "operator_files"), \
                 mock.patch.object(cluster, "give"), \
                 mock.patch.object(cluster, "admit", side_effect=lambda m, wait=True: events.append(f"admit:{m.name}")), \
                 mock.patch.object(cluster, "joined", side_effect=lambda m: events.append(f"joined:{m.name}")), \
                 mock.patch.object(cluster, "fx", side_effect=fake_fx), \
                 mock.patch.object(cluster, "library"), \
                 mock.patch.object(cluster, "admitting"), \
                 mock.patch.object(cluster, "grant_operator_dev_rights", side_effect=lambda: events.append("grants")), \
                 mock.patch.object(cluster, "s3_up", side_effect=lambda: events.append("s3_up")), \
                 mock.patch.object(cluster, "setup_dev_bucket", side_effect=lambda: events.append("bucket")), \
                 mock.patch.object(cluster, "seed_apps", side_effect=lambda: events.append("seed_apps")), \
                 mock.patch.object(cluster, "seed_os", side_effect=lambda names=None: events.append(f"seed_os:{','.join(names or [])}")), \
                 mock.patch.object(cluster, "open_shop"):
                cluster.form()

            self.assertEqual(
                events,
                [
                    "joined:core-1",
                    "admit:storage-1",
                    "init:default:programs=False",
                    "init:system:programs=True",
                    "admit:compute-1",
                    "admit:compute-2",
                    "joined:compute-1",
                    "joined:compute-2",
                    "grants",
                    "s3_up",
                    "bucket",
                    "seed_apps",
                    "seed_os:debian-13",
                ],
            )


class DevImageStoreAndSeeding(unittest.TestCase):
    def test_ensure_s3_tls_signs_ip_san_cert_verified_by_cluster_ca(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cluster.ceremony_dir.mkdir(parents=True, exist_ok=True)
            ca_key_pem = pathlib.Path(folder) / "ca.key.pem"
            ca_cert = cluster.operator / "cluster.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "10",
                    "-subj", "/CN=test-cluster-ca",
                    "-keyout", str(ca_key_pem), "-out", str(ca_cert),
                ],
                check=True,
                capture_output=True,
            )
            # Store cluster-root.key in PKCS#8 DER format, just like nl-test-ceremony does.
            der = subprocess.run(
                ["openssl", "pkcs8", "-topk8", "-nocrypt", "-in", str(ca_key_pem), "-outform", "DER"],
                check=True,
                capture_output=True,
            ).stdout
            (cluster.ceremony_dir / "cluster-root.key").write_bytes(der)

            cert, key = cluster.ensure_s3_tls()
            self.assertTrue(cert.is_file() and key.is_file())
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            verify = subprocess.run(
                ["openssl", "verify", "-CAfile", str(ca_cert), str(cert)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            text = subprocess.run(
                ["openssl", "x509", "-in", str(cert), "-noout", "-text"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            self.assertIn(f"IP Address:{dc.HERE}", text)
            self.assertIn(f"DNS:dev-s3.{dc.CLUSTER}.internal", text)

    def test_ensure_credentials_root_extracts_from_ceremony_answer(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cluster.ceremony_dir.mkdir(parents=True, exist_ok=True)
            body = (
                struct.pack("!HH", dc.ANSWER_CLUSTER_ROOT, 4) + b"root"
                + struct.pack("!HH", dc.ANSWER_CREDENTIALS_ROOT, 5) + b"creds"
            )
            head = dc.ANSWER_MAGIC + b"\0\x01\0\0" + len(body).to_bytes(4, "big") + body
            answer = (head + hashlib.sha256(head).digest()).ljust(dc.PARTITION, b"\0")
            (cluster.ceremony_dir / "answer").write_bytes(answer)

            out = cluster.ensure_credentials_root()
            self.assertEqual(out, cluster.operator / "credentials.pem")
            self.assertIn("-----BEGIN CERTIFICATE-----", out.read_text())

    def test_seed_apps_uploads_runner_and_every_advertised_library_app(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cluster.save(cores=1, workers=0, compute=2, formed=True)
            runner_file = cluster.kit.root / dc.Kit.RUNNER
            runner_file.parent.mkdir(parents=True, exist_ok=True)
            runner_file.write_bytes(b"runner-disk")

            uploaded: list[str] = []

            def fake_ensure_erofs(app, **kwargs):
                self.assertIn("FX_BROKERS", kwargs.get("fx_env") or {})
                p = cluster.app_images_dir / f"app-{app.container_name}.erofs"
                p.write_bytes(b"erofs")
                return p

            with mock.patch.object(cluster, "ready"), \
                 mock.patch.object(cluster, "grant_operator_dev_rights"), \
                 mock.patch.object(cluster, "s3_up"), \
                 mock.patch.object(cluster, "setup_dev_bucket"), \
                 mock.patch.object(cluster, "_uploaded_images", return_value=set()), \
                 mock.patch.object(cluster, "_upload_image_file", side_effect=lambda p, name, force=False: uploaded.append(name)), \
                 mock.patch.object(dc.dev_apps, "ensure_erofs", side_effect=fake_ensure_erofs):
                cluster.seed_apps()

            self.assertEqual(
                uploaded,
                [
                    "system/nl-runner",
                    "system/app-caddy",
                    "system/app-forgejo",
                    "system/app-openbao",
                    "system/app-postgres",
                ],
            )

    def test_seed_os_uses_pinned_debian_catalog_and_uploads(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cluster.save(cores=1, workers=0, compute=2, formed=True)

            cat_arm = dc.Cluster._os_image_catalog("aarch64")
            self.assertIn("debian-13", cat_arm)
            self.assertIn("arm64", cat_arm["debian-13"]["url"])
            self.assertTrue(len(cat_arm["debian-13"]["sha512"]) == 128)
            self.assertEqual(cat_arm["ubuntu-24.04"]["library_image"], "default/ubuntu-24.04")
            self.assertEqual(cat_arm["fedora-41"]["library_image"], "default/fedora-41")

            uploaded: list[str] = []

            def fake_download(url, dest, expected_sha512="", force=False):
                dest.write_bytes(b"qcow2-stub")
                return dest

            with mock.patch.object(cluster, "ready"), \
                 mock.patch.object(cluster, "grant_operator_dev_rights"), \
                 mock.patch.object(cluster, "s3_up"), \
                 mock.patch.object(cluster, "setup_dev_bucket"), \
                 mock.patch.object(cluster, "_uploaded_images", return_value=set()), \
                 mock.patch.object(cluster, "_download_os_image", side_effect=fake_download), \
                 mock.patch.object(cluster, "_upload_image_file", side_effect=lambda p, name, force=False: uploaded.append(name)):
                cluster.seed_os(["debian-13", "ubuntu-24.04"])

            self.assertEqual(uploaded, ["default/debian-13", "default/ubuntu-24.04"])

    def test_s3_up_cleans_up_and_explains_when_store_fails_to_listen(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cert = cluster.operator / "s3-cert.pem"
            key = cluster.operator / "s3-key.pem"
            cert.write_text("cert")
            key.write_text("key")

            with mock.patch.object(cluster.programs, "pid", side_effect=[None, 12345]), \
                 mock.patch.object(cluster.programs, "start"), \
                 mock.patch.object(cluster.programs, "end") as mock_end, \
                 mock.patch.object(cluster.programs, "last_words", return_value=""), \
                 mock.patch.object(dc, "within", return_value=False):
                with self.assertRaisesRegex(dc.Stop, r"still starting after 15 s.*s3\.log"):
                    cluster.s3_up()
            mock_end.assert_called_once_with("s3", wait=3)

    def test_operator_principal_reads_felix_principal_uri_and_grants_missing_rights(self):
        principal = "2a221179ad82f1d07f3065f8a3b1218785a26e648a7b875ca94b8e76f7acfd4b"
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(dc, "accelerator", return_value="tcg"):
            cluster = dc.Cluster(pathlib.Path(folder))
            cluster.folders()
            cert = cluster.operator / "tokens" / dc.CLUSTER / "operator.pem"
            cert.parent.mkdir(parents=True, exist_ok=True)
            key = pathlib.Path(folder) / "op.key"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "ec",
                    "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1",
                    "-subj", "/CN=op",
                    "-addext", f"subjectAltName=URI:felix:principal:{principal}",
                    "-keyout", str(key), "-out", str(cert),
                ],
                check=True,
                capture_output=True,
            )
            self.assertEqual(dc.operator_principal(cert), principal)

            granted: list[str] = []

            def fake_fx(*argv, **_):
                if argv[:2] == ("grant", "list"):
                    return json.dumps({
                        "tenant": dc.CLUSTER,
                        "grants": [{"grant": "app.start", "pattern": ".*", "counted": True}],
                    })
                if argv[:1] == ("grant",):
                    self.assertEqual(argv[1], principal)
                    self.assertEqual(argv[3], ".*")
                    granted.append(argv[2])
                    return "granted"
                raise AssertionError(f"unexpected fx call: {argv}")

            with mock.patch.object(cluster, "token", return_value=pathlib.Path(folder) / "cp.jwt"), \
                 mock.patch.object(cluster, "fx", side_effect=fake_fx):
                cluster.grant_operator_dev_rights()

            self.assertNotIn("app.start", granted)
            self.assertIn("credential.set", granted)
            self.assertIn("credential.cluster", granted)
            self.assertIn("image.upload", granted)
            self.assertIn("image.read", granted)
            self.assertIn("vm.create", granted)


class LogsAndDiag(unittest.TestCase):
    def _disk_with_ext4(self, folder: pathlib.Path, files: dict[str, bytes]) -> pathlib.Path:
        mkfs = shutil.which("mkfs.ext4") or "/usr/sbin/mkfs.ext4"
        if not pathlib.Path(mkfs).is_file():
            self.skipTest("mkfs.ext4 not available")
        src = folder / "root"
        for rel, content in files.items():
            p = src / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(content)
        fs_img = folder / "data.ext4"
        fs_size = 4 << 20
        with fs_img.open("wb") as f:
            f.truncate(fs_size)
        subprocess.run([mkfs, "-q", "-F", "-d", str(src), str(fs_img)], check=True, capture_output=True)
        disk_path = folder / "compute-1.raw"
        first = 2048
        sectors = fs_size // 512
        last = first + sectors - 1
        entry = struct.pack(
            "<16s16sQQQ72s",
            b"t" * 16,
            b"\x01" * 16,
            first,
            last,
            0,
            dc.DATA_PARTITION.encode("utf-16-le"),
        )
        with disk_path.open("wb") as f:
            f.seek(512)
            f.write(struct.pack("<8s64xQII", b"EFI PART", 2, 128, 128))
            f.seek(1024)
            f.write(entry)
            f.seek(first * 512)
            f.write(fs_img.read_bytes())
            f.truncate((last + 64) * 512)
        return disk_path

    def test_ext4_reader_lists_and_reads_rotated_service_logs(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = pathlib.Path(tmp)
            big_tail = ("line-of-qemu-stderr\n" * 600).encode()
            disk_path = self._disk_with_ext4(folder, {
                "init/output/vm-qemu.1": b"older-line\n",
                "init/output/vm-qemu": big_tail,
                "init/output/felixd": b"felixd connected\n",
            })
            self.assertEqual(dc.list_service_logs(disk_path), ["felixd", "vm-qemu"])
            self.assertEqual(dc.read_service_log(disk_path, "vm-qemu"), "older-line\n" + big_tail.decode())
            self.assertEqual(dc.read_service_log(disk_path, "felixd"), "felixd connected\n")
            self.assertIsNone(dc.read_service_log(disk_path, "missing"))

    def test_cluster_logs_and_diag(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(dc, "accelerator", return_value="tcg"):
            root = pathlib.Path(tmp)
            cluster = dc.Cluster(root)
            cluster.folders()
            cluster.save(formed=True, cores=1, workers=0, compute=1)
            (cluster.logs / "s3.log").write_text("s3 line 1\ns3 line 2\n")
            (cluster.logs / "console-compute-1.log").write_text("boot ok\nservice vm-qemu crash-looping\n")
            disk_path = self._disk_with_ext4(root / "work", {
                "init/output/vm-qemu": b"qemu-system-aarch64: test crash reason\n",
            })
            shutil.copyfile(disk_path, cluster.disks / "compute-1.raw")

            lines_out: list[str] = []
            with mock.patch.object(dc, "say", side_effect=lines_out.append):
                cluster.show_logs("s3", lines=1)
            self.assertEqual(lines_out, ["s3 line 2"])

            lines_out.clear()
            with mock.patch.object(dc, "say", side_effect=lines_out.append):
                cluster.show_logs("compute-1")
            self.assertEqual(lines_out, ["boot ok", "service vm-qemu crash-looping"])

            lines_out.clear()
            with mock.patch.object(dc, "say", side_effect=lines_out.append):
                cluster.show_logs("compute-1", "vm-qemu")
            self.assertEqual(lines_out, ["qemu-system-aarch64: test crash reason"])

            lines_out.clear()
            with mock.patch.object(dc, "say", side_effect=lines_out.append):
                cluster.show_logs("compute-1", list_services=True)
            self.assertEqual(lines_out, ["vm-qemu"])

            lines_out.clear()
            with mock.patch.object(dc, "say", side_effect=lines_out.append), \
                 mock.patch.object(cluster, "on", return_value=False):
                cluster.diag(lines=10)
            joined = "\n".join(lines_out)
            self.assertIn("cluster status", joined)
            self.assertIn("s3 line 2", joined)
            self.assertIn("crash-looping", joined)
            self.assertIn("qemu-system-aarch64: test crash reason", joined)


class DevWebGatewayClusterTests(unittest.TestCase):
    def test_web_gateway_cmd_status_logs_and_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(dc, "accelerator", return_value="tcg"):
            root = pathlib.Path(tmp)
            cluster = dc.Cluster(root)
            cluster.folders()
            cluster.save(formed=True, cores=1, workers=0, compute=1, web_port=8080, web_bind="127.0.0.1")

            # Without kit/bin/nl-web, command omits --nl-web; with it, passes --nl-web.
            cmd_without = cluster._web_gateway_cmd("127.0.0.1", 8080, "auto")
            self.assertNotIn("--nl-web", cmd_without)
            nl_web = cluster.kit.root / dc.Kit.WEB
            nl_web.parent.mkdir(parents=True, exist_ok=True)
            nl_web.write_bytes(b"stub")
            cmd_with = cluster._web_gateway_cmd("127.0.0.1", 8080, "auto")
            self.assertIn("--nl-web", cmd_with)
            self.assertIn(str(nl_web), cmd_with)

            # logs web reads logs/web.log.
            (cluster.logs / "web.log").write_text("nl-web ready\n")
            out: list[str] = []
            with mock.patch.object(dc, "say", side_effect=out.append):
                cluster.show_logs("web")
            self.assertEqual(out, ["nl-web ready"])

            # status() shows web-gw row and active *.localhost URLs when running.
            sample_route = dc.dev_web_gateway.WebRoute(
                host="openbao.localhost",
                vm="openbao-vault",
                port=8200,
                endpoint=None,
                source="auto",
                default_path="/ui/",
                primary=True,
            )
            out.clear()
            with mock.patch.object(dc, "say", side_effect=out.append), \
                 mock.patch.object(cluster, "on", return_value=True), \
                 mock.patch.object(cluster, "nodes", return_value={"core-1": "holds 1"}), \
                 mock.patch.object(cluster.programs, "pid", side_effect=lambda name: 999 if name in ("switch", "web", "s3") else None), \
                 mock.patch.object(cluster, "web_routes", return_value=[sample_route]):
                cluster.status()
            joined = "\n".join(out)
            self.assertIn("web-gw", joined)
            self.assertIn("127.0.0.1:8080", joined)
            self.assertIn("http://openbao.localhost:8080/ui/", joined)

            # down() terminates the web daemon alongside keeper/app/shop.
            ended: list[str] = []
            with mock.patch.object(cluster.programs, "end", side_effect=lambda name, **_: ended.append(name)), \
                 mock.patch.object(cluster, "power_off"), \
                 mock.patch.object(dc, "say"):
                cluster.down()
            self.assertIn("web", ended)

            # web_up(required=False) warns without raising if startup fails; required=True raises Stop.
            warned: list[str] = []
            with mock.patch.object(cluster.programs, "pid", return_value=None), \
                 mock.patch.object(cluster.programs, "start"), \
                 mock.patch.object(cluster.programs, "end") as mock_end, \
                 mock.patch.object(cluster.programs, "last_words", return_value="address in use"), \
                 mock.patch.object(cluster, "token"), \
                 mock.patch.object(dc, "within", return_value=False), \
                 mock.patch.object(dc, "say", side_effect=warned.append):
                self.assertFalse(cluster.web_up(port=8080, required=False))
                self.assertTrue(any("address in use" in ln for ln in warned))
                with self.assertRaisesRegex(dc.Stop, "web gateway didn't start"):
                    cluster.web_up(port=8080, required=True)
            self.assertGreaterEqual(mock_end.call_count, 2)


if __name__ == "__main__":
    unittest.main()
