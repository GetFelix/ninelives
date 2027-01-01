"""The boot test's verdicts, its qemu command, the byte flip and the run loop against a fake qemu."""
import contextlib
import io
import json
import os
import re
import pathlib
import stat
import struct
import sys
import tempfile
import time
import unittest
import uuid
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import boot_image as bi  # noqa: E402

READY = 'ninelives-init {"v":1,"boot":"0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10","mono_ms":1234,"wall_ms":1763500000000,"machine":"up"}'
DROP = ('ninelives-init {"v":1,"boot":"0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10","mono_ms":1200,"wall_ms":1763500000000,'
        '"machine":"booting","step":"drop root","result":"ok","uid":[900,900,900],"gid":[900,900,900],"groups":0,'
        '"cap_prm":"0000000000400020","cap_eff":"0000000000000000","cap_inh":"0000000000000000",'
        '"cap_amb":"0000000000000000","cap_bnd":"0000000000400020","securebits":207,"no_new_privs":1,"dumpable":0,"fsuid":900,"fsgid":900}')
BANNER = "ninelives  production 4fdc0fde32d3  linux 6.18.64  x86_64"
IMAGE_WORDS = ('init=/usr/lib/ninelives/init console=ttyS0,115200 ro root=/dev/dm-0 '
               'dm-mod.create="root,,,ro,0 1 verity 1 /dev/vda2 /dev/vda3 4096 4096 9 0 sha256 ab cd 1 panic_on_corruption"')


def policy_words(arch: str) -> str:
    """The words kernel/policy.toml requires for arch, but ro, which the image words hold."""
    return " ".join(w for w in bi.kc.load_policy(bi.POLICY, arch).required if w != "ro")


CMDLINE = f"Kernel command line: {IMAGE_WORDS} {policy_words('x86_64')}"
PERF_REFUSED = "[    3.02] Lockdown: init: unsafe use of perf is restricted; see man kernel_lockdown.7"
LOCKED_DOWN = "[    0.000000] Kernel is locked down from Kernel configuration; see man kernel_lockdown.7"
HEALTHY = "\n".join([
    "[    0.000000] Linux version 6.18.64",
    "[    0.000000] " + CMDLINE,
    LOCKED_DOWN,
    "[    0.50] device-mapper: verity: sha256 using implementation \"sha256-ni\"",
    "[    0.60] device-mapper: init: dm-0 is ready",
    "[    0.70] EROFS (device dm-0): mounted with root inode @ nid 36.",
    BANNER,
])
VERITY_PANIC = "\n".join([
    HEALTHY.split("\n")[0], HEALTHY.split("\n")[1],
    "[    0.70] device-mapper: verity: 253:0: data block 0 is corrupted",
    "[    0.71] Kernel panic - not syncing: dm-verity device corrupted",
    "[    0.72] Kernel Offset: 0x2a600000 from 0xffffffff81000000 (relocation range: 0xffffffff80000000-0xffffffffbfffffff)",
])
# What the kernel prints without panic_on_corruption: EIO to the reader, then the mount fails.
VERITY_EIO = "\n".join([
    HEALTHY.split("\n")[0], HEALTHY.split("\n")[1],
    "[    0.70] device-mapper: verity: 253:0: data block 0 is corrupted",
    "[    0.71] EROFS (device dm-0): cannot read erofs superblock",
    "[    0.72] VFS: Cannot open root device \"dm-0\" or unknown-block(253,0): error -5",
    "[    0.73] Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(253,0)",
])


def rec(machine: str, **fields) -> str:
    import json
    body = {"v": 1, "boot": "0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10", "mono_ms": 2000, "machine": machine, **fields}
    return "ninelives-init " + json.dumps(body, separators=(",", ":"))


BUTTON_FOUND = rec("booting", step="power button", result="watching")
PRESSED = rec("stopping", step="power button", action="poweroff")
SYNCED = rec("stopping", step="sync", result="done")
POWERED_OFF = rec("stopping", step="reboot", action="poweroff", orphans_reaped=0)
POWERDOWN = "\n".join([HEALTHY, BUTTON_FOUND, DROP, READY, PRESSED, SYNCED, POWERED_OFF, "[   12.0] reboot: Power down"])


class Verdicts(unittest.TestCase):
    def test_ready_line_after_a_clean_boot_passes(self):
        self.assertEqual(bi.verdict(HEALTHY + "\r\n" + DROP + "\r\n" + READY + "\r\n", "ready"), [])

    def test_a_boot_without_a_drop_record_fails(self):
        errors = bi.verdict(HEALTHY + "\n" + READY, "ready")
        self.assertTrue(any("no drop record" in e for e in errors), errors)

    def test_every_field_of_the_drop_is_checked(self):
        import json
        base = json.loads(DROP[len("ninelives-init "):])
        bad = {
            "uid": [0, 900, 900], "gid": [900, 900, 0], "groups": 1,
            "cap_prm": "000001ffffffffff", "cap_eff": "0000000000000020", "cap_inh": "0000000000000020",
            "cap_amb": "0000000000000020", "cap_bnd": "000001ffffffffff", "securebits": 15, "no_new_privs": 0,
            "dumpable": 1, "fsuid": 0, "fsgid": 0,
        }
        self.assertEqual(set(bad), set(bi.DROP_EXPECTED))
        for key, value in bad.items():
            line = "ninelives-init " + json.dumps({**base, key: value}, separators=(",", ":"))
            errors = bi.verdict(HEALTHY + "\n" + line + "\n" + READY, "ready")
            self.assertTrue(any(f"{key} is" in e for e in errors), (key, errors))

    def test_a_missing_field_in_the_drop_record_fails(self):
        line = DROP.replace('"no_new_privs":1', '"other":1')
        errors = bi.verdict(HEALTHY + "\n" + line + "\n" + READY, "ready")
        self.assertTrue(any("no_new_privs is None" in e for e in errors), errors)

    def test_missing_ready_line_fails(self):
        self.assertTrue(any("ready line" in e for e in bi.verdict(HEALTHY, "ready")))

    def test_the_echoed_command_line_is_not_a_failure(self):
        self.assertEqual(bi.failures(HEALTHY), [])

    def test_a_panic_fails_even_after_the_ready_line(self):
        log = HEALTHY + "\n" + READY + "\n[ 9.0] Kernel panic - not syncing: Attempted to kill init!"
        self.assertTrue(any(e.startswith("panic") for e in bi.verdict(log, "ready")))

    def test_a_panic_inside_a_torn_record_is_found(self):
        # PID 1 died with records still in the console; the kernel's panic cut into one.
        torn = 'ninelives-init {"v":1,"mono_ms":4392,"machine":"up","service":"probe-crash'
        panic = "Kernel panic - not syncing: Attempted to kill init! exitcode=0x00008600"
        self.assertEqual(bi.failures(HEALTHY + "\n" + READY + "\n" + torn + panic), [("panic", panic)])
        # A torn record alone is not a failure, nor is a whole one that names a panic in its text.
        self.assertEqual(bi.failures(torn), [])
        whole = 'ninelives-init {"v":1,"mono_ms":1,"machine":"up","step":"x","result":"Kernel panic - not syncing"}'
        self.assertEqual(bi.failures(whole), [])

    def test_each_failure_kind_is_found(self):
        for kind, line in [
            ("verity", "[ 1.0] device-mapper: verity: 253:0: metadata block 3 is corrupted"),
            ("panic", "[ 1.0] Kernel panic - not syncing: VFS: Unable to mount root fs on unknown-block(0,0)"),
            ("oops", "[ 1.0] Oops: 0000 [#1] SMP"),
            ("oops", "[ 1.0] BUG: unable to handle page fault"),
            ("firmware", "UEFI Interactive Shell v2.2"),
            ("mount", "[ 1.0] VFS: Unable to mount root fs on /dev/dm-0"),
            ("sysctl", "[ 0.5] Failed to set sysctl parameter 'fs.protected_regular=2': parameter not found"),
            ("sysctl", "[ 0.5] Error -EPERM writing to proc file to set sysctl parameter 'kernel.x=1'"),
            ("sysctl", "[ 0.5] Wrote only 0 bytes of 1 writing to proc file sys/kernel/x to set sysctl parameter 'kernel.x=1"),
        ]:
            self.assertEqual(bi.failures(line)[0][0], kind, line)

    def test_the_inits_own_records_are_not_scanned(self):
        rec = 'ninelives-init {"v":1,"machine":"emergency","detail":"verity error panic"}'
        self.assertEqual(bi.failures(rec), [])
        self.assertEqual(bi.failures('ninelives-init {"v":1,"mono_ms":5,"panic":"boom"}')[0][0], "init panic")
        self.assertIsNone(bi.ready_line(rec))

    def test_a_ready_line_must_start_the_line(self):
        self.assertIsNone(bi.ready_line("x " + READY))

    def test_a_corrupted_image_must_show_verity_and_never_ready(self):
        self.assertEqual(bi.verdict(VERITY_PANIC, "verity"), [])
        self.assertTrue(bi.verdict(HEALTHY, "verity"))
        self.assertTrue(any("ready" in e for e in bi.verdict(VERITY_PANIC + "\n" + READY, "verity")))

    def test_eio_then_a_root_mount_panic_is_not_the_verity_panic(self):
        errors = bi.verdict(VERITY_EIO, "verity")
        self.assertTrue(any("dm-verity device corrupted" in e for e in errors), errors)
        self.assertTrue(any("VFS" in e for e in errors), errors)

    def test_a_verity_line_without_the_panic_fails(self):
        log = "\n".join(l for l in VERITY_PANIC.split("\n") if "not syncing" not in l)
        self.assertTrue(any("device corrupted" in e for e in bi.verdict(log, "verity")))

    def test_a_metadata_block_line_counts(self):
        log = VERITY_PANIC.replace("data block 0", "metadata block 0")
        self.assertEqual(bi.verdict(log, "verity"), [])

    def test_the_panic_without_a_block_line_fails(self):
        log = "\n".join(l for l in VERITY_PANIC.split("\n") if "is corrupted" not in l)
        self.assertTrue(any("corrupted-block" in e for e in bi.verdict(log, "verity")))

    def test_an_init_state_other_than_up_after_up_fails_a_clean_boot(self):
        for state in ("emergency", "degraded"):
            rec = READY.replace('"up"', f'"{state}"')
            errors = bi.verdict(HEALTHY + "\n" + DROP + "\n" + READY + "\n" + rec, "ready")
            self.assertTrue(any("init state" in e for e in errors), (state, errors))

    def test_records_before_up_and_repeated_up_are_fine(self):
        booting = READY.replace('"up"', '"booting"')
        self.assertEqual(bi.verdict(HEALTHY + "\n" + booting + "\n" + DROP + "\n" + READY + "\n" + READY, "ready"), [])

    def test_an_unrelated_panic_is_not_a_verity_failure(self):
        log = HEALTHY + "\n[ 1.0] Kernel panic - not syncing: Fatal exception"
        self.assertTrue(any("verity" in e for e in bi.verdict(log, "verity")))


class KernelOffset(unittest.TestCase):
    """K12: each corrupted boot's panic prints a moved kernel, and two differ."""

    ARM = "[    0.72] Kernel Offset: 0x4d8a0000 from 0xffff800080000000"

    def test_the_fixture_passes_on_both_architectures(self):
        self.assertEqual(bi.verdict(VERITY_PANIC, "verity", "x86_64"), [])
        arm = VERITY_PANIC.replace(VERITY_PANIC.split("\n")[-1], self.ARM)
        self.assertEqual(bi.verdict(arm, "verity", "aarch64"), [])

    def test_offsets_are_read_from_both_formats(self):
        arm = VERITY_PANIC.replace(VERITY_PANIC.split("\n")[-1], self.ARM)
        self.assertEqual(bi.kernel_offsets(VERITY_PANIC), ["0x2a600000"])
        self.assertEqual(bi.kernel_offsets(arm), ["0x4d8a0000"])
        self.assertEqual(bi.kernel_offsets("[ 1.0] Kernel Offset: disabled"), ["disabled"])

    def test_no_offset_line_fails(self):
        log = "\n".join(VERITY_PANIC.split("\n")[:-1])
        errors = bi.verdict(log, "verity", "x86_64")
        self.assertTrue(any("never printed the kernel offset" in e for e in errors), errors)

    def test_disabled_fails(self):
        last = VERITY_PANIC.split("\n")[-1]
        errors = bi.verdict(VERITY_PANIC.replace(last, "[    0.72] Kernel Offset: disabled"), "verity", "x86_64")
        self.assertTrue(any("KASLR is off" in e for e in errors), errors)

    def test_zero_is_a_slot_of_its_own_but_not_twice(self):
        zero = VERITY_PANIC.replace("0x2a600000", "0x0")
        self.assertEqual(bi.verdict(zero, "verity", "x86_64"), [])
        self.assertEqual(bi.verdict(zero, "verity", "x86_64", VERITY_PANIC), [])
        errors = bi.verdict(zero, "verity", "x86_64", zero)
        self.assertTrue(any("same kernel offset 0x0" in e for e in errors), errors)

    def test_two_offsets_in_one_boot_fail(self):
        errors = bi.verdict(VERITY_PANIC + "\n" + VERITY_PANIC.split("\n")[-1], "verity", "x86_64")
        self.assertTrue(any("2 offsets" in e for e in errors), errors)

    def test_without_an_architecture_nothing_is_asked(self):
        self.assertEqual(bi.verdict("\n".join(VERITY_PANIC.split("\n")[:-1]), "verity"), [])

    def test_the_same_offset_twice_fails(self):
        errors = bi.verdict(VERITY_PANIC, "verity", "x86_64", VERITY_PANIC)
        self.assertTrue(any("same kernel offset 0x2a600000" in e for e in errors), errors)

    def test_another_offset_passes(self):
        other = VERITY_PANIC.replace("0x2a600000", "0x13e00000")
        self.assertEqual(bi.verdict(VERITY_PANIC, "verity", "x86_64", other), [])

    def test_a_first_boot_without_a_usable_offset_is_not_compared(self):
        last = VERITY_PANIC.split("\n")[-1]
        for other in ("", VERITY_PANIC.replace(last, "[    0.72] Kernel Offset: disabled")):
            self.assertEqual(bi.verdict(VERITY_PANIC, "verity", "x86_64", other), [])

    def test_the_offset_is_not_asked_when_the_panic_is_missing(self):
        log = "\n".join(l for l in VERITY_PANIC.split("\n") if "Kernel" not in l)
        errors = bi.verdict(log, "verity", "x86_64")
        self.assertFalse(any("K12" in e for e in errors), errors)


class Setup(unittest.TestCase):
    def test_accelerator_choice(self):
        self.assertEqual(bi.pick_accel("auto", True), "kvm")
        self.assertEqual(bi.pick_accel("auto", False), "tcg")
        self.assertEqual(bi.pick_accel("tcg", True), "tcg")
        with self.assertRaises(SystemExit):
            bi.pick_accel("kvm", False)

    def test_tcg_waits_longer_than_kvm(self):
        for arch, t in bi.TIMEOUTS.items():
            self.assertGreater(t["tcg"], t["kvm"], arch)
        self.assertGreater(bi.TIMEOUTS["aarch64"]["tcg"], bi.TIMEOUTS["x86_64"]["tcg"])

    def test_qemu_command(self):
        p = pathlib.Path
        cmd = bi.qemu_command("qemu", "tcg", p("i.raw"), p("code.fd"), p("vars.fd"), p("s.log"), snapshot=True)
        self.assertIn("-no-reboot", cmd)
        self.assertEqual(cmd[cmd.index("-cpu") + 1], "max")
        self.assertIn("file:s.log", cmd)
        self.assertIn("if=pflash,format=raw,unit=0,readonly=on,file=code.fd", cmd)
        self.assertTrue(any(c.endswith("snapshot=on") for c in cmd))
        kvm = bi.qemu_command("qemu", "kvm", p("i.raw"), p("c"), p("v"), p("l"), snapshot=False)
        self.assertEqual(kvm[kvm.index("-cpu") + 1], "host")
        self.assertFalse(any("snapshot" in c for c in kvm))

    def test_both_machines_get_a_virtio_rng(self):
        # The entropy kernel.md's qemu table relies on, and aarch64's KASLR seed (K12).
        p = pathlib.Path
        for arch in bi.MACHINES:
            cmd = bi.qemu_command("qemu", "tcg", p("i.raw"), p("c"), p("v"), p("l"), snapshot=True, arch=arch)
            self.assertEqual(cmd[cmd.index("virtio-rng-pci") - 1], "-device", arch)

    def test_the_host_vouches_with_the_serial_the_init_looks_for(self):
        p = pathlib.Path
        cmd = bi.qemu_command("qemu", "tcg", p("i.raw"), p("c"), p("v"), p("l"), snapshot=True, voucher=p("v.raw"))
        self.assertIn("virtio-blk-pci,drive=voucher0,serial=ninelives-host-clock", cmd)
        self.assertIn("file=v.raw,if=none,id=voucher0,format=raw,readonly=on", cmd)
        init = (p(bi.__file__).resolve().parent.parent / "init/src/ptp.rs").read_text()
        self.assertIn(f'VOUCHER_SERIAL: &str = "{bi.VOUCHER_SERIAL}"', init)
        # virtio-blk carries at most 20 bytes of serial.
        self.assertLessEqual(len(bi.VOUCHER_SERIAL), 20)

    def test_x86_64_is_a_q35_machine(self):
        p = pathlib.Path
        cmd = bi.qemu_command("qemu", "kvm", p("i.raw"), p("c"), p("v"), p("l"), snapshot=False)
        self.assertEqual(cmd[cmd.index("-machine") + 1], "q35,accel=kvm")

    def test_aarch64_is_a_virt_machine_with_its_own_cpu(self):
        p = pathlib.Path
        tcg = bi.qemu_command("qemu", "tcg", p("i.raw"), p("code.fd"), p("vars.fd"), p("s.log"), snapshot=True, arch="aarch64")
        self.assertEqual(tcg[tcg.index("-machine") + 1], "virt,accel=tcg")
        self.assertEqual(tcg[tcg.index("-cpu") + 1], "max,pauth-impdef=on")
        self.assertIn("if=pflash,format=raw,unit=1,file=vars.fd", tcg)
        self.assertIn("virtio-blk-pci,drive=disk0", tcg)
        self.assertIn("virtio-rng-pci", tcg)
        kvm = bi.qemu_command("qemu", "kvm", p("i.raw"), p("c"), p("v"), p("l"), snapshot=False, arch="aarch64")
        self.assertEqual(kvm[kvm.index("-machine") + 1], "virt,accel=kvm")
        self.assertEqual(kvm[kvm.index("-cpu") + 1], "host")

    def test_every_architecture_has_a_machine_a_qemu_and_timeouts(self):
        self.assertEqual(set(bi.MACHINES), set(bi.QEMU))
        self.assertEqual(set(bi.MACHINES), set(bi.TIMEOUTS))


def disk(path: pathlib.Path) -> None:
    """A GPT with the two partitions the flip needs, at sectors 34 and 42, a sector count of 8 each."""
    img = bytearray(512 * 64)
    img[512:520] = b"EFI PART"
    struct.pack_into("<QII", img, 512 + 72, 2, 128, 128)
    for i, (name, first) in enumerate([("ninelives-root-a", 34), ("ninelives-verity-a", 42)]):
        e = 512 * 2 + 128 * i
        img[e:e + 16] = uuid.UUID(int=1).bytes_le
        img[e + 16:e + 32] = uuid.UUID(int=10 + i).bytes_le
        struct.pack_into("<QQ", img, e + 32, first, first + 7)
        img[e + 56:e + 56 + len(name) * 2] = name.encode("utf-16-le")
    path.write_bytes(img)


class Flip(unittest.TestCase):
    def test_flips_one_byte_inside_block_zero_of_the_named_partition(self):
        with tempfile.TemporaryDirectory() as d:
            src, dst = pathlib.Path(d) / "a.raw", pathlib.Path(d) / "b.raw"
            disk(src)
            for which, start, inside in [("root", 34, 2048), ("hash", 42, 17)]:
                bi.corrupt_copy(src, dst, which)
                a, b = src.read_bytes(), dst.read_bytes()
                diff = [i for i in range(len(a)) if a[i] != b[i]]
                self.assertEqual(diff, [start * 512 + inside])
                self.assertEqual(b[diff[0]], a[diff[0]] ^ 0xFF)
                self.assertLess(inside, bi.BLOCK)

    def test_missing_partition_is_an_error(self):
        with self.assertRaises(ValueError):
            bi.flip_plan([], "root")


FAKE = """#!/usr/bin/env python3
import json, socket, sys, time
args = sys.argv[1:]
console = None
if "-chardev" in args:
    # The development image's console: a socket to type into, and its log.
    opts = dict(o.split("=", 1) for o in args[args.index("-chardev") + 1].split(",")[1:] if "=" in o)
    log = opts["logfile"]
    console = socket.socket(socket.AF_UNIX)
    console.bind(opts["path"])
    console.listen(1)
else:
    log = args[args.index("-serial") + 1][len("file:"):]
script = open(__file__ + ".script").read().split("\\n")
# --rogue-ntp's capture: the .pcap beside this script, written where filter-dump would.
dump = [o for o in args if o.startswith("filter-dump,")]
if dump:
    import os
    capture = __file__ + ".pcap"
    open(dump[0].split("file=", 1)[1], "wb").write(open(capture, "rb").read() if os.path.exists(capture) else b"")
server = None
if "-qmp" in args:
    server = socket.socket(socket.AF_UNIX)
    server.bind(args[args.index("-qmp") + 1][len("unix:"):].split(",")[0])
    server.listen(1)

def await_screendump():
    # Capabilities, then screendump: the picture is the .ppm beside this script.
    conn, _ = server.accept()
    f = conn.makefile("rwb")
    f.write(b'{"QMP": {"version": {}, "capabilities": []}}\\n'); f.flush()
    while True:
        msg = json.loads(f.readline())
        if msg["execute"] == "screendump":
            open(msg["arguments"]["filename"], "wb").write(open(__file__ + ".ppm", "rb").read())
            f.write(b'{"return": {}}\\n'); f.flush()
            return
        f.write(b'{"return": {}}\\n'); f.flush()

def await_powerdown():
    # A minimal QMP: greeting, capabilities, then system_powerdown.
    conn, _ = server.accept()
    f = conn.makefile("rwb")
    f.write(b'{"QMP": {"version": {}, "capabilities": []}}\\n'); f.flush()
    while True:
        cmd = json.loads(f.readline())["execute"]
        if cmd == "qmp_capabilities":
            f.write(b'{"return": {}}\\n')
        else:
            f.write(b'{"event": "POWERDOWN"}\\n{"return": {}}\\n'); f.flush()
            return
        f.flush()

with open(log, "w") as f:
    for l in script:
        if l.startswith("sleep "):
            time.sleep(float(l.split()[1]))
        elif l == "exit":
            sys.exit(0)
        elif l == "await powerdown":
            await_powerdown()
        elif l == "await screendump":
            await_screendump()
        elif l.startswith("prompt "):
            f.write(l[len("prompt "):]); f.flush()
        elif l == "await typed":
            # The tty echoes what was typed.
            conn, _ = console.accept()
            f.write(conn.makefile("rb").readline().decode().replace("\\n", "\\r\\n")); f.flush()
        else:
            # @WALL@ is this host's clock, in ms, as the line is written.
            f.write(l.replace("@WALL@", str(int(time.time() * 1000))) + "\\r\\n"); f.flush()
"""


SHELL_RUNNING = rec("up", service="nl-shell", state="running")
ASKED = rec("stopping", step="request fifo", action="poweroff")
SHELL_BOOT = [*HEALTHY.split("\n"), DROP, READY, rec("up", service="nl-shell", state="starting"), SHELL_RUNNING]
SHELL_LOG = "\n".join([*SHELL_BOOT, "nl-shell$ printf p > /run/ninelives/init/request", ASKED, SYNCED, POWERED_OFF,
                       "[   12.0] reboot: Power down"])


class ShellVerdicts(unittest.TestCase):
    def test_a_power_off_asked_from_the_shell_passes(self):
        self.assertEqual(bi.verdict(SHELL_LOG, "shell"), [])

    def test_a_record_after_the_waiting_prompt_is_still_a_record(self):
        log = SHELL_LOG.replace(SHELL_RUNNING, rec("up", service="nl-shell", state="starting")
                                + "\nnl-shell$ " + SHELL_RUNNING)
        self.assertEqual(bi.verdict(log, "shell"), [])
        self.assertEqual(bi.lines("nl-shell$ " + READY)[1], READY)

    def test_the_shell_must_have_run_and_prompted(self):
        errors = bi.verdict(SHELL_LOG.replace(SHELL_RUNNING + "\n", "").replace("nl-shell$ ", ""), "shell")
        self.assertTrue(any("never reported running" in e for e in errors), errors)
        self.assertTrue(any("prompt" in e for e in errors), errors)

    def test_the_stop_must_come_from_the_request_fifo_and_ask_for_power_off(self):
        errors = bi.verdict(SHELL_LOG.replace(ASKED, PRESSED), "shell")
        self.assertTrue(any("no stop record from the request FIFO" in e for e in errors), errors)
        errors = bi.verdict(SHELL_LOG.replace(ASKED, rec("stopping", step="request fifo", action="reboot")), "shell")
        self.assertTrue(any("asked for 'reboot'" in e for e in errors), errors)

    def test_the_shutdown_must_end_in_power_off(self):
        errors = bi.verdict(SHELL_LOG.replace(POWERED_OFF + "\n", "").replace("[   12.0] reboot: Power down", ""), "shell")
        self.assertTrue(any("no final reboot record" in e for e in errors), errors)
        self.assertTrue(any("Power down" in e for e in errors), errors)

    def test_a_lost_fifo_while_stopping_fails(self):
        log = SHELL_LOG.replace(ASKED, rec("stopping", step="request fifo", result="lost", error=5) + "\n" + ASKED)
        self.assertTrue(any("init state" in e for e in bi.verdict(log, "shell")))

    def test_the_console_on_this_terminal_keeps_ctrl_c_for_the_guest(self):
        args = ("qemu", "tcg", pathlib.Path("i.raw"), pathlib.Path("c"), pathlib.Path("v"), pathlib.Path("/w/s.log"), True)
        cmd = bi.qemu_command(*args, stdio=True)
        self.assertEqual(cmd[cmd.index("-chardev") + 1], "stdio,id=ser0,signal=off,logfile=/w/s.log")
        self.assertEqual(cmd[cmd.index("-serial") + 1], "chardev:ser0")
        with self.assertRaises(ValueError):
            bi.qemu_command(*args, stdio=True, serial=pathlib.Path("/w/serial.sock"))

    def test_the_console_mode_needs_a_terminal(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            for n in ("i.raw", "c.fd", "v.fd"):
                (d / n).write_bytes(b"x")
            argv = ["boot_image.py", "--image", str(d / "i.raw"), "--ovmf-code", str(d / "c.fd"), "--ovmf-vars", str(d / "v.fd"),
                    "--log", str(d / "s.log"), "--accel", "tcg", "--console"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(sys.stdin, "isatty", return_value=False), \
                    mock.patch.object(bi.subprocess, "run") as run, self.assertRaises(SystemExit) as e:
                bi.main()
            run.assert_not_called()
            self.assertIn("needs a terminal", str(e.exception))

    def test_the_serial_socket_is_only_on_the_shell_command(self):
        args = ("qemu", "tcg", pathlib.Path("i.raw"), pathlib.Path("c"), pathlib.Path("v"), pathlib.Path("/w/s.log"), True)
        self.assertNotIn("-chardev", bi.qemu_command(*args))
        cmd = bi.qemu_command(*args, serial=pathlib.Path("/w/serial.sock"))
        self.assertEqual(cmd[cmd.index("-chardev") + 1], "socket,id=ser0,path=/w/serial.sock,server=on,wait=off,logfile=/w/s.log")
        self.assertEqual(cmd[cmd.index("-serial") + 1], "chardev:ser0")


def svc(name: str, state: str, mono_ms: int, machine: str = "up", **fields) -> str:
    return rec(machine, service=name, state=state, **{"mono_ms": mono_ms, **fields})


# The test image's probes before the press: probe-crash exits, waits 1 s,
# starts, exits, waits 2 s, starts, exits and waits again; probe-deaf runs;
# probe-fs, probe-creds, nl-inspect, probe-orphans, probe-sysctl, probe-env,
# probe-cgroup, probe-limits, probe-escalate, probe-links, probe-secret and
# probe-nosys, probe-refused, probe-trace, probe-fill and probe-flood run their checks and exit 0; probe-daemon exits 3 once,
# leaving a daemon, and its next instance runs; probe-dump dies by SIGABRT once and its next
# instance runs; probe-writer runs, waiting for SIGTERM.
SERVICES_BEFORE = [
    svc("probe-crash", "starting", 3000), svc("probe-deaf", "starting", 3000),
    svc("probe-fs", "starting", 3000), svc("probe-fs", "running", 3010), svc("probe-fs", "exited", 3200, code=0),
    svc("probe-creds", "starting", 3000), svc("probe-creds", "running", 3010),
    svc("probe-creds", "exited", 3100, code=0),
    svc("nl-inspect", "starting", 3000), svc("nl-inspect", "running", 3010),
    PERF_REFUSED,
    svc("nl-inspect", "exited", 5400, code=0),
    svc("probe-orphans", "starting", 3000), svc("probe-orphans", "running", 3010),
    svc("probe-orphans", "exited", 3900, code=0),
    svc("probe-sysctl", "starting", 3000), svc("probe-sysctl", "running", 3010),
    svc("probe-sysctl", "exited", 3300, code=0),
    svc("probe-env", "starting", 3000), svc("probe-env", "running", 3010),
    svc("probe-env", "exited", 3050, code=0),
    svc("probe-cgroup", "starting", 3000), svc("probe-cgroup", "running", 3010),
    svc("probe-cgroup", "exited", 3080, code=0),
    svc("probe-limits", "starting", 3000), svc("probe-limits", "running", 3010),
    svc("probe-limits", "exited", 3090, code=0),
    svc("probe-escalate", "starting", 3000), svc("probe-escalate", "running", 3010),
    svc("probe-escalate", "exited", 3095, code=0),
    svc("probe-links", "starting", 3000), svc("probe-links", "running", 3010),
    svc("probe-links", "exited", 3060, code=0),
    svc("probe-secret", "starting", 3000), svc("probe-secret", "running", 3010),
    svc("probe-secret", "exited", 3040, code=0),
    svc("probe-nosys", "starting", 3000), svc("probe-nosys", "running", 3010),
    svc("probe-nosys", "exited", 3020, code=0),
    svc("probe-refused", "starting", 3000), svc("probe-refused", "running", 3010),
    svc("probe-refused", "exited", 3025, code=0),
    svc("probe-trace", "starting", 3000), svc("probe-trace", "running", 3010),
    svc("probe-trace", "exited", 3070, code=0),
    svc("probe-fill", "starting", 3000), svc("probe-fill", "running", 3010),
    svc("probe-fill", "exited", 3500, code=0),
    svc("probe-flood", "starting", 3000), svc("probe-flood", "running", 3010),
    svc("probe-flood", "exited", 3600, code=0),
    svc("probe-pool", "starting", 3000), svc("probe-pool", "running", 3010),
    svc("probe-pool", "exited", 3700, code=0), svc("probe-pool", "backoff", 3710, delay_ms=1000),
    svc("probe-pool", "starting", 4710), svc("probe-pool", "running", 4720),
    svc("probe-pool", "exited", 4800, code=0), svc("probe-pool", "backoff", 4810, delay_ms=2000),
    svc("probe-pool", "starting", 6810), svc("probe-pool", "running", 6820),
    svc("probe-vm", "starting", 3000), svc("probe-vm", "running", 3010),
    svc("probe-vm", "exited", 3400, code=0), svc("probe-vm", "backoff", 3410, delay_ms=1000),
    svc("probe-vm", "starting", 4410), svc("probe-vm", "running", 4420),
    svc("probe-daemon", "starting", 3000), svc("probe-daemon", "running", 3010),
    svc("probe-daemon", "exited", 3030, code=3), svc("probe-daemon", "backoff", 3040, delay_ms=1000),
    svc("probe-daemon", "starting", 4040), svc("probe-daemon", "running", 4050),
    svc("probe-dump", "starting", 3000), svc("probe-dump", "running", 3010),
    svc("probe-dump", "exited", 3030, signal=6), svc("probe-dump", "backoff", 3040, delay_ms=1000),
    svc("probe-dump", "starting", 4040), svc("probe-dump", "running", 4060),
    svc("probe-writer", "starting", 3000), svc("probe-writer", "running", 3010),
    svc("probe-crash", "running", 3010), svc("probe-deaf", "running", 3010),
    svc("probe-crash", "exited", 3020, code=3), svc("probe-crash", "backoff", 3020, delay_ms=1100),
    svc("probe-crash", "starting", 4121), svc("probe-crash", "running", 4130),
    svc("probe-crash", "exited", 4140, code=3), svc("probe-crash", "backoff", 4140, delay_ms=2200),
    svc("probe-crash", "starting", 6341), svc("probe-crash", "running", 6350),
    svc("probe-crash", "exited", 6360, code=3), svc("probe-crash", "backoff", 6360, delay_ms=4100),
]
# After the press: the crash probe stops in its wait; the writer writes its block
# and exits 0; the deaf one is killed at 5 s.
WRITER_AFTER = [
    svc("probe-writer", "stopping", 7000, "stopping"), svc("probe-writer", "exited", 7020, "stopping", code=0),
    svc("probe-writer", "stopped", 7030, "stopping"),
]
SERVICES_AFTER = [
    svc("probe-crash", "stopped", 7000, "stopping"), svc("probe-deaf", "stopping", 7000, "stopping"),
    svc("probe-deaf", "killed-at-deadline", 12001, "stopping"),
    svc("probe-deaf", "exited", 12010, "stopping", signal=9), svc("probe-deaf", "stopped", 12020, "stopping"),
    *WRITER_AFTER,
    rec("stopping", step="shutdown", result="forced"),
]
# The test init's fault hook, after the drop and after PID 1's filter (I17).
FAULT_HOOK = [
    rec("booting", step=step, action=action, result="refused", error=errno)
    for step, errno in (("fault hook: after drop", "EPERM"), ("fault hook: after seccomp", "EKEYREJECTED"))
    for action in ("setresuid 0", "setresuid service", "mount")
]
# Each test service's launcher's fault hook (I20).
LAUNCHER_FAULT = [
    rec("booting", service=name, step="fault hook: launcher", action=action, result="refused",
        error="EKEYREJECTED" if name == "probe-refused" and action != "prlimit64 pid 1" else "EPERM")
    for name in ("probe-crash", "probe-deaf", "probe-fs", "probe-creds", "nl-inspect", "probe-orphans",
                 "probe-sysctl", "probe-env", "probe-cgroup", "probe-limits", "probe-escalate",
                 "probe-links", "probe-secret", "probe-daemon", "probe-dump", "probe-nosys",
                 "probe-refused", "probe-trace", "probe-fill", "probe-flood", "probe-writer", "probe-pool", "probe-vm")
    for action in ("ptrace pid 1", "mount", "setresuid 0", "socket packet", "prlimit64 pid 1", "sched_setaffinity pid 1")
]
# Each test service's launcher's drop read-back (S24).
LAUNCHER_DROPS = [
    rec("booting", service=name, step="launcher drop", result="ok",
        **bi.launcher_drop_expected(uid, gid, caps, bi.TEST_GROUPS.get(name, 0)))
    for name, (uid, gid), caps in (("probe-crash", (1901, 1901), 0), ("probe-deaf", (1902, 1902), 0),
                                   ("probe-fs", (1903, 1903), 0), ("probe-creds", (1904, 1904), 0),
                                   ("nl-inspect", (1905, 902), 0), ("probe-orphans", (1906, 1906), 0),
                                   ("probe-sysctl", (1907, 1907), 1 << 12), ("probe-env", (1908, 1908), 0),
                                   ("probe-cgroup", (1909, 1909), 0), ("probe-limits", (1910, 1910), 0),
                                   ("probe-escalate", (1911, 1911), 0), ("probe-links", (1912, 1912), 0),
                                   ("probe-secret", (1913, 1913), 0), ("probe-daemon", (1914, 1914), 0),
                                   ("probe-dump", (1915, 1915), 0), ("probe-nosys", (1916, 1916), 0),
                                   ("probe-refused", (1950, 1950), 0),
                                   ("probe-trace", (1917, 1917), 0), ("probe-fill", (1918, 1918), 0),
                                   ("probe-flood", (1919, 1919), 0), ("probe-writer", (1920, 1920), 0),
                                   ("network", (911, 911), 1 << 12 | 1 << 13), ("network-parse", (912, 912), 0),
                                   ("smoke-controlplane", (1931, 1931), 0), ("smoke-broker", (1932, 1932), 0),
                                   ("smoke-felixd", (1933, 1933), 0), ("probe-pool", (1940, 1940), 0),
                                   ("probe-vm", (1942, 1942), 0))
]
# Each test service's launcher's fds (I20).
LAUNCHER_FDS = [
    rec("booting", service=name, step="launcher fds", action=action, result="ok", **extra)
    for name in ("probe-crash", "probe-deaf", "probe-fs", "probe-creds", "nl-inspect", "probe-orphans",
                 "probe-sysctl", "probe-env", "probe-cgroup", "probe-limits", "probe-escalate",
                 "probe-links", "probe-secret", "probe-daemon", "probe-dump", "probe-nosys",
                 "probe-refused", "probe-trace", "probe-fill", "probe-flood", "probe-writer", "network", "network-parse", "smoke-controlplane",
                 "smoke-broker", "smoke-felixd", "probe-pool", "probe-vm")
    for action, extra in (("extra fds", {"code": 0}), ("stdin", {}), ("stdout and stderr", {}))
]
# The bad starts, each refused by its throwaway launcher.
BAD_STARTS = [
    rec("booting", service="probe-crash", step="fault hook: bad start", action=action, result="refused", code=1)
    for action in ("unlisted name", "LD_PRELOAD", "binary value")
]
# The throwaway launchers told to fail a step, each stopped at it.
LAUNCHER_STEPS = [
    rec("booting", service="probe-crash", step="fault hook: launcher step", action=action, result="stopped",
        error="ECANCELED")
    for action in bi.LAUNCHER_STEPS
]
# The final record counts probe-orphans' thousand orphans and a few more.
SERVICES_OFF = rec("stopping", step="reboot", action="poweroff", orphans_reaped=1003)
# The test init's link for probe-links, planted at boot step 5.
PLANTED = rec("booting", step="fault hook: planted link", result="ok")
# The test init's credential for probe-secret, planted at boot step 5.
CREDENTIAL = rec("booting", step="fault hook: planted credential", result="ok")
# A fresh disk: nothing in $DATA/init yet, and no switch disk.
USAGE = rec("booting", step="fault hook: init usage", action="records", bytes=0, files=0)
SWITCH_OFF = rec("booting", step="fault hook: switch", result="none")
WRITER_BLOCK = rec("booting", step="fault hook: writer block", result="missing")
SERVICES = "\n".join([HEALTHY, BUTTON_FOUND, USAGE, PLANTED, CREDENTIAL, SWITCH_OFF, WRITER_BLOCK, DROP, *FAULT_HOOK, *LAUNCHER_DROPS, *LAUNCHER_FDS, *LAUNCHER_FAULT, *BAD_STARTS, *LAUNCHER_STEPS, READY, *SERVICES_BEFORE, PRESSED, *SERVICES_AFTER, SYNCED,
                      SERVICES_OFF, "[   12.0] reboot: Power down"])


class ServicesVerdicts(unittest.TestCase):
    def test_the_test_images_probes_pass(self):
        self.assertEqual(bi.verdict(SERVICES, "services"), [])
        self.assertTrue(bi.services_settled("\n".join([READY, *SERVICES_BEFORE])))

    def test_not_settled_before_the_third_wait_or_without_the_deaf_probe(self):
        self.assertFalse(bi.services_settled("\n".join([READY, *SERVICES_BEFORE[:-1]])))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "probe-deaf" not in l)])))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "probe-fs" not in l)])))
        # probe-daemon settles only once its next instance runs.
        self.assertFalse(bi.services_settled("\n".join([READY, *SERVICES_BEFORE]).replace(
            svc("probe-daemon", "running", 4050) + "\n", "")))
        # So does probe-dump.
        self.assertFalse(bi.services_settled("\n".join([READY, *SERVICES_BEFORE]).replace(
            svc("probe-dump", "running", 4060) + "\n", "")))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "probe-creds" not in l)])))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "nl-inspect" not in l)])))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "probe-orphans" not in l)])))
        self.assertFalse(bi.services_settled("\n".join([READY, *(l for l in SERVICES_BEFORE if "probe-sysctl" not in l)])))

    def test_services_fail_when_an_orphan_stays_a_zombie(self):
        log = SERVICES.replace(svc("probe-orphans", "exited", 3900, code=0), svc("probe-orphans", "exited", 3900, code=2))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "probe-orphans" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("stayed PID 1's zombie for 100 ms", errors[0])

    def test_services_fail_when_a_network_sysctl_is_refused_without_erofs(self):
        log = SERVICES.replace(svc("probe-sysctl", "exited", 3300, code=0), svc("probe-sysctl", "exited", 3300, code=10))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "probe-sysctl" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("refused, but not with EROFS", errors[0])
        self.assertIn("no network sysctl its owner may write was found", errors[0])

    def test_services_fail_when_probe_env_finds_more_than_its_config(self):
        log = SERVICES.replace(svc("probe-env", "exited", 3050, code=0), svc("probe-env", "exited", 3050, code=5))
        errors = [e for e in bi.verdict(log, "services") if "probe-env" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("a variable its config does not give", errors[0])
        self.assertIn("it holds an fd above 2", errors[0])

    def test_services_fail_when_probe_cgroup_moves(self):
        log = SERVICES.replace(svc("probe-cgroup", "exited", 3080, code=0),
                               svc("probe-cgroup", "exited", 3080, code=3))
        errors = [e for e in bi.verdict(log, "services") if "probe-cgroup" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("a move into or out of its cgroups was accepted", errors[0])
        self.assertIn("its launcher not in its launcher/", errors[0])

    def test_services_fail_when_probe_limits_reaches_its_launcher(self):
        log = SERVICES.replace(svc("probe-limits", "exited", 3090, code=0),
                               svc("probe-limits", "exited", 3090, code=9))
        errors = [e for e in bi.verdict(log, "services") if "probe-limits" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("a call on its launcher or its uid was not refused by its filter", errors[0])
        self.assertIn("its state directory's flags or project id change was not refused", errors[0])

    def test_services_fail_when_probe_escalate_reaches_outside_its_service(self):
        log = SERVICES.replace(svc("probe-escalate", "exited", 3095, code=0),
                               svc("probe-escalate", "exited", 3095, code=12))
        errors = [e for e in bi.verdict(log, "services") if "probe-escalate" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("the request FIFO opened for writing", errors[0])
        self.assertIn("a cgroup file that kills or limits a group opened for writing", errors[0])
        self.assertNotIn("ptrace", errors[0])

    def test_services_fail_when_probe_links_finds_the_link_followed(self):
        log = SERVICES.replace(svc("probe-links", "exited", 3060, code=0),
                               svc("probe-links", "exited", 3060, code=6))
        errors = [e for e in bi.verdict(log, "services") if "probe-links" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("/run/ninelives was not root's with mode 0755", errors[0])
        self.assertIn("something opened through the planted link", errors[0])

    def test_a_missing_or_failed_planting_fails(self):
        self.assertIn("fault hook: planted link: no record",
                      bi.verdict(SERVICES.replace(PLANTED + "\n", ""), "services"))
        failed = rec("booting", step="fault hook: planted link", result="error", error="EROFS")
        self.assertIn("fault hook: planted link: error EROFS",
                      bi.verdict(SERVICES.replace(PLANTED, failed), "services"))

    def test_services_fail_when_probe_secret_opens_another_services_credentials(self):
        log = SERVICES.replace(svc("probe-secret", "exited", 3040, code=0),
                               svc("probe-secret", "exited", 3040, code=10))
        errors = [e for e in bi.verdict(log, "services") if "probe-secret" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("its credential did not hold the planted value", errors[0])
        self.assertIn("another service's credential directory opened", errors[0])

    def test_a_missing_or_failed_credential_planting_fails(self):
        self.assertIn("fault hook: planted credential: no record",
                      bi.verdict(SERVICES.replace(CREDENTIAL + "\n", ""), "services"))
        failed = rec("booting", step="fault hook: planted credential", result="error", error="ENOSPC")
        self.assertIn("fault hook: planted credential: error ENOSPC",
                      bi.verdict(SERVICES.replace(CREDENTIAL, failed), "services"))

    def test_the_planted_credential_anywhere_on_the_console_fails(self):
        leaked = "the credential planted for probe-secret is on the console"
        self.assertNotIn(leaked, bi.verdict(SERVICES, "services"))
        for line in (rec("running", step="join env", value=bi.CREDENTIAL_VALUE),
                     f"[    9.0] audit: comm=\"x\" {bi.CREDENTIAL_VALUE}",
                     f"probe output {bi.CREDENTIAL_VALUE}"):
            log = SERVICES.replace(READY, f"{READY}\n{line}")
            self.assertIn(leaked, bi.verdict(log, "services"))

    def test_the_credential_value_is_the_test_inits(self):
        fault = (SCRIPTS.parent / "init" / "src" / "fault.rs").read_text()
        self.assertIn(f'pub(crate) const CREDENTIAL_VALUE: &str = "{bi.CREDENTIAL_VALUE}";', fault)
        self.assertIn(f'pub(crate) const CREDENTIAL: &str = "{bi.CREDENTIAL}";', fault)

    def test_a_missing_or_set_fault_switch_fails(self):
        self.assertIn("fault hook: switch: no record",
                      bi.verdict(SERVICES.replace(SWITCH_OFF + "\n", ""), "services"))
        on = rec("booting", step="fault hook: switch", result="records-flood")
        self.assertIn("fault hook: switch: records-flood None, not none on a boot with no switch disk",
                      bi.verdict(SERVICES.replace(SWITCH_OFF, on), "services"))

    def test_usage_past_the_bound_or_unread_fails(self):
        self.assertIn("fault hook: init usage: no record",
                      bi.verdict(SERVICES.replace(USAGE + "\n", ""), "services"))
        big = rec("booting", step="fault hook: init usage", action="records",
                  bytes=2 * bi.RECORDS_FILE_MAX + 1, files=3)
        errors = bi.verdict(SERVICES.replace(USAGE, big), "services")
        self.assertIn(f"fault hook: init usage: the records: {2 * bi.RECORDS_FILE_MAX + 1} bytes, "
                      f"more than {2 * bi.RECORDS_FILE_MAX}", errors)
        self.assertIn("fault hook: init usage: the records: 3 files, not at most 2", errors)
        def flood(size: int) -> str:
            return rec("booting", step="fault hook: init usage", action="output", service="probe-flood",
                       bytes=size, files=2)
        full = flood(2 * bi.OUTPUT_FILE_MAX)
        self.assertEqual(bi.verdict(SERVICES.replace(USAGE, f"{USAGE}\n{full}"), "services"), [])
        over = flood(2 * bi.OUTPUT_FILE_MAX + 1)
        self.assertIn(f"fault hook: init usage: probe-flood's output: {2 * bi.OUTPUT_FILE_MAX + 1} bytes, "
                      f"more than {2 * bi.OUTPUT_FILE_MAX}",
                      bi.verdict(SERVICES.replace(USAGE, f"{USAGE}\n{over}"), "services"))
        unread = rec("booting", step="fault hook: init usage", result="error", error="EIO")
        self.assertIn("fault hook: init usage: $DATA/init could not be read (EIO)",
                      bi.verdict(SERVICES.replace(USAGE, f"{USAGE}\n{unread}"), "services"))

    def test_the_writer_must_run_then_exit_0_after_the_stop(self):
        running = svc("probe-writer", "running", 3010)
        self.assertFalse(bi.services_settled("\n".join([READY, *[r for r in SERVICES_BEFORE if r != running]])))
        self.assertIn("probe-writer: never running before the stop (states: starting, stopping, exited, stopped)",
                      bi.verdict(SERVICES.replace(running + "\n", ""), "services"))
        early = svc("probe-writer", "exited", 3020, code=1)
        errors = bi.verdict(SERVICES.replace(running, f"{running}\n{early}"), "services")
        self.assertTrue(any(e.startswith("probe-writer: exited before the stop ")
                            and e.endswith(": it could not remove the old block, sync its directory or block signals")
                            for e in errors), errors)
        failed = svc("probe-writer", "exited", 7020, "stopping", code=2)
        errors = bi.verdict(SERVICES.replace(WRITER_AFTER[1], failed), "services")
        self.assertTrue(any(e.startswith("probe-writer: exited ")
                            and e.endswith(" after the stop, not code 0: it could not write the block")
                            for e in errors), errors)
        killed = svc("probe-writer", "killed-at-deadline", 12001, "stopping")
        self.assertIn("probe-writer: killed at its deadline, so it never wrote its block",
                      bi.verdict(SERVICES.replace(WRITER_AFTER[1], killed), "services"))

    def test_the_writer_block_must_be_read_whole_or_not_there(self):
        found = rec("booting", step="fault hook: writer block", result="found", bytes=4096)
        self.assertEqual(bi.verdict(SERVICES.replace(WRITER_BLOCK, found), "services"), [])
        self.assertIn("fault hook: writer block: no record",
                      bi.verdict(SERVICES.replace(WRITER_BLOCK + "\n", ""), "services"))
        wrong = rec("booting", step="fault hook: writer block", result="wrong", bytes=0)
        self.assertIn("fault hook: writer block: wrong (0), not found or missing",
                      bi.verdict(SERVICES.replace(WRITER_BLOCK, wrong), "services"))
        fault = (SCRIPTS.parent / "init" / "src" / "fault.rs").read_text()
        self.assertIn(f'pub(crate) const WRITER: &str = "{bi.WRITER_BLOCK}";', fault)
        self.assertIn(f'pub(crate) const WRITER_DIR: &str = "{bi.WRITER}";', fault)
        writer = (SCRIPTS.parent / "init" / "src" / "probe" / "writer.rs").read_text()
        for bit, _ in bi.WRITER_BITS:
            self.assertIn(f"= {bit};", writer)

    def test_the_usage_bounds_and_switch_are_the_test_inits(self):
        fault = (SCRIPTS.parent / "init" / "src" / "fault.rs").read_text()
        self.assertIn(f'pub(crate) const SWITCH: &str = "{bi.SWITCH}";', fault)
        self.assertIn(f'pub(crate) const SWITCH_SERIAL: &str = "{bi.SWITCH_SERIAL}";', fault)
        self.assertIn(f'pub(crate) const USAGE: &str = "{bi.USAGE}";', fault)
        journal = (SCRIPTS.parent / "init" / "src" / "record" / "journal.rs").read_text()
        self.assertIn("pub(crate) const FILE_MAX: u64 = (4 << 20) - (64 << 10);", journal)
        self.assertEqual(bi.RECORDS_FILE_MAX, (4 << 20) - (64 << 10))
        output = (SCRIPTS.parent / "init" / "src" / "output.rs").read_text()
        self.assertIn("pub(crate) const FILE_MAX: u64 = 16 << 20;", output)
        self.assertEqual(bi.OUTPUT_FILE_MAX, 16 << 20)

    def test_services_fail_when_probe_daemons_next_instance_found_its_daemon(self):
        log = SERVICES.replace(svc("probe-daemon", "running", 4050),
                               f'{svc("probe-daemon", "exited", 4060, code=8)}\n{svc("probe-daemon", "backoff", 4060, delay_ms=2000)}')
        errors = [e for e in bi.verdict(log, "services") if "probe-daemon" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("its run/ held another process when it started", errors[0])

    def test_services_fail_when_probe_daemon_never_leaves_its_daemon_or_never_runs_again(self):
        log = SERVICES.replace(svc("probe-daemon", "exited", 3030, code=3),
                               svc("probe-daemon", "exited", 3030, code=0))
        self.assertTrue(any("probe-daemon: first exit" in e for e in bi.verdict(log, "services")))
        log = SERVICES.replace(svc("probe-daemon", "running", 4050) + "\n", "")
        log = log.replace(svc("probe-daemon", "starting", 4040) + "\n", "")
        self.assertTrue(any("probe-daemon: its next instance never ran" in e for e in bi.verdict(log, "services")))
        log = "\n".join(l for l in SERVICES.split("\n") if '"probe-daemon","state":"exited"' not in l)
        self.assertTrue(any("probe-daemon: never exited before the stop" in e for e in bi.verdict(log, "services")))

    def test_services_fail_when_probe_dump_does_not_abort_or_its_crash_left_a_file(self):
        log = SERVICES.replace(svc("probe-dump", "running", 4060),
                               f'{svc("probe-dump", "exited", 4070, code=16)}\n{svc("probe-dump", "backoff", 4070, delay_ms=2000)}')
        errors = [e for e in bi.verdict(log, "services") if "probe-dump" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("its crash left a file beside its note", errors[0])
        log = SERVICES.replace(svc("probe-dump", "exited", 3030, signal=6),
                               svc("probe-dump", "exited", 3030, code=8))
        errors = [e for e in bi.verdict(log, "services") if "probe-dump" in e]
        self.assertTrue(any("not by SIGABRT: it was not dumpable" in e for e in errors), errors)
        log = SERVICES.replace(svc("probe-dump", "running", 4060) + "\n", "")
        log = log.replace(svc("probe-dump", "starting", 4040) + "\n", "")
        self.assertTrue(any("probe-dump: its next instance never ran" in e for e in bi.verdict(log, "services")))
        log = "\n".join(l for l in SERVICES.split("\n") if '"probe-dump","state":"exited"' not in l)
        self.assertTrue(any("probe-dump: never exited before the stop" in e for e in bi.verdict(log, "services")))

    def test_probe_daemons_exit_at_the_stop_is_not_counted(self):
        log = SERVICES.replace(svc("probe-crash", "stopped", 7000, "stopping"),
                               f'{svc("probe-crash", "stopped", 7000, "stopping")}\n'
                               f'{svc("probe-daemon", "exited", 7010, "stopping", signal=15)}')
        self.assertEqual([e for e in bi.verdict(log, "services") if "probe-daemon" in e], [])

    def test_services_fail_when_the_final_record_counts_too_few_orphans(self):
        for reaped in (999, None):
            fields = {} if reaped is None else {"orphans_reaped": reaped}
            log = SERVICES.replace(SERVICES_OFF, rec("stopping", step="reboot", action="poweroff", **fields))
            self.assertNotEqual(log, SERVICES)
            self.assertTrue(any(f"counts {reaped} orphans reaped" in e for e in bi.verdict(log, "services")), reaped)

    def test_services_fail_when_the_inspector_finds_a_problem(self):
        log = SERVICES.replace(svc("nl-inspect", "exited", 5400, code=0), svc("nl-inspect", "exited", 5400, code=3))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "nl-inspect" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("root-owned file on a writable mount", errors[0])
        self.assertIn("stayed a zombie", errors[0])
        self.assertNotIn("oom_score_adj", errors[0])

    def test_services_fail_when_a_process_is_not_as_its_service_should_be(self):
        log = SERVICES.replace(svc("nl-inspect", "exited", 5400, code=0), svc("nl-inspect", "exited", 5400, code=128))
        errors = [e for e in bi.verdict(log, "services") if "nl-inspect" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("not its service's", errors[0])
        self.assertNotIn("root-owned", errors[0])

    def test_services_fail_when_probe_fs_finds_s3_broken(self):
        log = SERVICES.replace(svc("probe-fs", "exited", 3200, code=0), svc("probe-fs", "exited", 3200, code=6))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "probe-fs" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("not with EACCES", errors[0])
        self.assertIn("ld.so ran", errors[0])
        self.assertNotIn("EROFS", errors[0])

    def test_services_fail_when_probe_creds_finds_root_left(self):
        log = SERVICES.replace(svc("probe-creds", "exited", 3100, code=0), svc("probe-creds", "exited", 3100, code=48))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "probe-creds" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("/proc/1 is visible; setuid(0) was not refused", errors[0])

    def test_services_fail_when_probe_creds_could_set_its_own_oom_score(self):
        log = SERVICES.replace(svc("probe-creds", "exited", 3100, code=0), svc("probe-creds", "exited", 3100, code=128))
        self.assertNotEqual(log, SERVICES)
        errors = [e for e in bi.verdict(log, "services") if "probe-creds" in e]
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("oom_score_adj was open to writing", errors[0])

    def test_services_fail_when_probe_fs_never_exits(self):
        log = SERVICES.replace(svc("probe-fs", "exited", 3200, code=0) + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-fs: never exited" in e for e in bi.verdict(log, "services")))

    def test_a_restart_outside_its_backoff_fails(self):
        log = SERVICES.replace('"delay_ms":2200', '"delay_ms":4000')
        self.assertTrue(any("restart 2 waits 4000 ms" in e for e in bi.verdict(log, "services")))
        log = SERVICES.replace(svc("probe-crash", "starting", 4121), svc("probe-crash", "starting", 3500))
        self.assertTrue(any("restart 1 started 480 ms" in e for e in bi.verdict(log, "services")))

    def test_a_restart_a_record_lag_early_passes(self):
        # CI, aarch64: the exit stamped 4 ms after the instant the backoff counts from.
        log = SERVICES.replace(svc("probe-crash", "starting", 4121), svc("probe-crash", "starting", 4116))
        self.assertNotEqual(log, SERVICES)
        self.assertFalse([e for e in bi.verdict(log, "services") if "restart 1" in e])

    def test_a_fault_hook_call_that_went_through_fails(self):
        allowed = rec("booting", step="fault hook: after drop", action="mount", result="allowed")
        log = SERVICES.replace(FAULT_HOOK[2], allowed)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("after drop: 'mount' got allowed" in e for e in bi.verdict(log, "services")))

    def test_a_fault_hook_refusal_with_the_wrong_errno_fails(self):
        # The filter refused it, not the drop: the drop alone did not hold.
        wrong = rec("booting", step="fault hook: after drop", action="setresuid 0", result="refused", error="EKEYREJECTED")
        log = SERVICES.replace(FAULT_HOOK[0], wrong)
        self.assertTrue(any("not refused with EPERM" in e for e in bi.verdict(log, "services")))

    def test_a_missing_fault_hook_record_fails(self):
        log = SERVICES.replace(FAULT_HOOK[4] + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("after seccomp: no 'setresuid service' record" in e for e in bi.verdict(log, "services")))

    def test_a_launcher_call_that_went_through_fails(self):
        allowed = rec("booting", service="probe-fs", step="fault hook: launcher", action="socket packet", result="allowed")
        log = SERVICES.replace(LAUNCHER_FAULT[15], allowed)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-fs's launcher: 'socket packet' got allowed" in e for e in bi.verdict(log, "services")))

    def test_a_launcher_under_a_real_profile_is_refused_by_it(self):
        # Under felixd's profile the filter refuses mount before the drop
        # does, so EPERM there means the filter was not in force.
        real = next(r for r in LAUNCHER_FAULT if '"probe-refused"' in r and '"mount"' in r)
        for error in ("EPERM", "EACCES"):
            log = SERVICES.replace(real, rec("booting", service="probe-refused", step="fault hook: launcher",
                                             action="mount", result="refused", error=error))
            self.assertNotEqual(log, SERVICES)
            self.assertEqual(bi.verdict(log, "services"),
                             [f"probe-refused's launcher: 'mount' got refused {error}, not refused with EKEYREJECTED"])

    def test_a_missing_launcher_record_fails(self):
        log = SERVICES.replace(LAUNCHER_FAULT[-1] + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-vm's launcher: no 'sched_setaffinity pid 1' record" in e
                            for e in bi.verdict(log, "services")))

    def test_a_launcher_with_a_capability_left_fails(self):
        kept = LAUNCHER_DROPS[3].replace('"cap_bnd":"0000000000000000"', '"cap_bnd":"0000000000000020"')
        log = SERVICES.replace(LAUNCHER_DROPS[3], kept)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-creds's launcher: after its drop, cap_bnd is '0000000000000020'" in e
                            for e in bi.verdict(log, "services")))

    def test_the_sysctl_probes_launcher_keeps_cap_net_admin_but_not_effective(self):
        sysctl = next(d for d in LAUNCHER_DROPS if "\"probe-sysctl\"" in d)
        self.assertIn('"cap_bnd":"0000000000001000"', sysctl)
        self.assertIn('"cap_eff":"0000000000000000"', sysctl)
        raised = sysctl.replace('"cap_eff":"0000000000000000"', '"cap_eff":"0000000000001000"')
        log = SERVICES.replace(sysctl, raised)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-sysctl's launcher: after its drop, cap_eff is '0000000000001000'" in e
                            for e in bi.verdict(log, "services")))
        none = sysctl.replace('"cap_bnd":"0000000000001000"', '"cap_bnd":"0000000000000000"')
        self.assertTrue(any("probe-sysctl's launcher: after its drop, cap_bnd is '0000000000000000'" in e
                            for e in bi.verdict(SERVICES.replace(sysctl, none), "services")))

    def test_a_launcher_without_its_securebits_fails(self):
        unlocked = LAUNCHER_DROPS[0].replace('"securebits":15', '"securebits":5')
        log = SERVICES.replace(LAUNCHER_DROPS[0], unlocked)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("probe-crash's launcher: after its drop, securebits is 5" in e
                            for e in bi.verdict(log, "services")))

    def test_a_missing_launcher_drop_record_fails(self):
        log = SERVICES.replace(LAUNCHER_DROPS[4] + "\n", "")
        self.assertTrue(any("nl-inspect's launcher: no 'launcher drop' record" in e for e in bi.verdict(log, "services")))

    def test_a_launcher_holding_an_extra_fd_fails(self):
        extra = LAUNCHER_FDS[3].replace('"result":"ok"', '"result":"wrong"').replace('"code":0', '"code":2')
        self.assertNotEqual(extra, LAUNCHER_FDS[3])
        log = SERVICES.replace(LAUNCHER_FDS[3], extra)
        errors = bi.verdict(log, "services")
        self.assertIn("probe-deaf's launcher: launcher fds 'extra fds' is wrong (2)", errors)

    def test_a_launcher_whose_stdio_is_not_its_own_fails(self):
        for i, action in ((4, "stdin"), (5, "stdout and stderr")):
            wrong = LAUNCHER_FDS[i].replace('"result":"ok"', '"result":"wrong"')
            errors = bi.verdict(SERVICES.replace(LAUNCHER_FDS[i], wrong), "services")
            self.assertIn(f"probe-deaf's launcher: launcher fds {action!r} is wrong", errors)

    def test_a_missing_launcher_fds_record_fails(self):
        log = SERVICES.replace(LAUNCHER_FDS[-1] + "\n", "")
        self.assertIn("probe-vm's launcher: no launcher fds 'stdout and stderr' record",
                      bi.verdict(log, "services"))

    def test_the_launcher_ids_are_the_test_images(self):
        import tomllib
        images = pathlib.Path(__file__).resolve().parents[2] / "images"
        # The test image's services, and the base config's network service,
        # whose launchers the boot checks too.
        config = tomllib.loads((images / "test/init.toml").read_text())
        base = [s for s in tomllib.loads((images / "init.toml").read_text())["service"]
                if s["name"] in ("network", "network-parse")]
        services = config["service"] + base
        ids = {s["name"]: (s["uid"], s["gid"]) for s in services}
        self.assertEqual(ids, bi.TEST_IDS)
        caps = {s["name"]: s["ambient"] for s in services if s.get("ambient")}
        self.assertEqual(caps, {"probe-sysctl": ["CAP_NET_ADMIN"], "network": ["CAP_NET_ADMIN", "CAP_NET_RAW"]})
        self.assertEqual(bi.TEST_CAPS, {"probe-sysctl": bi.CAP_NET_ADMIN, "network": bi.CAP_NET_ADMIN | bi.CAP_NET_RAW})
        groups = {s["name"]: len(s["groups"]) for s in services if s.get("groups")}
        self.assertEqual(groups, bi.TEST_GROUPS)

    def test_a_bad_start_the_launcher_took_fails(self):
        allowed = rec("booting", service="probe-crash", step="fault hook: bad start", action="LD_PRELOAD", result="allowed")
        log = SERVICES.replace(BAD_STARTS[1], allowed)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("'LD_PRELOAD' got allowed" in e for e in bi.verdict(log, "services")))

    def test_a_launcher_that_died_on_a_bad_start_fails(self):
        # Killed by a signal, not its own refusal: no exit code.
        died = rec("booting", service="probe-crash", step="fault hook: bad start", action="binary value", result="refused")
        log = SERVICES.replace(BAD_STARTS[2], died)
        self.assertTrue(any("'binary value' got refused (code None" in e for e in bi.verdict(log, "services")))

    def test_a_missing_bad_start_record_fails(self):
        log = SERVICES.replace(BAD_STARTS[0] + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("no 'unlisted name' record" in e for e in bi.verdict(log, "services")))

    def test_a_launcher_that_came_up_despite_a_failed_step_fails(self):
        up = rec("booting", service="probe-crash", step="fault hook: launcher step", action="launcher: setresuid",
                 result="up")
        log = SERVICES.replace(LAUNCHER_STEPS[7], up)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("'launcher: setresuid' got up None, not stopped with ECANCELED" in e
                            for e in bi.verdict(log, "services")))

    def test_a_launcher_that_failed_another_step_fails(self):
        other = rec("booting", service="probe-crash", step="fault hook: launcher step", action="launcher: read back",
                    result="other step", error="EPERM")
        log = SERVICES.replace(LAUNCHER_STEPS[11], other)
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("'launcher: read back' got other step EPERM" in e for e in bi.verdict(log, "services")))

    def test_a_missing_launcher_step_record_fails(self):
        log = SERVICES.replace(LAUNCHER_STEPS[-1] + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("no 'launcher: own sandbox' record" in e for e in bi.verdict(log, "services")))

    def test_the_launcher_steps_are_the_inits(self):
        root = pathlib.Path(__file__).resolve().parents[2] / "init/src"
        launcher = (root / "launcher.rs").read_text()
        drop = launcher[launcher.index("pub(crate) const DROP"):launcher.index("pub(crate) const SANDBOX")]
        names = dict(re.findall(r'Step::(\w+) => "(launcher: [^"]+)"', launcher))
        order = [names[s] for s in re.findall(r"Step::(\w+),", drop)]
        sandbox = re.search(r"pub\(crate\) const SANDBOX: \[Step; 2\] = \[Step::(\w+), Step::(\w+)\]", launcher)
        order += ["launcher: read back", *(names[s] for s in sandbox.groups())]
        self.assertEqual(tuple(order), bi.LAUNCHER_STEPS)
        fault = (root / "fault.rs").read_text()
        self.assertIn("pub(crate) const STEP_FAILED: i32 = 125;", fault)
        self.assertIn('125 => "ECANCELED"', (root / "record.rs").read_text())

    def test_a_crash_that_is_not_its_exit_code_fails(self):
        log = SERVICES.replace(svc("probe-crash", "exited", 3020, code=3), svc("probe-crash", "exited", 3020, signal=11))
        self.assertTrue(any("exit 1" in e for e in bi.verdict(log, "services")))

    @staticmethod
    def first_restart_lost(dropped: bool) -> str:
        """The console lost probe-crash's first exit and backoff: the first
        restart it shows is the second, and a fourth follows the third."""
        log = SERVICES
        for gone in (svc("probe-crash", "exited", 3020, code=3), svc("probe-crash", "backoff", 3020, delay_ms=1100)):
            log = log.replace(gone + "\n", "")
        if dropped:
            log = log.replace(svc("probe-deaf", "running", 3010), svc("probe-deaf", "running", 3010, dropped=2))
        fourth = [svc("probe-crash", "starting", 10461), svc("probe-crash", "running", 10470),
                  svc("probe-crash", "exited", 10480, code=3), svc("probe-crash", "backoff", 10480, delay_ms=8200)]
        last = svc("probe-crash", "backoff", 6360, delay_ms=4100)
        return log.replace(last, "\n".join([last, *fourth]), 1)

    def test_restarts_the_console_dropped_are_counted_from_the_first_delay(self):
        self.assertEqual(bi.verdict(self.first_restart_lost(dropped=True), "services"), [])

    def test_without_a_drop_the_first_restart_shown_is_the_first(self):
        errors = bi.verdict(self.first_restart_lost(dropped=False), "services")
        self.assertTrue(any("restart 1 waits 2200 ms, not 750 to 1250" in e for e in errors), errors)

    def test_a_drop_does_not_excuse_a_delay_out_of_every_range(self):
        log = self.first_restart_lost(dropped=True).replace('"delay_ms":2200', '"delay_ms":1400')
        self.assertTrue(any("restart 1 waits 1400 ms" in e for e in bi.verdict(log, "services")))

    def test_a_start_after_the_stop_fails(self):
        log = SERVICES.replace(PRESSED, "\n".join([PRESSED, SERVICES_AFTER[0], svc("probe-crash", "starting", 7100, "stopping")]), 1)
        self.assertTrue(any("started again after it stopped" in e for e in bi.verdict(log, "services")))

    def test_a_kill_a_few_ms_before_the_stopping_records_time_plus_5_s_passes(self):
        # The stopping record is stamped after the instant the deadline counts from.
        log = SERVICES.replace('"mono_ms":12001', '"mono_ms":11995')
        self.assertEqual(bi.verdict(log, "services"), [])

    def test_a_kill_too_early_or_never_fails(self):
        log = SERVICES.replace('"mono_ms":12001', '"mono_ms":8000')
        self.assertTrue(any("killed 1000 ms after the stop" in e for e in bi.verdict(log, "services")))
        log = SERVICES.replace('"mono_ms":12001', '"mono_ms":11899')
        self.assertTrue(any("killed 4899 ms after the stop" in e for e in bi.verdict(log, "services")))
        log = SERVICES.replace(SERVICES_AFTER[2] + "\n", "")
        self.assertTrue(any("no killed-at-deadline record" in e for e in bi.verdict(log, "services")))

    def test_a_clean_shutdown_record_fails(self):
        log = SERVICES.replace('"result":"forced"', '"result":"clean"')
        self.assertTrue(any("not 'forced'" in e for e in bi.verdict(log, "services")))

    def test_the_power_button_checks_still_apply(self):
        log = SERVICES.replace(SERVICES_OFF + "\n", "")
        self.assertTrue(any("no final reboot record" in e for e in bi.verdict(log, "services")))


# The production image's join refusing the all-zero config partition
# (images/production/init.toml): it exits 78, fails for good, and the
# machine is degraded from then on.
JOIN_REFUSED = "\n".join([
    rec("up", service="join", state="running"),
    rec("up", service="join", state="exited", code=78),
    rec("up", service="join", state="failed"),
    rec("degraded"),
    rec("degraded", service="time", state="backoff", delay_ms=1000),
])


class Unprovisioned(unittest.TestCase):
    def test_the_joins_refusal_degrades_a_ready_boot_without_failing_it(self):
        log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED])
        self.assertTrue(bi.unprovisioned(log))
        self.assertEqual(bi.verdict(log, "ready"), [])
        self.assertEqual(bi.verdict(log, "splash"), [])

    def test_the_joins_refusal_degrades_a_powerdown_boot_without_failing_it(self):
        log = POWERDOWN.replace(READY, READY + "\n" + JOIN_REFUSED).replace(
            PRESSED, rec("stopping", step="power button", action="poweroff"))
        self.assertEqual(bi.verdict(log, "powerdown"), [])

    def test_a_degraded_machine_with_no_refused_join_still_fails(self):
        log = "\n".join([HEALTHY, DROP, READY, rec("degraded")])
        self.assertFalse(bi.unprovisioned(log))
        self.assertTrue(any("init state" in e for e in bi.verdict(log, "ready")))

    def test_another_exit_of_the_join_still_fails(self):
        for code in (1, 75):
            log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED.replace('"code":78', f'"code":{code}')])
            self.assertTrue(any("init state" in e for e in bi.verdict(log, "ready")), code)

    def test_another_failed_service_still_fails(self):
        for other in (rec("degraded", service="time", state="failed"),
                      rec("degraded", service="time", step="launcher lost")):
            log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED, other])
            self.assertFalse(bi.unprovisioned(log), other)
            self.assertTrue(any("init state" in e for e in bi.verdict(log, "ready")), other)

    def test_the_join_refusal_with_its_env_and_role_records_passes(self):
        # What PID 1 records once the join has failed: no role and no join
        # env, so nothing that needs them is started.
        log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED, rec("degraded", step="role", result="no role"),
                          rec("degraded", step="join env", result="join wrote no env")])
        self.assertTrue(bi.unprovisioned(log))
        self.assertEqual(bi.verdict(log, "ready"), [])

    def test_a_service_that_needs_the_join_starting_still_fails(self):
        self.assertEqual(bi.AFTER_JOIN, {"nl-tpm", "renew-controlplane", "renew-broker", "renew-felixd",
                                         "renew-felixd-system", "control-plane", "form", "broker",
                                         "broker-storage", "felixd", "felixd-core", "felixd-system", "renew-credentials",
                                         "credentials", "renew-links", "links", "renew-figures",
                                         "figures", "figures-core", "figures-storage", "security-relay"})
        for name in sorted(bi.AFTER_JOIN):
            log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED, rec("degraded", service=name, state="starting")])
            self.assertFalse(bi.unprovisioned(log), name)
            self.assertTrue(any("init state" in e for e in bi.verdict(log, "ready")), name)

    def test_a_watched_restart_fifo_is_no_start(self):
        watching = rec("booting", service="broker", step=bi.RESTART_FIFO, result="watching")
        log = "\n".join([HEALTHY, watching, DROP, READY, JOIN_REFUSED, rec("degraded", step="role", result="no role")])
        self.assertTrue(bi.unprovisioned(log))
        self.assertEqual(bi.verdict(log, "ready"), [])
        for other in ({"result": "lost", "error": 5}, {"error": 6}, {"state": "restarting"}):
            wrong = "\n".join([log, rec("degraded", service="broker", step=bi.RESTART_FIFO, **other)])
            self.assertFalse(bi.unprovisioned(wrong), other)

    def test_a_degradation_before_the_joins_exit_still_fails(self):
        log = "\n".join([HEALTHY, DROP, READY, rec("degraded"), JOIN_REFUSED])
        self.assertFalse(bi.unprovisioned(log))

    def test_only_production_boots_excuse_it(self):
        log = "\n".join([HEALTHY, DROP, READY, JOIN_REFUSED])
        for expect in ("services", "shell", "issuer"):
            self.assertTrue(any("init state" in e for e in bi.verdict(log, expect)), expect)


class PowerdownVerdicts(unittest.TestCase):
    def test_the_power_buttons_ordered_shutdown_passes(self):
        self.assertEqual(bi.verdict(POWERDOWN, "powerdown"), [])

    def test_a_button_not_found_at_boot_fails(self):
        for at_boot in (rec("booting", step="power button", result="none found"),
                        rec("booting", step="power button", error=13), ""):
            log = POWERDOWN.replace(BUTTON_FOUND, at_boot)
            self.assertTrue(any("power button" in e for e in bi.verdict(log, "powerdown")), at_boot)

    def test_no_stop_from_the_button_fails(self):
        errors = bi.verdict(POWERDOWN.replace(PRESSED + "\n", ""), "powerdown")
        self.assertTrue(any("no stop record from the power button" in e for e in errors), errors)

    def test_a_reboot_instead_of_power_off_fails(self):
        log = POWERDOWN.replace(POWERED_OFF, rec("stopping", step="reboot", action="reboot"))
        self.assertTrue(any("not poweroff" in e for e in bi.verdict(log, "powerdown")))

    def test_a_shutdown_that_never_reaches_reboot_fails(self):
        errors = bi.verdict(POWERDOWN.replace(POWERED_OFF + "\n", ""), "powerdown")
        self.assertTrue(any("no final reboot record" in e for e in errors), errors)

    def test_a_shutdown_the_kernel_never_finished_fails(self):
        errors = bi.verdict(POWERDOWN.replace("[   12.0] reboot: Power down", ""), "powerdown")
        self.assertTrue(any("Power down" in e for e in errors), errors)

    def test_a_lost_button_while_stopping_fails_and_is_not_taken_for_the_press(self):
        lost = rec("stopping", step="power button", result="device lost", error=19)
        log = POWERDOWN.replace(PRESSED, lost + "\n" + PRESSED)
        errors = bi.verdict(log, "powerdown")
        self.assertTrue(any("init state" in e and "device lost" in e for e in errors), errors)
        self.assertFalse(any("asked for" in e for e in errors), errors)

    def test_stopping_records_fail_a_plain_boot_but_not_this_one(self):
        self.assertTrue(any("init state" in e for e in bi.verdict(POWERDOWN, "ready")))

    def test_a_launcher_lost_during_the_stop_fails(self):
        # Without an error field, a stopping record passes the console check:
        # this one must fail on its own (I23).
        for lost in (rec("stopping", service="nl-shell", state="stopped", result="launcher lost"),
                     rec("stopping", service="nl-shell", step="launcher lost")):
            log = POWERDOWN.replace(PRESSED, PRESSED + "\n" + lost)
            errors = bi.verdict(log, "powerdown")
            self.assertEqual(len([e for e in errors if "a launcher was lost" in e]), 1, errors)
            self.assertTrue(any("a launcher was lost" in e for e in bi.verdict(SHELL_LOG.replace(ASKED, ASKED + "\n" + lost), "shell")))

    def test_an_emergency_after_up_still_fails(self):
        log = POWERDOWN.replace(PRESSED, rec("emergency", step="mount /tmp", error=5) + "\n" + PRESSED)
        self.assertTrue(any("init state" in e for e in bi.verdict(log, "powerdown")))

    def test_the_qmp_socket_is_only_on_the_powerdown_command(self):
        args = ("qemu", "tcg", pathlib.Path("i.raw"), pathlib.Path("c"), pathlib.Path("v"), pathlib.Path("l"), True)
        self.assertNotIn("-qmp", bi.qemu_command(*args))
        cmd = bi.qemu_command(*args, qmp=pathlib.Path("/w/qmp.sock"))
        self.assertEqual(cmd[cmd.index("-qmp") + 1], "unix:/w/qmp.sock,server=on,wait=off")


def ppm(w: int, h: int, rgb: bytes) -> bytes:
    return f"P6\n{w} {h}\n255\n".encode() + rgb


def screen_with_splash(sw: int, sh: int, splash=None) -> tuple[int, int, bytes]:
    """A black screen with the splash where the stub puts it."""
    w, h, img = splash or bi.read_bmp(bi.ic.read_splash()[1])
    x0, y0 = (sw - w) // 2, (sh - h) // 2
    screen = bytearray(sw * sh * 3)
    for y in range(h):
        screen[((y0 + y) * sw + x0) * 3:((y0 + y) * sw + x0 + w) * 3] = img[y * w * 3:(y + 1) * w * 3]
    return sw, sh, bytes(screen)


class Cmdline(unittest.TestCase):
    """K5 on the running kernel: the command line it echoes passes check 5 for its architecture."""
    LOG = "\n".join([HEALTHY, DROP, READY])

    def test_the_image_and_policy_words_pass(self):
        self.assertEqual(bi.cmdline_errors(self.LOG, "x86_64"), [])
        self.assertEqual(bi.verdict(self.LOG, "ready", "x86_64"), [])
        arm = CMDLINE.replace(policy_words("x86_64"), policy_words("aarch64")).replace("ttyS0", "ttyAMA0")
        self.assertEqual(bi.cmdline_errors(self.LOG.replace(CMDLINE, arm), "aarch64"), [])

    def test_no_arch_checks_nothing(self):
        self.assertEqual(bi.cmdline_errors("", None), [])

    def test_a_missing_required_word_fails(self):
        log = self.LOG.replace(" page_alloc.shuffle=1", "")
        self.assertNotEqual(log, self.LOG)
        errors = bi.verdict(log, "ready", "x86_64")
        self.assertTrue(any("missing required word 'page_alloc.shuffle=1'" in e and "K5" in e for e in errors), errors)

    def test_a_word_outside_the_allowlist_fails(self):
        for word in ("nokaslr", "mitigations=off", "lockdown=none"):
            errors = bi.cmdline_errors(self.LOG.replace(" panic=10", f" panic=10 {word}"), "x86_64")
            self.assertTrue(any(repr(word) in e for e in errors), (word, errors))

    def test_another_architectures_line_fails(self):
        # pti=on is x86_64's alone.
        self.assertTrue(any("'pti=on'" in e for e in bi.cmdline_errors(self.LOG, "aarch64")))

    def test_no_command_line_on_the_console_fails(self):
        log = "\n".join(l for l in self.LOG.split("\n") if "Kernel command line" not in l)
        self.assertEqual(bi.cmdline_errors(log, "x86_64"), ["the kernel never printed its command line (K5)"])

    def test_two_different_lines_fail(self):
        log = self.LOG.replace(READY, CMDLINE.replace(" ro ", " rw ") + "\n" + READY)
        self.assertTrue(any("2 different command lines" in e for e in bi.cmdline_errors(log, "x86_64")))

    def test_the_power_off_verdicts_check_it_too(self):
        log = POWERDOWN.replace(" page_alloc.shuffle=1", "")
        self.assertTrue(any("page_alloc.shuffle=1" in e for e in bi.verdict(log, "powerdown", "x86_64")))
        self.assertFalse(any("K5" in e for e in bi.verdict(POWERDOWN, "powerdown", "x86_64")))


class Banner(unittest.TestCase):
    LOG = "\n".join([HEALTHY, DROP, READY])

    def test_a_banner_before_the_first_record_passes(self):
        self.assertEqual(bi.banner_errors(self.LOG), [])
        self.assertEqual(bi.verdict(self.LOG, "ready"), [])

    def test_the_coloured_line_is_read_without_its_colour(self):
        coloured = ("\x1b[1;38;2;18;163;196mnine\x1b[22mlives\x1b[0m  production "
                    "\x1b[38;2;245;166;35m4fdc0fde32d3\x1b[0m  linux 6.18.64  x86_64")
        self.assertEqual(bi.banner_errors(self.LOG.replace(BANNER, coloured), "x86_64"), [])
        # Anything else before the first record is not the banner.
        log = self.LOG.replace(BANNER, "\x1b[38;2;95;211;239m\u28ff\x1b[0m")
        self.assertTrue(any("never appeared" in e for e in bi.banner_errors(log)))

    def test_no_banner_fails_every_boot_that_reaches_the_init(self):
        log = self.LOG.replace(BANNER + "\n", "")
        for expect in ("ready", "powerdown", "services", "splash"):
            self.assertTrue(any("banner" in e for e in bi.verdict(log, expect)), expect)

    def test_a_banner_after_a_record_or_twice_fails(self):
        late = self.LOG.replace(BANNER + "\n", "") + "\n" + BANNER
        self.assertTrue(any("after its first record" in e for e in bi.banner_errors(late)))
        twice = self.LOG.replace(BANNER, BANNER + "\n" + BANNER)
        self.assertTrue(any("2 times" in e for e in bi.banner_errors(twice)))

    def test_a_banner_that_read_nothing_fails(self):
        for bad in ("ninelives  unknown unknown  linux 6.18.64  x86_64", "ninelives  production 4fdc0fde32d3  linux unknown  x86_64",
                    "ninelives  production main  linux 6.18.64  x86_64"):
            errors = bi.banner_errors(self.LOG.replace(BANNER, bad))
            self.assertTrue(any("did not read" in e for e in errors), bad)

    def test_the_banner_names_the_architecture_booted(self):
        self.assertEqual(bi.banner_errors(self.LOG, "x86_64"), [])
        self.assertTrue(any("not aarch64" in e for e in bi.verdict(self.LOG, "ready", "aarch64")))

    def test_the_banner_shape(self):
        for bad in ("ninelives production 4fdc0fde32d3 linux 6.18.64 x86_64", "ninelives  production  linux 6.18.64  x86_64",
                    "\x1b[1mninelives  production 4fdc0fde32d3  linux 6.18.64  x86_64"):
            self.assertIsNone(bi.BANNER.match(bad), bad)


class Kaslr(unittest.TestCase):
    """K12, the console half: aarch64 must say it randomised, and no boot may say it did not."""
    LOG = "\n".join([HEALTHY, DROP, READY])
    # An aarch64 boot: its banner, and a command line without the two x86-only words (no PTI, no perf events).
    ARM = (LOG.replace(BANNER, BANNER.replace("x86_64", "aarch64"))
           .replace(" pti=on", "").replace(" sysctl.kernel.perf_event_paranoid=2", ""))

    def test_an_aarch64_boot_that_says_kaslr_enabled_passes(self):
        log = self.ARM.replace(READY, "KASLR enabled\n" + READY)
        self.assertEqual(bi.kaslr_errors(log, "aarch64"), [])
        self.assertEqual(bi.verdict(log, "ready", "aarch64"), [])

    def test_an_aarch64_boot_without_the_line_fails(self):
        errors = bi.verdict(self.ARM, "ready", "aarch64")
        self.assertTrue(any("KASLR enabled" in e for e in errors), errors)

    def test_x86_64_has_no_line_to_require(self):
        self.assertEqual(bi.kaslr_errors(self.LOG, "x86_64"), [])
        self.assertEqual(bi.kaslr_errors(self.LOG, None), [])
        self.assertEqual(bi.verdict(self.LOG, "ready", "x86_64"), [])

    def test_kaslr_disabled_on_the_console_fails_any_boot(self):
        for line in ("KASLR disabled due to lack of seed", "KASLR disabled on command line"):
            for arch, log in (("x86_64", self.LOG), ("aarch64", self.ARM.replace(READY, "KASLR enabled\n" + READY))):
                bad = log.replace(READY, line + "\n" + READY)
                errors = bi.verdict(bad, "ready", arch)
                self.assertTrue(any(e.startswith("kaslr on the console") for e in errors), (arch, line, errors))
            self.assertIn(("kaslr", line), bi.failures(line))

    def test_the_power_off_and_services_verdicts_check_it_too(self):
        arm = (POWERDOWN.replace(BANNER, BANNER.replace("x86_64", "aarch64"))
               .replace(" pti=on", "").replace(" sysctl.kernel.perf_event_paranoid=2", ""))
        self.assertTrue(any("KASLR enabled" in e for e in bi.verdict(arm, "powerdown", "aarch64")))
        self.assertFalse(any("KASLR" in e for e in bi.verdict(arm.replace(READY, "KASLR enabled\n" + READY), "powerdown", "aarch64")))

    def test_the_command_line_echo_is_not_a_failure(self):
        # The kernel echoes its command line; none may say nokaslr (check 5), and this one does not.
        self.assertEqual([k for k, _ in bi.failures(CMDLINE) if k == "kaslr"], [])


class Unsplice(unittest.TestCase):
    """Kernel messages that land inside an init record on the console."""
    REC = rec("up", service="nl-inspect", state="running")

    def test_a_message_inside_a_record_is_moved_after_it(self):
        msg = "Lockdown: init: unsafe use of perf is restricted; see man kernel_lockdown.7"
        for at in (len("ninelives-init {"), 40, len(self.REC) - 1):
            log = self.REC[:at] + msg + "\n" + self.REC[at:]
            self.assertEqual(bi.lines(log), [self.REC, msg], at)
            self.assertEqual(bi.init_records(log), bi.init_records(self.REC))

    def test_a_split_number_is_joined_whole(self):
        r = rec("up", service="probe-limits", state="exited", code=0)
        at = r.index('"mono_ms":') + len('"mono_ms":') + 2
        msg = "cgroup: fork rejected by pids controller in /ninelives/system/probe-orphans/run"
        self.assertEqual(bi.lines(r[:at] + msg + "\n" + r[at:]), [r, msg])

    def test_two_messages_breaking_two_records_in_a_row(self):
        a = rec("booting", service="probe-trace", step="launcher fds", action="extra fds", result="ok")
        b = rec("booting", service="probe-trace", step="launcher fds", action="stdin", result="ok")
        m1 = 'ptrace attach of "/usr/lib/ninelives/init probe trace"[78] was attempted by "/usr/lib/ninelives/init probe trace"[76]'
        m2 = 'ptrace attach of "/usr/lib/ninelives/init probe trace"[79] was attempted by "/usr/lib/ninelives/init probe trace"[76]'
        ca, cb = a.index('"step"') + 4, 40
        log = a[:ca] + m1 + "\n" + a[ca:] + "\n" + b[:cb] + m2 + "\n" + b[cb:]
        self.assertEqual(bi.lines(log), [a, m1, b, m2])

    def test_two_messages_inside_one_record(self):
        # probe-trace's two refused attaches, each landing in the same
        # record a few characters apart: the record spans three lines.
        r = rec("up", service="probe-nosys", state="exited", code=0)
        m1 = 'ptrace attach of "/usr/lib/ninelives/init probe trace"[144] was attempted by "/usr/lib/ninelives/init probe trace"[101]'
        m2 = 'ptrace attach of "/usr/lib/ninelives/init probe trace"[145] was attempted by "/usr/lib/ninelives/init probe trace"[101]'
        c1 = len("ninelives-init {") + 10
        c2 = r.index('"mono_ms":') + len('"mono_ms":') + 2
        log = r[:c1] + m1 + "\n" + r[c1:c2] + m2 + "\n" + r[c2:]
        self.assertEqual(bi.lines(log), [r, m1, m2])
        self.assertEqual(bi.init_records(log), bi.init_records(r))
        # And three, the most a record is joined across.
        c3 = r.index('"state"')
        m3 = "cgroup: fork rejected by pids controller in /ninelives/system/probe-orphans/run"
        log = r[:c1] + m1 + "\n" + r[c1:c2] + m2 + "\n" + r[c2:c3] + m3 + "\n" + r[c3:]
        self.assertEqual(bi.lines(log), [r, m1, m2, m3])

    def test_queued_messages_inside_one_record(self):
        # The kernel prints what it had queued in one go, so several messages
        # can land at one place in a record.
        r = rec("up", service="probe-trace", state="running")
        at = r.index('"machine"') + 5
        msgs = [f'ptrace attach of "/usr/lib/ninelives/init probe trace"[{pid}] was attempted by "/usr/lib/ninelives/init probe trace"[101]'
                for pid in range(144, 151)]
        msgs.append("Lockdown: init: unsafe use of perf is restricted; see man kernel_lockdown.7")
        self.assertEqual(len(msgs), bi.MAX_SPLICES)
        log = r[:at] + "\n".join(msgs) + "\n" + r[at:]
        self.assertEqual(bi.lines(log), [r, *msgs])

    def test_a_message_inside_the_record_prefix(self):
        r = rec("up", service="probe-cgroup", state="exited", code=0)
        msg = 'ptrace traceme of "/usr/lib/ninelives/init probe trace"[468] was attempted by "/usr/lib/ninelives/init probe trace"[102]'
        for at in (1, 2, len("ninelives-init")):
            self.assertEqual(bi.lines(r[:at] + msg + "\n" + r[at:]), [r, msg], at)
        # A kernel line that only starts like a record is left alone.
        log = "nvme0: " + msg + "\n" + r
        self.assertEqual(bi.lines(log), log.split("\n"))

    def test_a_timestamped_message_is_cut_whole(self):
        msg = "[    3.021000] Lockdown: init: unsafe use of perf is restricted; see man kernel_lockdown.7"
        self.assertEqual(bi.lines(self.REC[:50] + msg + "\n" + self.REC[50:]), [self.REC, msg])

    def test_an_unknown_message_is_left_alone(self):
        # Only known messages are cut.
        log = self.REC[:30] + "Kernel panic - not syncing: Attempted to kill init!\n" + self.REC[30:]
        self.assertEqual(bi.lines(log), log.split("\n"))

    def test_what_cannot_be_joined_is_left_alone(self):
        msg = "cgroup: fork rejected by pids controller in /x"
        for log in (self.REC[:30], self.REC[:30] + msg + "\n[    3.0] something else", "ninelives-init {not json}\n" + self.REC):
            self.assertEqual(bi.lines(log), log.split("\n"), log)


class OomReport(unittest.TestCase):
    """The kernel's OOM report, printed whole when a boot fails."""

    def test_the_report_runs_from_the_invoking_line(self):
        log = "\n".join([READY, "init invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0",
                         "memory: usage 65536kB, limit 65536kB, failcnt 9", "Tasks state (memory values in pages):\r"])
        self.assertEqual(bi.oom_report(log), log.split("\n")[1:3] + ["Tasks state (memory values in pages):"])

    def test_no_report_is_empty(self):
        self.assertEqual(bi.oom_report(READY), [])

    def test_it_stops_after_its_bound(self):
        log = "\n".join(["x invoked oom-killer"] + ["line"] * (bi.OOM_LINES * 2))
        self.assertEqual(len(bi.oom_report(log)), bi.OOM_LINES)


class Lockdown(unittest.TestCase):
    """K1 on the console: locked down once from the config, and on an x86_64 test boot, lockdown refusing the inspector's perf call."""
    LOG = "\n".join([HEALTHY, DROP, READY])

    def test_one_line_from_the_configuration_passes(self):
        self.assertEqual(bi.lockdown_errors(self.LOG, "x86_64"), [])
        self.assertEqual(bi.verdict(self.LOG, "ready", "x86_64"), [])

    def test_no_line_fails_every_boot_that_reaches_the_init(self):
        log = self.LOG.replace(LOCKED_DOWN + "\n", "")
        self.assertNotEqual(log, self.LOG)
        for expect in ("ready", "powerdown", "services", "splash"):
            self.assertTrue(any("never said it is locked down (K1)" in e for e in bi.verdict(log, expect)), expect)

    def test_a_level_from_anywhere_else_fails(self):
        for where in ("command line", "securityfs"):
            raised = LOCKED_DOWN.replace("Kernel configuration", where)
            for log in (self.LOG.replace(LOCKED_DOWN, raised), self.LOG.replace(READY, raised + "\n" + READY)):
                errors = bi.lockdown_errors(log)
                self.assertTrue(any("not once from its configuration" in e for e in errors), (where, errors))

    def test_an_x86_64_test_boot_needs_lockdown_to_refuse_perf(self):
        log = SERVICES.replace(PERF_REFUSED + "\n", "")
        self.assertNotEqual(log, SERVICES)
        self.assertTrue(any("perf_event_open" in e for e in bi.lockdown_errors(log, "x86_64", services=True)))
        self.assertEqual(bi.lockdown_errors(SERVICES, "x86_64", services=True), [])
        # It counts inside a record that cannot be put together again too.
        r = rec("up", service="probe-trace", state="running")
        at = r.index('"machine"') + 5
        cut = log + "\n" + r[:at] + PERF_REFUSED.split("] ")[1] + "\nsome other message\n" + r[at:]
        self.assertEqual(bi.lockdown_errors(cut, "x86_64", services=True), [])
        # aarch64 has no perf events, and the other boots run no inspector.
        self.assertEqual(bi.lockdown_errors(log, "aarch64", services=True), [])
        self.assertEqual(bi.lockdown_errors(log, "x86_64"), [])

    def test_the_refusal_line_is_not_a_failure(self):
        self.assertEqual(bi.failures(PERF_REFUSED), [])
        self.assertEqual(bi.failures(LOCKED_DOWN), [])


class Screen(unittest.TestCase):
    SPLASH = (4, 2, bytes(range(24)))

    def test_centred_on_black_passes_at_any_size(self):
        for sw, sh in ((4, 2), (9, 7), (1024, 768)):
            self.assertEqual(bi.splash_errors(screen_with_splash(sw, sh, self.SPLASH), self.SPLASH), [], (sw, sh))

    def test_off_by_one_pixel_fails(self):
        w, h, rgb = screen_with_splash(9, 7, self.SPLASH)
        shifted = (w, h, rgb[3:] + b"\0\0\0")
        self.assertTrue(bi.splash_errors(shifted, self.SPLASH))

    def test_one_wrong_colour_fails(self):
        w, h, rgb = screen_with_splash(9, 7, self.SPLASH)
        bad = bytearray(rgb)
        bad[((2 + 1) * 9 + 3) * 3] ^= 1
        self.assertTrue(any("1 of the splash" in e for e in bi.splash_errors((w, h, bytes(bad)), self.SPLASH)))

    def test_something_else_on_screen_fails(self):
        w, h, rgb = screen_with_splash(9, 7, self.SPLASH)
        self.assertTrue(any("not black" in e for e in bi.splash_errors((w, h, b"\x01" + rgb[1:]), self.SPLASH)))

    def test_a_display_smaller_than_the_splash_fails(self):
        self.assertTrue(bi.splash_errors((3, 2, bytes(18)), self.SPLASH))

    def test_bmp_ppm_and_png(self):
        _, data, meta = bi.ic.read_splash()
        w, h, rgb = bi.read_bmp(data)
        self.assertEqual((w, h, len(rgb)), (meta["width"], meta["height"], w * h * 3))
        self.assertEqual(rgb[:3], b"\0\0\0")  # the corner is black
        self.assertEqual(bi.read_ppm(ppm(2, 1, b"abcdef")), (2, 1, b"abcdef"))
        with self.assertRaises(ValueError):
            bi.read_ppm(b"P5\n2 1\n255\nab")
        with self.assertRaises(ValueError):
            bi.read_ppm(ppm(2, 2, b"abcdef"))
        out = bi.png(2, 1, b"abcdef")
        self.assertTrue(out.startswith(b"\x89PNG\r\n\x1a\n") and out.endswith(b"IEND\xaeB`\x82"))

    def test_the_display_is_only_on_the_splash_command_and_only_on_x86_64(self):
        p = pathlib.Path
        args = ("qemu", "tcg", p("i.raw"), p("c"), p("v"), p("l"), True)
        self.assertNotIn("VGA,romfile=", bi.qemu_command(*args))
        cmd = bi.qemu_command(*args, qmp=p("/w/q"), display=True)
        self.assertEqual(cmd[cmd.index("VGA,romfile=") - 1], "-device")
        self.assertEqual(cmd[cmd.index("-display") + 1], "none")
        with self.assertRaises(ValueError):
            bi.qemu_command(*args, arch="aarch64", display=True)


class Run(unittest.TestCase):
    """bi.main against a stand-in for qemu that plays a console script."""

    def run_boot(self, script: list[str], *extra: str, timeout: str = "5", screen: bytes = b"", splash: str = "",
                 capture: bytes | None = None):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            fake = d / "qemu"
            fake.write_text(FAKE)
            fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
            (d / "qemu.script").write_text("\n".join(script))
            (d / "qemu.ppm").write_bytes(screen)
            if capture is not None:
                (d / "qemu.pcap").write_bytes(capture)
            if splash:
                extra = (*extra, "--splash", str(d / "out" / splash))
            for n in ("code.fd", "vars.fd"):
                (d / n).write_bytes(b"fw")
            disk(d / "i.raw")
            argv = ["boot_image.py", "--image", str(d / "i.raw"), "--ovmf-code", str(d / "code.fd"), "--ovmf-vars", str(d / "vars.fd"),
                    "--log", str(d / "out" / "serial.log"), "--qemu", str(fake), "--accel", "tcg", "--timeout", timeout, *extra]
            out = io.StringIO()
            with mock.patch.object(sys, "argv", argv), mock.patch.object(bi, "SETTLE", 0), contextlib.redirect_stdout(out):
                code = bi.main()
            if splash:
                self.written = (d / "out" / splash).read_bytes() if (d / "out" / splash).exists() else None
            self.ntp_log = (d / "out" / "serial-ntp.log").read_text() if (d / "out" / "serial-ntp.log").exists() else None
            return code, out.getvalue(), (d / "out" / "serial.log").read_text()

    def test_ready_boot_passes_and_keeps_the_log(self):
        code, out, log = self.run_boot([*HEALTHY.split("\n"), DROP, READY, "sleep 30"])
        self.assertEqual(code, 0, out)
        self.assertIn(READY, log)

    def test_panic_before_ready_fails(self):
        code, out, _ = self.run_boot([*VERITY_PANIC.split("\n"), "sleep 30"])
        self.assertEqual(code, 1)
        self.assertIn("panic", out)

    def test_firmware_shell_fails_at_once_in_both_modes(self):
        for extra in ((), ("--corrupt", "root")):
            code, out, _ = self.run_boot(["UEFI Interactive Shell v2.2", "sleep 30"], *extra)
            self.assertEqual(code, 1)
            self.assertIn("firmware", out)

    def test_silence_times_out(self):
        code, out, _ = self.run_boot(["sleep 30"], timeout="1")
        self.assertEqual(code, 1)
        self.assertIn("no answer within", out)

    def test_corrupted_boot_passes_when_verity_fails_and_the_vm_reboots(self):
        code, out, _ = self.run_boot([*VERITY_PANIC.split("\n"), "exit"], "--corrupt", "root")
        self.assertEqual(code, 0, out)
        self.assertIn("flipped one byte", out)

    def test_second_corrupted_boot_compares_offsets(self):
        with tempfile.TemporaryDirectory() as d:
            first = pathlib.Path(d) / "serial-corrupt-root.log"
            first.write_text(VERITY_PANIC)
            code, out, _ = self.run_boot([*VERITY_PANIC.split("\n"), "exit"], "--corrupt", "hash", "--offset-differs-from", str(first))
            self.assertEqual(code, 1)
            self.assertIn("same kernel offset", out)
            # boot-run.sh boots a third time on a result with this and nothing
            # else wrong, by its own words.
            again = re.search(r"grep -q '([^']*two panicking[^']*)'", (SCRIPTS / "boot-run.sh").read_text()).group(1)
            line = next(l for l in out.splitlines() if l.startswith("boot-result: "))
            self.assertRegex(line, again)
            self.assertNotRegex(line.replace('(K12)"]', '(K12)", "another"]'), again)
            self.assertEqual(json.loads(line.removeprefix("boot-result: "))["kernel_offsets"], ["0x2a600000"])
            first.write_text(VERITY_PANIC.replace("0x2a600000", "0x13e00000"))
            code, out, _ = self.run_boot([*VERITY_PANIC.split("\n"), "exit"], "--corrupt", "hash", "--offset-differs-from", str(first))
            self.assertEqual(code, 0, out)

    def test_offset_comparison_needs_a_corrupted_boot_and_a_log(self):
        with tempfile.TemporaryDirectory() as d:
            first = pathlib.Path(d) / "serial-corrupt-root.log"
            with self.assertRaises(SystemExit):
                self.run_boot(["exit"], "--corrupt", "hash", "--offset-differs-from", str(first))
            first.write_text(VERITY_PANIC)
            with self.assertRaises(SystemExit):
                self.run_boot(["exit"], "--offset-differs-from", str(first))

    def test_corrupted_boot_with_eio_and_a_mount_panic_fails(self):
        code, out, _ = self.run_boot([*VERITY_EIO.split("\n"), "exit"], "--corrupt", "root")
        self.assertEqual(code, 1)
        self.assertIn("VFS", out)

    def test_clean_boot_fails_if_qemu_exits_after_ready(self):
        code, out, _ = self.run_boot([*HEALTHY.split("\n"), READY, "exit"])
        self.assertEqual(code, 1)
        self.assertIn("qemu exited after the ready line", out)

    def test_clean_boot_fails_on_a_later_emergency_record(self):
        late = READY.replace('"up"', '"emergency"')
        with mock.patch.object(bi, "SETTLE", 2):
            code, out, _ = self.run_boot([*HEALTHY.split("\n"), DROP, READY, "sleep 0.3", late, "sleep 30"])
        self.assertEqual(code, 1)
        self.assertIn("init state", out)

    def test_corrupted_boot_fails_if_the_vm_does_not_reboot(self):
        with mock.patch.object(bi, "REBOOT_WAIT", 1):
            code, out, _ = self.run_boot([*VERITY_PANIC.split("\n"), "sleep 30"], "--corrupt", "hash")
        self.assertEqual(code, 1)
        self.assertIn("did not reboot", out)

    def test_powerdown_passes_when_the_button_powers_the_vm_off(self):
        after = [PRESSED, SYNCED, POWERED_OFF, "[   12.0] reboot: Power down", "exit"]
        code, out, log = self.run_boot([*HEALTHY.split("\n"), BUTTON_FOUND, DROP, READY, "await powerdown", *after], "--powerdown")
        self.assertEqual(code, 0, out)
        self.assertIn(POWERED_OFF, log)

    def test_powerdown_fails_if_the_vm_keeps_running(self):
        with mock.patch.object(bi, "POWERDOWN_WAIT", 1):
            code, out, _ = self.run_boot([*HEALTHY.split("\n"), BUTTON_FOUND, DROP, READY, "await powerdown", "sleep 30"],
                                         "--powerdown")
        self.assertEqual(code, 1)
        self.assertIn("did not power off", out)

    def test_powerdown_fails_if_the_init_never_comes_up(self):
        code, out, _ = self.run_boot(["sleep 30"], "--powerdown", timeout="1")
        self.assertEqual(code, 1)
        self.assertIn("no answer within", out)

    def test_services_pass_when_the_probes_behave_and_the_vm_powers_off(self):
        after = [*SERVICES_AFTER, SYNCED, SERVICES_OFF, "[   12.0] reboot: Power down", "exit"]
        code, out, _ = self.run_boot([*HEALTHY.split("\n"), BUTTON_FOUND, USAGE, PLANTED, CREDENTIAL, SWITCH_OFF, WRITER_BLOCK, DROP, *FAULT_HOOK, *LAUNCHER_DROPS, *LAUNCHER_FDS, *LAUNCHER_FAULT, *BAD_STARTS, *LAUNCHER_STEPS, READY, *SERVICES_BEFORE,
                                      "await powerdown", PRESSED, *after], "--services")
        self.assertEqual(code, 0, out)

    def test_services_fail_if_the_probes_never_settle(self):
        with mock.patch.object(bi, "SERVICES_WAIT", 1):
            code, out, _ = self.run_boot([*HEALTHY.split("\n"), BUTTON_FOUND, DROP, READY, *SERVICES_BEFORE[:4], "sleep 30"],
                                         "--services")
        self.assertEqual(code, 1)
        self.assertIn("was not waiting after two restarts", out)

    def test_shell_passes_when_the_typed_request_powers_the_vm_off(self):
        after = [ASKED, SYNCED, POWERED_OFF, "[   12.0] reboot: Power down", "exit"]
        code, out, log = self.run_boot([*SHELL_BOOT, "prompt nl-shell$ ", "await typed", *after], "--shell")
        self.assertEqual(code, 0, out)
        self.assertIn("nl-shell$ printf p > /run/ninelives/init/request\n", log)

    def test_shell_fails_without_a_prompt(self):
        with mock.patch.object(bi, "SERVICES_WAIT", 1):
            code, out, _ = self.run_boot([*SHELL_BOOT, "sleep 30"], "--shell")
        self.assertEqual(code, 1)
        self.assertIn("prompt within", out)

    def test_shell_fails_if_the_request_does_not_power_off(self):
        with mock.patch.object(bi, "POWERDOWN_WAIT", 1):
            code, out, _ = self.run_boot([*SHELL_BOOT, "prompt nl-shell$ ", "await typed", "sleep 30"], "--shell")
        self.assertEqual(code, 1)
        self.assertIn("did not power off within 1s of the request", out)

    def test_powerdown_and_corrupt_cannot_be_combined(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.run_boot(["sleep 30"], "--powerdown", "--corrupt", "root")

    def test_splash_boot_passes_when_the_screen_is_the_splash(self):
        screen = screen_with_splash(640, 480)
        code, out, _ = self.run_boot([*HEALTHY.split("\n"), DROP, READY, "await screendump", "sleep 30"],
                                     screen=ppm(*screen), splash="splash.png")
        self.assertEqual(code, 0, out)
        self.assertIn("screendump: 640 x 480", out)
        self.assertTrue(self.written.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_splash_boot_fails_on_a_wrong_screen(self):
        w, h, rgb = screen_with_splash(640, 480)
        black = (w, h, bytes(len(rgb)))
        code, out, _ = self.run_boot([*HEALTHY.split("\n"), DROP, READY, "await screendump", "sleep 30"],
                                     screen=ppm(*black), splash="splash.png")
        self.assertEqual(code, 1)
        self.assertIn("pixels differ", out)
        self.assertIsNotNone(self.written, "the screendump is kept for a look even when it fails")

    def test_splash_boot_needs_the_ready_line(self):
        code, out, _ = self.run_boot(["sleep 30"], timeout="1", splash="splash.png")
        self.assertEqual(code, 1)
        self.assertIn("no answer within", out)

    def test_splash_boot_is_x86_64_only(self):
        with self.assertRaisesRegex(SystemExit, "x86_64 only"):
            self.run_boot(["sleep 30"], "--arch", "aarch64", splash="splash.png")

    def test_corrupted_boot_fails_if_the_init_comes_up(self):
        code, out, _ = self.run_boot([*HEALTHY.split("\n"), READY, "sleep 30"], "--corrupt", "root")
        self.assertEqual(code, 1)
        self.assertIn("ready on a corrupted image", out)


if __name__ == "__main__":
    unittest.main()


# The issuer image's boot: each provisioning partition opened for its own
# service, each service exiting 75 (waiting for the ceremony's answer) and
# started again after its backoff, each block on the console, then the
# power button.
ISSUER_OPENED = rec("booting", service="nl-issuer", step="config partition", result="opened")
PEOPLE_OPENED = rec("booting", service="nl-people", step="config partition", result="opened")
PTP_GIVEN = rec("booting", step="ptp device", result="given")
FP = "fingerprint 0a1b-2c3d-4e5f-6789-abcd-ef01-2345-6789"


def block_recs(service: str, header: str, mono_ms: int) -> list[str]:
    return [rec("up", service=service, step="provisioning", line=n, block=text, mono_ms=mono_ms)
            for n, text in enumerate([header, "A" * 64, "AAAA", FP], start=1)]


ISSUER_BLOCK = block_recs("nl-issuer", "nl-issuer provisioning block v1", 3051)
PEOPLE_BLOCK = block_recs("nl-people", "nl-people provisioning block v1", 3052)


def waits(name: str) -> list[str]:
    return [svc(name, "starting", 3000), svc(name, "running", 3010),
            svc(name, "exited", 3050, code=75), svc(name, "backoff", 3050, delay_ms=1000),
            svc(name, "starting", 4050), svc(name, "running", 4060),
            svc(name, "exited", 4100, code=75), svc(name, "backoff", 4100, delay_ms=2000)]


ISSUER_BEFORE = waits("nl-issuer")
PEOPLE_BEFORE = waits("nl-people")
# At the stop the init records each service it stops, serving, which never
# started, as `stopped`.
ISSUER_STOPPED = [svc("nl-issuer", "stopped", 9000, machine="stopping"),
                  svc("nl-issuer-serve", "stopped", 9000, machine="stopping"),
                  svc("nl-people", "stopped", 9000, machine="stopping"),
                  svc("nl-people-serve", "stopped", 9000, machine="stopping")]
ISSUER_LOG = "\n".join([HEALTHY, BUTTON_FOUND, PTP_GIVEN, ISSUER_OPENED, PEOPLE_OPENED, DROP, READY,
                        *ISSUER_BEFORE[:3], *ISSUER_BLOCK, *ISSUER_BEFORE[3:],
                        *PEOPLE_BEFORE[:3], *PEOPLE_BLOCK, *PEOPLE_BEFORE[3:],
                        PRESSED, *ISSUER_STOPPED, SYNCED, POWERED_OFF, "[   12.0] reboot: Power down"])


class IssuerVerdicts(unittest.TestCase):
    def test_provisioning_waits_and_retries_and_the_machine_powers_off(self):
        self.assertEqual(bi.verdict(ISSUER_LOG, "issuer"), [])

    def test_settled_after_two_exits_of_each_with_both_blocks(self):
        self.assertFalse(bi.issuer_settled("\n".join([PTP_GIVEN, READY, *ISSUER_BEFORE[:4]])))
        self.assertFalse(bi.issuer_settled("\n".join([PTP_GIVEN, READY, *ISSUER_BEFORE, *ISSUER_BLOCK])))
        both = [*ISSUER_BEFORE, *ISSUER_BLOCK, *PEOPLE_BEFORE]
        self.assertFalse(bi.issuer_settled("\n".join([PTP_GIVEN, READY, *both])))
        self.assertTrue(bi.issuer_settled("\n".join([PTP_GIVEN, READY, *both, *PEOPLE_BLOCK])))
        # The host's word for its RTC is a clock too, so the blocks must show.
        vouched = rec("booting", step="host clock", result="vouched for")
        self.assertFalse(bi.issuer_settled("\n".join([vouched, READY, *both])))
        self.assertTrue(bi.issuer_settled("\n".join([vouched, READY, *both, *PEOPLE_BLOCK])))
        # Without the hypervisor's clock no block can show: the exits are enough.
        self.assertTrue(bi.issuer_settled("\n".join([READY, *ISSUER_BEFORE, *PEOPLE_BEFORE])))

    def test_each_partition_must_be_opened_for_its_own_service(self):
        errors = bi.verdict(ISSUER_LOG.replace(ISSUER_OPENED + "\n", ""), "issuer")
        self.assertTrue(any("no config partition record for nl-issuer" in e for e in errors), errors)
        errors = bi.verdict(ISSUER_LOG.replace(PEOPLE_OPENED + "\n", ""), "issuer")
        self.assertTrue(any("no config partition record for nl-people" in e for e in errors), errors)
        missing = rec("booting", service="nl-people", step="config partition: not found", error=2)
        errors = bi.verdict(ISSUER_LOG.replace(PEOPLE_OPENED, missing), "issuer")
        self.assertTrue(any("ninelives-people was not opened for nl-people" in e for e in errors), errors)
        errors = bi.verdict(ISSUER_LOG.replace(ISSUER_OPENED, rec("booting", service="nl-issuer",
                                                                  step="config partition", error=22)), "issuer")
        self.assertTrue(any("ninelives-config was not opened for nl-issuer" in e for e in errors), errors)

    def test_provisioning_must_exit_75_and_be_retried(self):
        log = ISSUER_LOG.replace('"code":75', '"code":78', 1)
        errors = bi.verdict(log, "issuer")
        self.assertTrue(any("nl-issuer exited with 78, not 75" in e for e in errors), errors)
        log = ISSUER_LOG
        for line in PEOPLE_BEFORE[3:]:
            log = log.replace(line + "\n", "")
        errors = bi.verdict(log, "issuer")
        self.assertTrue(any("nl-people exited 1 times before the stop" in e for e in errors), errors)

    def test_a_signal_at_the_stop_is_not_an_exit_code(self):
        log = ISSUER_LOG.replace(PRESSED, PRESSED + "\n" + svc("nl-people", "exited", 9000, machine="stopping", signal=15))
        self.assertEqual(bi.verdict(log, "issuer"), [])

    def test_serving_must_not_start_before_provisioning_exits_0(self):
        for serve in ("nl-issuer-serve", "nl-people-serve"):
            log = ISSUER_LOG.replace(PRESSED, svc(serve, "starting", 5000) + "\n" + PRESSED)
            errors = bi.verdict(log, "issuer")
            self.assertTrue(any(f"{serve} started before provisioning exited 0" in e for e in errors), errors)

    def test_each_block_must_be_on_the_console_whole_under_its_own_header(self):
        for drop in (ISSUER_BLOCK, PEOPLE_BLOCK):
            log = ISSUER_LOG
            for line in drop:
                log = log.replace(line + "\n", "")
            errors = bi.verdict(log, "issuer")
            self.assertTrue(any("no provisioning block on the console" in e for e in errors), errors)
        # A line lost, the fingerprint missing, or the other's header.
        log = ISSUER_LOG.replace(PEOPLE_BLOCK[1] + "\n", "")
        self.assertTrue(any("not on the console whole" in e for e in bi.verdict(log, "issuer")))
        log = ISSUER_LOG.replace(PEOPLE_BLOCK[3] + "\n", "")
        self.assertTrue(any("not on the console whole" in e for e in bi.verdict(log, "issuer")))
        swapped = block_recs("nl-people", "nl-issuer provisioning block v1", 3052)
        log = ISSUER_LOG
        for old, new in zip(PEOPLE_BLOCK, swapped):
            log = log.replace(old, new)
        self.assertTrue(any("nl-people: its provisioning block is not on the console whole" in e
                            for e in bi.verdict(log, "issuer")))

    def test_without_the_hypervisor_s_clock_no_block_is_asked_for(self):
        log = ISSUER_LOG.replace(PTP_GIVEN + "\n", "")
        for line in (*ISSUER_BLOCK, *PEOPLE_BLOCK):
            log = log.replace(line + "\n", "")
        self.assertEqual(bi.verdict(log, "issuer"), [])

    def test_the_copy_holds_each_request_on_its_own_partition(self):
        import tempfile
        tmp = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        image, dest = tmp / "issuer.raw", tmp / "copy.raw"
        mib = 1 << 20
        image.write_bytes(bytes(8 * mib))
        parts = [{"name": "esp", "offset": mib, "size": mib},
                 {"name": "ninelives-config", "offset": 3 * mib, "size": mib},
                 {"name": "ninelives-people", "offset": 5 * mib, "size": mib}]
        with mock.patch.object(bi.check_image, "read_gpt", return_value=parts):
            bi.provisioned_copy(image, dest)
            data = dest.read_bytes()
            self.assertEqual(data[3 * mib:3 * mib + 8], b"NLISSU01")
            self.assertEqual(data[5 * mib:5 * mib + 8], b"NLPEOU01")
            self.assertEqual(data[:3 * mib], bytes(3 * mib))
            self.assertEqual(image.read_bytes(), bytes(8 * mib), "the image itself is left alone")
        for broken in ([p for p in parts if p["name"] != "ninelives-people"],
                       parts + [{"name": "ninelives-people", "offset": 6 * mib, "size": mib}],
                       [{**p, "size": mib - 512} if p["name"] == "ninelives-config" else p for p in parts]):
            with mock.patch.object(bi.check_image, "read_gpt", return_value=broken):
                with self.assertRaises(SystemExit):
                    bi.provisioned_copy(image, tmp / "broken.raw")
    def test_a_refused_block_fails(self):
        bad = rec("up", service="nl-issuer", step="provisioning", result="block malformed")
        errors = bi.verdict(ISSUER_LOG.replace(PRESSED, bad + "\n" + PRESSED), "issuer")
        self.assertTrue(any("provisioning block was refused" in e for e in errors), errors)


class PoolVerdicts(unittest.TestCase):
    """probe-pool (0017): both its checking instances must exit 0."""

    def test_a_second_instance_that_fails_is_reported_by_its_bits(self):
        second = svc("probe-pool", "exited", 4800, code=0)
        self.assertIn(second, SERVICES)
        log = SERVICES.replace(second, svc("probe-pool", "exited", 4800, code=32))
        self.assertIn("probe-pool: its second instance exited", "\n".join(bi.verdict(log, "services")))
        self.assertTrue(any("could not stop it" in e for e in bi.verdict(log, "services")))

    def test_a_first_instance_that_fails_is_reported_by_its_bits(self):
        first = svc("probe-pool", "exited", 3700, code=0)
        log = SERVICES.replace(first, svc("probe-pool", "exited", 3700, code=12))
        errors = "\n".join(bi.verdict(log, "services"))
        self.assertIn("a checking child exited", errors)
        self.assertIn("a start its launcher must refuse was not", errors)

    def test_not_settled_or_passed_before_the_second_exit(self):
        before = [l for l in SERVICES_BEFORE if "probe-pool" not in l or '"mono_ms":4' not in l and '"mono_ms":6' not in l]
        self.assertFalse(bi.services_settled("\n".join([READY, *before])))
        second = svc("probe-pool", "exited", 4800, code=0)
        errors = bi.verdict(SERVICES.replace(second + "\n", ""), "services")
        self.assertIn("probe-pool: exited 1 times, not twice: its second instance never finished", errors)


sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import test_boot_ntp as tn  # noqa: E402  (pcap and frame builders)

HOUR_MS = 3_600_000
T0 = 1_800_000_000_000


def clocked(mono: int, wall: int, **fields) -> str:
    """An init record with both clocks, as the init writes them."""
    import json
    body = {"v": 1, "boot": "0f6c2a3e-6d3c-4c58-9c55-6a4b1f3e2d10", "mono_ms": mono, "wall_ms": wall, "machine": "up", **fields}
    return "ninelives-init " + json.dumps(body, separators=(",", ":"))


def steady(seconds: int = 60, offset_ms: int = 0, every: int = 5) -> list[tuple[int, int, int]]:
    """Samples of a guest whose wall clock is offset_ms from the host's and never steps."""
    return [(T0 + s * 1000, 3000 + s * 1000, T0 + s * 1000 + offset_ms) for s in range(0, seconds + 1, every)]


GOOD_CAPTURE = {"frames": 6, "guest_seen": 1, "to_guest": 2, "from_guest": [], "dhcp_asked": 1, "dhcp_answered": 1}


class ClockWatchFeed(unittest.TestCase):
    def test_each_read_gives_its_newest_whole_record(self):
        w = bi.ClockWatch()
        first = clocked(1000, T0 + 1000)
        second = clocked(1500, T0 + 1500, step="x")
        w.feed(f"[  0.1] kernel\r\n{first}\r\n{second}\r\n", T0 + 1600)
        self.assertEqual(w.samples, [(T0 + 1600, 1500, T0 + 1500)])
        # Nothing new: no sample. A record not yet ended by its newline waits.
        third = clocked(9000, T0 + 9000)
        log = f"[  0.1] kernel\r\n{first}\r\n{second}\r\n{third[:30]}"
        w.feed(log, T0 + 9100)
        self.assertEqual(len(w.samples), 1)
        w.feed(log[:-30] + third + "\r\n", T0 + 9200)
        self.assertEqual(w.samples[-1], (T0 + 9200, 9000, T0 + 9000))

    def test_lines_without_clocks_give_no_sample(self):
        w = bi.ClockWatch()
        w.feed("ninelives-init {\"v\":1,\"mono_ms\":5,\"wall_ms\":null}\nplain text 'mono_ms':1\n" + BANNER + "\n", T0)
        self.assertEqual(w.samples, [])


class NtpVerdicts(unittest.TestCase):
    def test_a_guest_that_kept_the_host_s_time_passes(self):
        self.assertEqual(bi.ntp_errors("", steady(offset_ms=-800), [], GOOD_CAPTURE), [])
        self.assertEqual(bi.clock_errors(steady(offset_ms=bi.CLOCK_BOUND_MS)), [])

    def test_a_clock_that_jumped_toward_the_server_fails(self):
        samples = steady()
        samples[6:] = [(h, m, w + HOUR_MS) for h, m, w in samples[6:]]
        errors = bi.clock_errors(samples)
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("+3600.0 s off this host's at a record read 30 s into the boot", errors[0])
        self.assertIn("toward the rogue NTP server's +3600 s", errors[0])
        self.assertIn("moved 3600.0 s against its monotonic clock", errors[1])

    def test_one_record_that_lost_digits_on_the_serial_line_is_passed_over(self):
        lost = steady()
        host, mono, wall = lost[4]
        lost[4] = (host, mono, wall // 100_000)
        self.assertEqual(bi.ntp_errors("", lost, [], GOOD_CAPTURE), [])
        self.assertEqual(len(bi.undamaged(lost)), len(lost) - 1)
        # Two in a row, the last one, or a clock that stays where it was moved
        # to are no such thing.
        for wrong in ([4, 5], [len(lost) - 1], range(4, len(lost))):
            moved = steady()
            for i in wrong:
                host, mono, wall = moved[i]
                moved[i] = (host, mono, wall + HOUR_MS)
            self.assertNotEqual(bi.ntp_errors("", moved, [], GOOD_CAPTURE), [], wrong)

    def test_a_clock_slewed_off_without_a_step_fails_on_the_offset(self):
        samples = [(h, m, w + i * 4000) for i, (h, m, w) in enumerate(steady())]
        errors = bi.clock_errors(samples)
        self.assertTrue(any("off this host's" in e for e in errors), errors)
        self.assertFalse(any("toward" in e for e in errors), errors)

    def test_a_clock_that_started_an_hour_off_fails_without_a_step(self):
        errors = bi.clock_errors(steady(offset_ms=HOUR_MS))
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("toward the rogue NTP server", errors[0])

    def test_a_clock_far_off_the_other_way_is_not_called_the_server_s(self):
        errors = bi.clock_errors(steady(offset_ms=-HOUR_MS))
        self.assertIn("-3600.0 s off", errors[0])
        self.assertNotIn("toward", errors[0])

    def test_too_short_a_look_fails(self):
        self.assertIn("read 0 times over 0 s", bi.clock_errors([])[0])
        self.assertIn("read 1 times", bi.clock_errors(steady()[:1])[0])
        self.assertIn("over 25 s, not over the 30 s", bi.clock_errors(steady(25))[0])

    def test_any_packet_at_the_server_fails(self):
        asked = {"event": "request", "from": "127.0.0.1:40000", "bytes": 48, "mode": 3, "answered": True}
        errors = bi.ntp_errors("", steady(), [asked], GOOD_CAPTURE)
        self.assertEqual(errors, ["the rogue NTP server got a packet from 127.0.0.1:40000 (mode 3, 48 bytes): "
                                  "something in the guest asked it"])
        junk = {"event": "request", "from": "127.0.0.1:40001", "bytes": 5, "mode": None, "answered": False}
        self.assertEqual(len(bi.ntp_errors("", steady(), [asked, junk], GOOD_CAPTURE)), 2)

    def test_the_capture_must_show_the_guest_and_the_pushes(self):
        self.assertIn("no capture of the guest's NIC: nothing shows the guest was on the test network",
                      bi.ntp_errors("", steady(), [], None))
        unseen = {**GOOD_CAPTURE, "guest_seen": 0}
        self.assertIn("the capture never shows the guest on the test network as 10.77.0.10: the NTP check proves nothing",
                      bi.ntp_errors("", steady(), [], unseen))
        unpushed = {**GOOD_CAPTURE, "to_guest": 0}
        self.assertIn("none of the rogue NTP server's pushed packets reached the guest's NIC",
                      bi.ntp_errors("", steady(), [], unpushed))

    def test_an_ntp_packet_from_the_guest_fails(self):
        sent = {**GOOD_CAPTURE, "from_guest": ["10.77.0.10:40000 -> 10.77.0.1:123"]}
        self.assertEqual(bi.ntp_errors("", steady(), [], sent),
                         ["the guest sent an NTP packet: 10.77.0.10:40000 -> 10.77.0.1:123"])

    def test_chronyd_must_stay_up_on_the_hypervisor_s_clock(self):
        given = rec("booting", step="ptp device", result="given")
        up = svc("time", "running", 3000)
        down = svc("time", "exited", 9000, "stopping", signal=15)
        self.assertEqual(bi.time_service("\n".join([given, up, down])), (True, []))
        ended = svc("time", "exited", 3010, code=1)
        self.assertIn("ended while the machine was up", bi.time_service("\n".join([given, up, ended]))[1][0])
        self.assertIn("never ran", bi.time_service(given)[1][0])
        # Under TCG there is no such clock, and the init does not start it.
        absent = rec("booting", step="ptp device", result="absent")
        self.assertEqual(bi.time_service(absent), (False, []))
        self.assertIn("started without the hypervisor's clock", bi.time_service("\n".join([absent, up]))[1][0])

    def test_a_clock_breach_record_fails(self):
        breach = rec("up", step="clock", result="step", clock_ms=HOUR_MS)
        errors = bi.ntp_errors("\n".join([READY, breach]), steady(), [], GOOD_CAPTURE)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("the init recorded a clock breach", errors[0])

    def test_a_guest_without_a_lease_fails(self):
        for missing, text in (("dhcp_asked", "no DHCP request from the guest"), ("dhcp_answered", "no answer")):
            errors = bi.ntp_errors("", steady(), [], {**GOOD_CAPTURE, missing: 0})
            self.assertEqual(len(errors), 1, errors)
            self.assertIn(text, errors[0])

    def test_the_capture_s_summary_feeds_the_verdict(self):
        capture = bi.boot_ntp.summary(tn.pcap(tn.GOOD), f"{bi.NIC_MAC_PREFIX}{bi.NTP_GUEST:02x}", f"{bi.NTP_NETWORK}.{bi.NTP_GUEST}")
        self.assertEqual(bi.ntp_errors("", steady(), [], capture), [])


class NtpQemu(unittest.TestCase):
    ARGS = ("qemu", "tcg", pathlib.Path("i.raw"), pathlib.Path("c"), pathlib.Path("v"), pathlib.Path("/w/s.log"), True)

    def test_the_user_network_nic_its_forward_and_its_capture(self):
        self.assertNotIn("-netdev", bi.qemu_command(*self.ARGS))
        cmd = bi.qemu_command(*self.ARGS, user_net=(10, 41234, pathlib.Path("/w/s.pcap")))
        self.assertEqual(cmd[cmd.index("-netdev") + 1],
                         "user,id=net0,net=10.77.0.0/24,host=10.77.0.1,dhcpstart=10.77.0.10,ipv6=off,"
                         "hostfwd=udp:127.0.0.1:41234-10.77.0.10:123")
        self.assertEqual(cmd[cmd.index("-device", cmd.index("-netdev")) + 1], "virtio-net-pci,netdev=net0,mac=52:54:00:4e:4c:0a,romfile=")
        self.assertEqual(cmd[cmd.index("-object") + 1], "filter-dump,id=dump0,netdev=net0,file=/w/s.pcap")
        # The MAC is one the test image's network service gives an address.
        self.assertTrue(cmd[cmd.index("-device", cmd.index("-netdev")) + 1].endswith(bi.NIC_MAC_PREFIX + "0a,romfile="))

    def test_one_nic_at_most(self):
        with self.assertRaises(ValueError):
            bi.qemu_command(*self.ARGS, nic=("nltap11", 11), user_net=(10, 1, pathlib.Path("/w/p")))

    def test_rogue_ntp_is_only_for_the_services_boot(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            argv = ["boot_image.py", "--image", str(d / "i.raw"), "--ovmf-code", str(d / "c"), "--ovmf-vars", str(d / "v"),
                    "--log", str(d / "s.log"), "--accel", "tcg", "--powerdown", "--rogue-ntp"]
            with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as e:
                bi.main()
        self.assertIn("--rogue-ntp is part of the test image's --services boot", str(e.exception))


class NtpRun(unittest.TestCase):
    """The --services boot with --rogue-ntp against the fake qemu: the server
    on a free port, a short watch, and the fake's records stamped with this
    host's clock."""

    run_boot = Run.run_boot

    def boot(self, script: list[str], capture: bytes | None):
        with mock.patch.object(bi, "NTP_LISTEN", ("127.0.0.1", 0)), mock.patch.object(bi, "NTP_WATCH_S", 1):
            return self.run_boot(script, "--services", "--rogue-ntp", capture=capture)

    def script(self, wall: str = "@WALL@") -> list[str]:
        late = clocked(9000, 0).replace('"wall_ms":0', f'"wall_ms":{wall}')
        after = [*SERVICES_AFTER, SYNCED, late, SERVICES_OFF, "[   12.0] reboot: Power down", "exit"]
        boot = [l.replace("1763500000000", "@WALL@") for l in (DROP, READY)]
        return [*HEALTHY.split("\n"), BUTTON_FOUND, USAGE, PLANTED, CREDENTIAL, SWITCH_OFF, WRITER_BLOCK, boot[0],
                *FAULT_HOOK, *LAUNCHER_DROPS, *LAUNCHER_FDS, *LAUNCHER_FAULT, *BAD_STARTS, *LAUNCHER_STEPS, boot[1],
                *SERVICES_BEFORE, "await powerdown", PRESSED, "sleep 1.5", *after]

    def test_a_guest_the_server_could_not_move_passes(self):
        code, out, _ = self.boot(self.script(), tn.pcap(tn.GOOD))
        self.assertEqual(code, 0, out)
        result = json.loads(next(l for l in out.splitlines() if l.startswith("boot-result: "))[len("boot-result: "):])
        self.assertEqual(result["ntp"]["requests"], 0)
        self.assertEqual((result["ntp"]["guest_seen"], result["ntp"]["to_guest"]), (1, 2))
        self.assertLess(abs(result["ntp"]["worst_offset_ms"]), bi.CLOCK_BOUND_MS)
        self.assertIn('"event": "listening"', self.ntp_log)
        self.assertIn("-netdev", out)

    def test_a_guest_that_followed_the_server_fails(self):
        code, out, _ = self.boot(self.script(wall=str(int(time.time() * 1000) + HOUR_MS)), tn.pcap(tn.GOOD))
        self.assertEqual(code, 1)
        self.assertIn("toward the rogue NTP server's +3600 s", out)

    def test_no_capture_fails(self):
        code, out, _ = self.boot(self.script(), None)
        self.assertEqual(code, 1)
        self.assertIn("nothing shows the guest was on the test network", out)


class CpuMitigations(unittest.TestCase):
    """S17 (#61): hardened/cloud boot check fails if CPU vulnerabilities report Vulnerable."""

    def test_mitigated_and_not_affected_lines_pass(self):
        log = "\n".join([
            "init probe inspect: cpu vulnerability meltdown: Not affected",
            "init probe inspect: cpu vulnerability spectre_v2: Mitigation: Enhanced / Automatic IBRS",
            "init probe inspect: cpu vulnerability l1tf: Mitigation: PTE Inversion; VMX: conditional cache flushes, SMT vulnerable",
            "init probe inspect: cpu vulnerabilities: 3 reported, 0 vulnerable (strict)",
        ])
        self.assertEqual(bi.cpu_vulnerability_errors(log), [])

    def test_vulnerable_or_no_microcode_or_missing_report_fails(self):
        self.assertIn("no CPU vulnerability report lines", bi.cpu_vulnerability_errors("")[0])
        log = "\n".join([
            "init probe inspect: cpu vulnerability meltdown: Not affected",
            "init probe inspect: cpu vulnerability mds: Vulnerable: Clear CPU buffers attempted, no microcode",
            "init probe inspect: cpu vulnerability srbds: Mitigation: TSX disabled; no microcode",
        ])
        errors = bi.cpu_vulnerability_errors(log)
        self.assertEqual(len(errors), 2, errors)
        self.assertIn("mds", errors[0])
        self.assertIn("srbds", errors[1])

    def test_strict_cpu_requires_services_mode(self):
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            argv = ["boot_image.py", "--image", str(d / "i.raw"), "--ovmf-code", str(d / "c"), "--ovmf-vars", str(d / "v"),
                    "--log", str(d / "s.log"), "--accel", "tcg", "--powerdown", "--strict-cpu"]
            with mock.patch.object(sys, "argv", argv), self.assertRaises(SystemExit) as e:
                bi.main()
        self.assertIn("--strict-cpu is part of the test image's --services boot", str(e.exception))

    def test_first_boot_nts_clock_breach_records_fail_ntp_errors(self):
        for result in ("step before build", "step past forward bound"):
            breach = rec("up", step="clock", result=result, clock_ms=HOUR_MS)
            errors = bi.ntp_errors("\n".join([READY, breach]), steady(), [], GOOD_CAPTURE)
            self.assertEqual(len(errors), 1, (result, errors))
            self.assertIn("the init recorded a clock breach", errors[0])

