"""The fault tests' verdicts and their two boots against a fake qemu."""
import contextlib
import io
import json
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import boot_image as bi  # noqa: E402
import fault_image as fi  # noqa: E402
from test_boot_image import BUTTON_FOUND, DROP, HEALTHY, POWERED_OFF, PRESSED, READY, SYNCED, rec  # noqa: E402


def previous(result: str, count: int | None, machine: str = "booting") -> str:
    fields = {"step": "previous shutdown", "result": result}
    if count is not None:
        fields["boot_count"] = count
    return rec(machine, **fields)


DEAF_RUNNING = rec("up", service="probe-deaf", state="running")
WRITER_RUNNING = rec("up", service="probe-writer", state="running")
WRITER_EXITED = rec("stopping", service="probe-writer", state="exited", code=0)
DEAF_KILLED = rec("stopping", service="probe-deaf", state="killed", signal=9)
SHUTDOWN = rec("stopping", step="shutdown", result="forced", killed=["probe-deaf"])
POWER_DOWN = "[   12.0] reboot: Power down"


def boot(prev: str, switch: str = "none", block: str = "missing") -> list[str]:
    """A boot up to its ready line and a running probe-deaf and probe-writer, with what it read off the
    fault switch and what it found of probe-writer's block."""
    return [*HEALTHY.split("\n"), BUTTON_FOUND, DROP, rec("booting", step=bi.SWITCH, result=switch),
            rec("booting", step=bi.WRITER_BLOCK, result=block), prev, READY, DEAF_RUNNING, WRITER_RUNNING]


CUT_FIRST = [*boot(previous("none", 1)), "await powerdown", PRESSED, "hang"]
OFF_FIRST = [*boot(previous("none", 1)), "await powerdown", PRESSED, WRITER_EXITED, DEAF_KILLED, SHUTDOWN, SYNCED,
             POWERED_OFF,
             POWER_DOWN, "exit"]
FILLED = rec("up", service="probe-fill", state="exited", code=0)
FULL_FIRST = [*boot(previous("none", 1)), FILLED, *OFF_FIRST[len(boot(previous("none", 1))):]]


FLOOD_DONE = rec("up", step=fi.FLOOD_DONE, result="done")
FLOODED = rec("up", service="probe-flood", state="exited", code=0)
FLOOD_FIRST = [*boot(previous("none", 1), "records-flood"), FLOOD_DONE, FLOODED,
               *OFF_FIRST[len(boot(previous("none", 1))):]]


def fired(action: str, result: str = "ok") -> str:
    return rec("up", step=fi.FIRE, action=action, result=result)


INIT_PANIC = ('ninelives-init {"v":1,"mono_ms":9000,"panic":"panicked at src/host.rs:290:42:\\n'
              + fi.PANIC_MESSAGE + '"}')
KERNEL_PANIC = "[    9.1] Kernel panic - not syncing: Attempted to kill init! exitcode=0x00008600"
PANIC_FIRST = [*boot(previous("none", 1), "init-panic"), fired("panic"), INIT_PANIC, KERNEL_PANIC, "exit"]
SKIPPED = rec("stopping", step=fi.SKIPPED, result="skipped")
SKIP_FIRST = [*boot(previous("none", 1), "skip-sync"), "await powerdown", PRESSED, WRITER_EXITED, DEAF_KILLED, SHUTDOWN,
              SKIPPED, POWERED_OFF, POWER_DOWN, "exit"]
# PID 1's drop failed at its last step: the filter it kept from loading is
# recorded, the drop's own failure is the one reported, and the machine
# powers off from boot.
DROP_FAILED = rec("emergency", step=fi.DROP_FAILS, error=bi.STEP_FAILED)
DROP_FAIL_FIRST = [*HEALTHY.split("\n"), BUTTON_FOUND, rec("booting", step=bi.SWITCH, result="drop-fail"),
                   rec("booting", step=bi.WRITER_BLOCK, result="missing"), previous("none", 1),
                   rec("booting", step="drop: seccomp", result="not loaded", error="EACCES"), DROP_FAILED,
                   rec("stopping", step="shutdown", result="clean"), SYNCED, POWERED_OFF, POWER_DOWN, "exit"]
HANG_FIRST = [*boot(previous("none", 1), "loop-hang"), fired("hang"), "[   70.0] softdog: Initiating system reboot",
              "exit"]


def usage(action: str, files: int, size: int, service: str | None = None) -> str:
    fields = {"step": bi.USAGE, "action": action, "bytes": size, "files": files}
    if service:
        fields["service"] = service
    return rec("booting", **fields)


# What step 5 of the boot after the flood finds: both rotated, both within the bound.
ROTATED = [usage("records", 2, bi.RECORDS_FILE_MAX + 1000), usage("output", 2, 32 << 20, "probe-flood"),
           usage("output", 1, 4096, "probe-crash")]


def second(result: str, count: int | None = 2, found: list[str] | None = None, block: str = "found") -> list[str]:
    """The boot after a fault; found is what its step 5 records, before the ready line, and block what it
    found of probe-writer's block."""
    lines = boot(previous(result, count), block=block)
    at = lines.index(READY)
    return [*lines[:at], *(found or []), *lines[at:], "hang"]


# Each run of the fake is the next boot: it plays .script1, then .script2,
# and keeps its arguments beside them for the test to compare.
FAKE = """#!/usr/bin/env python3
import json, os, socket, sys, time
args = sys.argv[1:]
here = os.path.dirname(os.path.abspath(__file__))
n = len([f for f in os.listdir(here) if f.startswith("args")]) + 1
open(os.path.join(here, f"args{n}"), "w").write(json.dumps(args))
log = args[args.index("-serial") + 1][len("file:"):]
script = open(os.path.join(here, f"script{n}")).read().split("\\n")
server = socket.socket(socket.AF_UNIX)
server.bind(args[args.index("-qmp") + 1][len("unix:"):].split(",")[0])
server.listen(1)

def await_powerdown():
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
        if l == "exit":
            sys.exit(0)
        elif l == "hang":
            time.sleep(60)
        elif l == "await powerdown":
            await_powerdown()
        else:
            f.write(l + "\\r\\n"); f.flush()
"""


# The kernel's line for a host stall, as #364's run printed it.
STALL = "[    3.1] clocksource: Long readout interval, skipping watchdog check: cs_nsec: 1601970844 wd_nsec: 1601970216"


def cut_by_stall(script: list[str]) -> list[str]:
    """A first boot whose console stops in the middle of the emergency record, then shows the host's stall,
    and loses the records after it."""
    at = script.index(DROP_FAILED)
    return [*script[:at], DROP_FAILED[:len(DROP_FAILED) // 2], STALL, POWER_DOWN, "exit"]


class Verdicts(unittest.TestCase):
    def test_the_previous_shutdown_record_must_say_what_and_which_boot(self):
        log = "\n".join(boot(previous("unknown", 2)))
        self.assertEqual(fi.previous_errors(log, "unknown", 2), [])
        self.assertTrue(any("says 'unknown'" in e and "not 'clean'" in e for e in fi.previous_errors(log, "clean", 2)))
        self.assertTrue(any("boot_count 2, not 3" in e for e in fi.previous_errors(log, "unknown", 3)))

    def test_a_missing_or_doubled_record_fails(self):
        self.assertTrue(any("no 'previous shutdown'" in e for e in fi.previous_errors(HEALTHY, "none", 1)))
        log = "\n".join([previous("none", 1), previous("none", 1)])
        self.assertTrue(any("2 'previous shutdown' records" in e for e in fi.previous_errors(log, "none", 1)))

    def test_a_record_that_could_not_read_names_its_error(self):
        log = rec("booting", step="previous shutdown", result="not read", error=5)
        self.assertTrue(any("'not read' (5)" in e for e in fi.previous_errors(log, "unknown", 2)))

    def test_a_cut_after_the_shutdown_record_missed_the_shutdown(self):
        log = "\n".join([*boot(previous("none", 1)), PRESSED, SHUTDOWN])
        errors = fi.first_boot_errors(log, "power-cut", "cut")
        self.assertTrue(any("cut missed the shutdown" in e for e in errors), errors)

    def test_a_cut_while_stopping_is_not_itself_a_failure(self):
        log = "\n".join([*boot(previous("none", 1)), PRESSED, DEAF_KILLED])
        self.assertEqual(fi.first_boot_errors(log, "power-cut", "cut"), [])

    def test_a_first_boot_must_start_from_a_fresh_disk(self):
        log = "\n".join([*boot(previous("unknown", 4)), PRESSED])
        errors = fi.first_boot_errors(log, "power-cut", "cut")
        self.assertTrue(any("says 'unknown'" in e for e in errors), errors)
        self.assertTrue(any("boot_count 4, not 1" in e for e in errors), errors)

    def test_a_power_off_fault_needs_the_whole_ordered_shutdown(self):
        log = "\n".join(l for l in OFF_FIRST if l not in ("await powerdown", "exit"))
        self.assertEqual(fi.first_boot_errors(log, "power-off", "powered off"), [])
        errors = fi.first_boot_errors(log.replace(POWER_DOWN, ""), "power-off", "no power off")
        self.assertTrue(any("Power down" in e for e in errors), errors)
        self.assertTrue(any("no power-off" in e for e in errors), errors)

    def test_a_full_quota_must_be_probe_fills_and_the_records_still_written(self):
        log = "\n".join(l for l in FULL_FIRST if l not in ("await powerdown", "exit"))
        self.assertEqual(fi.first_boot_errors(log, "disk-full", "powered off"), [])
        errors = fi.first_boot_errors(log.replace(FILLED, rec("up", service="probe-fill", state="exited", code=5)),
                                      "disk-full", "powered off")
        self.assertTrue(any("not code 0" in e and "ENOSPC" not in e and "something other than EDQUOT" in e
                            and "more than 1 MiB short" in e for e in errors), errors)
        lost = rec("stopping", step="records write", error=122)
        errors = fi.first_boot_errors(log.replace(SHUTDOWN, lost + "\n" + SHUTDOWN), "disk-full", "powered off")
        self.assertTrue(any("could not write its records" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(FILLED + "\n", ""), "disk-full", "powered off")
        self.assertTrue(any("never exited" in e for e in errors), errors)

    def test_a_flood_needs_the_switch_read_the_flood_done_and_probe_floods_output_written(self):
        log = "\n".join(l for l in FLOOD_FIRST if l not in ("await powerdown", "exit"))
        self.assertEqual(fi.first_boot_errors(log, "flood", "powered off"), [])
        off = log.replace(rec("booting", step=bi.SWITCH, result="records-flood"),
                          rec("booting", step=bi.SWITCH, result="none"))
        errors = fi.first_boot_errors(off, "flood", "powered off")
        self.assertTrue(any("switch read 'none', not 'records-flood'" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(FLOOD_DONE + "\n", ""), "flood", "powered off")
        self.assertTrue(any("no done record" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(FLOODED, rec("up", service="probe-flood", state="exited", code=1)),
                                      "flood", "powered off")
        self.assertTrue(any("not code 0" in e and "less than it was told" in e for e in errors), errors)
        lost = rec("stopping", step="records write", error=28)
        errors = fi.first_boot_errors(log.replace(SHUTDOWN, lost + "\n" + SHUTDOWN), "flood", "powered off")
        self.assertTrue(any("could not write its records" in e for e in errors), errors)

    def test_a_switch_read_on_any_other_boot_fails(self):
        log = "\n".join(l for l in OFF_FIRST if l not in ("await powerdown", "exit"))
        on = log.replace(rec("booting", step=bi.SWITCH, result="none"),
                         rec("booting", step=bi.SWITCH, result="records-flood"))
        errors = fi.first_boot_errors(on, "power-off", "powered off")
        self.assertTrue(any("switch read 'records-flood', not 'none'" in e for e in errors), errors)
        errors = fi.second_boot_errors("\n".join(second("forced", 1, found=ROTATED)).replace(
            rec("booting", step=bi.SWITCH, result="none"), rec("booting", step=bi.SWITCH, result="unknown")), "flood")
        self.assertTrue(any("second boot: the fault switch read 'unknown'" in e for e in errors), errors)

    def test_after_a_flood_both_must_be_rotated_and_within_the_bound(self):
        self.assertEqual(fi.second_boot_errors("\n".join(second("forced", 1, found=ROTATED)), "flood"), [])
        once = [usage("records", 1, 4096), *ROTATED[1:]]
        errors = fi.second_boot_errors("\n".join(second("forced", 1, found=once)), "flood")
        self.assertTrue(any("the records: 1 files, not 2: it was never rotated" in e for e in errors), errors)
        big = [*ROTATED[:1], usage("output", 2, (32 << 20) + 1, "probe-flood")]
        errors = fi.second_boot_errors("\n".join(second("forced", 1, found=big)), "flood")
        self.assertTrue(any("probe-flood's output" in e and "more than" in e for e in errors), errors)
        errors = fi.second_boot_errors("\n".join(second("forced", 1, found=ROTATED[:1])), "flood")
        self.assertTrue(any("no record for probe-flood's output" in e for e in errors), errors)
        errors = fi.second_boot_errors("\n".join(second("forced", 1)), "flood")
        self.assertTrue(any("init usage: no record" in e for e in errors), errors)
        # The other faults leave the bound to the services test.
        self.assertEqual(fi.second_boot_errors("\n".join(second("forced")), "power-off"), [])

    def test_after_a_flood_the_count_starts_again(self):
        # The flood rotates the first boot's `previous shutdown` record, and
        # its count, out of the records: a count that went on would mean it
        # never rotated that far.
        errors = fi.second_boot_errors("\n".join(second("forced", 2, found=ROTATED)), "flood")
        self.assertTrue(any("boot_count 2, not 1" in e for e in errors), errors)

    def test_a_panic_needs_its_fire_its_panic_lines_and_a_reset_in_time(self):
        log = "\n".join(l for l in PANIC_FIRST if l != "exit")
        self.assertEqual(fi.first_boot_errors(log, "panic", "reset", seconds=11.0), [])
        errors = fi.first_boot_errors(log, "panic", "reset", seconds=16.0)
        self.assertTrue(any("more than 15 s" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(INIT_PANIC, ""), "panic", "reset", seconds=11.0)
        self.assertTrue(any("no panic line from the init" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(KERNEL_PANIC, ""), "panic", "reset", seconds=11.0)
        self.assertTrue(any("no kernel panic" in e for e in errors), errors)
        # The kernel's panic can cut into a record the console still held.
        torn = 'ninelives-init {"v":1,"mono_ms":9000,"machine":"up","service":"probe-crash'
        spliced = log.replace(KERNEL_PANIC, torn + KERNEL_PANIC.split("] ", 1)[1])
        self.assertEqual(fi.first_boot_errors(spliced, "panic", "reset", seconds=11.0), [])
        # An abort cannot end PID 1: it dies of a general protection fault.
        aborted = log.replace(KERNEL_PANIC, "traps: init[1] general protection fault ip:7dc4b2c9c507 in libc.so.6\n"
                              + KERNEL_PANIC.replace("0x00008600", "0x0000000b"))
        errors = fi.first_boot_errors(aborted, "panic", "reset", seconds=11.0)
        self.assertTrue(any("general protection fault" in e for e in errors), errors)
        self.assertTrue(any("does not show the init's exit" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(fired("panic"), fired("panic", "error")), "panic", "reset", seconds=11.0)
        self.assertTrue(any("records synced" in e for e in errors), errors)
        errors = fi.first_boot_errors(log, "panic", "no reset")
        self.assertTrue(any("no reset" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace('"result":"init-panic"', '"result":"unknown"'), "panic", "reset",
                                      seconds=11.0)
        self.assertTrue(any("switch read 'unknown', not 'init-panic'" in e for e in errors), errors)

    def test_a_hang_must_be_reset_by_the_watchdog_and_nothing_else(self):
        log = "\n".join(l for l in HANG_FIRST if l != "exit")
        self.assertEqual(fi.first_boot_errors(log, "hang", "reset", seconds=61.0), [])
        errors = fi.first_boot_errors(log, "hang", "reset", seconds=3.0)
        self.assertTrue(any("something else reset" in e for e in errors), errors)
        errors = fi.first_boot_errors(log, "hang", "reset", seconds=fi.WATCHDOG_S + fi.RESET_SLACK + 1)
        self.assertTrue(any("more than" in e for e in errors), errors)
        errors = fi.first_boot_errors(log + "\n" + KERNEL_PANIC, "hang", "reset", seconds=61.0)
        self.assertTrue(any("only the watchdog should act" in e for e in errors), errors)
        errors = fi.first_boot_errors(log.replace(fired("hang") + "\n", ""), "hang", "reset", seconds=61.0)
        self.assertTrue(any("never fired" in e for e in errors), errors)

    def test_the_fault_switch_words_are_the_test_inits(self):
        init = (SCRIPTS.parent / "init" / "src" / "fault.rs").read_text()
        for fault, word in fi.SWITCH_WORDS.items():
            self.assertIn(f'"{word}"', init, fault)
            self.assertEqual(fi.SWITCHES[fault].split(b"\n")[0], word.encode())
        self.assertIn(f'"{fi.FIRE}"', init)
        self.assertIn(f'"{fi.PANIC_MESSAGE}"', init)
        self.assertIn("DROP_FAILS: crate::privilege::Step = crate::privilege::Step::NoNewPrivs;", init)
        privilege = (SCRIPTS.parent / "init" / "src" / "privilege.rs").read_text()
        self.assertIn(f'Step::NoNewPrivs => "{fi.DROP_FAILS}"', privilege)
        console = (SCRIPTS.parent / "init" / "src" / "console.rs").read_text()
        self.assertIn("PANIC_EXIT: i32 = 128 + 6;", console)
        self.assertEqual(fi.PANIC_EXIT, 128 + 6)

    def test_a_skipped_sync_needs_the_switch_read_the_skip_recorded_and_the_block_written(self):
        log = "\n".join(l for l in SKIP_FIRST if l not in ("await powerdown", "exit"))
        self.assertEqual(fi.first_boot_errors(log, "skip-sync", "powered off"), [])
        errors = fi.first_boot_errors(log.replace(SKIPPED + "\n", ""), "skip-sync", "powered off")
        self.assertTrue(any("no record of the sync skipped" in e for e in errors), errors)
        off = log.replace(rec("booting", step=bi.SWITCH, result="skip-sync"), rec("booting", step=bi.SWITCH, result="none"))
        errors = fi.first_boot_errors(off, "skip-sync", "powered off")
        self.assertTrue(any("switch read 'none', not 'skip-sync'" in e for e in errors), errors)
        failed = rec("stopping", service="probe-writer", state="exited", code=2)
        errors = fi.first_boot_errors(log.replace(WRITER_EXITED, failed), "skip-sync", "powered off")
        self.assertTrue(any("it could not write the block" in e for e in errors), errors)

    def test_a_failed_drop_is_reported_as_its_step_and_powers_off_with_nothing_started(self):
        log = "\n".join(l for l in DROP_FAIL_FIRST if l != "exit")
        self.assertEqual(fi.first_boot_errors(log, "drop-fail", "powered off"), [])
        masked = log.replace(DROP_FAILED, rec("emergency", step="drop: seccomp", error="EACCES"))
        errors = fi.first_boot_errors(masked, "drop-fail", "powered off")
        self.assertTrue(any("failure reported is 'drop: seccomp' EACCES, not 'drop: no_new_privs' with ECANCELED"
                            in e for e in errors), errors)
        started = log.replace(DROP_FAILED, DROP_FAILED + "\n" + rec("booting", service="probe-crash", state="starting"))
        errors = fi.first_boot_errors(started, "drop-fail", "powered off")
        self.assertTrue(any("services started with PID 1's drop failed: probe-crash" in e for e in errors), errors)
        up = log.replace(DROP_FAILED, DROP_FAILED + "\n" + READY)
        self.assertTrue(any("came up" in e for e in fi.first_boot_errors(up, "drop-fail", "powered off")))
        dropped = log.replace(DROP_FAILED, DROP)
        errors = fi.first_boot_errors(dropped, "drop-fail", "powered off")
        self.assertTrue(any("'drop root' ok record" in e for e in errors), errors)
        self.assertTrue(any("no emergency record" in e for e in errors), errors)
        errors = fi.first_boot_errors(log, "drop-fail", "no power off")
        self.assertTrue(any("no power-off (stopped: no power off)" in e for e in errors), errors)

    def test_a_stall_counts_only_with_a_record_cut_off(self):
        whole = "\n".join(l for l in DROP_FAIL_FIRST if l != "exit")
        self.assertIsNone(fi.stalled(whole))
        self.assertIsNone(fi.stalled(whole + "\n" + STALL))
        cut = "\n".join(l for l in cut_by_stall(DROP_FAIL_FIRST) if l != "exit")
        self.assertEqual(fi.stalled(cut), STALL)
        skew = "[    9.0] clocksource: timekeeping watchdog on CPU0: Marking clocksource 'tsc' as unstable because the skew is too large:"
        self.assertEqual(fi.stalled(cut.replace(STALL, skew)), skew)

    def test_a_first_boot_must_find_no_block_on_a_fresh_disk(self):
        log = "\n".join(l for l in OFF_FIRST if l not in ("await powerdown", "exit"))
        found = log.replace(rec("booting", step=bi.WRITER_BLOCK, result="missing"),
                            rec("booting", step=bi.WRITER_BLOCK, result="found"))
        errors = fi.first_boot_errors(found, "power-off", "powered off")
        self.assertTrue(any("block read 'found', not 'missing' on a fresh disk" in e for e in errors), errors)

    def test_the_block_must_survive_a_synced_shutdown_and_not_a_skipped_one(self):
        for fault in fi.BLOCK_FOUND:
            count = fi.COUNT[fault]
            found = ROTATED if fault == "flood" else None
            self.assertEqual(fi.second_boot_errors("\n".join(second("forced", count, found)), fault), [], fault)
            for block in ("missing", "wrong", "error"):
                errors = fi.second_boot_errors("\n".join(second("forced", count, found, block=block)), fault)
                self.assertTrue(any(f"block read {block!r}, not 'found'" in e for e in errors), (fault, errors))
        for block in ("missing", "wrong"):
            self.assertEqual(fi.second_boot_errors("\n".join(second("forced", block=block)), "skip-sync"), [])
        errors = fi.second_boot_errors("\n".join(second("forced", block="found")), "skip-sync")
        self.assertTrue(any("cannot see a skipped sync" in e for e in errors), errors)
        # A cut, a panic or a hang may come before the writer's SIGTERM.
        for fault in ("power-cut", "panic", "hang"):
            self.assertEqual(fi.second_boot_errors("\n".join(second("unknown", block="missing")), fault), [], fault)

    def test_the_watchdog_bound_is_the_images(self):
        import image_common as ic
        config = ic.tomllib.loads(ic.variant_init_config("test").decode())
        self.assertEqual(config["machine"]["watchdog_s"], fi.WATCHDOG_S)

    def test_each_fault_names_what_the_next_boot_must_read(self):
        self.assertEqual(set(fi.PREVIOUS), set(fi.FAULTS))
        self.assertEqual(set(fi.COUNT), set(fi.FAULTS))
        self.assertEqual(fi.second_boot_errors("\n".join(second("forced")), "power-off"), [])
        errors = fi.second_boot_errors("\n".join(second("clean")), "power-off")
        self.assertTrue(any("says 'clean'" in e and "not 'forced'" in e for e in errors), errors)


class Run(unittest.TestCase):
    def run_faults(self, scripts: list[list[str]], *extra: str) -> tuple[int, list[dict], list[list[str]], pathlib.Path]:
        d = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
        fake = d / "fake" / "qemu"
        fake.parent.mkdir()
        fake.write_text(FAKE)
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        for n, script in enumerate(scripts, 1):
            (fake.parent / f"script{n}").write_text("\n".join(script))
        for n in ("i.raw", "c.fd", "v.fd"):
            (d / n).write_bytes(b"x")
        argv = ["fault_image.py", "--image", str(d / "i.raw"), "--ovmf-code", str(d / "c.fd"),
                "--ovmf-vars", str(d / "v.fd"), "--out", str(d / "out"), "--accel", "tcg", "--timeout", "10",
                "--qemu", str(fake), "--cut-after", "0", *extra]
        out = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(fi, "DURABLE_WAIT", 0), mock.patch.object(fi, "CUT_RANDOM", (0.0, 0.2)), \
                mock.patch.object(bi, "SETTLE", 0), mock.patch.object(bi, "SERVICES_WAIT", 2), \
                contextlib.redirect_stdout(out):
            status = fi.main()
        results = [json.loads(l[len("fault-result: "):]) for l in out.getvalue().splitlines()
                   if l.startswith("fault-result: ")]
        args = [json.loads((fake.parent / f"args{n}").read_text())
                for n in range(1, 5) if (fake.parent / f"args{n}").exists()]
        return status, results, args, d

    def drive(self, args: list[str]) -> tuple[str, str]:
        """The disk and the variable store this boot was given."""
        drives = [args[i + 1] for i, a in enumerate(args) if a == "-drive"]
        disk = next(x for x in drives if x.startswith("file="))
        store = next(x for x in drives if "unit=1" in x)
        return disk, store

    def test_a_power_cut_during_shutdown_reads_unknown_on_the_next_boot(self):
        status, results, args, d = self.run_faults([CUT_FIRST, second("unknown")], "--fault", "power-cut")
        self.assertEqual(status, 0, results)
        self.assertEqual([r["fault"] for r in results], ["power-cut"])
        self.assertEqual(results[0]["stopped"], ["cut", "ready"])
        self.assertTrue(results[0]["ok"])
        # Both boots ran on one writable disk and one variable store, neither the original.
        self.assertEqual(self.drive(args[0]), self.drive(args[1]))
        disk, store = self.drive(args[0])
        self.assertNotIn("snapshot=on", disk)
        self.assertNotIn(str(d / "i.raw"), disk)
        self.assertNotIn(str(d / "v.fd"), store)
        for n in (1, 2):
            self.assertTrue((d / "out" / f"serial-power-cut-{n}.log").exists())

    def test_a_next_boot_that_reads_clean_fails_the_cut(self):
        status, results, _, _ = self.run_faults([CUT_FIRST, second("clean")], "--fault", "power-cut")
        self.assertEqual(status, 1)
        self.assertTrue(any("not 'unknown'" in e for e in results[0]["errors"]), results)

    def test_a_next_boot_that_lost_the_records_fails_the_cut(self):
        status, results, _, _ = self.run_faults([CUT_FIRST, second("none", 1)], "--fault", "power-cut")
        self.assertEqual(status, 1)
        errors = results[0]["errors"]
        self.assertTrue(any("says 'none'" in e for e in errors), errors)
        self.assertTrue(any("boot_count 1, not 2" in e for e in errors), errors)

    def test_a_shutdown_that_ends_before_the_cut_fails(self):
        first = [*boot(previous("none", 1)), "await powerdown", PRESSED, SHUTDOWN, SYNCED, POWERED_OFF, POWER_DOWN, "exit"]
        status, results, _, _ = self.run_faults([first, second("forced")], "--fault", "power-cut")
        self.assertEqual(status, 1)
        # Either the machine was already off when the cut came, or the cut came after the shutdown record.
        self.assertTrue(any("not cut" in e or "cut missed" in e for e in results[0]["errors"]), results)

    def test_a_power_off_reads_forced_on_the_next_boot(self):
        status, results, _, _ = self.run_faults([OFF_FIRST, second("forced")], "--fault", "power-off")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["powered off", "ready"])

    def test_a_power_off_whose_next_boot_reads_clean_fails(self):
        status, results, _, _ = self.run_faults([OFF_FIRST, second("clean")], "--fault", "power-off")
        self.assertEqual(status, 1)
        self.assertTrue(any("not 'forced'" in e for e in results[0]["errors"]), results)

    def test_a_shutdown_beside_a_full_quota_reads_forced_on_the_next_boot(self):
        status, results, _, _ = self.run_faults([FULL_FIRST, second("forced")], "--fault", "disk-full")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["powered off", "ready"])

    def test_the_button_waits_for_the_quota_to_fill(self):
        never = [*boot(previous("none", 1)), "hang"]
        status, results, args, _ = self.run_faults([never], "--fault", "disk-full")
        self.assertEqual(status, 1)
        self.assertEqual(results[0]["stopped"], ["probe-fill did not exit"])
        self.assertEqual(len(args), 1)

    def test_records_lost_beside_the_full_quota_fail(self):
        status, results, _, _ = self.run_faults([FULL_FIRST, second("unknown")], "--fault", "disk-full")
        self.assertEqual(status, 1)
        self.assertTrue(any("not 'forced'" in e for e in results[0]["errors"]), results)

    def test_a_flood_reads_forced_and_both_rotated_on_the_next_boot(self):
        status, results, args, _ = self.run_faults([FLOOD_FIRST, second("forced", 1, found=ROTATED)], "--fault", "flood")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["powered off", "ready"])
        # The switch is on the first boot only, read-only, under the serial the init looks for.
        switch = [a for a in args[0] if a.startswith("virtio-blk-pci,") and "serial=" in a]
        self.assertEqual(switch, [f"virtio-blk-pci,drive=fault0,serial={bi.SWITCH_SERIAL}"])
        self.assertTrue(any("id=fault0" in a and "readonly=on" in a for a in args[0]))
        self.assertFalse(any("fault0" in a for a in args[1]))
        self.assertEqual(self.drive(args[0]), self.drive(args[1]))

    def test_a_skipped_sync_loses_the_block_and_reads_forced(self):
        status, results, args, _ = self.run_faults([SKIP_FIRST, second("forced", block="missing")], "--fault", "skip-sync")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["powered off", "ready"])
        self.assertTrue(any("id=fault0" in a for a in args[0]))
        self.assertFalse(any("fault0" in a for a in args[1]))

    def test_a_failed_drop_powers_off_and_the_next_boot_reads_clean(self):
        status, results, args, _ = self.run_faults([DROP_FAIL_FIRST, second("clean", block="missing")],
                                                   "--fault", "drop-fail")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["powered off", "ready"])
        self.assertTrue(any("id=fault0" in a for a in args[0]))
        self.assertFalse(any("fault0" in a for a in args[1]))

    def test_a_stalled_runner_that_cut_a_record_runs_the_fault_once_more(self):
        stalled = cut_by_stall(DROP_FAIL_FIRST)
        status, results, _, d = self.run_faults(
            [stalled, second("clean", block="missing"), DROP_FAIL_FIRST, second("clean", block="missing")],
            "--fault", "drop-fail")
        self.assertEqual(status, 0, results)
        self.assertEqual(len(results), 1)
        self.assertTrue(results[0]["ok"])
        self.assertIn("Long readout interval", results[0]["retried"]["stall"])
        self.assertTrue(any("no emergency record" in e for e in results[0]["retried"]["errors"]))
        self.assertTrue((d / "out" / "serial-drop-fail-1.stalled.log").exists())
        self.assertIn("Long readout interval", (d / "out" / "serial-drop-fail-1.stalled.log").read_text())

    def test_a_fault_that_fails_again_after_a_stall_fails(self):
        stalled = cut_by_stall(DROP_FAIL_FIRST)
        status, results, _, _ = self.run_faults(
            [stalled, second("clean", block="missing"), stalled, second("clean", block="missing")],
            "--fault", "drop-fail")
        self.assertEqual(status, 1)
        self.assertFalse(results[0]["ok"])
        self.assertIn("retried", results[0])

    def test_a_failure_without_a_stall_is_not_run_again(self):
        status, results, args, _ = self.run_faults(
            [DROP_FAIL_FIRST, second("clean", block="found"), DROP_FAIL_FIRST, second("clean", block="missing")],
            "--fault", "drop-fail")
        self.assertEqual(status, 1)
        self.assertNotIn("retried", results[0])
        self.assertEqual(len(args), 2)

    def test_a_writer_block_after_a_failed_drop_fails(self):
        status, results, _, _ = self.run_faults([DROP_FAIL_FIRST, second("clean", block="found")],
                                                "--fault", "drop-fail")
        self.assertEqual(status, 1)
        self.assertTrue(any("the writer ran on a boot whose drop failed" in e for e in results[0]["errors"]), results)

    def test_a_block_that_survives_a_skipped_sync_fails(self):
        status, results, _, _ = self.run_faults([SKIP_FIRST, second("forced", block="found")], "--fault", "skip-sync")
        self.assertEqual(status, 1)
        self.assertTrue(any("cannot see a skipped sync" in e for e in results[0]["errors"]), results)

    def test_a_power_off_that_loses_the_block_fails(self):
        status, results, _, _ = self.run_faults([OFF_FIRST, second("forced", block="missing")], "--fault", "power-off")
        self.assertEqual(status, 1)
        self.assertTrue(any("did not keep what was written" in e for e in results[0]["errors"]), results)

    def test_the_button_waits_for_the_writer_to_run(self):
        lines = [l for l in boot(previous("none", 1)) if l != WRITER_RUNNING]
        status, results, args, _ = self.run_faults([[*lines, "hang"]], "--fault", "power-off")
        self.assertEqual(status, 1)
        self.assertEqual(results[0]["stopped"], ["probe-writer not running"])
        self.assertEqual(len(args), 1)

    def test_the_button_waits_for_the_flood_to_finish(self):
        never = [*boot(previous("none", 1), "records-flood"), FLOODED, "hang"]
        status, results, args, _ = self.run_faults([never], "--fault", "flood")
        self.assertEqual(status, 1)
        self.assertEqual(results[0]["stopped"], ["the records flood did not finish"])
        self.assertEqual(len(args), 1)

    def test_the_switch_disk_names_the_flood_in_its_first_sector(self):
        self.assertEqual(set(fi.SWITCHES), {"flood", "panic", "hang", "skip-sync", "drop-fail"})
        sector = fi.SWITCHES["flood"].ljust(512, b"\0")
        # What the test init reads: up to the first newline or NUL.
        self.assertEqual(sector.split(b"\n")[0].split(b"\0")[0], b"records-flood")
        self.assertEqual(fi.SWITCH_SIZE % 512, 0)

    def test_a_panic_resets_and_the_next_boot_reads_unknown(self):
        status, results, args, _ = self.run_faults([PANIC_FIRST, second("unknown")], "--fault", "panic")
        self.assertEqual(status, 0, results)
        self.assertEqual(results[0]["stopped"], ["reset", "ready"])
        self.assertLess(results[0]["reset_after"], fi.RESET_WAIT["panic"])
        self.assertTrue(any("id=fault0" in a for a in args[0]))
        self.assertFalse(any("fault0" in a for a in args[1]))

    def test_a_hang_reset_too_soon_fails(self):
        # The fake exits at once: no watchdog is that fast.
        status, results, _, _ = self.run_faults([HANG_FIRST, second("unknown")], "--fault", "hang")
        self.assertEqual(status, 1)
        self.assertTrue(any("something else reset" in e for e in results[0]["errors"]), results)

    def test_a_fire_that_never_comes_stops_the_fault(self):
        never = [*boot(previous("none", 1), "init-panic"), "hang"]
        with mock.patch.object(fi, "FIRE_WAIT", 1):
            status, results, args, _ = self.run_faults([never], "--fault", "panic")
        self.assertEqual(status, 1)
        self.assertEqual(results[0]["stopped"], ["no fire record"])
        self.assertEqual(len(args), 1)

    def test_a_first_boot_that_never_comes_up_starts_no_second(self):
        status, results, args, _ = self.run_faults([[*HEALTHY.split("\n"), "exit"]], "--fault", "power-off")
        self.assertEqual(status, 1)
        self.assertEqual(len(args), 1)
        self.assertTrue(any("ready line never appeared" in e for e in results[0]["errors"]), results)
        self.assertTrue(any("not started" in e for e in results[0]["errors"]), results)

    def test_a_random_cut_lands_inside_the_deadline_and_is_reported(self):
        status, results, _, _ = self.run_faults([CUT_FIRST, second("unknown")], "--fault", "power-cut",
                                                "--cut-after", "random")
        self.assertEqual(status, 0, results)
        self.assertTrue(fi.CUT_RANDOM[0] <= results[0]["cut_after"] <= fi.CUT_RANDOM[1] < 5)

    def test_the_cut_must_land_inside_probe_deafs_deadline(self):
        for bad in ("5", "-1", "soon"):
            with self.subTest(bad), self.assertRaises(SystemExit):
                self.run_faults([], "--cut-after", bad)


if __name__ == "__main__":
    unittest.main()
