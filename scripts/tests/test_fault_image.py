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
DEAF_KILLED = rec("stopping", service="probe-deaf", state="killed", signal=9)
SHUTDOWN = rec("stopping", step="shutdown", result="forced", killed=["probe-deaf"])
POWER_DOWN = "[   12.0] reboot: Power down"


def boot(prev: str) -> list[str]:
    """A boot up to its ready line and a running probe-deaf."""
    return [*HEALTHY.split("\n"), BUTTON_FOUND, DROP, prev, READY, DEAF_RUNNING]


CUT_FIRST = [*boot(previous("none", 1)), "await powerdown", PRESSED, "hang"]
OFF_FIRST = [*boot(previous("none", 1)), "await powerdown", PRESSED, DEAF_KILLED, SHUTDOWN, SYNCED, POWERED_OFF,
             POWER_DOWN, "exit"]
FILLED = rec("up", service="probe-fill", state="exited", code=0)
FULL_FIRST = [*boot(previous("none", 1)), FILLED, *OFF_FIRST[len(boot(previous("none", 1))):]]


def second(result: str, count: int | None = 2) -> list[str]:
    return [*boot(previous(result, count)), "hang"]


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

    def test_each_fault_names_what_the_next_boot_must_read(self):
        self.assertEqual(set(fi.PREVIOUS), set(fi.FAULTS))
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
                for n in range(1, 3) if (fake.parent / f"args{n}").exists()]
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
