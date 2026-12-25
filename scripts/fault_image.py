#!/usr/bin/env python3
"""Inject faults into a booted image in qemu and read each verdict off the serial console (#50).

  fault_image.py --image X.raw --ovmf-code F --ovmf-vars F --out DIR
                 [--fault power-cut|power-off|disk-full|flood|panic|hang|skip-sync|drop-fail]... [--cut-after SECONDS]
                 [--accel auto|kvm|tcg] [--timeout SECONDS] [--arch x86_64|aarch64] [--qemu BINARY]

Every fault boots a writable copy of the image twice, on one disk and one
firmware variable store, so the second boot reads what the first left on the
data partition. Each passes when the system does what the component designs
say, not merely when nothing crashed. The image is the test image
(images/test/): its probe-deaf ignores SIGTERM and is killed at its 5 s
deadline, which holds every shutdown open long enough to cut it.

power-cut (init.md, "Failure modes", power cut during shutdown): the first
boot reaches the ready line and its `previous shutdown` record says `none`
with `boot_count` 1, a fresh disk. After DURABLE_WAIT, long enough for the
kernel to write back what the init wrote, the power button is pressed; once
the init's stop record is on the console and --cut-after seconds have passed,
qemu is killed. The init must not have written its shutdown record by then,
or the cut missed the shutdown. The second boot must reach the ready line
like any clean boot, and its `previous shutdown` record must say `unknown`
with `boot_count` 2.

power-off (init.md, "Ordered shutdown"): the first boot reaches the ready
line, the power button is pressed, and the machine must power off after the
init's ordered shutdown. probe-deaf is killed at its deadline, so the second
boot's `previous shutdown` record must say `forced`, not `clean`, with
`boot_count` 2: the shutdown record and its sync reached the disk. The
test image's probe-writer writes a known block on SIGTERM and exits without
fsync; the second boot's test init must find it whole (`fault hook: writer
block` `found`), which only the shutdown's syncfs and sync could have done.
disk-full and flood, which power off the same way, require it too.

skip-sync (init.md, the durability check is sensitive, I10): as power-off,
with the switch saying `skip-sync`, so the shutdown leaves out final step
4's syncfs and sync and the `synced` line, and records that it did. The
second boot must read `forced` with `boot_count` 2, the shutdown record
having its own fsync, and must not find probe-writer's block whole: it was
written a few seconds before the power-off, well inside the kernel's 30 s
before it writes dirty data back. Were it found, the block check above
could not tell a shutdown that synced from one that did not.

disk-full (init.md, "Failure modes", a service fills the disk): as
power-off, but the button is pressed only once probe-fill has filled its
8 MiB project quota and exited 0, its writes refused with EDQUOT at the
quota and after it. Everything the init writes from then on, the
shutdown record and its sync included, goes to a data partition with that
quota full: the first boot must show no failed records write, and the
second must read `forced` with `boot_count` 2, so those records reached
the disk.

flood (init.md, I15, $DATA/init within its size bound): the first boot
has the fault switch, a read-only second disk with serial `ninelives-fault`
whose first sector says `records-flood`. The test init reads it at boot
and writes FLOOD_RECORDS records to the records file alone, past its
rotation more than once, while probe-flood writes 48 MiB to its output, the
last 32 slowly enough to be kept, which is twice what one file holds. The button is pressed once the flood's
done record is on the console and probe-flood has exited 0, and the
machine must power off after the ordered shutdown. The second boot, with
no switch, must read `forced` with `boot_count` 2: the flood rotated the
first boot's own `previous shutdown` record out of both records files, and
the count goes on from its shutdown's own steps, which carry it too
(init.md, "Where the count is"; #255). Its usage records, written as step
5 finds $DATA/init, must show the records and probe-flood's output each in
exactly two files, the current one and the one rotated out, each within
its bound: the bound held, and the rotation is what held it.

panic (init.md, "Failure modes", the init panics): the first boot has the
switch saying `init-panic`. Once the machine is up, the test init syncs
the records so far, records `fault hook: fire` and panics. Its panic line
must be on the console with the fault's message, then the kernel's panic
on the death of init, and qemu must exit within RESET_WAIT["panic"] of
the fire record: `panic=10` reboots, and `-no-reboot` turns the reboot
into an exit. The second boot must read `unknown`, no shutdown having
been written, with `boot_count` 2, the count synced before the fire.

hang (init.md, the watchdog row): as panic, with the switch saying
`loop-hang`: after its fire record PID 1's loop stops for good, so
nothing pets the watchdog again. No panic may follow, and qemu must exit
from the watchdog's reset no sooner than half of `machine.watchdog_s`
after the fire record, or something else reset it, and no later than
`watchdog_s` plus RESET_SLACK.

drop-fail (init.md, I18, PID 1's drop made to fail): the first boot has
the switch saying `drop-fail`, so the test init's drop fails at its last
step, `no_new_privs`, with the hook's ECANCELED and without the call. The
machine must never come up: no ready line, no `drop root` record, the
failure reported as that step with ECANCELED in an `emergency` record, no
service starting, and qemu powering off by itself after the ordered
shutdown, with no failure on the console. The second boot must read
`clean`, nothing having been killed, with `boot_count` 2, and must find no
probe-writer block, the writer never having run.

A fault that fails is run once more when its first boot's console shows the
host stalled the machine (the kernel's clocksource watchdog line) and an init
record cut off: the stall can outlast PID 1's one-second wait for the console
before reboot(2) (I14), losing records the machine did write (#364). The
second try's result says so under `retried`, with the first try's errors, and
the first try's consoles are kept as DIR/serial-FAULT-N.stalled.log. A second
failure fails.

One `fault-result:` line per fault goes to stdout, and each boot's console
goes to DIR/serial-FAULT-N.log. Exit status 0 means every fault held.

Every fault that presses the button does so only once probe-deaf runs. The scheduled run
passes `--cut-after random`, so over the days the cut lands at different
points of the shutdown; the result line names the delay it drew.
"""

import argparse
import json
import os
import pathlib
import random
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import boot_image as bi  # noqa: E402

FAULTS = ("power-cut", "power-off", "disk-full", "flood", "panic", "hang", "skip-sync", "drop-fail")
# The kernel writes dirty pages back after 30 s (vm.dirty_expire_centisecs,
# which the image leaves at its default) and its flusher wakes every 5 s.
# What the init wrote before this wait is on the disk after it; what it
# writes once the button is pressed is not, as on a real power cut.
DURABLE_WAIT = 40
CUT_AFTER = 1.0  # seconds after the stop record; probe-deaf holds the shutdown for 5 s
# `--cut-after random` draws from this range, a fresh point in the shutdown on each run.
CUT_RANDOM = (0.0, 4.0)
STOP_WAIT = 30  # seconds for the stop record to follow the button
# What the second boot's `previous shutdown` record must say.
PREVIOUS = {"power-cut": "unknown", "power-off": "forced", "disk-full": "forced", "flood": "forced",
            "panic": "unknown", "hang": "unknown", "skip-sync": "forced", "drop-fail": "clean"}
# The second boot's `boot_count`: 2, the count going on, after the flood
# too, whose first boot's later records carry its count (#255).
COUNT = {"power-cut": 2, "power-off": 2, "disk-full": 2, "flood": 2, "panic": 2, "hang": 2, "skip-sync": 2,
         "drop-fail": 2}
# The faults that let the ordered shutdown run to its power-off.
POWERED_OFF = ("power-off", "disk-full", "flood", "skip-sync")
# What the second boot's read of probe-writer's block must say: found after
# an ordered shutdown that synced, anything but found after one that did not.
# A cut, a panic or a hang may land before or after the writer's SIGTERM, so
# its block is not checked there.
BLOCK_FOUND = ("power-off", "disk-full", "flood")
SKIPPED = "fault hook: skip sync"
# What the fault switch's first sector says, for the faults the first boot
# needs it for. The disk is 1 MiB of it padded with zeros; the test init
# reads up to the first newline or NUL.
SWITCHES = {"flood": b"records-flood\n", "panic": b"init-panic\n", "hang": b"loop-hang\n",
            "skip-sync": b"skip-sync\n", "drop-fail": b"drop-fail\n"}
SWITCH_SIZE = 1 << 20
FLOOD_DONE = "fault hook: records flood"
# The faults PID 1 does to itself once the machine is up; the reset ends
# the first boot.
FIRED = ("panic", "hang")
FIRE = "fault hook: fire"
PANIC_MESSAGE = "fault hook: init panic"
# PID 1 ends a panic with _exit(128 + SIGABRT) (console.rs, PANIC_EXIT);
# the kernel's panic on the death of init shows the status shifted.
PANIC_EXIT = 128 + 6
PANIC_EXITCODE = f"exitcode=0x{PANIC_EXIT << 8:08x}"
# What each fault's switch record must say.
SWITCH_WORDS = {"flood": "records-flood", "panic": "init-panic", "hang": "loop-hang", "skip-sync": "skip-sync",
                "drop-fail": "drop-fail"}
# The step drop-fail fails, and what the hook makes it return
# (init/src/fault.rs, DROP_FAILS and STEP_FAILED).
DROP_FAILS = "drop: no_new_privs"
DROP_RESULT = "drop root"
FIRE_WAIT = 30  # seconds for the fire record to follow the ready line
# The test image's `machine.watchdog_s` (images/init.toml).
WATCHDOG_S = 60
RESET_SLACK = 30
# Seconds from the fire record to qemu's exit: the panic row's 15 s, and
# the watchdog's timeout with room for the guest to get there.
RESET_WAIT = {"panic": 15, "hang": WATCHDOG_S + RESET_SLACK}


def previous_records(log: str) -> list[dict]:
    """The init's `previous shutdown` records on this console, in order."""
    return [r for r in bi.init_records(log) if r.get("step") == "previous shutdown"]


def previous_errors(log: str, want: str, count: int) -> list[str]:
    """Why the console's `previous shutdown` record is not `want` with `boot_count` count; empty if it is."""
    found = previous_records(log)
    if not found:
        return ["no 'previous shutdown' record: the init never read the data partition's records"]
    if len(found) > 1:
        return [f"{len(found)} 'previous shutdown' records; a boot writes one"]
    rec, errors = found[0], []
    if rec.get("result") != want:
        errors.append(f"'previous shutdown' says {rec.get('result')!r}"
                      + (f" ({rec['error']})" if rec.get("error") else "") + f", not {want!r}")
    if rec.get("boot_count") != count:
        errors.append(f"'previous shutdown' has boot_count {rec.get('boot_count')!r}, not {count}")
    return errors


def stop_record(log: str) -> dict | None:
    """The power button's stop record, once the init took the press."""
    for r in bi.init_records(log):
        if r.get("step") == "power button" and r.get("machine") == "stopping" and "action" in r:
            return r
    return None


def fill_errors(log: str) -> list[str]:
    """Why the console does not show probe-fill's quota filled and the
    init's records still written after it; empty if it does."""
    recs = bi.init_records(log)
    errors = []
    exits = [r for r in bi.service_records(recs, bi.FILL) if r["state"] == "exited"]
    if not exits:
        errors.append(f"{bi.FILL} never exited, so its quota was not shown full")
    elif exits[0].get("code") != 0:
        code = exits[0].get("code")
        why = [text for bit, text in bi.CHECKS[bi.FILL] if isinstance(code, int) and code & bit]
        errors.append(f"{bi.FILL} exited {exits[0]}, not code 0: {'; '.join(why) or 'not its own exit'}")
    errors += [f"the init could not write its records: {r}" for r in recs if r.get("step") == "records write"]
    return errors


def switch_result(recs: list[dict]) -> str | None:
    """What the test init read off the fault switch: none, records-flood,
    unknown or error; None with no switch record."""
    for r in recs:
        if r.get("step") == bi.SWITCH:
            return r.get("result")
    return None


def switch_errors(recs: list[dict], fault: str) -> list[str]:
    """Why the switch record is not the fault's word; empty if it is."""
    want = SWITCH_WORDS.get(fault, "none")
    got = switch_result(recs)
    if got is None:
        return ["no fault switch record"]
    return [] if got == want else [f"the fault switch read {got!r}, not {want!r}"]


def fire_record(log: str) -> dict | None:
    for r in bi.init_records(log):
        if r.get("step") == FIRE:
            return r
    return None


def fire_errors(log: str, fault: str, why: str, seconds: float | None) -> list[str]:
    """Why the first boot of a panic or a hang does not show the fire, its
    own outcome on the console and the reset in time; empty if it does."""
    recs = bi.init_records(log)
    errors = switch_errors(recs, fault)
    fired = fire_record(log)
    action = "panic" if fault == "panic" else "hang"
    if fired is None:
        errors.append("no fire record: PID 1 never fired")
    elif fired.get("action") != action or fired.get("result") != "ok":
        errors.append(f"the fire record is {fired}, not {action!r} with its records synced")
    panics = [line for kind, line in bi.failures(log) if kind == "init panic"]
    kernel = [line for kind, line in bi.failures(log) if kind == "panic"]
    other = [(kind, line) for kind, line in bi.failures(log) if kind not in ("init panic", "panic")]
    errors += [f"{kind} on the console: {line}" for kind, line in other]
    if fault == "panic":
        if not any(PANIC_MESSAGE in line for line in panics):
            errors.append(f"no panic line from the init with {PANIC_MESSAGE!r}")
        if not kernel:
            errors.append("no kernel panic on the death of init")
        elif not any(PANIC_EXITCODE in line for line in kernel):
            errors.append(f"the kernel's panic does not show the init's exit ({PANIC_EXITCODE}): {kernel[0]}")
    else:
        errors += [f"a panic on the console, where only the watchdog should act: {line}" for line in panics + kernel]
    if why != "reset":
        errors.append(f"no reset (stopped: {why})")
    elif seconds is not None:
        if seconds > RESET_WAIT[fault]:
            errors.append(f"the reset came {seconds:.1f} s after the fire, more than {RESET_WAIT[fault]} s")
        if fault == "hang" and seconds < WATCHDOG_S / 2:
            errors.append(f"the reset came {seconds:.1f} s after the fire, before the watchdog's "
                          f"{WATCHDOG_S} s, so something else reset the machine")
    return errors


def flood_done(log: str) -> bool:
    return any(r.get("step") == FLOOD_DONE and r.get("result") == "done" for r in bi.init_records(log))


def flood_exited(log: str) -> bool:
    return any(r["state"] == "exited" for r in bi.service_records(bi.init_records(log), bi.FLOOD))


def flood_errors(log: str) -> list[str]:
    """Why the first boot of the flood does not show the switch read, the
    records flood done, probe-flood's output written in full and the init's
    records still written; empty if it does."""
    recs = bi.init_records(log)
    errors = []
    errors += switch_errors(recs, "flood")
    if not flood_done(log):
        errors.append("no done record from the records flood")
    exits = [r for r in bi.service_records(recs, bi.FLOOD) if r["state"] == "exited"]
    if not exits:
        errors.append(f"{bi.FLOOD} never exited, so its output was not shown written")
    elif exits[0].get("code") != 0:
        code = exits[0].get("code")
        why = [text for bit, text in bi.CHECKS[bi.FLOOD] if isinstance(code, int) and code & bit]
        errors.append(f"{bi.FLOOD} exited {exits[0]}, not code 0: {'; '.join(why) or 'not its own exit'}")
    errors += [f"the init could not write its records: {r}" for r in recs if r.get("step") == "records write"]
    return errors


def rotation_errors(log: str) -> list[str]:
    """Why the usage records after a flood do not show the records and
    probe-flood's output each rotated, in exactly two files, within the
    bound; empty if they do."""
    recs = bi.init_records(log)
    errors = bi.usage_errors(recs)
    usage = [r for r in recs if r.get("step") == bi.USAGE and r.get("result") != "error"]
    for what, match in (("the records", lambda r: r.get("action") == "records"),
                        (f"{bi.FLOOD}'s output", lambda r: r.get("action") == "output" and r.get("service") == bi.FLOOD)):
        found = [r for r in usage if match(r)]
        if not found:
            errors.append(f"{bi.USAGE}: no record for {what}")
        elif found[0].get("files") != 2:
            errors.append(f"{bi.USAGE}: {what}: {found[0].get('files')} files, not 2: it was never rotated")
    return errors


def block_result(log: str) -> str | None:
    """What the test init found of probe-writer's block at step 5: found,
    missing, wrong or error; None with no record."""
    for r in bi.init_records(log):
        if r.get("step") == bi.WRITER_BLOCK:
            return r.get("result")
    return None


def skip_errors(log: str) -> list[str]:
    """Why the first boot of skip-sync does not show the switch read, the
    sync skipped and probe-writer's block written; empty if it does."""
    recs = bi.init_records(log)
    errors = switch_errors(recs, "skip-sync")
    skipped = [r for r in recs if r.get("step") == SKIPPED]
    if not skipped:
        errors.append("no record of the sync skipped: the shutdown synced")
    elif skipped[0].get("result") != "skipped":
        errors.append(f"the skip record is {skipped[0]}, not skipped")
    return errors + bi.writer_errors(recs)


def drop_fail_errors(log: str, why: str) -> list[str]:
    """Why the first boot of drop-fail does not show PID 1's failed drop
    reported as its own step, nothing started and the machine powered off
    by itself; empty if it does."""
    recs = bi.init_records(log)
    errors = switch_errors(recs, "drop-fail")
    errors += previous_errors(log, "none", 1)
    if bi.ready_line(log) is not None:
        errors.append("the machine came up with PID 1's drop failed")
    if any(r.get("step") == DROP_RESULT and r.get("result") == "ok" for r in recs):
        errors.append(f"a {DROP_RESULT!r} ok record: the drop was not failed")
    emergencies = [r for r in recs if r.get("machine") == "emergency" and r.get("step")]
    if not emergencies:
        errors.append("no emergency record: the failed drop was not reported")
    elif emergencies[0].get("step") != DROP_FAILS or emergencies[0].get("error") != bi.STEP_FAILED:
        errors.append(f"the failure reported is {emergencies[0].get('step')!r} {emergencies[0].get('error')}, "
                      f"not {DROP_FAILS!r} with {bi.STEP_FAILED}")
    started = sorted({r["service"] for r in recs if r.get("service") and r.get("state") in ("starting", "running", "exited")})
    if started:
        errors.append(f"services started with PID 1's drop failed: {', '.join(started)}")
    if shutdown_record(log) is None:
        errors.append("no shutdown record: the power-off skipped the ordered shutdown")
    errors += [f"{kind} on the console: {line}" for kind, line in bi.failures(log)]
    if why != "powered off":
        errors.append(f"no power-off (stopped: {why})")
    return errors


def writer_running(log: str) -> bool:
    return any(r.get("state") == "running" for r in bi.service_records(bi.init_records(log), bi.WRITER))


def fill_exited(log: str) -> bool:
    return any(r["state"] == "exited" for r in bi.service_records(bi.init_records(log), bi.FILL))


def deaf_running(log: str) -> bool:
    return any(r.get("state") == "running" for r in bi.service_records(bi.init_records(log), bi.DEAF))


def shutdown_record(log: str) -> dict | None:
    for r in bi.init_records(log):
        if r.get("step") == "shutdown":
            return r
    return None


def first_boot_errors(log: str, fault: str, why: str, arch: str | None = None,
                      seconds: float | None = None) -> list[str]:
    """Why the first boot of a fault is not what the fault needs; empty if it is.

    Every fault needs a fresh disk (`none`, count 1) and the button taken as a
    stop. power-cut needs the cut to land before the shutdown record;
    power-off needs the whole ordered shutdown and the power-off.
    """
    errors = []
    if fault == "drop-fail":
        return [f"first boot: {e}" for e in drop_fail_errors(log, why)]
    if bi.ready_line(log) is None:
        errors.append("first boot: the init's ready line never appeared")
        return errors + [f"first boot: {kind} on the console: {line}" for kind, line in bi.failures(log)]
    errors += [f"first boot: {e}" for e in previous_errors(log, "none", 1)]
    if block_result(log) != "missing":
        errors.append(f"first boot: probe-writer's block read {block_result(log)!r}, not 'missing' on a fresh disk")
    if fault == "disk-full":
        errors += [f"first boot: {e}" for e in fill_errors(log)]
    if fault == "flood":
        errors += [f"first boot: {e}" for e in flood_errors(log)]
    elif fault == "skip-sync":
        errors += [f"first boot: {e}" for e in skip_errors(log)]
    elif fault in FIRED:
        return errors + [f"first boot: {e}" for e in fire_errors(log, fault, why, seconds)]
    elif switch_result(bi.init_records(log)) != "none":
        errors.append(f"first boot: the fault switch read {switch_result(bi.init_records(log))!r}, not 'none'")
    if fault in POWERED_OFF:
        errors += [f"first boot: {e}" for e in bi.verdict(log, "powerdown", arch)]
        if why != "powered off":
            errors.append(f"first boot: no power-off (stopped: {why})")
        return errors
    # The stop records the press leads to are the fault's own; any other failure is not.
    errors += [f"first boot: {kind} on the console: {line}" for kind, line in bi.failures(log)
               if not (kind == "init state" and bi.record_state(line) == "stopping" and '"error"' not in line)]
    if stop_record(log) is None:
        errors.append("first boot: no stop record from the power button, so nothing was cut")
    elif shutdown_record(log) is not None:
        errors.append("first boot: the shutdown record was written before the cut: the cut missed the shutdown")
    if why != "cut":
        errors.append(f"first boot: the power was not cut (stopped: {why})")
    return errors


def second_boot_errors(log: str, fault: str, arch: str | None = None) -> list[str]:
    """Why the boot after the fault is not a clean boot that read the fault's outcome; empty if it is."""
    errors = [f"second boot: {e}" for e in bi.verdict(log, "ready", arch)]
    if bi.ready_line(log) is not None:
        errors += [f"second boot: {e}" for e in previous_errors(log, PREVIOUS[fault], COUNT[fault])]
        if switch_result(bi.init_records(log)) != "none":
            errors.append(f"second boot: the fault switch read {switch_result(bi.init_records(log))!r}, not 'none'")
        if fault == "flood":
            errors += [f"second boot: {e}" for e in rotation_errors(log)]
        block = block_result(log)
        if fault in BLOCK_FOUND and block != "found":
            errors.append(f"second boot: probe-writer's block read {block!r}, not 'found': "
                          "the shutdown's sync did not keep what was written before it")
        if fault == "drop-fail" and block != "missing":
            errors.append(f"second boot: probe-writer's block read {block!r}, not 'missing': "
                          "the writer ran on a boot whose drop failed")
        if fault == "skip-sync" and block not in ("missing", "wrong"):
            errors.append(f"second boot: probe-writer's block read {block!r} after a shutdown with its sync "
                          "skipped, not 'missing' or 'wrong': the block check cannot see a skipped sync")
    return errors


def wait_ready(proc: subprocess.Popen, log: pathlib.Path, timeout: float) -> str:
    """The boot's answer: "ready", or why not."""
    why, _ = bi.watch(proc, log, "ready", timeout)
    return why


def wait_reset(proc: subprocess.Popen, log: pathlib.Path, fault: str, timing: dict) -> str:
    """A panic's or a hang's first boot, from its ready line: wait for the
    fire record, then for qemu to exit by itself. timing gets the seconds
    from the fire record to the exit."""
    end = time.monotonic() + FIRE_WAIT
    while fire_record(bi.read_log(log)) is None:
        if proc.poll() is not None:
            return "qemu exited before the fire"
        if time.monotonic() > end:
            return "no fire record"
        time.sleep(0.1)
    fired = time.monotonic()
    try:
        proc.wait(RESET_WAIT[fault] + RESET_SLACK)
    except subprocess.TimeoutExpired:
        return "no reset"
    timing["seconds"] = round(time.monotonic() - fired, 1)
    return "reset"


def first_boot(proc: subprocess.Popen, log: pathlib.Path, fault: str, timeout: float,
               qmp: pathlib.Path, cut_after: float, timing: dict | None = None) -> str:
    """Drive the first boot to its fault; returns why it stopped."""
    if fault == "drop-fail":
        # Never up: the machine powers off by itself from boot.
        try:
            proc.wait(timeout)
            return "powered off"
        except subprocess.TimeoutExpired:
            return "no power off"
    if fault in FIRED:
        # The fire follows the ready line at once, and its panic or reset
        # is the fault itself: no settling after the ready line.
        end = time.monotonic() + timeout
        while bi.ready_line(bi.read_log(log)) is None:
            if proc.poll() is not None:
                return "qemu exited"
            if time.monotonic() > end:
                return "timeout"
            time.sleep(0.2)
        return wait_reset(proc, log, fault, timing if timing is not None else {})
    why = wait_ready(proc, log, timeout)
    if why != "ready":
        return why
    # probe-deaf must be running when the button is pressed: it is what holds
    # the shutdown open for the cut, and what makes a full one `forced`. So
    # must probe-writer, or no block is written on the stop.
    for running, name in ((deaf_running, bi.DEAF), (writer_running, bi.WRITER)):
        end = time.monotonic() + bi.SERVICES_WAIT
        while not running(bi.read_log(log)):
            if proc.poll() is not None:
                return "qemu exited"
            if time.monotonic() > end:
                return f"{name} not running"
            time.sleep(0.2)
    waits = {"disk-full": [(fill_exited, f"{bi.FILL} did not exit")],
             "flood": [(flood_done, "the records flood did not finish"), (flood_exited, f"{bi.FLOOD} did not exit")]}
    for done, late in waits.get(fault, []):
        end = time.monotonic() + bi.SERVICES_WAIT
        while not done(bi.read_log(log)):
            if proc.poll() is not None:
                return "qemu exited"
            if time.monotonic() > end:
                return late
            time.sleep(0.2)
    if fault == "power-cut":
        end = time.monotonic() + DURABLE_WAIT
        while time.monotonic() < end:
            if proc.poll() is not None:
                return "qemu exited"
            time.sleep(0.5)
    if err := bi.qmp_powerdown(qmp):
        return f"powerdown not sent ({err})"
    if fault in POWERED_OFF:
        try:
            proc.wait(bi.POWERDOWN_WAIT)
            return "powered off"
        except subprocess.TimeoutExpired:
            return "no power off"
    end = time.monotonic() + STOP_WAIT
    while stop_record(bi.read_log(log)) is None:
        if proc.poll() is not None:
            return "qemu exited"
        if time.monotonic() > end:
            return "no stop record"
        time.sleep(0.1)
    time.sleep(cut_after)
    if proc.poll() is not None:
        return "qemu exited"
    # SIGKILL: qemu stops at once, as the machine would with its power cut.
    proc.kill()
    proc.wait()
    return "cut"


def run_fault(args: argparse.Namespace, fault: str, accel: str, timeout: float) -> dict:
    """Both boots of one fault; the fault's result."""
    start = time.monotonic()
    cut_after = random.uniform(*CUT_RANDOM) if args.cut_after == "random" else float(args.cut_after)
    logs = [args.out / f"serial-{fault}-{n}.log" for n in (1, 2)]
    whys = []
    timing: dict = {}
    with tempfile.TemporaryDirectory() as d:
        work = pathlib.Path(d)
        disk, vars_copy = work / "disk.raw", work / "vars.fd"
        # Writable copies, shared by both boots: the second reads what the first left.
        shutil.copyfile(args.image, disk)
        shutil.copyfile(args.ovmf_vars, vars_copy)
        switch = None
        if fault in SWITCHES:
            switch = work / "switch.raw"
            switch.write_bytes(SWITCHES[fault].ljust(SWITCH_SIZE, b"\0"))
        for n, log in enumerate(logs, 1):
            log.write_bytes(b"")
            qmp = work / f"qmp-{n}.sock"
            cmd = bi.qemu_command(args.qemu or bi.QEMU[args.arch], accel, disk, args.ovmf_code, vars_copy, log,
                                  snapshot=False, arch=args.arch, qmp=qmp,
                                  fault_switch=switch if n == 1 else None)
            print(f"+ {fault} boot {n}:", " ".join(cmd), flush=True)
            with (work / f"qemu-{n}.stderr").open("wb") as err:
                proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
                try:
                    if n == 1:
                        whys.append(first_boot(proc, log, fault, timeout, qmp, cut_after, timing))
                    else:
                        whys.append(wait_ready(proc, log, timeout))
                finally:
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()
            stderr = (work / f"qemu-{n}.stderr").read_text(errors="replace").strip()
            if stderr:
                print(f"qemu stderr, {fault} boot {n}:\n{stderr}")
            if n == 1 and not ok_to_go_on(whys[0], fault):
                break
    texts = [bi.read_log(log) for log in logs]
    errors = first_boot_errors(texts[0], fault, whys[0], args.arch, timing.get("seconds"))
    if len(whys) > 1:
        errors += second_boot_errors(texts[1], fault, args.arch)
        if whys[1] != "ready":
            errors.append(f"second boot: no ready line (stopped: {whys[1]})")
    else:
        errors.append("second boot: not started, the first boot did not reach its fault")
    result = {"fault": fault, "arch": args.arch, "accel": accel, "stopped": whys}
    if fault == "power-cut":
        result["cut_after"] = round(cut_after, 2)
    if "seconds" in timing:
        result["reset_after"] = timing["seconds"]
    return {**result, "seconds": round(time.monotonic() - start, 1), "ok": not errors, "errors": errors}


# What the kernel prints when the host stopped the machine for a while: the
# clocksource watchdog found two reads too far apart. A stall like that can
# outlast PID 1's one-second wait for the console before reboot(2) (I14), so
# records it still held are lost although the machine did what it should
# (#364). I14's bound is right for a real machine; the test allows for the
# runner instead.
STALL = re.compile(r"clocksource: (?:Long readout interval|timekeeping watchdog .*skew)")


def stalled(log: str) -> str | None:
    """The stall line when a boot's console shows the host stalled the
    machine and an init record cut off on it, so missing records may be the
    runner's doing; None otherwise."""
    lines = bi.lines(log)
    stall = next((l for l in lines if STALL.search(l)), None)
    cut = any(l.startswith(bi.RECORD_START) and not bi.parses(l) for l in lines)
    return stall if stall is not None and cut else None


def run_once_more(args: argparse.Namespace, fault: str, accel: str, timeout: float, result: dict) -> dict:
    """After a failed fault whose first boot shows a stall of the host and
    a record cut off, the fault run again, once, with the first try's
    errors and the stall in its result; a failure that is not the runner's
    fails the second try too. The first try's consoles are kept beside it."""
    if result["ok"]:
        return result
    first = args.out / f"serial-{fault}-1.log"
    stall = stalled(bi.read_log(first)) if first.exists() else None
    if stall is None:
        return result
    for n in (1, 2):
        log = args.out / f"serial-{fault}-{n}.log"
        if log.exists():
            log.rename(args.out / f"serial-{fault}-{n}.stalled.log")
    print(f"{fault}: the first boot's console shows the host stalled ({stall.strip()}) and a record cut off; "
          "running the fault once more", flush=True)
    again = run_fault(args, fault, accel, timeout)
    return {**again, "retried": {"stall": stall.strip(), "errors": result["errors"]}}


def ok_to_go_on(why: str, fault: str) -> bool:
    """Whether the first boot got as far as its fault, so a second boot can read its outcome."""
    if fault in FIRED:
        return why == "reset"
    return why == ("cut" if fault == "power-cut" else "powered off")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--image", type=pathlib.Path, required=True, help="the test image; it is copied, never written")
    ap.add_argument("--ovmf-code", type=pathlib.Path, required=True)
    ap.add_argument("--ovmf-vars", type=pathlib.Path, required=True, help="the firmware's variable store template; copied, never written")
    ap.add_argument("--out", type=pathlib.Path, required=True, help="where each boot's serial console goes")
    ap.add_argument("--fault", choices=FAULTS, action="append", help="default: every fault, in order")
    ap.add_argument("--cut-after", default=str(CUT_AFTER),
                    help="power-cut: seconds after the stop record to cut the power, under 5 (probe-deaf's deadline), "
                         "or `random` for a fresh point in the shutdown each run (default %(default)s)")
    ap.add_argument("--accel", choices=["auto", "kvm", "tcg"], default="auto")
    ap.add_argument("--timeout", type=float, help="seconds for each boot to reach ready; default by accelerator")
    ap.add_argument("--arch", choices=sorted(bi.MACHINES), default="x86_64")
    ap.add_argument("--qemu", help="default: qemu-system-ARCH")
    args = ap.parse_args()
    if args.cut_after != "random":
        try:
            cut = float(args.cut_after)
        except ValueError:
            raise SystemExit("--cut-after takes seconds or random") from None
        if not 0 <= cut < 5:
            raise SystemExit("--cut-after must be under probe-deaf's 5 s deadline, or the shutdown may end before the cut")
    accel = bi.pick_accel(args.accel, os.access("/dev/kvm", os.R_OK | os.W_OK))
    timeout = args.timeout or bi.TIMEOUTS[args.arch][accel]
    args.out.mkdir(parents=True, exist_ok=True)
    ok = True
    for fault in args.fault or FAULTS:
        result = run_once_more(args, fault, accel, timeout, run_fault(args, fault, accel, timeout))
        print("fault-result: " + json.dumps(result), flush=True)
        if not result["ok"]:
            ok = False
            for n in (1, 2):
                log = args.out / f"serial-{fault}-{n}.log"
                if log.exists():
                    text = bi.read_log(log)
                    print(f"---- {fault} boot {n}, serial console, last 40 lines ----")
                    print("\n".join(bi.lines(text)[-40:]))
                    if report := bi.oom_report(text):
                        print(f"---- {fault} boot {n}, the kernel's OOM report ----")
                        print("\n".join(report))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
