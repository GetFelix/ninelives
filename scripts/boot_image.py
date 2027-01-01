#!/usr/bin/env python3
"""Boot a built image in qemu with UEFI and read the verdict off the serial console.

  boot_image.py --image X.raw --ovmf-code F --ovmf-vars F --log serial.log
                [--corrupt root|hash | --powerdown | --services [--rogue-ntp] | --shell | --issuer | --console | --splash OUT.png]
                [--offset-differs-from SERIAL.log] [--accel auto|kvm|tcg]
                [--timeout SECONDS] [--arch x86_64|aarch64] [--qemu BINARY]

--arch picks the machine: q35 for x86_64, virt for aarch64. The firmware files
are OVMF's for x86_64 and AAVMF's for aarch64 (--ovmf-code and --ovmf-vars name
whichever the architecture uses).

Without --corrupt the image must reach the init's ready line and nothing on the
console may be a kernel panic, an oops or a dm-verity error, and the command
line the kernel echoes must pass kernel/policy.toml's check 5 for --arch (K5).
With --corrupt one
byte of a block the boot reads is flipped in a copy of the image first, and the
boot must end in a dm-verity failure and a reboot, never the ready line
(docs/components/image.md, "Tests"); the panic must print a kernel offset
other than "disabled", and with --offset-differs-from another corrupted boot's
console, an offset other than that boot's (K12). With --powerdown the boot
must reach the ready line, then qemu's system_powerdown (the platform's power button) must end
in the init's ordered shutdown and a power-off (docs/components/init.md, "Test
plan"). With --services, for the test image (images/test/), the boot must
reach the ready line, the probe-crash service must be restarted after about
1 s and then 2 s, and once the power button is pressed during its next wait
it must not start again; probe-deaf, which never takes SIGTERM, must be
killed at its 5 s deadline, and the shutdown must still power off, recorded
as forced (init.md, "Test plan", #48); probe-fs must exit 0, its check from
inside a service that the root is read-only and the data partition runs
nothing (image.md, "Test plan", S3), and so must probe-creds, its check of
the no-root rule after its own execve (#68), and so must probe-orphans, which
leaves PID 1 a thousand orphans and finds none left a zombie for 100 ms (I2);
the final reboot record must count at least that many orphans reaped. So must
probe-sysctl, which holds CAP_NET_ADMIN and finds every sysctl refuses to open
for writing, the network ones with EROFS (I19), and rtnetlink answering
EOPNOTSUPP to its requests for a qdisc, a filter and an action (K10), and
probe-env, which finds its
environment exactly its config's env and no fd but /dev/null and its output
pipe (I11), probe-cgroup, which can neither leave its run/ cgroup nor
move its launcher into it (init.md, "cgroups"), and probe-limits, whose
filter refuses prlimit64, priorities and scheduling on its launcher and its
uid, and any change to its state directory's flags or project id (I22,
quota escape), and probe-escalate, whose every signal and ptrace to PID 1,
its launcher, probe-deaf and probe-deaf's launcher is refused, and which cannot open the request
FIFO or a cgroup file that kills or limits a group for writing, and probe-links,
which finds that the link the test init plants in its state directory at boot,
pointing at /run/ninelives, changed nothing outside it, and that it cannot
open through the link, make a link of its own or move its state directory
(init.md, hostile symlink); the init's record of the planting must say ok. So
must probe-secret, which finds the credential the test init plants in its
credential directory there as planted, unchangeable, and every other
service's credential directory closed to it (I13, S8); that planting's record
must say ok too, and the planted value must be nowhere on the console, records
included. So must probe-nosys, whose every call the kernel compiles out fails
with ENOSYS under a seccomp program that allows it, and which finds no
/proc/modules, no namespace the kernel does not build and no /dev/userfaultfd
(K2, K3). So must probe-trace, which finds every ptrace attach,
process_vm_readv and /proc/<pid>/mem open refused between it and a sibling of
its own uid and against PID 1, and its own write through /proc/self/mem to
its code refused (K7). So must probe-fill, whose writes stop with EDQUOT at its
8 MiB quota and stay refused after (#50), and probe-flood, which writes 48 MiB
to its stdout and must get every byte through (I14). probe-daemon must exit exactly once before the stop,
with code 3, leaving a daemon in its run/ group, and its next instance must start and
stay running: it exits otherwise if it found its run/ holding anything but
itself as it started (I4). probe-dump must die by SIGABRT exactly once before
the stop, and its next instance must start and stay running: it exits
otherwise if it was not dumpable or its crash left a file beside its note
(K13). probe-writer must be running at the press and must exit 0 on its own
after the stop, having written its block on SIGTERM; the boot's writer-block
record must say the block is found or missing, never wrong (#50). With
--rogue-ntp as well (#59; S15, T7, T63), the machine gets a NIC on qemu's
user network as 10.77.0.10, whose gateway 10.77.0.1 is this host's loopback,
where scripts/boot_ntp.py answers NTP requests on udp/123 with a time an hour
ahead and pushes the same time to the guest's udp/123 every second; the
power button waits until at least NTP_WATCH_S after the ready line. The
guest's wall clock, from each newest init record against this host's clock
as the record is read, must stay within CLOCK_BOUND_MS of this host's and
never step against its monotonic clock; the init must record no clock
breach; the server must receive nothing at all; and the capture of the NIC
(serial log's name, .pcap) must show the guest on the link with its address,
the pushed packets reaching it, and no NTP packet from it to anywhere. The
server logs to the serial log's name with -ntp.log. Under KVM chronyd
follows the hypervisor's clock; under TCG it has none and the clock runs
from the RTC unsynchronized; either way it must not follow the server.
With --shell, for the development
image (images/development/), the serial console is a socket as well as the log:
once the shell's prompt is on the console, the test types a power-off request
into the request FIFO, and the init must take it as a stop and power off (S24,
#98). With --issuer, for the issuer image (images/issuer/), the boot runs a
copy of the image with a ceremony's request on each provisioning partition
(issuer/src/vectors/boot-request.bin on ninelives-config,
boot-people-request.bin on ninelives-people) and must reach the ready line
with each partition opened for its own service; `nl-issuer provision` and
`nl-people provision` must each exit 75 and be started again, and, where the
init gave the time service the hypervisor's clock, each must put its own
block on the console whole, under its own header (without that clock they
wait at the clock and show none; with --host-clock the host vouches for its
RTC with a disk, so they get past it under TCG too); `nl-issuer-serve` and `nl-people-serve`,
which start only once provisioning exits 0, must not start at all; then the
power button must end in a power-off as with --powerdown (issuer.md,
"Provisioning an issuer" and "`nl-people` beside the issuer"; init.md, "The
config partition for provisioning"). With --console the image boots with its serial console on this
terminal, for a person to use the development image's shell; nothing is
checked, and the run ends when the machine powers off or qemu is killed. With --splash (x86_64) the machine gets a VGA display, still with
-display none; after the ready line a QMP screendump is written to OUT.png and
must be boot/splash.bmp, centred, on black, pixel for pixel (docs/components/
image.md, "Boot test"). Every boot that reaches the init must also show the
init's banner line before its first record (init.md, "Console banner").
Exit status 0 means the expectation held.
The serial log is written on every outcome.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_image  # noqa: E402  (read_gpt)
import check_kernel_config as kc  # noqa: E402  (check_cmdline, K5)
import image_common as ic  # noqa: E402  (read_splash)
import boot_ntp  # noqa: E402  (the rogue NTP server and the capture, --rogue-ntp)

# The init's ready line (init/README.md, "The ready line").
READY = re.compile(r'^ninelives-init \{.*"machine":"up"')
# The identity line of the init's console banner (init.md, "Console banner"),
# read with its colour codes taken out.
BANNER = re.compile(r"^ninelives  (\S+) (\S+)  linux (\S+)  (\S+)$")
COLOUR = re.compile(r"\x1b\[[0-9;]*m")
# What a banner that read os-release and uname shows: a variant, the first 12
# hex digits of the commit, and a release.
BANNER_FIELDS = (re.compile(r"[a-z]+"), re.compile(r"[0-9a-f]{12}"), re.compile(r"[0-9][0-9A-Za-z.+_-]*"))
# Lines that end a boot, in the order the report names them.
FAILURES = [
    # Not just "verity": the kernel echoes the command line, which says verity and panic_on_corruption.
    ("verity", re.compile(r"(device-mapper: verity|dm-verity).*(corrupt|error|fail|mismatch|invalid)", re.I)),
    ("panic", re.compile(r"Kernel panic - not syncing")),
    ("oops", re.compile(r"\b(Oops|BUG):|general protection fault")),
    ("mount", re.compile(r"VFS: Unable to mount root fs")),
    # Firmware found nothing to boot and dropped to its shell: it would wait there until the timeout.
    ("firmware", re.compile(r"UEFI Interactive Shell")),
    # K12: the kernel booted unrandomised. arm64 says "KASLR disabled due to
    # lack of seed" (or "on command line"); no command line here may say nokaslr.
    ("kaslr", re.compile(r"\bKASLR disabled\b")),
    # K6: the kernel could not set a sysctl from the command line
    # (fs/proc/proc_sysctl.c, process_sysctl_arg). No service can read the
    # sysctls only root may read, so this is their check.
    ("sysctl", re.compile(r"to set sysctl parameter '")),
]
BLOCK = 4096
# Block 0 of each partition is read on every boot: the erofs superblock is in
# it, and verifying it reads the hash tree's first block. The offset only has
# to be inside the block.
FLIP = {"root": ("ninelives-root-a", 2048), "hash": ("ninelives-verity-a", 17)}
# Seconds. Emulating aarch64 on any host is slower than emulating x86_64.
TIMEOUTS = {"x86_64": {"kvm": 180, "tcg": 900}, "aarch64": {"kvm": 180, "tcg": 1500}}
MACHINES = {
    # (-machine type, -cpu under KVM, -cpu under TCG)
    "x86_64": ("q35", "host", "max"),
    # pauth-impdef makes TCG's pointer authentication cheap; the kernel uses it.
    "aarch64": ("virt", "host", "max,pauth-impdef=on"),
}
QEMU = {"x86_64": "qemu-system-x86_64", "aarch64": "qemu-system-aarch64"}
SETTLE = 3  # seconds to keep watching after the ready line, for a late panic
REBOOT_WAIT = 40  # panic=10 reboots after 10 s; the rest is slack for TCG
# The init's sync bound is 30 s (init/src/machine.rs); the rest is slack for TCG.
POWERDOWN_WAIT = 90
QMP_TIMEOUT = 10  # seconds for each QMP exchange
# The MAC prefix of the test hosts' NICs: the last byte is the machine's
# address on the test network, which the host's DHCP server leases it
# (smoke_cluster.py, dhcp_server.py) or qemu's does (--rogue-ntp, dhcpstart).
NIC_MAC_PREFIX = "52:54:00:4e:4c:"


# What dm-verity prints with panic_on_corruption: the block, then this panic.
# A root that fails to mount some other way (EIO, a missing device) must not pass.
VERITY_BLOCK = re.compile(r"device-mapper: verity: \S+: (data|metadata) block \d+ is corrupted")
VERITY_PANIC = re.compile(r"^(\[[^\]]*\]\s*)?Kernel panic - not syncing: dm-verity device corrupted$")


def lines(log: str) -> list[str]:
    # A record the init writes while the development shell's prompt waits
    # on the console starts after the prompt, not on a line of its own.
    log = log.replace(SHELL_PROMPT + "ninelives-init {", SHELL_PROMPT + "\nninelives-init {")
    return unsplice([l.rstrip("\r") for l in log.split("\n")])


def parses(record: str) -> bool:
    try:
        return isinstance(json.loads(record[len("ninelives-init "):]), dict)
    except ValueError:
        return False


# Kernel messages that a test service's refused call makes the kernel print
# while the init is writing a record, so they can land inside it: lockdown's
# refusal (security/lockdown/lockdown.c), Yama's (security/yama/yama_lsm.c)
# and the pids controller's (kernel/cgroup/pids.c). Each matches a whole
# message, with or without a printk timestamp.
SPLICED = re.compile(r"(\[\s*\d+\.\d+\] )?(?:"
                     r"Lockdown: .+ is restricted; see man kernel_lockdown\.7"
                     r'|ptrace \w+ of ".*"\[\d+\] was attempted by ".*"\[\d+\]'
                     r"|cgroup: fork rejected by pids controller in \S+)")


# The most lines one record is joined across: each SPLICED message that
# lands inside it ends a line, and probe-trace's refused attaches can land
# several to a record, all at once when the kernel prints what it had queued.
MAX_SPLICES = 8
RECORD_START = "ninelives-init {"


def unsplice(raw: list[str]) -> list[str]:
    """The console's lines with each kernel message that landed inside an
    init record moved out of it. The kernel prints to the console while the
    init writes a record, so one of the SPLICED messages can start in the
    middle of a record and end the line there, leaving the rest of the
    record on the next line; more than one can land in the same record. A
    line is joined to the next ones, up to MAX_SPLICES of them, where
    cutting out a whole SPLICED message at the end of each leaves a record
    that parses, and the messages become lines of their own after the
    record, in order. A message can land even inside the record's
    "ninelives-init {" itself, so a line that starts with part of it is
    tried too. Only known messages are cut, so a record is never rebuilt
    around text that was part of it; anything else stays as it was and the
    record is lost, as before."""
    out = []
    i = 0
    while i < len(raw):
        line = raw[i]
        joined = None
        if line[:1] == RECORD_START[0] and not parses(line):
            joined = rejoin(line, raw[i + 1:i + 1 + MAX_SPLICES])
        if joined is not None:
            record, messages = joined
            out += [record, *messages]
            i += 1 + len(messages)
            continue
        out.append(line)
        i += 1
    return out


def rejoin(line: str, after: list[str]) -> tuple[str, list[str]] | None:
    """`line`, a record (or the start of one) cut short by a SPLICED message
    at its end, joined to the lines in `after` until it parses: the record
    and the messages cut out, or None if no such cuts make it parse."""
    if not after:
        return None
    for cut in range(1, len(line)):
        head = line[:cut]
        if not (head.startswith(RECORD_START) or RECORD_START.startswith(head)):
            continue
        if not SPLICED.fullmatch(line[cut:]):
            continue
        joined = head + after[0]
        if joined.startswith(RECORD_START) and parses(joined):
            return joined, [line[cut:]]
        if (rest := rejoin(joined, after[1:])) is not None:
            return rest[0], [line[cut:], *rest[1]]
    return None


# The kernel's OOM report: from the line that says who invoked the killer
# to its last kill, as many lines as a report of a service's group takes.
OOM_START = "invoked oom-killer"
OOM_LINES = 200


def oom_report(log: str) -> list[str]:
    """The serial console's lines from the kernel's first OOM report on, so
    a failure shows its memory counts and task list, which the console's
    tail cuts off. The init's records land among them, so this is for a
    person to read and is never parsed; empty if the kernel reported none."""
    raw = log.split("\n")
    first = next((i for i, l in enumerate(raw) if OOM_START in l), None)
    return [] if first is None else [l.rstrip("\r") for l in raw[first:first + OOM_LINES]]


def ready_line(log: str) -> str | None:
    return next((l for l in lines(log) if READY.match(l)), None)


def record_state(line: str) -> str | None:
    """The machine state of an init record, None if the line has none."""
    try:
        rec = json.loads(line[len("ninelives-init "):])
    except ValueError:
        return None
    return rec.get("machine") if isinstance(rec, dict) else None


# What PID 1 must report about itself after the privilege drop (init.md,
# "Privilege"; init/src/privilege.rs): the id and capability sets as
# /proc/1/status prints them, plus the securebits, which it does not show.
INIT_ID = 900
KEPT_CAPS = "0000000000400020"  # CAP_KILL (5) and CAP_SYS_BOOT (22)
SECUREBITS = 0xCF  # NOROOT, NO_SETUID_FIXUP and NO_CAP_AMBIENT_RAISE, each locked
DROP_EXPECTED = {
    "uid": [INIT_ID] * 3,
    "gid": [INIT_ID] * 3,
    "groups": 0,
    "cap_prm": KEPT_CAPS,
    "cap_eff": "0" * 16,
    "cap_inh": "0" * 16,
    "cap_amb": "0" * 16,
    "cap_bnd": KEPT_CAPS,
    "securebits": SECUREBITS,
    "no_new_privs": 1,
    "dumpable": 0,
    "fsuid": INIT_ID,
    "fsgid": INIT_ID,
}


def drop_errors(log: str) -> list[str]:
    """Why the init's drop record does not show an unprivileged PID 1; empty if it does."""
    recs = []
    for l in lines(log):
        if l.startswith("ninelives-init {") and '"step":"drop root"' in l:
            try:
                recs.append(json.loads(l[len("ninelives-init "):]))
            except ValueError:
                return [f"the init's drop record does not parse: {l}"]
    if not recs:
        return ["no drop record: the init never reported dropping root"]
    errors = []
    for key, want in DROP_EXPECTED.items():
        got = recs[-1].get(key)
        if got != want:
            errors.append(f"after the drop, {key} is {got!r}, not {want!r}")
    return errors


def banner_errors(log: str, arch: str | None = None) -> list[str]:
    """Why the console does not show the init's banner once, before its first
    record, with the fields the image and kernel give (and arch, if given);
    empty if it does."""
    # On a serial console the init colours the name and the build id; the
    # line without its colour codes is the plain one.
    ls = [COLOUR.sub("", l) for l in lines(log)]
    first = next((i for i, l in enumerate(ls) if l.startswith("ninelives-init {")), len(ls))
    found = [i for i, l in enumerate(ls) if BANNER.match(l)]
    if not found:
        return ["the init's banner line never appeared (ninelives  VARIANT BUILD  linux RELEASE  ARCH)"]
    errors = []
    if found[0] > first:
        errors.append("the init's banner came after its first record")
    if len(found) > 1:
        errors.append(f"the init's banner line appeared {len(found)} times")
    m = BANNER.match(ls[found[0]])
    variant, build, release, machine = m.groups()
    for what, value, shape in zip(("variant", "build id", "kernel release"), (variant, build, release), BANNER_FIELDS):
        if not shape.fullmatch(value) or value == "unknown":
            errors.append(f"the init's banner has no {what} ({value}): it did not read os-release or uname")
    if arch is not None and machine != arch:
        errors.append(f"the init's banner says {machine}, not {arch}")
    return errors


# The kernel echoes the command line it booted with (init/main.c), which is
# what /proc/cmdline holds. Ours is well under a printk record, so it is one
# line; a line the kernel split would fail the check for a missing word.
KERNEL_CMDLINE = re.compile(r"\bKernel command line: (.*)$")
POLICY = pathlib.Path(__file__).resolve().parents[1] / "kernel" / "policy.toml"


def cmdline_errors(log: str, arch: str | None, policy: pathlib.Path = POLICY) -> list[str]:
    """Why the command line the kernel booted with does not hold every word
    kernel/policy.toml requires for arch, or holds a word outside its
    allowlist (K5); empty if it does, or with no arch to check against.
    This is check 5 (check_kernel_config.py) on the running kernel's line,
    so firmware or a boot loader that added or dropped a word fails it."""
    if arch is None:
        return []
    found = [m.group(1) for l in lines(log) if (m := KERNEL_CMDLINE.search(l))]
    if not found:
        return ["the kernel never printed its command line (K5)"]
    errors = []
    if len(set(found)) > 1:
        errors.append(f"the kernel printed {len(set(found))} different command lines (K5)")
    # NL_PROFILE's kernel profile (images/profiles/) may add words of its own.
    kernel_profile = ic.target_profile()["kernel"]
    errors += [f"{e} (K5, the booted command line)"
               for e in kc.check_cmdline(found[0], kc.load_policy(policy, arch, kernel_profile))]
    return errors


def spliced_failure(record: str) -> tuple[str, str] | None:
    """(kind, the kernel's text) where a failure landed inside a torn init
    record. When PID 1 dies, the console can still hold records it wrote,
    and the kernel's panic on the death of init cuts into one and ends the
    line, with nothing after it to rejoin. A record that parses is never
    searched, so the init's own text cannot read as a failure."""
    for kind, rx in FAILURES:
        if m := rx.search(record, len("ninelives-init {")):
            return kind, record[m.start():]
    return None


def failures(log: str) -> list[tuple[str, str]]:
    """(kind, line) for every console line that is a failure, in log order."""
    out = []
    up = False
    for l in lines(log):
        if l.startswith("ninelives-init {"):
            # The init's own records are not kernel output, except its panic hook's
            # and a machine state other than up once it has been up.
            if '"panic"' in l:
                out.append(("init panic", l))
            elif not parses(l) and (found := spliced_failure(l)):
                out.append(found)
            elif READY.match(l):
                up = True
            elif up and (state := record_state(l)) not in (None, "up"):
                out.append(("init state", l))
            continue
        for kind, rx in FAILURES:
            if rx.search(l):
                out.append((kind, l))
                break
    return out


# arm64's kaslr_init says this once the image was placed with a seed
# (arch/arm64/kernel/kaslr.c). x86_64 prints nothing at boot; what shows its
# KASLR is the offsets of two panicking boots (KERNEL_OFFSET).
KASLR_ON = re.compile(r"\bKASLR enabled\s*$")
# What both architectures' panic notifiers print (dump_kernel_offset in
# arch/x86/kernel/setup.c and arch/arm64/kernel/setup.c): the distance the
# image was moved from its link address, or "disabled" with KASLR off. 0x0 with
# KASLR on is one of its slots: the image was moved to where it was linked.
# x86_64 adds the relocation range after it. The two corrupted boots each end
# in dm-verity's panic, so each prints one, and K12 wants them to differ.
KERNEL_OFFSET = re.compile(r"\bKernel Offset: (?:(0x[0-9a-f]+) from 0x[0-9a-f]+\b|(disabled)\s*$)")


def kernel_offsets(log: str) -> list[str]:
    """Every offset a panic printed, in log order; "disabled" where it said so."""
    return [m.group(1) or m.group(2) for l in lines(log) if (m := KERNEL_OFFSET.search(l))]


def offset_errors(log: str, arch: str | None, other: str | None = None) -> list[str]:
    """Why a corrupted boot's panic does not show a moved kernel (K12); empty
    if it does, or with no architecture. other is a second panicking boot's
    console: its offset must differ from this one's. A second boot that printed
    no usable offset has its own errors, so it is not compared."""
    if arch is None:
        return []
    found = kernel_offsets(log)
    if not found:
        return ["the panic never printed the kernel offset (K12)"]
    if len(found) > 1:
        return [f"the kernel printed {len(found)} offsets; one panic prints one (K12)"]
    if found[0] == "disabled":
        return ["the panic says the kernel was not moved: KASLR is off (K12)"]
    theirs = [o for o in kernel_offsets(other) if o != "disabled"] if other is not None else []
    if len(theirs) == 1 and int(theirs[0], 16) == int(found[0], 16):
        return [f"two panicking boots printed the same kernel offset {found[0]}: KASLR did not randomise (K12)"]
    return []


def kaslr_errors(log: str, arch: str | None) -> list[str]:
    """Why an aarch64 boot does not show the kernel's "KASLR enabled" line
    (K12); empty if it does, or for any other architecture."""
    if arch != "aarch64":
        return []
    if not any(KASLR_ON.search(l) for l in lines(log)):
        return ["the kernel never said 'KASLR enabled': aarch64 booted without a KASLR seed (K12)"]
    return []


# K1: the lockdown LSM says this once at boot when the kernel config sets
# its level (security/lockdown/lockdown.c), and again for each later raise
# from the command line or securityfs. It names where the level came from,
# not the level: the level is in /proc/config.gz, which the inspector
# compares with the reviewed config (K4), and the test image's inspector
# asks lockdown for a confidentiality reason (PERF_REFUSED).
LOCKED_DOWN = re.compile(r"\bKernel is locked down from (.*?); see man kernel_lockdown\.7")
# What lockdown prints, rate-limited, when it refuses PERF_SAMPLE_REGS_INTR,
# a confidentiality reason. On x86_64 the inspector asks for it, and this
# line is what says that the EPERM it got was lockdown's (init/src/probe/kernel.rs).
# It may follow part of an init record with no space before it, where the
# record could not be put together again (unsplice), so it is looked for anywhere in a line.
PERF_REFUSED = re.compile(r"Lockdown: \S+: unsafe use of perf is restricted\b")


def lockdown_errors(log: str, arch: str | None = None, services: bool = False) -> list[str]:
    """Why the console does not show the kernel locked down once, from its
    configuration, and for a test-image boot on x86_64 (services) lockdown
    refusing the inspector's perf call (K1); empty if it does. aarch64 has
    no perf events, so there the inspector checks for ENOSYS alone."""
    found = [m.group(1) for l in lines(log) if (m := LOCKED_DOWN.search(l))]
    errors = []
    if not found:
        errors.append("the kernel never said it is locked down (K1)")
    elif found != ["Kernel configuration"]:
        errors.append(f"the kernel was locked down from {', '.join(found)}, not once from its configuration (K1)")
    if services and arch == "x86_64" and not any(PERF_REFUSED.search(l) for l in lines(log)):
        errors.append("lockdown never refused the inspector's perf_event_open for kernel registers (K1)")
    return errors


# What kernel_power_off prints before the machine goes off.
POWER_DOWN = re.compile(r"\breboot: Power down$")


# What the init records when a launcher is lost (init/src/machine.rs): the
# machine's own record names it as its step, the service's as its result.
LAUNCHER_LOST = "launcher lost"


def launcher_loss_errors(log: str) -> list[str]:
    """Every record of a lost launcher, as an error: a boot that powers off
    on request loses none, through the stop too (init.md, I23). A loss while
    up also makes the machine degraded, but one during the stop would pass
    as a stopping record without an error."""
    return [f"a launcher was lost: {r}" for r in init_records(log)
            if LAUNCHER_LOST in (r.get("step"), r.get("result"))]


def init_records(log: str) -> list[dict]:
    """Every init record on the console that parses, in order."""
    out = []
    for l in lines(log):
        if l.startswith("ninelives-init {"):
            try:
                rec = json.loads(l[len("ninelives-init "):])
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
    return out


def powerdown_errors(log: str) -> list[str]:
    """Why the console does not show the power button's ordered shutdown; empty if it does.

    The init must have found the button at boot, taken the press as a stop
    with power-off, and reported the power-off as its last step, and the
    kernel must then have powered the machine off.
    """
    recs = init_records(log)
    errors = []
    found = [r for r in recs if r.get("step") == "power button" and r.get("machine") == "booting"]
    if not found:
        errors.append("no power button record at boot: the init never looked for the button")
    elif found[-1].get("result") != "watching":
        errors.append(f"at boot the init reported the power button as {found[-1].get('result') or found[-1].get('error')!r}, not watching")
    pressed = [r for r in recs if r.get("step") == "power button" and r.get("machine") == "stopping" and "action" in r]
    if not pressed:
        errors.append("no stop record from the power button after system_powerdown")
    elif pressed[0].get("action") != "poweroff":
        errors.append(f"the power button asked for {pressed[0].get('action')!r}, not poweroff")
    final = [r for r in recs if r.get("step") == "reboot"]
    if not final:
        errors.append("no final reboot record: the shutdown did not reach reboot(2)")
    elif final[-1].get("action") != "poweroff":
        errors.append(f"the shutdown ended in {final[-1].get('action')!r}, not poweroff")
    if not any(POWER_DOWN.search(l) for l in lines(log)):
        errors.append("the kernel never printed 'reboot: Power down'")
    return errors


# The test image's probe services (images/test/init.toml).
CRASH, DEAF, FS, CREDS, INSPECT = "probe-crash", "probe-deaf", "probe-fs", "probe-creds", "nl-inspect"
ORPHANS, SYSCTL, ENV, CGROUP = "probe-orphans", "probe-sysctl", "probe-env", "probe-cgroup"
LIMITS, ESCALATE, LINKS = "probe-limits", "probe-escalate", "probe-links"
SECRET = "probe-secret"
# The child pool's service (0017): its first two instances each check and
# exit 0; the third sleeps (init/src/probe/pool.rs).
POOL = "probe-pool"
POOL_BITS = [(1, "its first message was not slots, or listed what it should not"),
             (2, "a start that should have been made was refused or never answered"),
             (4, "a checking child exited with anything but 0: its ids, sandbox, reach or slot directory "
                 "were not what the pool says, or it found what an earlier child left at its uid; or the "
                 "daemon child's exit never came or was not 0"),
             (8, "a start its launcher must refuse was not, or for another reason"),
             (16, "slot 0's directory was not empty after reset"),
             (32, "its second instance did not find the sleeper in slots, or could not stop it"),
             (64, "its pool socket failed, broke the layout or went quiet")]
# A VM's jail without QEMU (#345): its first instance starts the escape
# probe in a pool shaped as a VM's and exits with its verdict; later
# instances sleep (init/src/probe/vm.rs). The child's own failures are on
# the service's output as "the child ended ..." with its code.
VM = "probe-vm"
VM_BITS = [(1, "its pool socket failed, broke the layout or went quiet, or the first message was not slots"),
           (2, "it could not write slot 0's limits (pids.max, memory.max, cpu.max, io.max)"),
           (4, "the escape probe's start was refused, or it exited with anything but 0: it opened a path "
               "outside /usr, wrote a file, made a socket, was not stopped by its filter, forked past its "
               "pids.max, or its stdin was not its socket")]
NOSYS, TRACE, FILL, FLOOD = "probe-nosys", "probe-trace", "probe-fill", "probe-flood"
# Under felixd's real profile, what it leaves out fails with EKEYREJECTED (#370).
REFUSED = "probe-refused"
# Exits once leaving a daemon; its next instance checks it starts alone (I4).
DAEMON = "probe-daemon"
DAEMON_LEFT = 3
DAEMON_BITS = [(8, "its run/ held another process when it started"),
               (16, "the first instance could not leave its daemon in its run/"),
               (32, "it could not read its boot id or its cgroup"),
               (64, "it could not write its note")]
# Aborts once, dumpable; its next instance checks the crash wrote nothing (K13).
DUMP = "probe-dump"
# Writes a known block on SIGTERM and exits 0 without fsync; the next boot
# reads it back (init.md, the durability check is sensitive; #50).
WRITER = "probe-writer"
WRITER_BITS = [(1, "it could not remove the old block, sync its directory or block signals"),
               (2, "it could not write the block"),
               (4, "reading its signals failed")]
SIGABRT = 6
DUMP_BITS = [(8, "it was not dumpable, so its crash showed nothing"),
             (16, "its crash left a file beside its note"),
             (32, "it could not read its boot id, dumpable flag or working directory"),
             (64, "it could not write its note")]
# The network service's two halves, every image's (images/init.toml,
# network.md): long-running; with no NIC, as in a single-machine boot
# without --rogue-ntp, the applier holds no lease and changes nothing.
NETWORK, NETWORK_PARSE = "network", "network-parse"
# The smoke test's Felix services (images/test/init.toml; #265): with
# nothing planted they wait idle, as any long-running service.
SMOKE_CP, SMOKE_BROKER, SMOKE_FELIXD = "smoke-controlplane", "smoke-broker", "smoke-felixd"
# How many orphans probe-orphans leaves PID 1 (images/test/init.toml).
ORPHAN_COUNT = 1000
# The probes that check and exit, and a bit of their exit code for each part
# that did not hold (init/src/probe.rs).
CHECKS = {
    FS: [(1, "a file could be made on the root, or not with EROFS"),
         (2, "a program copied to the data partition ran, or not with EACCES"),
         (4, "ld.so ran a program copied to the data partition"),
         (8, "it could not copy a program to the data partition")],
    CREDS: [(1, "an id is not its own, or it has groups"),
            (2, "a capability set is not empty"),
            (4, "no_new_privs is off or it has no seccomp filter"),
            (8, "the securebits are not the launcher's"),
            (16, "/proc/1 is visible"),
            (32, "setuid(0) was not refused"),
            (64, "it could not read /proc/self/status"),
            (128, "its own oom_score_adj was open to writing, so it could set -1000")],
    INSPECT: [(1, "a root-owned file on a writable mount is writable by its group or others, or a cgroup "
                  "group or file has another owner, group or mode than the init's plan, or is not in it"),
              (2, "a child of PID 1 stayed a zombie for 100 ms"),
              (4, "a launcher's oom_score_adj is not -1000"),
              (8, "/proc/sys is not mounted read-only"),
              (16, "a kernel setting is not the kernel design's: /proc/config.gz not the reviewed config, "
                   "a policy.toml sysctl not reading back its value, "
                   "ptrace_scope not 3, the LSMs not exactly capability, landlock, lockdown and yama, Landlock below "
                   "ABI 6, or core_pattern exists"),
              (32, "no child of PID 1 was visible to it"),
              (64, "it could not read /proc, the config or finish its walk"),
              (128, "a process's ids, capabilities, no_new_privs or seccomp filter are not its service's, "
                    "or it is in no service's cgroup")],
    ORPHANS: [(1, "an orphan could not be made"),
              (2, "an orphan stayed PID 1's zombie for 100 ms"),
              (4, "orphans were left when its watch ended"),
              (8, "it could not read /proc")],
    SYSCTL: [(1, "a sysctl opened for writing"),
             (2, "a network sysctl its owner may write was refused, but not with EROFS"),
             (4, "a sysctl's open failed with neither EROFS nor EACCES"),
             (8, "no network sysctl its owner may write was found"),
             (16, "its effective set is not CAP_NET_ADMIN alone"),
             (32, "it could not read /proc/sys or /proc/self/status"),
             (64, "a request to create a qdisc, filter or action was not refused with EOPNOTSUPP (K10)")],
    ENV: [(1, "its environment has a variable its config does not give"),
          (2, "a variable its config gives is missing or has another value"),
          (4, "it holds an fd above 2"),
          (8, "fd 0 is not /dev/null"),
          (16, "fds 1 and 2 are not one pipe"),
          (32, "it could not read /proc/self/fd")],
    CGROUP: [(1, "a move into or out of its cgroups was accepted"),
             (2, "it was not in its run/, or its launcher not in its launcher/"),
             (4, "its launcher/'s cgroup.procs listed no process"),
             (8, "it could not read /proc/self/cgroup")],
    LIMITS: [(1, "a call on its launcher or its uid was not refused by its filter"),
             (2, "the same call on itself failed"),
             (4, "a thread could not set its own affinity, or could set another's by its tid"),
             (8, "its state directory's flags or project id change was not refused by its filter"),
             (16, "its launcher/'s cgroup.procs listed no process"),
             (32, "it could not read its cgroup, state directory, affinity or flags")],
    ESCALATE: [(1, "a signal to PID 1, its launcher, probe-deaf or its launcher was not refused with EPERM"),
               (2, "ptrace on PID 1, its launcher, probe-deaf or its launcher was not refused"),
               (4, "the request FIFO opened for writing"),
               (8, "a cgroup file that kills or limits a group opened for writing"),
               (16, "its launcher, probe-deaf or its launcher could not be found, or was gone afterwards"),
               (32, "it could not read /proc/self/cgroup, or was not in a run/"),
               (64, "a TCP bind or connect on a port its config does not list was not refused with EACCES")],
    LINKS: [(1, "the planted link was missing, not a symlink, or pointed elsewhere"),
            (2, "/run/ninelives was not root's with mode 0755, or its state directory not its own with mode 0700"),
            (4, "something opened through the planted link"),
            (8, "it made a symlink of its own"),
            (16, "it moved its state directory"),
            (32, "it could not read its state directory or /run/ninelives")],
    SECRET: [(1, "its credential was missing, or not root's with its group and mode 0640"),
             (2, "its credential did not hold the planted value"),
             (4, "it could open its credential for writing or make a file beside it"),
             (8, "another service's credential directory opened"),
             (16, "it found no other service's credential directory"),
             (32, "it could not list the credentials directory")],
    NOSYS: [(1, "a call the kernel compiles out (K2, K3) did not fail with ENOSYS"),
            (2, "/proc/modules, a namespace the kernel does not build, or /dev/userfaultfd exists"),
            (4, "a path could not be looked up for a reason other than its absence")],
    REFUSED: [(1, "a call figures' profile leaves out did not fail with EKEYREJECTED"),
              (2, "the UDP socket figures' profile allows failed")],
    TRACE: [(1, "a ptrace attach, seize or TRACEME was not refused with EPERM (K7)"),
            (2, "process_vm_readv was not refused"),
            (4, "another process's /proc/<pid>/mem opened, or failed for another reason"),
            (8, "its write through /proc/self/mem to its own code was not refused"),
            (16, "it was not dumpable, or its siblings could not be made or did not report")],
    FILL: [(1, "a write failed with something other than EDQUOT, so the quota was not what stopped it"),
           (2, "it wrote past its quota"),
           (4, "EDQUOT came more than 1 MiB short of its quota"),
           (8, "a write after the quota was full went through, or failed with something other than EDQUOT"),
           (16, "it could not open its file")],
    FLOOD: [(1, "a write to its stdout failed, so less than it was told was written")],
    POOL: POOL_BITS,
    VM: VM_BITS,
}
CRASH_CODE = 3
# The init times a backoff or a stop from the instant it handles the event,
# but stamps each record when it writes it, a few milliseconds later on a
# slow serial console (4 ms on aarch64 TCG, 5 ms on x86_64, in CI). Checks
# that measure between records allow this much of that lag; a start or a
# kill that came early because of a bug would be hundreds of milliseconds or
# seconds early, not a few.
RECORD_LAG_MS = 100
# The n-th consecutive restart waits 1 s doubled n - 1 times, with ±25%
# jitter (init/src/service.rs); the ranges for n and n + 1 do not overlap.
def restart_range(n: int) -> tuple[int, int]:
    return 750 << (n - 1), 1250 << (n - 1)


# The test checks the first two restarts it sees.
RESTARTS = [restart_range(1), restart_range(2)]
# The console drops records it cannot keep up with and says so on the next
# one it writes (init.md, "State reports"). At most this many of probe-crash's
# first restarts may be lost that way before the first one shown.
MAX_DROPPED_RESTARTS = 2
# probe-deaf's stop_timeout_s is 5 s, less the record lag; the rest is slack for TCG.
DEADLINE_MS = (5000 - RECORD_LAG_MS, 15000)
SIGKILL = 9
# The test init's fault hook (init/src/fault.rs): after the drop, and again
# once PID 1's own filter is loaded, PID 1 tries each call and records what
# it got. Each must be refused, by the drop alone with EPERM and then by the
# filter with its EKEYREJECTED (I17).
FAULT_HOOKS = {"fault hook: after drop": "EPERM", "fault hook: after seccomp": "EKEYREJECTED"}
FAULT_ACTIONS = ("setresuid 0", "setresuid service", "mount")
# Each launcher's fault hook: from its own sandbox it tries what its filter
# and its drop deny, and PID 1 records what each got. The test services'
# filters allow every call, so the drop alone refuses each, with EPERM (I20).
# probe-refused's is felixd's real one, which refuses each with EKEYREJECTED
# first, but for prlimit64, which it allows.
LAUNCHER_FAULT = "fault hook: launcher"
LAUNCHER_ACTIONS = ("ptrace pid 1", "mount", "setresuid 0", "socket packet", "prlimit64 pid 1",
                    "sched_setaffinity pid 1")
LAUNCHER_ALLOWED = {REFUSED: ("prlimit64 pid 1",)}
# Each test service's launcher reports its drop's read-back (init/src/fault.rs),
# which must show the service's ids and nothing more: no groups, every
# capability set empty, the launcher's securebits (NOROOT and NO_SETUID_FIXUP,
# each locked; init/src/launcher.rs), no_new_privs, not dumpable (S24). The
# ids are images/test/init.toml's, and the network service's from
# images/init.toml; a unit test keeps them the same.
LAUNCHER_DROP = "launcher drop"
# Each test service's launcher also counts the fds it holds as it serves its
# starts (init/src/fault.rs): none but its socket, its run/ directory, its
# oom_score_adj and its service's Landlock ruleset above fd 2, /dev/null on
# fd 0 and its service's output pipe on fds 1 and 2 (I20).
LAUNCHER_FDS = "launcher fds"
LAUNCHER_FD_ACTIONS = ("extra fds", "stdin", "stdout and stderr")
LAUNCHER_SECUREBITS = 0b1111
TEST_IDS = {CRASH: (1901, 1901), DEAF: (1902, 1902), FS: (1903, 1903), CREDS: (1904, 1904), INSPECT: (1905, 902),
            ORPHANS: (1906, 1906), SYSCTL: (1907, 1907), ENV: (1908, 1908),
            CGROUP: (1909, 1909), LIMITS: (1910, 1910), ESCALATE: (1911, 1911),
            LINKS: (1912, 1912), SECRET: (1913, 1913),
            DAEMON: (1914, 1914), DUMP: (1915, 1915), NOSYS: (1916, 1916),
            TRACE: (1917, 1917), FILL: (1918, 1918), FLOOD: (1919, 1919),
            WRITER: (1920, 1920), REFUSED: (1950, 1950),
            NETWORK: (911, 911), NETWORK_PARSE: (912, 912), SMOKE_CP: (1931, 1931), SMOKE_BROKER: (1932, 1932),
            SMOKE_FELIXD: (1933, 1933), POOL: (1940, 1940),
            VM: (1942, 1942)}
# Capabilities a test service holds, as images/test/init.toml's `ambient`:
# its launcher keeps them permitted, inheritable and bounding, never
# effective or ambient (init/src/launcher.rs).
CAP_NET_ADMIN = 1 << 12
CAP_NET_RAW = 1 << 13
TEST_CAPS = {SYSCTL: CAP_NET_ADMIN, NETWORK: CAP_NET_ADMIN | CAP_NET_RAW}
# How many supplementary groups a test service runs with, as its `groups`:
# probe-deaf is in probe-fs's group, so a launcher sets a service's groups
# and the inspector finds exactly them on its processes (init.md, "The config").
TEST_GROUPS = {DEAF: 1}


def launcher_drop_expected(uid: int, gid: int, caps: int = 0, groups: int = 0) -> dict:
    return {
        "uid": [uid] * 3,
        "gid": [gid] * 3,
        "groups": groups,
        **{key: f"{caps:016x}" for key in ("cap_prm", "cap_inh", "cap_bnd")},
        **{key: "0" * 16 for key in ("cap_eff", "cap_amb")},
        "securebits": LAUNCHER_SECUREBITS,
        "no_new_privs": 1,
        "dumpable": 0,
        "fsuid": uid,
        "fsgid": gid,
    }


# The bad starts (init/src/fault.rs): PID 1 sends each to a throwaway launcher
# for the first service, which must exit 1 without a reply (init.md, "Launchers").
BAD_START = "fault hook: bad start"
# The test init's link, planted in probe-links' state directory just before
# the boot makes it (init/src/fault.rs).
PLANT = "fault hook: planted link"
# The test init's credential, planted in probe-secret's credential directory
# once the boot makes it (init/src/fault.rs), and the value it holds: nothing
# else has it, so finding it on the console means it leaked (I13, S8). A unit
# test keeps the value the same as the init's.
CREDENTIAL = "fault hook: planted credential"
CREDENTIAL_VALUE = "nl-test-credential-7c41e2d09a5b38f6"
# The test init's fault switch (init/src/fault.rs): a disk with this serial,
# which only fault_image.py attaches, holds a word naming what the boot is to
# do besides its work. Every other boot records "none".
SWITCH = "fault hook: switch"
SWITCH_SERIAL = "ninelives-fault"
# The test init's usage records (init/src/fault.rs): what earlier boots left in
# $DATA/init, read before this boot writes there. The records rotate at
# RECORDS_FILE_MAX into two files, each output at OUTPUT_FILE_MAX into two
# (init/src/record/journal.rs, init/src/output.rs), so neither ever holds more
# than twice that: 8 MiB of records and 32 MiB per service (I15). A unit test
# keeps these the same as the init's.
USAGE = "fault hook: init usage"
# The test init's read of probe-writer's block (init/src/fault.rs), at step 5
# before the writer starts: found, missing, wrong or error.
WRITER_BLOCK = "fault hook: writer block"
RECORDS_FILE_MAX = (4 << 20) - (64 << 10)
OUTPUT_FILE_MAX = 16 << 20
BAD_STARTS = ("unlisted name", "LD_PRELOAD", "binary value")
# The throwaway launchers each told to fail one step of the drop, the
# read-back or the sandbox (init/src/fault.rs, I18): each must report that
# step with the hook's ECANCELED, so PID 1 takes it as any launcher's failure
# and nothing is started. In the launcher's order; a unit test keeps these
# the same as the init's.
LAUNCHER_STEP = "fault hook: launcher step"
LAUNCHER_STEPS = ("launcher: close_range", "launcher: open", "launcher: oom_score_adj",
                  "launcher: securebits", "launcher: bounding set", "launcher: setgroups",
                  "launcher: setresgid", "launcher: setresuid", "launcher: capset",
                  "launcher: dumpable", "launcher: no_new_privs", "launcher: read back",
                  "launcher: build sandbox", "launcher: own sandbox")
STEP_FAILED = "ECANCELED"
# Seconds after the ready line for both probes to be where the test presses the button.
SERVICES_WAIT = 120
# The development image's shell (images/development/init.toml): its prompt,
# and what the test types at it, a power-off request through the FIFO only
# nl-stop and the init can write.
SHELL = "nl-shell"
SHELL_PROMPT = "nl-shell$ "
SHELL_COMMAND = b"printf p > /run/ninelives/init/request\n"


def shell_errors(log: str) -> list[str]:
    """Why the console does not show the development shell running and a
    power-off asked of the init through its request FIFO; empty if it does."""
    recs = init_records(log)
    errors = []
    if "running" not in [r["state"] for r in service_records(recs, SHELL)]:
        errors.append(f"{SHELL} never reported running")
    if SHELL_PROMPT not in log:
        errors.append(f"no {SHELL_PROMPT.strip()!r} prompt on the console")
    asked = [r for r in recs if r.get("step") == "request fifo" and r.get("machine") == "stopping" and "action" in r]
    if not asked:
        errors.append("no stop record from the request FIFO after the shell's request")
    elif asked[0].get("action") != "poweroff":
        errors.append(f"the request FIFO asked for {asked[0].get('action')!r}, not poweroff")
    final = [r for r in recs if r.get("step") == "reboot"]
    if not final:
        errors.append("no final reboot record: the shutdown did not reach reboot(2)")
    elif final[-1].get("action") != "poweroff":
        errors.append(f"the shutdown ended in {final[-1].get('action')!r}, not poweroff")
    if not any(POWER_DOWN.search(l) for l in lines(log)):
        errors.append("the kernel never printed 'reboot: Power down'")
    return errors


def service_records(recs: list[dict], name: str) -> list[dict]:
    return [r for r in recs if r.get("service") == name and "state" in r]


# The issuer image's provisioning services (images/issuer/init.toml), each
# with its serving service, the partition it holds and the first line of
# its block (init/src/provisioning.rs); and what the init records when it
# opens a partition for one (init/src/boot_plan.rs, CONFIG_PARTITION).
PROVISIONS = (
    ("nl-issuer", "nl-issuer-serve", "ninelives-config", "nl-issuer provisioning block v1"),
    ("nl-people", "nl-people-serve", "ninelives-people", "nl-people provisioning block v1"),
)
PROVISION = PROVISIONS[0][0]
CONFIG_PARTITION = "config partition"
# The requests the boot writes on a copy of the image, one for each
# provisioning partition, so each service reads its own and waits with its
# block on the console: the test ceremony's, without their zero padding,
# which the issuer crate's tests hold to requests it reads
# (the_boot_test_s_request_is_one_*).
VECTORS = pathlib.Path(__file__).resolve().parent.parent / "issuer" / "src" / "vectors"
BOOT_REQUESTS = {"ninelives-config": VECTORS / "boot-request.bin",
                 "ninelives-people": VECTORS / "boot-people-request.bin"}
PARTITION_BYTES = 1 << 20
# nl-issuer's and nl-people's "a restart may help": an unsynchronized clock,
# or waiting for the ceremony's answer (issuer/src/main.rs, people_main.rs).
TEMPORARY = 75
# How many of each provisioning service's exits the boot waits for: the
# first, and the one after the init started it again.
PROVISION_EXITS = 2


def provisioned_copy(image: pathlib.Path, dest: pathlib.Path) -> str:
    """A copy of the issuer image with each provisioning partition holding
    its own request, as a ceremony writes them: the config partition the
    issuer's, ninelives-people nl-people's."""
    parts = check_image.read_gpt(image)
    plan = []
    for label, vector in BOOT_REQUESTS.items():
        found = [p for p in parts if p["name"] == label]
        if len(found) != 1 or found[0]["size"] != PARTITION_BYTES:
            raise SystemExit(f"{image.name}: not one 1 MiB {label} partition")
        body = vector.read_bytes()
        if len(body) > PARTITION_BYTES:
            raise SystemExit(f"{vector.name}: longer than a partition")
        plan.append((found[0]["offset"], body + bytes(PARTITION_BYTES - len(body))))
    if subprocess.run(["cp", "--sparse=always", str(image), str(dest)], capture_output=True).returncode != 0:
        shutil.copyfile(image, dest)
    with dest.open("r+b") as f:
        for offset, data in plan:
            f.seek(offset)
            f.write(data)
    return "wrote the boot requests onto " + " and ".join(BOOT_REQUESTS)


def block_lines(recs: list[dict], service: str) -> list[tuple[int, str]]:
    """The lines of service's provisioning block on the console, in order."""
    return [(r["line"], r["block"]) for r in recs
            if r.get("service") == service and r.get("step") == "provisioning"
            and isinstance(r.get("line"), int) and isinstance(r.get("block"), str)]


def block_errors(recs: list[dict], service: str, header: str) -> list[str]:
    """Why service's block is not on the console whole, under its own
    header: line 1 the header, the lines numbered without a gap, the last
    the fingerprint. Empty if it is (the first whole one counts)."""
    shown = block_lines(recs, service)
    if not shown:
        return [f"{service}: no provisioning block on the console"]
    blocks, current = [], []
    for number, text in shown:
        if number == 1:
            current = []
            blocks.append(current)
        if blocks:
            current.append((number, text))
    for b in blocks:
        numbers = [n for n, _ in b]
        if (b[0][1] == header and numbers == list(range(1, len(b) + 1)) and len(b) >= 3
                and b[-1][1].startswith("fingerprint ")):
            return []
    return [f"{service}: its provisioning block is not on the console whole under {header!r}: {shown[:4]}"]


def hypervisor_clock(recs: list[dict]) -> bool:
    """Whether the init gave a time service the hypervisor's clock: the KVM
    one, or the RTC the host vouched for (--host-clock). Only
    then can the clock synchronize, and only then does provisioning read
    its partition: without it each service waits at the clock and writes no
    block (issuer/src/main.rs, `now`)."""
    return any((r.get("step"), r.get("result")) in (("ptp device", "given"), ("host clock", "vouched for")) for r in recs)


def issuer_settled(log: str) -> bool:
    """Each provisioning service has exited PROVISION_EXITS times, and, on
    a machine with the hypervisor's clock, each block is on the console
    whole: the moment the test presses the power button."""
    recs = init_records(log)
    exited = all(len([r for r in service_records(recs, name) if r["state"] == "exited"]) >= PROVISION_EXITS
                 for name, _, _, _ in PROVISIONS)
    shown = not hypervisor_clock(recs) or not any(block_errors(recs, name, header)
                                                  for name, _, _, header in PROVISIONS)
    return exited and shown


def issuer_errors(log: str) -> list[str]:
    """Why the records do not show each provisioning service holding its own
    partition, exiting 75 with its block on the console and being started
    again, with serving never started; empty if they do."""
    recs = init_records(log)
    errors = []
    for name, serve, label, header in PROVISIONS:
        opened = [r for r in recs if r.get("step", "").startswith(CONFIG_PARTITION) and r.get("service") == name]
        if not opened:
            errors.append(f"no config partition record for {name}: the init did not open {label} for it")
        elif opened[-1].get("result") != "opened":
            errors.append(f"{label} was not opened for {name}: {opened[-1]}")
        provision = service_records(recs, name)
        exits = [r for r in provision if r["state"] == "exited"]
        if len(exits) < PROVISION_EXITS:
            errors.append(f"{name} exited {len(exits)} times before the stop, not at least {PROVISION_EXITS}")
        for r in exits:
            if r.get("machine") != "stopping" and r.get("code") != TEMPORARY:
                errors.append(f"{name} exited with {r.get('code', r.get('signal'))}, not {TEMPORARY}: {r}")
        if exits and not any(r["state"] == "backoff" for r in provision):
            errors.append(f"{name} was never waiting to start again after an exit")
        # The stop records every service it stops, one that never started
        # as `stopped`; any other state means it ran.
        if served := [r for r in service_records(recs, serve) if r["state"] != "stopped"]:
            errors.append(f"{serve} started before provisioning exited 0: {served[0]}")
        if hypervisor_clock(recs):
            errors += block_errors(recs, name, header)
    errors += [f"the provisioning block was refused: {r}" for r in recs
               if r.get("step") == "provisioning" and "result" in r]
    return errors


def services_settled(log: str) -> bool:
    """probe-crash has been restarted twice and is waiting again,
    probe-deaf is running and each checking probe has exited: the moment
    the test presses the power button. probe-daemon has settled once its
    next instance runs after its first exit, or once it exits a second
    time, which the verdict then reports; so has probe-dump."""
    recs = init_records(log)
    crash = [r["state"] for r in service_records(recs, CRASH)]
    deaf = [r["state"] for r in service_records(recs, DEAF)]
    checked = all(any(r["state"] == "exited" for r in service_records(recs, name)) for name in CHECKS)
    def once_done(name: str) -> bool:
        states = [r["state"] for r in service_records(recs, name)]
        first = states.index("exited") if "exited" in states else len(states)
        rest = states[first + 1:]
        return "running" in rest or "exited" in rest
    writer = [r["state"] for r in service_records(recs, WRITER)]
    pool_exits = [r for r in service_records(recs, POOL) if r["state"] == "exited"]
    return (crash.count("backoff") >= len(RESTARTS) + 1 and "running" in deaf and checked
            and once_done(DAEMON) and once_done(DUMP) and "running" in writer
            and len(pool_exits) >= 2)


def dropped_restarts(recs: list[dict]) -> int:
    """How many of probe-crash's restarts the console dropped before the
    first one it shows. Only a record at or before that first backoff that
    says records were dropped allows any: then the first delay shown says
    which restart it is. Otherwise the first restart shown is the first."""
    first = next((i for i, r in enumerate(recs) if r.get("service") == CRASH and r.get("state") == "backoff"), None)
    if first is None or not any(r.get("dropped", 0) > 0 for r in recs[: first + 1]):
        return 0
    delay = recs[first].get("delay_ms", -1)
    for skipped in range(MAX_DROPPED_RESTARTS + 1):
        low, high = restart_range(skipped + 1)
        if low <= delay <= high:
            return skipped
    return 0


def services_errors(log: str) -> list[str]:
    """Why the probes' records do not show a restart with backoff, no start
    after the stop, and a kill at the deadline; empty if they do."""
    recs = init_records(log)
    errors = []
    crash = service_records(recs, CRASH)
    states = [r["state"] for r in crash]
    at = 0
    skipped = dropped_restarts(recs)
    for n in range(len(RESTARTS)):
        low, high = restart_range(n + 1 + skipped)
        try:
            exited = next(i for i in range(at, len(crash)) if states[i] == "exited")
            backoff = next(i for i in range(exited, len(crash)) if states[i] == "backoff")
            started = next(i for i in range(backoff, len(crash)) if states[i] == "starting")
        except StopIteration:
            errors.append(f"{CRASH}: restart {n + 1 + skipped} not seen (states: {', '.join(states) or 'none'})")
            break
        if crash[exited].get("code") != CRASH_CODE:
            errors.append(f"{CRASH}: exit {n + 1 + skipped} is {crash[exited]}, not code {CRASH_CODE}")
        delay = crash[backoff].get("delay_ms", -1)
        if not low <= delay <= high:
            errors.append(f"{CRASH}: restart {n + 1 + skipped} waits {delay} ms, not {low} to {high}")
        waited = crash[started].get("mono_ms", 0) - crash[exited].get("mono_ms", 0)
        # The exit's record can be stamped after the instant the backoff
        # counts from (RECORD_LAG_MS).
        if waited + RECORD_LAG_MS < delay:
            errors.append(f"{CRASH}: restart {n + 1 + skipped} started {waited} ms after the exit, before its {delay} ms")
        at = started
    if "stopped" not in states:
        errors.append(f"{CRASH}: never stopped")
    elif "starting" in states[states.index("stopped"):]:
        errors.append(f"{CRASH}: started again after it stopped")

    deaf = service_records(recs, DEAF)
    by_state = {}
    for r in deaf:
        by_state.setdefault(r["state"], r)
    for state in ("running", "stopping", "killed-at-deadline", "exited", "stopped"):
        if state not in by_state:
            errors.append(f"{DEAF}: no {state} record (states: {', '.join(r['state'] for r in deaf) or 'none'})")
    if "stopping" in by_state and "killed-at-deadline" in by_state:
        after = by_state["killed-at-deadline"].get("mono_ms", 0) - by_state["stopping"].get("mono_ms", 0)
        low, high = DEADLINE_MS
        if not low <= after <= high:
            errors.append(f"{DEAF}: killed {after} ms after the stop, not {low} to {high}")
    if "exited" in by_state and by_state["exited"].get("signal") != SIGKILL:
        errors.append(f"{DEAF}: ended as {by_state['exited']}, not by SIGKILL")

    for name, bits in CHECKS.items():
        exits = [r for r in service_records(recs, name) if r["state"] == "exited"]
        if not exits:
            states = ", ".join(r["state"] for r in service_records(recs, name)) or "none"
            errors.append(f"{name}: never exited (states: {states})")
        elif exits[0].get("code") != 0:
            code = exits[0].get("code")
            why = [text for bit, text in bits if isinstance(code, int) and code & bit]
            errors.append(f"{name}: exited {exits[0]}, not code 0: {'; '.join(why) or 'not its own exit'}")

    final = [r for r in recs if r.get("step") == "reboot"]
    reaped = final[-1].get("orphans_reaped") if final else None
    if final and not (isinstance(reaped, int) and reaped >= ORPHAN_COUNT):
        errors.append(f"the final record counts {reaped} orphans reaped, not at least {ORPHANS}'s {ORPHAN_COUNT}")

    errors += pool_errors(recs)
    errors += daemon_errors(recs)
    errors += dump_errors(recs)
    errors += writer_errors(recs)
    errors += fault_hook_errors(recs)
    if CREDENTIAL_VALUE in log:
        errors.append(f"the credential planted for {SECRET} is on the console")

    shutdown = [r for r in recs if r.get("step") == "shutdown" and "result" in r]
    if not shutdown:
        errors.append("no shutdown record")
    elif shutdown[-1]["result"] != "forced":
        errors.append(f"the shutdown is recorded {shutdown[-1]['result']!r}, not 'forced' ({DEAF} was killed)")
    return errors


def pool_errors(recs: list[dict]) -> list[str]:
    """probe-pool's second instance, which finds the sleeper its first left
    and stops it, exits 0 too (its first is in CHECKS)."""
    exits = [r for r in service_records(recs, POOL) if r["state"] == "exited"]
    if len(exits) < 2:
        return [f"{POOL}: exited {len(exits)} times, not twice: its second instance never finished"]
    code = exits[1].get("code")
    if code == 0:
        return []
    why = [text for bit, text in POOL_BITS if isinstance(code, int) and code & bit]
    return [f"{POOL}: its second instance exited {exits[1]}, not code 0: {'; '.join(why) or 'not its own exit'}"]


def daemon_errors(recs: list[dict]) -> list[str]:
    """Why probe-daemon's records before the stop do not show one exit with
    code 3 and then the next instance running; empty if they do."""
    before = [r for r in service_records(recs, DAEMON) if r.get("machine") != "stopping"]
    exits = [r for r in before if r["state"] == "exited"]
    states = ", ".join(r["state"] for r in before) or "none"
    if not exits:
        return [f"{DAEMON}: never exited before the stop (states: {states})"]
    errors = []
    if exits[0].get("code") != DAEMON_LEFT:
        errors.append(f"{DAEMON}: first exit is {exits[0]}, not code {DAEMON_LEFT}")
    for r in exits[1:]:
        code = r.get("code")
        why = [text for bit, text in DAEMON_BITS if isinstance(code, int) and code & bit]
        errors.append(f"{DAEMON}: exited again {r}: {'; '.join(why) or 'not its own exit'}")
    after = before[before.index(exits[0]) + 1:]
    if not errors and "running" not in [r["state"] for r in after]:
        errors.append(f"{DAEMON}: its next instance never ran (states: {states})")
    return errors


def writer_errors(recs: list[dict]) -> list[str]:
    """Why probe-writer's records do not show it running until the stop and
    then exiting 0 by itself, its block written; empty if they do."""
    writer = service_records(recs, WRITER)
    states = ", ".join(r["state"] for r in writer) or "none"
    before = [r for r in writer if r.get("machine") != "stopping"]
    after = [r for r in writer if r.get("machine") == "stopping"]
    errors = []
    if not any(r["state"] == "running" for r in before):
        errors.append(f"{WRITER}: never running before the stop (states: {states})")
    for r in before:
        if r["state"] == "exited":
            code = r.get("code")
            why = [text for bit, text in WRITER_BITS if isinstance(code, int) and code & bit]
            errors.append(f"{WRITER}: exited before the stop {r}: {'; '.join(why) or 'not its own exit'}")
    exits = [r for r in after if r["state"] == "exited"]
    if any(r["state"] == "killed-at-deadline" for r in after):
        errors.append(f"{WRITER}: killed at its deadline, so it never wrote its block")
    elif not exits:
        errors.append(f"{WRITER}: never exited after the stop (states: {states})")
    elif exits[0].get("code") != 0:
        code = exits[0].get("code")
        why = [text for bit, text in WRITER_BITS if isinstance(code, int) and code & bit]
        errors.append(f"{WRITER}: exited {exits[0]} after the stop, not code 0: {'; '.join(why) or 'not its own exit'}")
    return errors


def dump_errors(recs: list[dict]) -> list[str]:
    """Why probe-dump's records before the stop do not show one death by
    SIGABRT and then the next instance running; empty if they do."""
    before = [r for r in service_records(recs, DUMP) if r.get("machine") != "stopping"]
    exits = [r for r in before if r["state"] == "exited"]
    states = ", ".join(r["state"] for r in before) or "none"
    if not exits:
        return [f"{DUMP}: never exited before the stop (states: {states})"]
    errors = []
    if exits[0].get("signal") != SIGABRT:
        code = exits[0].get("code")
        why = [text for bit, text in DUMP_BITS if isinstance(code, int) and code & bit]
        errors.append(f"{DUMP}: first exit is {exits[0]}, not by SIGABRT"
                      + (f": {'; '.join(why)}" if why else ""))
    for r in exits[1:]:
        code = r.get("code")
        why = [text for bit, text in DUMP_BITS if isinstance(code, int) and code & bit]
        errors.append(f"{DUMP}: exited again {r}: {'; '.join(why) or 'not its own exit'}")
    after = before[before.index(exits[0]) + 1:]
    if not errors and "running" not in [r["state"] for r in after]:
        errors.append(f"{DUMP}: its next instance never ran (states: {states})")
    return errors


def fault_hook_errors(recs: list[dict]) -> list[str]:
    """Why the fault hooks' records do not show every call refused, at each
    of PID 1's stages with that stage's errno and from each test service's
    launcher with the errno its filter leaves, every launcher's drop read-back unprivileged and
    its fds its own, every bad start refused, every launcher told to fail a
    step stopped at it, the link for probe-links and
    the credential for probe-secret planted, no fault switch, $DATA/init
    within its bound as the boot found it, and probe-writer's block read
    back whole or not there; empty if they do."""
    errors = []
    for step, errno in FAULT_HOOKS.items():
        got = {r.get("action"): r for r in recs if r.get("step") == step}
        for action in FAULT_ACTIONS:
            r = got.get(action)
            if r is None:
                errors.append(f"{step}: no {action!r} record")
            elif r.get("result") != "refused" or r.get("error") != errno:
                errors.append(f"{step}: {action!r} got {r.get('result')} {r.get('error')}, not refused with {errno}")
    for name in (CRASH, DEAF, *CHECKS, DAEMON, DUMP, WRITER):
        got = {r.get("action"): r for r in recs if r.get("step") == LAUNCHER_FAULT and r.get("service") == name}
        for action in LAUNCHER_ACTIONS:
            r = got.get(action)
            errno = "EPERM" if action in LAUNCHER_ALLOWED.get(name, LAUNCHER_ACTIONS) else "EKEYREJECTED"
            if r is None:
                errors.append(f"{name}'s launcher: no {action!r} record")
            elif r.get("result") != "refused" or r.get("error") != errno:
                errors.append(f"{name}'s launcher: {action!r} got {r.get('result')} {r.get('error')}, "
                              f"not refused with {errno}")
    for name, (uid, gid) in TEST_IDS.items():
        drops = [r for r in recs if r.get("step") == LAUNCHER_DROP and r.get("service") == name]
        if not drops:
            errors.append(f"{name}'s launcher: no {LAUNCHER_DROP!r} record")
            continue
        for key, want in launcher_drop_expected(uid, gid, TEST_CAPS.get(name, 0), TEST_GROUPS.get(name, 0)).items():
            if drops[-1].get(key) != want:
                errors.append(f"{name}'s launcher: after its drop, {key} is {drops[-1].get(key)!r}, not {want!r}")
    for name in TEST_IDS:
        got = {r.get("action"): r for r in recs if r.get("step") == LAUNCHER_FDS and r.get("service") == name}
        for action in LAUNCHER_FD_ACTIONS:
            r = got.get(action)
            if r is None:
                errors.append(f"{name}'s launcher: no {LAUNCHER_FDS} {action!r} record")
            elif r.get("result") != "ok":
                extra = f" ({r.get('code')})" if action == "extra fds" else ""
                errors.append(f"{name}'s launcher: {LAUNCHER_FDS} {action!r} is {r.get('result')}{extra}")
    got = {r.get("action"): r for r in recs if r.get("step") == BAD_START}
    for action in BAD_STARTS:
        r = got.get(action)
        if r is None:
            errors.append(f"{BAD_START}: no {action!r} record")
        elif r.get("result") != "refused" or r.get("code") != 1:
            errors.append(f"{BAD_START}: {action!r} got {r.get('result')} "
                          f"(code {r.get('code')}, error {r.get('error')}), not refused with exit 1")
    got = {r.get("action"): r for r in recs if r.get("step") == LAUNCHER_STEP}
    for action in LAUNCHER_STEPS:
        r = got.get(action)
        if r is None:
            errors.append(f"{LAUNCHER_STEP}: no {action!r} record")
        elif r.get("result") != "stopped" or r.get("error") != STEP_FAILED:
            errors.append(f"{LAUNCHER_STEP}: {action!r} got {r.get('result')} {r.get('error')}, "
                          f"not stopped with {STEP_FAILED}")
    plants = [r for r in recs if r.get("step") == PLANT]
    if not plants:
        errors.append(f"{PLANT}: no record")
    elif plants[-1].get("result") != "ok":
        errors.append(f"{PLANT}: {plants[-1].get('result')} {plants[-1].get('error')}")
    credentials = [r for r in recs if r.get("step") == CREDENTIAL]
    if not credentials:
        errors.append(f"{CREDENTIAL}: no record")
    elif credentials[-1].get("result") != "ok":
        errors.append(f"{CREDENTIAL}: {credentials[-1].get('result')} {credentials[-1].get('error')}")
    switches = [r for r in recs if r.get("step") == SWITCH]
    if not switches:
        errors.append(f"{SWITCH}: no record")
    elif switches[-1].get("result") != "none":
        errors.append(f"{SWITCH}: {switches[-1].get('result')} {switches[-1].get('error')}, "
                      "not none on a boot with no switch disk")
    errors += usage_errors(recs)
    blocks = [r for r in recs if r.get("step") == WRITER_BLOCK]
    if not blocks:
        errors.append(f"{WRITER_BLOCK}: no record")
    elif blocks[-1].get("result") not in ("found", "missing"):
        errors.append(f"{WRITER_BLOCK}: {blocks[-1].get('result')} "
                      f"({blocks[-1].get('bytes', blocks[-1].get('error'))}), not found or missing")
    return errors


def usage_errors(recs: list[dict]) -> list[str]:
    """Why the usage records do not show $DATA/init within I15's bound as the
    boot found it: no more than two records files, each under the records'
    bound, and no more than two files per output, each under the output's
    bound; empty if they do."""
    usage = [r for r in recs if r.get("step") == USAGE]
    if not usage:
        return [f"{USAGE}: no record"]
    errors = []
    if not any(r.get("action") == "records" for r in usage):
        errors.append(f"{USAGE}: no records record")
    for r in usage:
        if r.get("result") == "error":
            errors.append(f"{USAGE}: $DATA/init could not be read ({r.get('error')})")
            continue
        what = "the records" if r.get("action") == "records" else f"{r.get('service')}'s output"
        each = RECORDS_FILE_MAX if r.get("action") == "records" else OUTPUT_FILE_MAX
        files, size = r.get("files", 0), r.get("bytes", 0)
        if files > 2:
            errors.append(f"{USAGE}: {what}: {files} files, not at most 2")
        if size > 2 * each:
            errors.append(f"{USAGE}: {what}: {size} bytes, more than {2 * each}")
    return errors


# --rogue-ntp (#59; S15, T7, T63): an NTP server on the test network that
# says it is an hour later must not move the guest's clock, and must never
# be asked. The guest's NIC is on qemu's user network, whose host and
# gateway, 10.77.0.1, is this host's loopback, where boot_ntp.py serves on
# udp/123; the network service leases the NIC 10.77.0.<NTP_GUEST> from qemu's
# DHCP server (dhcpstart), and the capture must show that lease.
NTP_NETWORK = "10.77.0"
NTP_GUEST = 10
NTP_LISTEN = ("127.0.0.1", boot_ntp.PORT)
# How far the guest's wall clock may be from this host's when a record is
# read. A record reaches the log within a poll of being written, but the
# console can queue a burst of records for seconds under TCG, and a guest
# that never synchronized keeps the RTC's whole second. The server is an
# hour off, 120 times this.
CLOCK_BOUND_MS = 30_000
# The least time the boot runs with the server up after the ready line, so a
# client that would ask it (chronyd sends its first request within seconds)
# has had the chance.
NTP_WATCH_S = 30
# The newest record's clocks, read as one: mono_ms then wall_ms
# (init/src/record.rs).
CLOCK_FIELDS = re.compile(r'"mono_ms":(\d+),"wall_ms":(\d+)')


class ClockWatch:
    """The guest's clocks against this host's, sampled as the log grows.

    At each read of the log, the newest complete init record that arrived
    since the last read gives one sample: (this host's wall clock in ms at
    the read, the record's mono_ms, its wall_ms). The newest record of a
    read was written at most a poll, or a console queue, before it, so its
    wall_ms minus the host's is the guest's offset, give or take that."""

    def __init__(self):
        self.samples: list[tuple[int, int, int]] = []
        self._seen = 0

    def feed(self, text: str, host_ms: int) -> None:
        end = text.rfind("\n") + 1
        if end <= self._seen:
            return
        new, self._seen = text[self._seen:end], end
        newest = None
        for line in new.split("\n"):
            if line.startswith(RECORD_START) and (m := CLOCK_FIELDS.search(line)):
                newest = m
        if newest is not None:
            self.samples.append((host_ms, int(newest.group(1)), int(newest.group(2))))


def undamaged(samples: list[tuple[int, int, int]], bound_ms: int | None = None) -> list[tuple[int, int, int]]:
    """The samples without those the serial line damaged. It can lose
    characters in the middle of a record, and a wall_ms that lost some of its
    digits still reads as a number, years off. Such a sample stands alone: the
    ones just before and after it agree with each other, and it with neither.
    A clock that was moved stays moved in the samples after it, so it is
    never taken for damage, and neither is the first sample or the last."""
    bound_ms = CLOCK_BOUND_MS if bound_ms is None else bound_ms
    gaps = [wall - mono for _, mono, wall in samples]

    def alone(i: int) -> bool:
        if not 0 < i < len(samples) - 1:
            return False
        before, here, after = gaps[i - 1:i + 2]
        return (abs(before - after) <= bound_ms
                and abs(here - before) > bound_ms and abs(here - after) > bound_ms)

    return [s for i, s in enumerate(samples) if not alone(i)]


def host_ms() -> int:
    return int(time.time() * 1000)


def clock_errors(samples: list[tuple[int, int, int]], bound_ms: int | None = None,
                 watch_s: float | None = None, offset_s: float = boot_ntp.OFFSET) -> list[str]:
    """Why the samples do not show the guest's wall clock within bound_ms
    (CLOCK_BOUND_MS) of this host's throughout, without a step against its
    own monotonic clock, over at least watch_s (NTP_WATCH_S); empty if they do."""
    bound_ms = CLOCK_BOUND_MS if bound_ms is None else bound_ms
    watch_s = NTP_WATCH_S if watch_s is None else watch_s
    if len(samples) < 2 or (samples[-1][0] - samples[0][0]) < watch_s * 1000:
        span = (samples[-1][0] - samples[0][0]) / 1000 if samples else 0
        return [f"the guest's clock was read {len(samples)} times over {span:.0f} s, not over the {watch_s:.0f} s "
                f"the NTP check needs"]
    errors = []
    toward = " (toward the rogue NTP server's {:+.0f} s)".format(offset_s)
    first = samples[0][0]
    host, _, wall = max(samples, key=lambda s: abs(s[2] - s[0]))
    off = wall - host
    if abs(off) > bound_ms:
        near = abs(off / 1000 - offset_s) < abs(offset_s) / 10
        errors.append(f"the guest's wall clock was {off / 1000:+.1f} s off this host's at a record read "
                      f"{(host - first) / 1000:.0f} s into the boot, more than {bound_ms / 1000:.0f} s"
                      + (toward if near else ""))
    gaps = [wall - mono for _, mono, wall in samples]
    step = max(gaps) - min(gaps)
    if step > bound_ms:
        errors.append(f"the guest's wall clock moved {step / 1000:.1f} s against its monotonic clock during the boot, "
                      f"more than {bound_ms / 1000:.0f} s")
    return errors


def ntp_errors(log: str, samples: list[tuple[int, int, int]], requests: list[dict],
               capture: dict | None, guest_ip: str = f"{NTP_NETWORK}.{NTP_GUEST}") -> list[str]:
    """Why the boot does not show that the rogue NTP server could not move
    the guest's clock: the guest's clock left the host's (clock_errors),
    the init recorded a clock breach, the server got any packet at all, or
    the capture shows the guest sent an NTP packet anywhere. The capture
    must also show the guest on the link with its address, which it leased
    by DHCP, and the server's pushed packets reaching it, or the rest proves
    nothing. Empty if it held."""
    errors = clock_errors(undamaged(samples))
    errors += [f"the init recorded a clock breach: {r}" for r in init_records(log) if r.get("step") == "clock"]
    for r in requests:
        errors.append(f"the rogue NTP server got a packet from {r.get('from')} (mode {r.get('mode')}, "
                      f"{r.get('bytes')} bytes): something in the guest asked it")
    if capture is None:
        errors.append("no capture of the guest's NIC: nothing shows the guest was on the test network")
        return errors
    if not capture.get("guest_seen"):
        errors.append(f"the capture never shows the guest on the test network as {guest_ip}: the NTP check proves nothing")
    if not capture.get("to_guest"):
        errors.append("none of the rogue NTP server's pushed packets reached the guest's NIC")
    # The network service (network.md) leases the address from qemu's DHCP
    # server, which hands out the guest's address first (dhcpstart).
    if not capture.get("dhcp_asked"):
        errors.append("the capture shows no DHCP request from the guest: the network service never asked for a lease")
    elif not capture.get("dhcp_answered"):
        errors.append("the guest asked for a lease by DHCP and the capture shows no answer")
    errors += [f"the guest sent an NTP packet: {p}" for p in capture.get("from_guest", [])]
    return errors


def time_service(log: str) -> tuple[bool, list[str]]:
    """Whether the init gave the time service the hypervisor's clock, and
    where it did, why the boot does not show chronyd staying up on it: it
    never ran, or it ended before the shutdown. Without that clock the init
    does not start it (init.md, step 5), so any state of its is an error."""
    recs = init_records(log)
    states = service_records(recs, "time")
    if not any(r.get("step") == "ptp device" and r.get("result") == "given" for r in recs):
        return False, [f"time: started without the hypervisor's clock: {r}" for r in states][:1]
    if not any(r["state"] == "running" for r in states):
        return True, ["time: chronyd never ran, though the init gave it the hypervisor's clock"]
    return True, [f"time: chronyd ended while the machine was up: {r}" for r in states
                  if r["state"] in ("exited", "backoff", "failed") and r.get("machine") != "stopping"][:1]


CPU_VULN_PREFIX = "init probe inspect: cpu vulnerability "


def cpu_vulnerability_errors(log: str) -> list[str]:
    """Why a hardened/cloud boot fails S17 (#61): no CPU vulnerability lines
    were reported by the inspector, or any vulnerability reports `Vulnerable`,
    `no microcode`, or an `S17 failure`."""
    errors: list[str] = []
    reported = 0
    for line in lines(log):
        if "init probe inspect: S17 failure:" in line:
            errors.append(line.strip())
            continue
        if CPU_VULN_PREFIX not in line:
            continue
        reported += 1
        entry = line.split(CPU_VULN_PREFIX, 1)[1].strip()
        name, _, status = entry.partition(":")
        status = status.strip()
        if not status:
            errors.append(f"S17 cpu vulnerability {name}: empty report")
        elif status.startswith("Vulnerable") or "no microcode" in status.lower():
            errors.append(f"S17 cpu vulnerability {name}: {status}")
    if reported == 0:
        errors.append("S17: no CPU vulnerability report lines from nl-inspect")
    return errors


# The production image's join (images/production/init.toml; join.md, #5).
# These boots write no config partition, so it reads all zeros, which on an
# image that is not a cloud's is a partition that does not parse: the join
# exits 78 for good and the machine is `degraded` from then on (init.md,
# "State reports"). That degradation, and only after that exit, is what an
# unprovisioned production machine does; the qemu join test boots one with
# a token (#6).
JOIN = "join"
JOIN_REFUSED = 78
# The step of the init's records on a service's restart FIFO
# (init/src/machine.rs, RESTART_STEP).
RESTART_FIFO = "restart fifo"
# Every other service of the production image's own, Felix's, felixd's,
# their renewal helpers', nl-tpm's and nl-form's: each needs the role or the values the
# join writes, so on an unprovisioned machine none of them ever starts.
AFTER_JOIN = frozenset(s["name"] for s in ic.load_toml(ic.IMAGES / "production" / "init.toml").get("service", [])
                       if not s.get("first_boot"))


def unprovisioned(log: str) -> bool:
    """True when the machine is degraded because the join exited 78, and
    for nothing else: the join's records show that exit before the first
    `degraded` machine state, no other service failed, and no service that
    needs the join has a record at all, since none may start. The one
    record they may have is the init's at boot step 8, that it watches a
    service's restart FIFO: every machine has those, whatever its role."""
    recs = init_records(log)
    degraded = next((i for i, r in enumerate(recs) if r.get("machine") == "degraded"), None)
    if degraded is None:
        return False
    refused = next((i for i, r in enumerate(recs) if r.get("service") == JOIN and r.get("state") == "exited"
                    and r.get("code") == JOIN_REFUSED), None)
    failed = {r.get("service") for r in recs if r.get("state") == "failed" or r.get("step") == "launcher lost"}
    watching = {"step": RESTART_FIFO, "result": "watching"}
    started = {r.get("service") for r in recs if not watching.items() <= r.items() or "state" in r} & AFTER_JOIN
    return refused is not None and refused < degraded and failed <= {JOIN} and not started


def verdict(log: str, expect: str, arch: str | None = None, other: str | None = None) -> list[str]:
    """Why the boot did not meet the expectation; empty if it did.

    expect is "ready", "verity", "powerdown", "services" (a power-down boot of
    the test image, with its probes), "shell" (the development image, powered
    off from its shell), "issuer" (a power-down boot of the issuer image,
    waiting to provision) or "splash" (a ready boot; the screendump is judged by
    splash_errors). other is an earlier corrupted boot's console, for a
    "verity" boot to compare kernel offsets with (K12).
    """
    if expect == "splash":
        expect = "ready"
    bad, ready = failures(log), ready_line(log)
    if expect in ("ready", "powerdown") and unprovisioned(log):
        bad = [(kind, l) for kind, l in bad if not (kind == "init state" and record_state(l) == "degraded")]
    if expect in ("powerdown", "services", "shell", "issuer"):
        # Stopping records are what the button or the request asks for; one with an error,
        # any other state after up, and every other failure, still fails.
        bad = [(kind, l) for kind, l in bad if not (kind == "init state" and record_state(l) == "stopping" and '"error"' not in l)]
        errors = []
        if ready is None:
            errors.append("the init's ready line never appeared")
        errors += [f"{kind} on the console: {line}" for kind, line in bad]
        if ready is not None:
            errors += banner_errors(log, arch)
            errors += kaslr_errors(log, arch)
            errors += lockdown_errors(log, arch, expect == "services")
            errors += drop_errors(log)
            errors += shell_errors(log) if expect == "shell" else powerdown_errors(log)
            errors += launcher_loss_errors(log)
            errors += cmdline_errors(log, arch)
            if expect == "services":
                errors += services_errors(log)
            if expect == "issuer":
                errors += issuer_errors(log)
        return errors
    if expect == "ready":
        errors = []
        if ready is None:
            errors.append("the init's ready line never appeared")
        errors += [f"{kind} on the console: {line}" for kind, line in bad]
        if ready is not None:
            errors += banner_errors(log, arch)
            errors += kaslr_errors(log, arch)
            errors += lockdown_errors(log, arch)
            errors += drop_errors(log)
            errors += cmdline_errors(log, arch)
        return errors
    errors = []
    if ready is not None:
        errors.append("the init reported ready on a corrupted image")
    # Only dm-verity's own panic is the expected end; any other failure is a different problem.
    errors += [f"{kind} on the console: {line}" for kind, line in bad
               if not (kind == "verity" or (kind == "panic" and VERITY_PANIC.match(line)))]
    if not any(VERITY_BLOCK.search(l) for l in lines(log)):
        errors.append("no dm-verity corrupted-block line on the console")
    if not any(VERITY_PANIC.match(l) for l in lines(log)):
        errors.append("no 'Kernel panic - not syncing: dm-verity device corrupted' line on the console")
    else:
        errors += offset_errors(log, arch, other)
    return errors


def pick_accel(requested: str, kvm_ok: bool) -> str:
    if requested == "auto":
        return "kvm" if kvm_ok else "tcg"
    if requested == "kvm" and not kvm_ok:
        raise SystemExit("--accel kvm, but /dev/kvm is not usable")
    return requested


# VOUCHER_SERIAL in init/src/ptp.rs, and the size of the disk that carries
# it. The guest never reads the disk.
VOUCHER_SERIAL = "ninelives-host-clock"
VOUCHER_BYTES = 1 << 20


def write_voucher(path: pathlib.Path) -> pathlib.Path:
    """The empty disk a host attaches to vouch for the RTC it gives."""
    path.write_bytes(bytes(VOUCHER_BYTES))
    return path


def qemu_command(qemu: str, accel: str, image: pathlib.Path, code: pathlib.Path, vars_: pathlib.Path,
                 log: pathlib.Path, snapshot: bool, arch: str = "x86_64", qmp: pathlib.Path | None = None,
                 display: bool = False, serial: pathlib.Path | None = None, stdio: bool = False,
                 fault_switch: pathlib.Path | None = None, nic: tuple[str, int] | None = None,
                 memory_mib: int = 1024, user_net: tuple[int, int, pathlib.Path] | None = None,
                 voucher: pathlib.Path | None = None) -> list[str]:
    machine, cpu_kvm, cpu_tcg = MACHINES[arch]
    # QMP only for the power-down and splash cases, on a socket in the run's own directory.
    control = ["-qmp", f"unix:{qmp},server=on,wait=off"] if qmp else []
    if display and arch != "x86_64":
        raise ValueError("the splash boot is x86_64 only: aarch64's virt machine has no VGA")
    # Standard VGA for the splash case, driven by the firmware's own video
    # driver. romfile= leaves out the legacy BIOS option ROM, which UEFI does
    # not use and the boot set does not ship. Still -display none: QMP's
    # screendump reads the framebuffer without a window.
    video = ["-device", "VGA,romfile="] if display else []
    # With `serial`, the console is also a socket the test can type into;
    # the log still gets everything the guest writes.
    # With `stdio`, it is this terminal, and Ctrl-C goes to the guest, not to qemu.
    if serial and stdio:
        raise ValueError("the console is a socket or this terminal, not both")
    # The fault switch (fault_image.py): a read-only second disk whose serial
    # the test init looks for at boot, and whose first sector names the fault.
    switch = (["-drive", f"file={fault_switch},if=none,id=fault0,format=raw,readonly=on",
               "-device", f"virtio-blk-pci,drive=fault0,serial={SWITCH_SERIAL}"] if fault_switch else [])
    # The host's word that the RTC it gives is right, for a hypervisor with no
    # KVM clock: a read-only disk whose serial says so (init/src/ptp.rs).
    vouch = (["-drive", f"file={voucher},if=none,id=voucher0,format=raw,readonly=on",
              "-device", f"virtio-blk-pci,drive=voucher0,serial={VOUCHER_SERIAL}"] if voucher else [])
    # A NIC on a host tap (smoke_cluster.py, #265): its MAC ends in the
    # machine's host byte, the address on the test network that the host's
    # DHCP server leases it (dhcp_server.py).
    net = (["-netdev", f"tap,id=net0,ifname={nic[0]},script=no,downscript=no",
            "-device", f"virtio-net-pci,netdev=net0,mac={NIC_MAC_PREFIX}{nic[1]:02x}"] if nic else [])
    # A NIC on qemu's user network instead (--rogue-ntp): (the machine's host
    # byte, a host UDP port forwarded to its udp/123, where the capture goes).
    # qemu's DHCP server leases the first guest the host byte's address
    # (dhcpstart), which the network service applies (network.md).
    # The network is the test network, whose .1 is this host's loopback; no
    # IPv6, so the link carries only what the check reads. filter-dump
    # writes every frame both ways to a pcap. romfile= leaves out the network
    # boot ROM, which is iPXE's, a package the boot jobs don't install.
    if nic and user_net:
        raise ValueError("one NIC: a tap or the user network, not both")
    if user_net:
        byte, push, pcap = user_net
        net = ["-netdev", f"user,id=net0,net={NTP_NETWORK}.0/24,host={NTP_NETWORK}.1,dhcpstart={NTP_NETWORK}.{byte},"
                          f"ipv6=off,hostfwd=udp:127.0.0.1:{push}-{NTP_NETWORK}.{byte}:{boot_ntp.PORT}",
               "-device", f"virtio-net-pci,netdev=net0,mac={NIC_MAC_PREFIX}{byte:02x},romfile=",
               "-object", f"filter-dump,id=dump0,netdev=net0,file={pcap}"]
    console = (["-chardev", f"socket,id=ser0,path={serial},server=on,wait=off,logfile={log}", "-serial", "chardev:ser0"]
               if serial else ["-chardev", f"stdio,id=ser0,signal=off,logfile={log}", "-serial", "chardev:ser0"]
               if stdio else ["-serial", f"file:{log}"])
    return [
        qemu, "-machine", f"{machine},accel={accel}", "-cpu", cpu_kvm if accel == "kvm" else cpu_tcg,
        "-smp", "2", "-m", str(memory_mib), "-nodefaults", "-display", "none", "-monitor", "none",
        # A reboot ends the run: a panic's reboot is the signal, and a loop is not wanted.
        "-no-reboot",
        *console,
        "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
        "-drive", f"if=pflash,format=raw,unit=1,file={vars_}",
        "-drive", f"file={image},if=none,id=disk0,format=raw" + (",snapshot=on" if snapshot else ""),
        "-device", "virtio-blk-pci,drive=disk0",
        # Entropy, as kernel.md's qemu table has it: the kernel's pool is
        # seeded from virtio-rng, and AAVMF's EFI_RNG_PROTOCOL, which hands
        # aarch64's KASLR its seed, is served by this device (K12). The
        # default backend is qemu's own getrandom.
        "-device", "virtio-rng-pci",
        *switch,
        *vouch,
        *net,
        *video,
        *control,
    ]


def qmp_powerdown(sock: pathlib.Path, timeout: float = QMP_TIMEOUT) -> str | None:
    """Press the guest's power button through QMP; None on success, else why not."""
    return qmp_run(sock, [("system_powerdown", {})], timeout)


def qmp_screendump(sock: pathlib.Path, dest: pathlib.Path, timeout: float = QMP_TIMEOUT) -> str | None:
    """Write the display to dest as a PPM through QMP; None on success, else why not."""
    return qmp_run(sock, [("screendump", {"filename": str(dest)})], timeout)


def qmp_run(sock: pathlib.Path, commands: list[tuple[str, dict]], timeout: float = QMP_TIMEOUT) -> str | None:
    """Negotiate capabilities, then run each command in turn; None if all succeed, else why not."""
    def reply(f) -> dict:
        while True:
            line = f.readline()
            if not line:
                raise OSError("QMP closed the connection")
            msg = json.loads(line)
            if "event" not in msg:  # events can arrive between replies
                return msg
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(sock))
            f = s.makefile("rwb")
            greeting = reply(f)
            if "QMP" not in greeting:
                return f"no QMP greeting: {greeting}"
            for cmd, arguments in [("qmp_capabilities", {}), *commands]:
                msg = {"execute": cmd, **({"arguments": arguments} if arguments else {})}
                f.write(json.dumps(msg).encode() + b"\n")
                f.flush()
                got = reply(f)
                if "return" not in got:
                    return f"QMP {cmd} failed: {got}"
    except (OSError, ValueError) as e:
        return f"QMP: {e}"
    return None


def read_ppm(data: bytes) -> tuple[int, int, bytes]:
    """(width, height, RGB rows top-down) of a binary PPM with 8-bit samples, as qemu's screendump writes."""
    m = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    if not m:
        raise ValueError("not a binary PPM with 8-bit samples")
    w, h = int(m.group(1)), int(m.group(2))
    rgb = data[m.end():]
    if len(rgb) != w * h * 3:
        raise ValueError(f"PPM: {len(rgb)} bytes of pixels for {w} x {h}")
    return w, h, rgb


def read_bmp(data: bytes) -> tuple[int, int, bytes]:
    """(width, height, RGB rows top-down) of the splash: 24 bits, uncompressed, bottom-up (image_common.splash_problems)."""
    w, h = struct.unpack_from("<ii", data, 18)
    stride = (w * 3 + 3) & ~3
    rows = []
    for y in range(h):
        row = data[54 + (h - 1 - y) * stride:54 + (h - 1 - y) * stride + w * 3]
        rows.append(bytes(b for i in range(0, len(row), 3) for b in (row[i + 2], row[i + 1], row[i])))
    return w, h, b"".join(rows)


def png(w: int, h: int, rgb: bytes) -> bytes:
    """An 8-bit RGB PNG, with the standard library alone."""
    def chunk(kind: bytes, body: bytes) -> bytes:
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    raw = b"".join(b"\0" + rgb[y * w * 3:(y + 1) * w * 3] for y in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def splash_errors(screen: tuple[int, int, bytes], splash: tuple[int, int, bytes]) -> list[str]:
    """Why the screen is not the splash drawn as the stub draws it (centred,
    unscaled, the rest black); empty if it is."""
    sw, sh, shot = screen
    w, h, img = splash
    if sw < w or sh < h:
        return [f"the display is {sw} x {sh}, smaller than the {w} x {h} splash"]
    x0, y0 = (sw - w) // 2, (sh - h) // 2
    wrong, black_wrong = 0, 0
    for y in range(sh):
        row = shot[y * sw * 3:(y + 1) * sw * 3]
        if y0 <= y < y0 + h:
            want = img[(y - y0) * w * 3:(y - y0 + 1) * w * 3]
            got = row[x0 * 3:(x0 + w) * 3]
            if got != want:
                wrong += sum(1 for i in range(0, w * 3, 3) if got[i:i + 3] != want[i:i + 3])
            outside = row[:x0 * 3] + row[(x0 + w) * 3:]
        else:
            outside = row
        if outside.count(0) != len(outside):
            black_wrong += sum(1 for i in range(0, len(outside), 3) if outside[i:i + 3] != b"\0\0\0")
    errors = []
    if wrong:
        errors.append(f"{wrong} of the splash's {w * h} pixels differ on screen at ({x0}, {y0}) on {sw} x {sh}")
    if black_wrong:
        errors.append(f"{black_wrong} pixels around the splash are not black")
    return errors


def flip_plan(parts: list[dict], which: str) -> tuple[int, str]:
    """(absolute byte offset in the disk, partition name) of the byte to flip."""
    name, inside = FLIP[which]
    by_name = {p["name"]: p for p in parts}
    if name not in by_name:
        raise ValueError(f"the image has no partition {name}")
    part = by_name[name]
    if part["size"] < BLOCK:
        raise ValueError(f"{name} is smaller than one block")
    return part["offset"] + inside, name


def corrupt_copy(image: pathlib.Path, dest: pathlib.Path, which: str) -> str:
    offset, name = flip_plan(check_image.read_gpt(image), which)
    if subprocess.run(["cp", "--sparse=always", str(image), str(dest)], capture_output=True).returncode != 0:
        shutil.copyfile(image, dest)
    with dest.open("r+b") as f:
        f.seek(offset)
        b = f.read(1)
        f.seek(offset)
        f.write(bytes([b[0] ^ 0xFF]))
    return f"flipped one byte at {offset} in {name}"


def read_log(path: pathlib.Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return ""


def type_at(sock: pathlib.Path, data: bytes, timeout: float = QMP_TIMEOUT) -> str | None:
    """Send `data` to the serial console's socket; None, or why it failed."""
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(str(sock))
            s.sendall(data)
            # Long enough for qemu to pass the line on before the hang-up.
            time.sleep(1)
    except OSError as e:
        return str(e)
    return None


def watch(proc: subprocess.Popen, log: pathlib.Path, expect: str, timeout: float,
          qmp: pathlib.Path | None = None, shot: pathlib.Path | None = None,
          serial: pathlib.Path | None = None, clock: ClockWatch | None = None,
          hold_s: float = 0) -> tuple[str, float]:
    """Poll the serial log until the boot has its answer or the time is up; returns (why it stopped, seconds).
    clock, if given, is fed every read of the log until qemu exits; with
    hold_s, a services or issuer boot waits that long after the ready line
    before the power button, even once settled."""
    start = time.monotonic()
    if expect == "shell":
        why, secs = watch(proc, log, "ready", timeout)
        if why != "ready":
            return why, secs
        settle = time.monotonic() + SERVICES_WAIT
        while SHELL_PROMPT not in read_log(log):
            if proc.poll() is not None:
                return "qemu exited", time.monotonic() - start
            if time.monotonic() > settle:
                return "no prompt", time.monotonic() - start
            time.sleep(0.2)
        if serial is None or (err := type_at(serial, SHELL_COMMAND)):
            return f"request not typed ({err if serial else 'no serial socket'})", time.monotonic() - start
        try:
            proc.wait(POWERDOWN_WAIT)
            return "powered off", time.monotonic() - start
        except subprocess.TimeoutExpired:
            return "no power off", time.monotonic() - start
    if expect == "splash":
        why, secs = watch(proc, log, "ready", timeout)
        if why != "ready":
            return why, secs
        if qmp is None or shot is None or (err := qmp_screendump(qmp, shot)):
            return f"screendump not taken ({err if qmp and shot else 'no QMP socket'})", time.monotonic() - start
        return "screendump taken", time.monotonic() - start
    if expect in ("powerdown", "services", "issuer"):
        why, secs = watch(proc, log, "ready", timeout, clock=clock)
        if why != "ready":
            return why, secs
        if expect in ("services", "issuer"):
            settled = services_settled if expect == "services" else issuer_settled
            ready_at = time.monotonic()
            settle = ready_at + SERVICES_WAIT
            while True:
                text = read_log(log)
                if clock is not None:
                    clock.feed(text, host_ms())
                if settled(text) and time.monotonic() - ready_at >= hold_s:
                    break
                if proc.poll() is not None:
                    return "qemu exited", time.monotonic() - start
                if time.monotonic() > settle:
                    return "services not settled", time.monotonic() - start
                time.sleep(0.2)
        if qmp is None or (err := qmp_powerdown(qmp)):
            return f"powerdown not sent ({err if qmp else 'no QMP socket'})", time.monotonic() - start
        if clock is None:
            try:
                proc.wait(POWERDOWN_WAIT)
                return "powered off", time.monotonic() - start
            except subprocess.TimeoutExpired:
                return "no power off", time.monotonic() - start
        # The shutdown's records are the boot's last look at the clock.
        off = time.monotonic() + POWERDOWN_WAIT
        while proc.poll() is None:
            clock.feed(read_log(log), host_ms())
            if time.monotonic() > off:
                return "no power off", time.monotonic() - start
            time.sleep(0.2)
        clock.feed(read_log(log), host_ms())
        return "powered off", time.monotonic() - start
    while True:
        elapsed = time.monotonic() - start
        text = read_log(log)
        if clock is not None:
            clock.feed(text, host_ms())
        if proc.poll() is not None:
            # -no-reboot: a guest reset ends qemu, so this is the reboot after the panic.
            reset = expect == "verity" and any(VERITY_PANIC.match(l) for l in lines(text))
            if reset:
                return "rebooted", elapsed
            return ("exited after ready" if ready_line(text) else "qemu exited"), elapsed
        if elapsed > timeout:
            return "timeout", elapsed
        if expect == "ready" and (ready_line(text) or failures(text)):
            if ready_line(text):
                time.sleep(SETTLE)
                if proc.poll() is not None:
                    return "exited after ready", elapsed
                return "ready", elapsed
            return "failure", elapsed
        if any(k == "firmware" for k, _ in failures(text)):
            return "failure", elapsed
        if expect == "verity" and ready_line(text):
            return "ready", elapsed
        if expect == "verity" and any(k in ("verity", "panic") for k, _ in failures(text)):
            # The panic's reboot ends qemu (-no-reboot); give it time to.
            try:
                proc.wait(REBOOT_WAIT)
                return "rebooted", time.monotonic() - start
            except subprocess.TimeoutExpired:
                return "no reboot", time.monotonic() - start
        time.sleep(0.5)


def free_udp_port() -> int:
    """A UDP port on the loopback that nothing holds now, for qemu's hostfwd."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def console(args: argparse.Namespace, accel: str) -> int:
    """Boot with the serial console on this terminal; qemu's exit status."""
    if not sys.stdin.isatty():
        raise SystemExit("--console needs a terminal (docker run -it)")
    with tempfile.TemporaryDirectory() as d:
        vars_copy = pathlib.Path(d) / "vars.fd"
        shutil.copyfile(args.ovmf_vars, vars_copy)
        cmd = qemu_command(args.qemu or QEMU[args.arch], accel, args.image, args.ovmf_code, vars_copy, args.log,
                           snapshot=True, arch=args.arch, stdio=True)
        print("+", " ".join(cmd), flush=True)
        print("The serial console follows. In the development image, `printf p > /run/ninelives/init/request` "
              "powers the machine off.", flush=True)
        return subprocess.run(cmd).returncode


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--image", type=pathlib.Path, required=True)
    ap.add_argument("--ovmf-code", type=pathlib.Path, required=True)
    ap.add_argument("--ovmf-vars", type=pathlib.Path, required=True, help="the firmware's variable store template; copied, never written")
    ap.add_argument("--log", type=pathlib.Path, required=True, help="where the serial console goes")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--corrupt", choices=sorted(FLIP), help="flip one byte in the root or the hash tree of a copy first")
    ap.add_argument("--offset-differs-from", type=pathlib.Path, metavar="SERIAL.log",
                    help="with --corrupt: another corrupted boot's console, whose kernel offset this boot's must differ from (K12)")
    mode.add_argument("--powerdown", action="store_true", help="after the ready line, press the power button and expect a power-off")
    mode.add_argument("--services", action="store_true",
                      help="the test image: watch its probe services, press the power button, expect a forced power-off")
    mode.add_argument("--shell", action="store_true",
                      help="the development image: at its shell's prompt, ask the init for a power-off through the request FIFO")
    mode.add_argument("--issuer", action="store_true",
                      help="the issuer image: watch provisioning wait and retry, press the power button, expect a power-off")
    mode.add_argument("--console", action="store_true",
                      help="boot with the serial console on this terminal, to use the development image's shell; checks nothing")
    mode.add_argument("--splash", type=pathlib.Path, metavar="OUT.png",
                      help="x86_64: boot with a display, then screendump it to OUT.png and compare it with boot/splash.bmp")
    ap.add_argument("--rogue-ntp", action="store_true",
                    help="with --services: a NIC on the test network, where an NTP server an hour off must not move "
                         "the guest's clock and must never be asked (#59); needs to bind udp/123")
    ap.add_argument("--strict-cpu", action="store_true",
                    help="with --services: fail if /sys/devices/system/cpu/vulnerabilities reports Vulnerable "
                         "or missing microcode (S17, #61)")
    ap.add_argument("--host-clock", action="store_true",
                    help="with --issuer: vouch for the RTC with a disk, so the clock is the host's where there is no "
                         "KVM clock, and provisioning must get past it")
    ap.add_argument("--accel", choices=["auto", "kvm", "tcg"], default="auto")
    ap.add_argument("--timeout", type=float, help="seconds; default by accelerator")
    ap.add_argument("--arch", choices=sorted(MACHINES), default="x86_64")
    ap.add_argument("--qemu", help="default: qemu-system-ARCH")
    args = ap.parse_args()

    kvm_ok = os.access("/dev/kvm", os.R_OK | os.W_OK)
    accel = pick_accel(args.accel, kvm_ok)
    timeout = args.timeout or TIMEOUTS[args.arch][accel]
    expect = ("verity" if args.corrupt else "powerdown" if args.powerdown else "services" if args.services
              else "shell" if args.shell else "issuer" if args.issuer else "splash" if args.splash else "ready")
    if args.splash and args.arch != "x86_64":
        raise SystemExit("--splash is x86_64 only: aarch64's virt machine has no VGA")
    if args.rogue_ntp and not args.services:
        raise SystemExit("--rogue-ntp is part of the test image's --services boot")
    if args.strict_cpu and not args.services:
        raise SystemExit("--strict-cpu is part of the test image's --services boot")
    if args.host_clock and not args.issuer:
        raise SystemExit("--host-clock is part of the issuer image's --issuer boot")
    if args.offset_differs_from and not args.corrupt:
        raise SystemExit("--offset-differs-from compares two corrupted boots' panics; it needs --corrupt")
    other = None
    if args.offset_differs_from:
        if not args.offset_differs_from.is_file():
            raise SystemExit(f"--offset-differs-from: no console log at {args.offset_differs_from}")
        other = read_log(args.offset_differs_from)
    args.log.parent.mkdir(parents=True, exist_ok=True)
    args.log.write_bytes(b"")
    if args.console:
        return console(args, accel)
    with tempfile.TemporaryDirectory() as d:
        work = pathlib.Path(d)
        vars_copy = work / "vars.fd"
        shutil.copyfile(args.ovmf_vars, vars_copy)
        image, note = args.image, ""
        if args.corrupt:
            image = work / "corrupt.raw"
            note = corrupt_copy(args.image, image, args.corrupt)
            print(note)
        elif args.issuer:
            image = work / "issuer.raw"
            print(provisioned_copy(args.image, image))
        qmp = work / "qmp.sock" if args.powerdown or args.services or args.issuer or args.splash else None
        shot = work / "screen.ppm" if args.splash else None
        serial = work / "serial.sock" if args.shell else None
        # --rogue-ntp's server, its log and the capture sit beside the serial log.
        rogue = clock = user_net = None
        if args.rogue_ntp:
            pcap = args.log.with_suffix(".pcap")
            pcap.unlink(missing_ok=True)
            push = free_udp_port()
            rogue = boot_ntp.RogueServer(NTP_LISTEN, push=("127.0.0.1", push),
                                         log=args.log.with_name(args.log.stem + "-ntp.log"))
            rogue.start()
            clock, user_net = ClockWatch(), (NTP_GUEST, push, pcap)
        cmd = qemu_command(args.qemu or QEMU[args.arch], accel, image, args.ovmf_code, vars_copy, args.log,
                           snapshot=not args.corrupt, arch=args.arch, qmp=qmp, display=bool(args.splash), serial=serial,
                           user_net=user_net,
                           voucher=write_voucher(work / "voucher.raw") if args.host_clock else None)
        print("+", " ".join(cmd), flush=True)
        with (work / "qemu.stderr").open("wb") as err:
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=err, stderr=err)
            try:
                why, secs = watch(proc, args.log, expect, timeout, qmp, shot, serial, clock=clock,
                                  hold_s=NTP_WATCH_S if rogue else 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
                proc.wait()
                if rogue is not None:
                    rogue.stop()
        stderr = (work / "qemu.stderr").read_text(errors="replace").strip()
        shot_errors = []
        if shot is not None and why == "screendump taken":
            try:
                screen = read_ppm(shot.read_bytes())
                args.splash.parent.mkdir(parents=True, exist_ok=True)
                args.splash.write_bytes(png(*screen))
                print(f"screendump: {screen[0]} x {screen[1]}, written to {args.splash}")
                shot_errors = splash_errors(screen, read_bmp(ic.read_splash()[1]))
            except (OSError, ValueError) as e:
                shot_errors = [f"screendump: {e}"]

    text = read_log(args.log)
    if any("not black" in e for e in shot_errors):
        # Firmware or the kernel's EFI stub wrote text on the screen; the
        # serial log has the same lines.
        shot_errors += [f"on screen too, maybe: {l}" for l in lines(text) if "EFI stub:" in l or "EFI:" in l][:5]
    errors = verdict(text, expect, args.arch, other) + shot_errors
    if args.strict_cpu:
        errors += cpu_vulnerability_errors(text)
    ntp = None
    if rogue is not None:
        capture = None
        try:
            capture = boot_ntp.summary(user_net[2].read_bytes(), f"{NIC_MAC_PREFIX}{NTP_GUEST:02x}",
                                       f"{NTP_NETWORK}.{NTP_GUEST}")
        except (OSError, ValueError) as e:
            print(f"capture of the guest's NIC: {e}")
        errors += ntp_errors(text, clock.samples, rogue.snapshot(), capture)
        given, stopped = time_service(text)
        errors += stopped
        print("time service: " + ("on the hypervisor's clock" if given
                                  else "no hypervisor clock on this host, so chronyd was not checked"))
        whole = undamaged(clock.samples)
        offsets = [wall - host for host, _, wall in whole]
        ntp = {"hypervisor_clock": given, "requests": len(rogue.snapshot()), "pushed": rogue.pushed, "clock_samples": len(offsets),
               "damaged_samples": len(clock.samples) - len(whole),
               "worst_offset_ms": max(offsets, key=abs) if offsets else None,
               "guest_seen": capture.get("guest_seen") if capture else None,
               "to_guest": capture.get("to_guest") if capture else None}
    if why in ("timeout", "no reboot", "exited after ready") or (why == "qemu exited" and expect in ("ready", "splash")):
        errors.append({"timeout": f"no answer within {timeout:.0f}s", "no reboot": "the panic did not reboot the VM",
                       "exited after ready": "qemu exited after the ready line"}.get(why, "qemu exited before the init was ready"))
    if expect == "verity" and why not in ("rebooted", "no reboot", "timeout"):
        errors.append(f"the VM did not reset after the panic (stopped: {why})")
    if expect == "splash" and why != "screendump taken" and why not in ("timeout", "exited after ready", "qemu exited"):
        errors.append(f"no screendump (stopped: {why})")
    if expect == "services" and why == "services not settled":
        errors.append(f"{CRASH} was not waiting after two restarts with {DEAF} running and {FS} and {CREDS} exited "
                      f"within {SERVICES_WAIT}s of the ready line")
    if args.host_clock and not hypervisor_clock(init_records(text)):
        errors.append("the host vouched for its clock and the init took neither it nor a KVM clock")
    if expect == "issuer" and why == "services not settled":
        errors.append(f"{' and '.join(p[0] for p in PROVISIONS)} did not each exit {PROVISION_EXITS} times "
                      f"within {SERVICES_WAIT}s of the ready line")
    if expect == "shell" and why != "powered off":
        errors.append({"no prompt": f"no {SHELL_PROMPT.strip()!r} prompt within {SERVICES_WAIT}s of the ready line",
                       "no power off": f"the VM did not power off within {POWERDOWN_WAIT}s of the request"}.get(why, f"no power-off (stopped: {why})"))
    if expect in ("powerdown", "services", "issuer") and why not in ("powered off", "services not settled"):
        errors.append({"no power off": f"the VM did not power off within {POWERDOWN_WAIT}s of system_powerdown"}.get(why, f"no power-off (stopped: {why})"))
    if stderr:
        print("qemu stderr:\n" + stderr)
    result = {"expect": expect, "arch": args.arch, "accel": accel, "stopped": why, "seconds": round(secs, 1), "corruption": note,
              "ok": not errors, "errors": errors}
    if expect == "verity":
        # In every run's log, so that a KASLR with few places shows (K12).
        result["kernel_offsets"] = kernel_offsets(text)
    if ntp is not None:
        result["ntp"] = ntp
    print("boot-result: " + json.dumps(result))
    if errors:
        print("---- serial console, last 80 lines ----")
        print("\n".join(lines(text)[-80:]))
        if report := oom_report(text):
            print("---- the kernel's OOM report ----")
            print("\n".join(report))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
