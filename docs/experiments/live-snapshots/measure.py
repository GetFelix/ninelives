#!/usr/bin/env python3
"""How long a running VM waits for a snapshot, on a real disk (0033).

0033 offers snapshots of running VMs once they have been measured with real
guests on real disks, and is reopened if guests "wait longer than a second for
a snapshot as a rule". This runs a real Debian guest under KVM, its two disks as
raw files on an XFS with shared blocks made as NineLives makes it, opened by
QEMU as vm-qemu opens them. The guest writes as a database, a busy service and
a log would. Every minute the VM is paused, both files are cloned with FICLONE
(what nl-storage-local does) and the VM goes on; the last three snapshots are
kept, as a schedule would.

Pass: the pause, and the longest wait of a guest write during it, are under a
second in at least 95 of 100 snapshots. It also reports how the pause grows
with the pieces a file is in, which sets nl-storage-local's limit.

  sudo python3 measure.py --disk /dev/sdX --wipe-it        # the measurement
  sudo python3 measure.py --dir /mnt/xfs --tcg --minutes 5  # a trial, no verdict

Exit status: 0 pass, 1 fail, 2 it couldn't run.
"""

import argparse
import contextlib
import fcntl
import http.server
import json
import os
import pathlib
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

IMAGE = (
    "https://cloud.debian.org/images/cloud/trixie/latest/"
    "debian-13-genericcloud-amd64.qcow2"
)
FICLONE = 0x40049409
PASS_S = 1.0
PASS_SHARE = 0.95

# The guest's load: three writers on its data disk, with O_DIRECT and, for the
# first, O_DSYNC, each write timed. Every second, one line per writer on the
# second serial port, which no login prompt takes: "LAT <unix ms> <writer> <longest ms> <writes>".
LOAD = r'''
import mmap, os, random, threading, time
DEV = "/dev/vdb"
size = os.lseek(os.open(DEV, os.O_RDONLY), 0, os.SEEK_END)
out = open("/dev/ttyS1", "w", buffering=1)
lock = threading.Lock()

def writer(name, block, sync, sequential):
    flags = os.O_WRONLY | os.O_DIRECT | (os.O_DSYNC if sync else 0)
    fd = os.open(DEV, flags)
    buf = mmap.mmap(-1, block)
    buf.write(os.urandom(block))
    span = size // block
    at, second, longest, count = 0, int(time.time()), 0.0, 0
    while True:
        if sequential:
            at = (at + 1) % span
            place = at
        else:
            place = random.randrange(span)
        t = time.monotonic()
        try:
            os.pwrite(fd, buf, place * block)
        except OSError as e:
            with lock:
                out.write("ERR %s %s\n" % (name, e))
            time.sleep(1)
            continue
        took = (time.monotonic() - t) * 1000
        longest, count = max(longest, took), count + 1
        now = int(time.time())
        if now != second:
            with lock:
                out.write("LAT %d %s %.1f %d\n" % (second * 1000, name, longest, count))
            second, longest, count = now, 0.0, 0
        if not sync:
            time.sleep(0.001)

for args in (("db", 8192, True, False), ("service", 4096, False, False),
             ("log", 1 << 20, False, True)):
    threading.Thread(target=writer, args=args, daemon=True).start()
out.write("LOAD started\n")
while True:
    time.sleep(3600)
'''

USER_DATA = """#cloud-config
write_files:
  - path: /root/load.py
    content: |
{load}
runcmd:
  - [sh, -c, "nohup python3 /root/load.py >/dev/null 2>&1 &"]
"""


def say(*a):
    print(*a, file=sys.stderr, flush=True)


def need(tools):
    missing = [t for t in tools if shutil.which(t) is None]
    if missing:
        say("missing:", ", ".join(missing))
        sys.exit(2)


def run(*cmd):
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)


def extents(path):
    out = subprocess.run(
        ["filefrag", str(path)], check=True, capture_output=True, text=True
    ).stdout
    return int(out.rsplit(":", 1)[1].split()[0])


def clone(src, dst):
    with open(src, "rb") as s, open(dst, "wb") as d:
        fcntl.ioctl(d.fileno(), FICLONE, s.fileno())


class Qmp:
    def __init__(self, path):
        self.s = socket.socket(socket.AF_UNIX)
        for _ in range(100):
            try:
                self.s.connect(str(path))
                break
            except OSError:
                time.sleep(0.1)
        self.f = self.s.makefile("rw")
        self.f.readline()
        self.cmd("qmp_capabilities")

    def cmd(self, name):
        self.f.write(json.dumps({"execute": name}) + "\n")
        self.f.flush()
        while True:
            answer = json.loads(self.f.readline())
            if "return" in answer or "error" in answer:
                return answer


def seed_server(load):
    body = USER_DATA.format(
        load="\n".join("      " + line for line in load.strip("\n").split("\n"))
    )
    files = {"/meta-data": b"instance-id: live-snapshots\n", "/user-data": body.encode()}

    class Seed(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            data = files.get(self.path)
            self.send_response(200 if data else 404)
            self.end_headers()
            self.wfile.write(data or b"")

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Seed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_address[1]


def image(cache):
    cache.mkdir(parents=True, exist_ok=True)
    path = cache / "debian-13-genericcloud-amd64.qcow2"
    if not path.exists():
        say("fetching", IMAGE)
        with urllib.request.urlopen(IMAGE) as r, open(str(path) + ".part", "wb") as f:
            shutil.copyfileobj(r, f)
        os.rename(str(path) + ".part", path)
    return path


def lines(serial):
    """The guest's latency lines so far, as (ms, writer, longest ms)."""
    got = []
    with contextlib.suppress(FileNotFoundError):
        for line in serial.read_text(errors="replace").splitlines():
            parts = line.strip().split()
            if len(parts) == 5 and parts[0] == "LAT":
                got.append((int(parts[1]), parts[2], float(parts[3])))
    return got


def percentile(values, share):
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(share * len(ordered)))]


def main():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    where = p.add_mutually_exclusive_group(required=True)
    where.add_argument("--disk", help="a whole spare disk, made XFS and written over")
    where.add_argument("--dir", help="a directory on an XFS with reflink, for a trial")
    p.add_argument("--wipe-it", action="store_true", help="say yes to writing over --disk")
    p.add_argument("--minutes", type=float, default=60)
    p.add_argument("--every", type=float, default=60, help="seconds between snapshots")
    p.add_argument("--keep", type=int, default=3)
    p.add_argument("--data-gib", type=int, default=32)
    p.add_argument("--memory-mib", type=int, default=2048)
    p.add_argument("--tcg", action="store_true", help="no KVM: a trial only")
    p.add_argument("--out", default="live-snapshots.json")
    a = p.parse_args()

    need(["qemu-system-x86_64", "qemu-img", "filefrag", "mkfs.xfs", "mount", "umount"])
    if not a.tcg and not os.path.exists("/dev/kvm"):
        say("no /dev/kvm: a measurement needs KVM (or --tcg for a trial)")
        return 2
    trial = a.tcg or a.dir is not None
    with contextlib.ExitStack() as stack:
        if a.disk:
            if not a.wipe_it:
                say(f"{a.disk} is written over: add --wipe-it to say so")
                return 2
            # As the image's volumes partition is made (0033, volumes-partition.md).
            run("mkfs.xfs", "-f", "-q", "-m", "reflink=1", "-s", "size=4096", a.disk)
            root = pathlib.Path(tempfile.mkdtemp(prefix="live-snapshots-"))
            run("mount", a.disk, str(root))
            stack.callback(lambda: subprocess.run(["umount", str(root)], check=False))
        else:
            root = pathlib.Path(a.dir)
        work = root / "live-snapshots"
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir()
        boot, data = work / "boot.raw", work / "data.raw"
        source = image(pathlib.Path.home() / ".cache" / "nl-live-snapshots")
        run("qemu-img", "convert", "-O", "raw", str(source), str(boot))
        run("qemu-img", "resize", "-f", "raw", str(boot), "20G")
        # Room promised in full, as nl-storage-local makes a volume.
        run("fallocate", "-l", f"{a.data_gib}G", str(data))
        port = seed_server(LOAD)
        console, serial = work / "console.log", work / "load.log"
        qmp_path = work / "qmp.sock"
        disk = (
            "-blockdev driver=file,node-name=f{i},filename={f},cache.direct=on,aio=native"
            " -blockdev driver=raw,node-name=d{i},file=f{i}"
            " -device virtio-blk-pci,drive=d{i}"
        )
        cmd = [
            "qemu-system-x86_64",
            "-machine", "q35,accel=" + ("tcg" if a.tcg else "kvm"),
            "-cpu", "max" if a.tcg else "host",
            "-smp", "2", "-m", str(a.memory_mib), "-nographic", "-rtc", "base=utc",
            "-serial", f"file:{console}", "-serial", f"file:{serial}",
            "-monitor", "none",
            "-qmp", f"unix:{qmp_path},server=on,wait=off",
            "-netdev", "user,id=n0", "-device", "virtio-net-pci,netdev=n0",
            "-smbios", f"type=1,serial=ds=nocloud;s=http://10.0.2.2:{port}/",
        ]
        for i, f in enumerate((boot, data)):
            cmd += disk.format(i=i, f=f).split()
        qemu = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(qemu.kill)
        qmp = Qmp(qmp_path)
        say("booting the guest and starting its load")
        deadline = time.time() + (1800 if a.tcg else 600)
        while "LOAD started" not in serial.read_text(errors="replace"):
            if time.time() > deadline or qemu.poll() is not None:
                say("the guest never started its load; see", console)
                return 2
            time.sleep(2)
        time.sleep(min(30, a.every))

        snaps, kept = [], []
        end = time.time() + a.minutes * 60
        n = 0
        while time.time() < end:
            n += 1
            pieces = {f.name: extents(f) for f in (boot, data)}
            t0 = time.time()
            qmp.cmd("stop")
            took = {}
            for f in (boot, data):
                c = time.monotonic()
                clone(f, work / f"{f.stem}.snap{n}")
                took[f.name] = time.monotonic() - c
            qmp.cmd("cont")
            t1 = time.time()
            snaps.append({"n": n, "start": t0, "pause_s": t1 - t0, "clone_s": took,
                          "pieces": pieces})
            kept.append(n)
            while len(kept) > a.keep:
                old = kept.pop(0)
                for f in (boot, data):
                    (work / f"{f.stem}.snap{old}").unlink()
            say(f"snapshot {n}: paused {t1 - t0:.3f} s, pieces {pieces}")
            time.sleep(max(0, a.every - (time.time() - t0)))
        time.sleep(3)
        errors = [l for l in serial.read_text(errors="replace").splitlines()
                  if l.startswith("ERR")]
        qmp.cmd("quit")
        qemu.wait(timeout=60)

        lat = lines(serial)
        for s in snaps:
            lo, hi = (s["start"] - 1) * 1000, (s["start"] + s["pause_s"] + 1) * 1000
            near = [l for t, _, l in lat if lo <= t <= hi]
            s["guest_wait_s"] = max(near) / 1000 if near else None
        windows = [(s["start"] - 2, s["start"] + s["pause_s"] + 2) for s in snaps]
        apart = [l / 1000 for t, _, l in lat
                 if not any(lo * 1000 <= t <= hi * 1000 for lo, hi in windows)]
        pauses = [s["pause_s"] for s in snaps]
        waits = [s["guest_wait_s"] for s in snaps if s["guest_wait_s"] is not None]
        pieces = [sum(s["pieces"].values()) for s in snaps]
        slope = None
        if len(set(pieces)) > 1:
            mp, mq = statistics.mean(pieces), statistics.mean(pauses)
            var = sum((x - mp) ** 2 for x in pieces)
            slope = sum((x - mp) * (y - mq) for x, y in zip(pieces, pauses)) / var
        under = lambda xs: sum(x < PASS_S for x in xs) / len(xs) if xs else 0.0
        verdict = under(pauses) >= PASS_SHARE and under(waits) >= PASS_SHARE
        if errors:
            say("the guest's writes failed:", errors[:3])
            return 2
        result = {
            "trial": trial,
            "snapshots": len(snaps),
            "pause_s": {"median": statistics.median(pauses), "p95": percentile(pauses, 0.95),
                        "max": max(pauses)} if pauses else None,
            "guest_wait_s": {"median": statistics.median(waits), "p95": percentile(waits, 0.95),
                             "max": max(waits)} if waits else None,
            "guest_wait_without_snapshots_p95_s": percentile(apart, 0.95) if apart else None,
            "pieces_last": pieces[-1] if pieces else None,
            "us_per_piece": slope * 1e6 if slope is not None else None,
            "kernel": os.uname().release,
            "disk": a.disk or a.dir,
            "each": snaps,
        }
        pathlib.Path(a.out).write_text(json.dumps(result, indent=1))
        print(json.dumps({k: v for k, v in result.items() if k != "each"}, indent=1))
        if trial:
            say("a trial: no verdict. The measurement needs --disk on a real disk with KVM.")
            return 0
        say("PASS" if verdict else "FAIL",
            f"(both under {PASS_S:.0f} s in at least {PASS_SHARE:.0%} of snapshots)")
        return 0 if verdict else 1


if __name__ == "__main__":
    sys.exit(main())
