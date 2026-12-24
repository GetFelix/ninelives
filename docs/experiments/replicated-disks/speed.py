"""What each path adds, on one machine with both ends in the page cache. The disks and the network of real hardware
are not in these numbers; the difference between rows is the point."""

import json, sys, nbd
from lib import *
from guest import cluster, IP, W
import qemu_paths as Q


def fio(name, uri, rw, bs, qd, secs=3, sync=False):
    a = [
        "fio",
        "--name=x",
        "--ioengine=nbd",
        f"--uri={uri}",
        f"--rw={rw}",
        f"--bs={bs}",
        f"--iodepth={qd}",
        f"--runtime={secs}",
        "--time_based",
        "--ramp_time=1",
        "--size=192m",
        "--output-format=json",
        "--randrepeat=1",
    ] + (["--fsync=1"] if sync else [])
    o = sh(*a).stdout
    j = json.loads(o[o.index("{") :])
    j = j["jobs"][0]
    r = j["read" if "read" in rw else "write"]
    return (
        r["clat_ns"]["percentile"]["50.000000"] / 1e3,
        r["clat_ns"]["percentile"]["99.000000"] / 1e3,
        r["iops"],
        r["bw_bytes"] / 1e6,
    )


def row(label, uri):
    out = []
    for rw, bs, qd in (
        ("randwrite", "4k", 1),
        ("randwrite", "4k", 32),
        ("randread", "4k", 1),
        ("randread", "4k", 32),
        ("write", "1m", 4),
    ):
        p50, p99, iops, mb = fio(label, uri, rw, bs, qd)
        out.append(
            f"{p50:6.0f} us {p99:6.0f}"
            if qd == 1
            else f"{iops / 1000:6.1f}k iops"
            if bs == "4k"
            else f"{mb:6.0f} MB/s"
        )
    print(f"  {label:44} " + " | ".join(out), flush=True)


def fill(p):
    with open(p, "r+b") as f:
        for _ in range(256):
            f.write(os.urandom(1 << 20))


print(
    f"QEMU {qver()}, 4 vCPU sandbox, page cache\n  {'':44} 4k write p50, p99 | 4k write, 32 deep | 4k read p50, p99 | 4k read, 32 deep | 1 MiB writes"
)
ONLY = sys.argv[1:]
for mode in () if ONLY else ("single", "mirror", "quorum"):
    fresh()
    netns()
    Q.files(256 << 20)
    fill(W + "/a.raw")
    shutil.copy(W + "/a.raw", W + "/b.raw")
    p = Q.peer()
    s, q = Q.qsd(mode)
    row(
        {
            "single": "QEMU, one file",
            "mirror": "QEMU mirror, write-blocking",
            "quorum": "QEMU quorum over file and NBD",
        }[mode],
        f"nbd+unix:///x?socket={W}/x.sock",
    )
    s.kill()
    sh("pkill", "-9", "qemu-storage-da")
    sh("pkill", "-9", "nbdkit")
import guest

for delay in [int(x) for x in ONLY] or (None, 0, 100, 500):
    real = guest.BIN
    a, b, rec = cluster()
    [fill(m.d + "/v.raw") for m in (a,)]
    shutil.copy(a.d + "/v.raw", b.d + "/v.raw")
    if delay:
        b.p.kill()
        b.p.wait()
        os.unlink(b.d + "/ctl")
        b.p = run(
            "b",
            real,
            "node",
            "--name",
            "b",
            "--dir",
            b.d,
            "--listen",
            IP["b"] + ":7000",
            "--record",
            guest.REC + ":7001",
            f"--peer=a={IP['a']}:7000",
            "--ack-delay-us",
            str(delay),
            chroot=False,
        )
        wait_path(b.d + "/ctl")
    a.ctl(f"open v b {a.d}/sock")
    if delay is None:
        b.die()
        h = nbd.NBD()
        h.connect_uri(f"nbd+unix:///v?socket={a.d}/sock")
        h.pwrite(b"x" * 4096, 0)
        h.close()
    row(
        "prototype, one copy left" if delay is None else f"prototype, both copies, peer {delay} us away",
        f"nbd+unix:///v?socket={a.d}/sock",
    )
    st = a.ctl("stat v")
    assert ("mode=One" if delay is None else "mode=Both") in st, st
    [m.die() for m in (a, b)]
    rec.kill()
