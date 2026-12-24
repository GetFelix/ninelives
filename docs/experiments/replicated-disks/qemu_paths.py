"""QEMU's own two ways to write a disk twice: blockdev-mirror in write-blocking mode, and quorum.
Kills the peer while a client writes numbered blocks, and counts what was acknowledged with one copy."""

import sys, struct, threading, nbd
from lib import *

B = 4096


def files(size=64 << 20):
    for f in ("a.raw", "b.raw"):
        with open(f"{W}/{f}", "wb") as h:
            h.truncate(size)


def peer(log=False, delay=None):
    args = (
        ["nbdkit", "-f", "-p", "10809", "-i", "10.9.0.2"]
        + (["--filter=log"] if log else [])
        + (["--filter=delay"] if delay else [])
        + ["file", inner(W) + "/b.raw"]
        + ([f"logfile={inner(W)}/nbd.log"] if log else [])
        + ([f"wdelay={delay}"] if delay else [])
    )
    p = run("b", *args)
    time.sleep(0.5)
    return p


def qsd(mode, delay=0):
    nb = {
        "driver": "nbd",
        "node-name": "n",
        "server": {"type": "inet", "host": "10.9.0.2", "port": "10809"},
        "reconnect-delay": delay,
    }
    fl = {
        "driver": "raw",
        "node-name": "l",
        "file": {"driver": "file", "filename": inner(W) + "/a.raw"},
    }
    a = [
        "qemu-storage-daemon",
        "--chardev",
        f"socket,id=m,path={inner(W)}/qmp,server=on,wait=off",
        "--monitor",
        "chardev=m",
        "--nbd-server",
        f"addr.type=unix,addr.path={inner(W)}/x.sock",
    ]
    if mode == "quorum":
        a += [
            "--blockdev",
            json.dumps(
                {
                    "driver": "quorum",
                    "node-name": "top",
                    "vote-threshold": 2,
                    "read-pattern": "fifo",
                    "children": [fl, nb],
                }
            ),
        ]
    else:
        a += ["--blockdev", json.dumps(fl), "--blockdev", json.dumps(nb)]
    if mode == "single":
        a = a[:-2]
    top = "top" if mode == "quorum" else "l"
    a += ["--export", f"nbd,id=e,node-name={top},name=x,writable=on"]
    p = run("a", *a)
    q = Qmp(W + "/qmp")
    if mode == "mirror":
        q(
            "blockdev-mirror",
            job_id="m",
            device="l",
            target="n",
            sync="full",
            copy_mode="write-blocking",
            on_target_error="stop" if delay else "report",
        )
        for _ in range(200):
            j = q("query-block-jobs")
            if j and j[0].get("actively-synced", j[0]["ready"]) and j[0]["ready"]:
                break
            time.sleep(0.05)
        else:
            raise SystemExit(j)
    return p, q


def client():
    h = nbd.NBD()
    h.set_export_name("x")
    h.connect_unix(W + "/x.sock")
    return h


def rec(path, i):
    with open(path, "rb") as f:
        f.seek(i * B)
        return struct.unpack("<Q", f.read(8))[0]


def kill(mode, delay):
    fresh()
    netns()
    files()
    p = peer()
    s, q = qsd(mode, delay)
    h = client()
    acked, err, stop, last = [], [], [False], [time.time()]

    def w():
        i = 1
        while not stop[0]:
            try:
                h.pwrite(struct.pack("<Q", i) * 512, i * B)
                acked.append(i)
                last[0] = time.time()
            except nbd.Error as e:
                err.append(str(e.string))
                break
            i += 1
            time.sleep(0.001)

    t = threading.Thread(target=w, daemon=True)
    t.start()
    time.sleep(1)
    n = len(acked)
    sh("pkill", "-9", "nbdkit")
    p.wait()
    time.sleep(2)
    m = len(acked)
    missing = [i for i in acked if rec(W + "/b.raw", i) != i]
    print(
        f"  {mode:7} reconnect-delay={delay:<6} acked before kill {n}, acked in the 2 s after {m - n}, acked but not on the peer {len(missing)}, client error: {err[:1]}, job: {[(j.get('status'), j.get('io-status')) for j in q('query-block-jobs')]}"
    )
    if delay and not missing:
        peer()
        time.sleep(3)
        k = len(acked)
        stop[0] = True
        t.join(3)
        time.sleep(0.2)
        print(
            f"          peer back: {k - m} more acked, missing on peer {len([i for i in acked if rec(W + '/b.raw', i) != i])}"
        )
        sh("pkill", "-9", "nbdkit")
    stop[0] = True
    s.kill()
    sh("pkill", "-9", "qemu-storage-da", check=False)


def flush(mode):
    fresh()
    netns()
    files()
    peer(log=True)
    s, q = qsd(mode)
    h = client()
    base = open(W + "/nbd.log").read().count(" Flush ")
    for i in range(50):
        h.pwrite(b"x" * B, i * B)
        h.flush()
    l = open(W + "/nbd.log").read()
    print(
        f"  {mode:7} 50 writes, each flushed by the client: the peer saw {l.count(' Flush ') - base} flushes, {l.count('fua=1')} FUA writes"
    )
    s.kill()
    sh("pkill", "-9", "qemu-storage-da", check=False)
    sh("pkill", "-9", "nbdkit")


def overlap(mode, secs=6):
    """32 writes in flight to 4 blocks, all different: are the two copies the same once it stops?"""
    import random

    fresh()
    netns()
    files()
    peer(delay="1ms")
    s, q = qsd(mode, 60)
    hs = [client() for _ in range(4)]
    end = time.time() + secs
    bad = rounds = 0
    while time.time() < end:
        r = [
            (
                h,
                h.aio_pwrite(
                    nbd.Buffer.from_bytearray(bytearray(os.urandom(64) * 64)), random.randrange(4) * B
                ),
            )
            for h in hs
            for _ in range(8)
        ]
        for h in hs:
            for c in [x for x in r if x[0] is h]:
                while not h.aio_command_completed(c[1]):
                    h.poll(-1)
        time.sleep(0.001)
        rounds += 1
        a, b = (open(f"{W}/{f}.raw", "rb").read(4 * B) for f in "ab")
        bad += a != b
    print(f"  {mode:7} overlapping writes: copies differed after {bad} of {rounds} quiet points")
    s.kill()
    sh("pkill", "-9", "qemu-storage-da", check=False)
    sh("pkill", "-9", "nbdkit")


if __name__ == "__main__":
    print("QEMU", qver())
    if "overlap" not in sys.argv[1:]:
        for m, d in (("mirror", 0), ("mirror", 4000000), ("quorum", 0), ("quorum", 4000000)):
            kill(m, d)
        for m in ("mirror", "quorum"):
            flush(m)
    for m in ("mirror", "quorum"):
        overlap(m)
