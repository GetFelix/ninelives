"""A real guest (QEMU, no KVM here) writing numbered, flushed records. Three network namespaces stand for two VM
machines and the log. The VM's machine is cut off and killed at a random moment; the VM boots on the other."""

import json, os, random, re, sys, time
from lib import *

BIN = os.environ.get("RDISK", "prototype/target/release/rdisk")
G = os.environ.get("GUEST", os.path.join(os.path.dirname(os.path.abspath(__file__)), "guest"))
QEMU = [
    "qemu-system-x86_64",
    "-accel",
    "tcg",
    "-cpu",
    "max",
    "-m",
    "256",
    "-nodefaults",
    "-display",
    "none",
    "-no-reboot",
]
IP = dict(a="10.9.1.1", b="10.9.2.1")
REC = "10.9.1.2"


def net():
    """a and b each on their own link to c, which routes between them."""
    for n in "abc":
        sh("ip", "netns", "del", n, check=False)
    sh("ip", "netns", "add", "c")
    sh("ip", "-n", "c", "link", "set", "lo", "up")
    sh("ip", "netns", "exec", "c", "sysctl", "-qw", "net.ipv4.ip_forward=1")
    for i, n in enumerate("ab", 1):
        sh("ip", "netns", "add", n)
        sh("ip", "link", "add", "v" + n, "netns", n, "type", "veth", "peer", "name", "p" + n, "netns", "c")
        sh("ip", "-n", "c", "addr", "add", f"10.9.{i}.2/24", "dev", "p" + n)
        sh("ip", "-n", "c", "link", "set", "p" + n, "up")
        sh("ip", "-n", n, "addr", "add", IP[n] + "/24", "dev", "v" + n)
        up(n)


def up(n):
    sh("ip", "-n", n, "link", "set", "lo", "up")
    sh("ip", "-n", n, "link", "set", "v" + n, "up")
    sh("ip", "-n", n, "route", "replace", "default", "via", f"10.9.{' ab'.index(n)}.2")


class M:
    def __init__(s, n):
        s.n = n
        s.d = f"{W}/{n}"
        s.q = None
        os.makedirs(s.d)

    def up(s):
        o = "ba"[s.n == "b"]
        ip = IP
        up(s.n)
        s.p = run(
            s.n,
            BIN,
            "node",
            "--name",
            s.n,
            "--dir",
            s.d,
            "--listen",
            ip[s.n] + ":7000",
            "--record",
            REC + ":7001",
            f"--peer={o}={ip[o]}:7000",
            "--timeout-ms",
            "1500",
            chroot=False,
        )
        wait_path(s.d + "/ctl")
        time.sleep(0.1)

    def ctl(s, l):
        k = socket.socket(socket.AF_UNIX)
        k.connect(s.d + "/ctl")
        k.sendall((l + "\n").encode())
        return k.makefile().readline().strip()

    def boot(s, *more):
        s.log = f"{s.d}/serial"
        open(s.log, "w").close()
        s.q = run(
            s.n,
            *QEMU,
            "-kernel",
            f"{G}/vmlinuz",
            "-initrd",
            f"{G}/initrd.gz",
            "-append",
            "console=ttyS0 quiet panic=-1",
            "-serial",
            f"file:{s.log}",
            "-blockdev",
            json.dumps(
                {
                    "driver": "nbd",
                    "node-name": "d",
                    "server": {"type": "unix", "path": s.d + "/sock"},
                    "export": "v",
                    "reconnect-delay": 4000000,
                }
            ),
            "-device",
            "virtio-blk-pci,drive=d,serial=v",
            "-qmp",
            f"unix:{s.d}/qmp,server=on,wait=off",
            *more,
            chroot=False,
        )

    def acks(s):
        t = open(s.log, errors="replace").read()
        return [int(x) for x in re.findall(r"ACK (\d+)\r?\n", t)], re.findall(
            r"(FOUND \d+|IOERR \d+|NODISK)\r?\n", t
        )

    def wait(s, pat, t=60):
        e = time.time() + t
        while time.time() < e:
            if re.search(pat, open(s.log, errors="replace").read()):
                return time.time()
            time.sleep(0.01)
        raise SystemExit(f"{s.n}: no {pat} in {t} s:\n" + open(s.log, errors="replace").read()[-600:])

    def die(s):
        sh("ip", "-n", s.n, "link", "set", "v" + s.n, "down")  # nobody hears it die
        sh("pkill", "-9", "-f", s.d + "/", check=False)
        s.p.kill()
        s.q and s.q.kill()
        s.p.wait()
        os.path.exists(s.d + "/ctl") and os.unlink(s.d + "/ctl")


def cluster(size=256 << 20):
    fresh()
    net()
    rec = run(
        "c", BIN, "record", "--listen", REC + ":7001", chroot=False, stdout=open(W + "/record.log", "w")
    )
    time.sleep(0.2)
    k = f"import socket; s = socket.create_connection(('{REC}', 7001)); s.sendall(b'create v a,b\\n'); print(s.recv(99))"
    sh("ip", "netns", "exec", "c", "python3", "-c", k)
    a, b = M("a"), M("b")
    for m in (a, b):
        with open(m.d + "/v.raw", "wb") as f:
            f.truncate(size)
        m.up()
    return a, b, rec


def failover(rounds):
    a, b, rec = cluster()
    r = random.Random(7)
    print("  ", a.ctl(f"open v b {a.d}/sock"))
    a.boot()
    for i in range(rounds):
        a.wait(r"ACK \d+\r?\n")
        time.sleep(r.uniform(1, 3))
        t0 = time.time()
        a.die()
        acks, _ = a.acks()
        o = b.ctl(f"open v {a.n} {b.d}/sock")
        t1 = time.time()
        assert o.startswith("ok"), o
        b.boot()
        b.wait(r"FOUND \d+\r?\n")
        t2 = time.time()
        found = int(b.acks()[1][0].split()[1])
        ok = found >= acks[-1]
        print(
            f"   round {i + 1}: {a.n} answered up to {acks[-1]}, {b.n} found {found} {'ok' if ok else 'LOST'}; disk open {1000 * (t1 - t0):.0f} ms after the cut, guest reading it {t2 - t0:.1f} s"
        )
        assert ok
        os.path.exists(a.d + "/sock") and os.unlink(a.d + "/sock")
        a.up()
        t = time.time()
        while "mode=Both" not in (st := b.ctl("stat v")):
            time.sleep(0.05)
            assert time.time() - t < 30, st
        print(f"            {a.n} back in step in {time.time() - t:.1f} s: {st}")
        a, b = b, a
    for m in (a, b):
        m.die()
    rec.kill()


def peerloss():
    a, b, rec = cluster()
    a.ctl(f"open v b {a.d}/sock")
    a.boot()
    a.wait(r"ACK \d+\r?\n")
    time.sleep(1)
    b.die()
    gap = 0
    n = len(a.acks()[0])
    t = time.time()
    prev = t
    while time.time() - t < 5:
        k = len(a.acks()[0])
        if k > n:
            gap = max(gap, time.time() - prev)
            n, prev = k, time.time()
        time.sleep(0.005)
    print(
        f"   second machine cut off: longest pause the guest saw {gap:.2f} s (timeout 1.5 s); {a.ctl('stat v')}"
    )
    b.up()
    t = time.time()
    while "mode=Both" not in (st := a.ctl("stat v")):
        time.sleep(0.02)
    print(f"   it returns: in step {time.time() - t:.2f} s later, {st}")
    [m.die() for m in (a, b)]
    rec.kill()


def restart():
    a, b, rec = cluster()
    a.ctl(f"open v b {a.d}/sock")
    a.boot()
    a.wait(r"ACK \d+\r?\n")
    time.sleep(1)
    n = len(a.acks()[0])
    a.p.kill()
    a.p.wait()
    os.unlink(a.d + "/ctl")
    time.sleep(0.5)
    m = len(a.acks()[0])
    a.up()
    o = a.ctl(f"open v b {a.d}/sock")
    time.sleep(2)
    k, other = a.acks()
    print(
        f"   the disk service killed under a running guest: {m - n} answers while it was gone; restarted, {o}; {len(k) - m} more since, errors {[x for x in other if 'ERR' in x]}; {a.ctl('stat v')}"
    )
    [x.die() for x in (a, b)]
    rec.kill()


def migrate():
    """The VM moves with its memory; the disk is already there."""
    a, b, rec = cluster()
    a.ctl(f"open v b {a.d}/sock")
    a.boot()
    a.wait(r"ACK \d+\r?\n")
    b.ctl(f"standby v a {b.d}/sock")
    b.boot("-incoming", "tcp:0:7100")
    qa, _qb = Qmp(a.d + "/qmp"), Qmp(b.d + "/qmp")
    time.sleep(1)
    cap = [{"capability": "pause-before-switchover", "state": True}]
    qa("migrate-set-capabilities", capabilities=cap)
    qa("migrate", uri=f"tcp:{IP['b']}:7100")
    while (i := qa("query-migrate"))["status"] != "pre-switchover":
        assert i["status"] in ("setup", "active", "device"), i
        time.sleep(0.01)
    t = time.time()
    r1 = a.ctl("close v")
    r2 = b.ctl("promote v")
    t1 = time.time()
    qa("migrate-continue", state="pre-switchover")
    while (i := qa("query-migrate"))["status"] != "completed":
        assert i["status"] in ("pre-switchover", "device", "active"), i
        time.sleep(0.01)
    b.wait(r"ACK \d+\r?\n")
    time.sleep(1.5)
    ka, kb = a.acks()[0], b.acks()
    assert kb[0][0] == ka[-1] + 1, (ka[-1], kb[0][:3])
    assert not [x for x in kb[1] if "ERR" in x]
    print(
        f"   live migration: {r1}, {r2}; handing over the disk took {1000 * (t1 - t):.0f} ms; downtime {i['downtime']} ms, {i['ram']['transferred'] >> 20} MiB of memory sent, disk copied 0; last answer on a {ka[-1]}, first on b {kb[0][0]}, {len(kb[0])} since; {b.ctl('stat v')}"
    )
    [x.die() for x in (a, b)]
    rec.kill()


if __name__ == "__main__":
    print("QEMU", qver())
    failover(int(sys.argv[1]) if len(sys.argv) > 1 else 3)
    peerloss()
    restart()
    migrate()
