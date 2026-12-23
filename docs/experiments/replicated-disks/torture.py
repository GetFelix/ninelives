"""Random failures against the prototype, with the rule checked after each: a new holder must have every
write the old one answered, and after both machines lose power, every write a flush covered."""

import os, random, signal, socket, struct, subprocess, sys, time, shutil, collections
import nbd

BIN = os.environ.get("RDISK", "prototype/target/release/rdisk")
B, BLOCKS = 4096, 16384  # a 64 MiB disk, written slowly enough that most blocks stay as a failure left them


class Node:
    def __init__(s, c, name, port):
        s.c, s.name, s.port, s.p = c, name, port, None
        s.dir = f"{c.w}/{name}"
        os.makedirs(s.dir)

    def up(s):
        o = [n for n in s.c.nodes if n is not s][0]
        s.p = subprocess.Popen(
            [
                BIN,
                "node",
                "--name",
                s.name,
                "--dir",
                s.dir,
                "--listen",
                f"127.0.0.1:{s.port}",
                "--record",
                f"127.0.0.1:{s.c.rport}",
                f"--peer={o.name}=127.0.0.1:{o.port}",
                "--timeout-ms",
                "400",
                "--volatile",
            ],
            stderr=s.c.err,
        )
        e = time.time() + 5
        while time.time() < e:
            try:
                s.ctl("stat v")
                return
            except OSError:
                time.sleep(0.01)
        raise SystemExit("node did not start")

    def ctl(s, line):
        k = socket.socket(socket.AF_UNIX)
        k.settimeout(20)
        k.connect(s.dir + "/ctl")
        k.sendall((line + "\n").encode())
        r = k.makefile().readline().strip()
        k.close()
        return r

    def cut(s):
        s.p.kill()
        s.p.wait()
        s.p = None
        try:
            os.unlink(s.dir + "/ctl")
        except OSError:
            pass


class Cluster:
    def __init__(s, seed):
        s.r = random.Random(seed)
        s.w = f"/tmp/tort{seed}"
        shutil.rmtree(s.w, ignore_errors=True)
        os.makedirs(s.w)
        s.err = open(s.w + "/err", "w")
        base = 20000 + (seed % 1000) * 10
        s.rport = base
        s.rec = subprocess.Popen(
            [BIN, "record", "--listen", f"127.0.0.1:{base}"], stdout=open(s.w + "/record.log", "w")
        )
        s.nodes = []
        for i, n in enumerate("AB"):
            s.nodes.append(Node(s, n, base + 1 + i))
        time.sleep(0.1)
        s.ask("create v A,B")
        for n in s.nodes:
            with open(n.dir + "/v.raw", "wb") as f:
                f.truncate(B * BLOCKS)
            n.up()
        s.val = 1
        s.tick = 0
        s.base = [0] * BLOCKS
        s.hist = collections.defaultdict(list)
        s.stats = collections.Counter()
        s.h = None
        s.holder = None

    def ask(s, l):
        k = socket.create_connection(("127.0.0.1", s.rport), 5)
        k.sendall((l + "\n").encode())
        r = k.makefile().readline().split()
        k.close()
        return r

    def rec_state(s):
        r = s.ask("get v")
        return dict(epoch=int(r[1]), gen=int(r[2]), holder=r[3], clean=r[4], cur=r[5].split(","))

    def open(s, n):
        r = n.ctl("open v %s %s" % ([x.name for x in s.nodes if x is not n][0], n.dir + "/sock"))
        if not r.startswith("ok"):
            return r
        s.holder = n
        s.h = nbd.NBD()
        s.h.set_export_name("v")
        s.h.connect_unix(n.dir + "/sock")
        s.io = {}
        s.dead = False
        return r

    # history per block: [value, answered?, covered by a finished flush?, when sent, when answered]
    def issue(s, k=24):
        for _ in range(k):
            b = s.r.randrange(BLOCKS) if s.r.random() < 0.7 else s.r.randrange(16)
            v = s.val
            s.val += 1
            s.tick += 1
            e = [v, False, False, s.tick, float("inf")]
            s.hist[b].append(e)
            try:
                s.io[
                    s.h.aio_pwrite(nbd.Buffer.from_bytearray(bytearray(struct.pack("<Q", v) * 512)), b * B)
                ] = (b, e)
            except nbd.Error:
                s.dead = True
                return
        if s.r.random() < 0.1:
            cov = [e for l in s.hist.values() for e in l if e[1]]
            try:
                s.io[s.h.aio_flush()] = (None, cov)
            except nbd.Error:
                s.dead = True

    def pump(s, t):
        """Collect answers for up to t seconds."""
        end = time.time() + t
        n = 0
        while s.io and time.time() < end and not s.dead:
            try:
                s.h.poll(5)
            except nbd.Error:
                s.dead = True
            for c in list(s.io):
                try:
                    if not s.h.aio_command_completed(c):
                        continue
                    b, e = s.io.pop(c)
                    n += 1
                    if b is None:
                        for x in e:
                            x[2] = True
                    else:
                        s.tick += 1
                        e[1] = True
                        e[4] = s.tick
                except nbd.Error:
                    s.io.pop(c, None)
                    s.stats["io errors"] += 1
        s.stats["answered"] += n
        return n

    def load(s, t):
        end = time.time() + t
        while time.time() < end and not s.dead:
            if len(s.io) < 100:
                s.issue()
            t0 = time.time()
            s.pump(0.02)
            time.sleep(max(0, t0 + 0.01 - time.time()))

    def verify(s, floor, what, got=None):
        """floor 'answered' or 'flushed': the oldest value each block may hold."""
        got = got or s.snap()
        for b, l in s.hist.items():
            v = got[b]
            mine = [e for e in l if e[0] == v]
            assert mine or v == s.base[b], f"{what}: block {b} holds {v}, never written ({l[-5:]})"
            # Wrong only if a write that must be there was sent after this one had
            # been answered: two in flight together may land in either order.
            seen = mine[0][4] if mine else 0
            lost = [e for e in l if e[1 if floor == "answered" else 2] and e[3] > seen]
            if lost:
                raise SystemExit(f"LOST {what}: block {b} holds {v}, but {lost[-1][0]} was {floor} after it")
        for b in range(BLOCKS):
            s.base[b] = got[b]
        s.hist.clear()
        s.stats[what] += 1
        s.h.flush()

    def snap(s):
        d = bytes(s.h.pread(BLOCKS * B, 0))
        return [struct.unpack_from("<Q", d, i * B)[0] for i in range(BLOCKS)]

    def drop_client(s):
        try:
            s.h.shutdown(nbd.SHUTDOWN_ABANDON_PENDING)
        except nbd.Error:
            pass
        s.h = None
        s.io = {}

    def other(s):
        return [n for n in s.nodes if n is not s.holder][0]

    def wait_both(s, t=15):
        end = time.time() + t
        while time.time() < end:
            s.load(0.05)
            if len(s.rec_state()["cur"]) == 2:
                return
        raise SystemExit(f"never back in step: {s.holder.ctl('stat v')} {s.rec_state()}")


def main(seed, secs):
    c = Cluster(seed)
    a = c.nodes[0]
    assert c.open(a).startswith("ok")
    end = time.time() + secs
    try:
        while time.time() < end:
            c.load(c.r.uniform(0.05, 0.4))
            ev = c.r.choice(
                ["peer", "peer", "holder", "holder", "freeze", "both", "record", "midcatch", "blip"]
            )
            c.stats["event " + ev] += 1
            if ev == "peer":  # the second machine loses power and comes back
                c.other().cut()
                c.load(c.r.uniform(0.1, 1.0))
                c.other().up()
                c.r.random() < 0.5 and c.wait_both()
            elif ev == "blip":  # a dropped connection, both alive: freeze the peer past the timeout
                p = c.other().p
                p.send_signal(signal.SIGSTOP)
                c.load(c.r.uniform(0.1, 1.2))
                p.send_signal(signal.SIGCONT)
                c.load(0.2)
            elif ev == "record":  # the log is unreachable while the peer dies: nothing may be answered
                if len(c.rec_state()["cur"]) < 2:
                    c.wait_both()
                c.rec.send_signal(signal.SIGSTOP)
                c.other().cut()
                c.pump(0.6)
                c.issue(8)
                n = c.pump(0.8)
                assert n == 0, f"{n} answered with one copy and no record"
                c.rec.send_signal(signal.SIGCONT)
                c.load(1.5)
                assert not c.dead
                c.other().up()
            elif ev in ("holder", "freeze", "midcatch"):  # the VM's machine dies, or only stops for a while
                old, new = c.holder, c.other()
                if ev == "midcatch":
                    new.cut()
                    c.load(0.3)
                    new.up()
                    c.load(c.r.uniform(0, 0.12))
                c.issue()
                if c.r.random() < 0.5:
                    c.pump(0.003)
                if ev == "freeze":
                    old.p.send_signal(signal.SIGSTOP)
                else:
                    old.cut()
                oh, oio = c.h, c.io
                time.sleep(c.r.uniform(0, 0.05))
                cur = c.rec_state()["cur"]
                r = c.open(new)
                if new.name in cur:
                    assert r.startswith("ok"), r
                    got = c.snap()
                    nh, nio = c.h, c.io
                    if (
                        ev == "freeze"
                    ):  # wake the old holder: whatever it still answers must be in the new one's copy
                        old.p.send_signal(signal.SIGCONT)
                        c.h, c.io = oh, oio
                        c.pump(1.0)
                        late = c.val
                        c.dead = False
                        c.issue(8)
                        c.pump(1.0)
                        for l in c.hist.values():
                            for e in l:
                                assert not (e[0] >= late and e[1]), "the old holder answered a new write"
                        c.stats["late answers checked"] += 1
                        c.h, c.io, c.dead = nh, nio, False
                    c.verify("answered", "taken over by the other machine", got)
                    if (
                        ev == "freeze" and c.r.random() < 0.5
                    ):  # or it lives on as the second copy, its old VM still writing
                        for _ in range(20):
                            c.load(0.05)
                            c.h, c.io, nh, nio = oh, oio, c.h, c.io
                            c.dead = False
                            c.issue(4)
                            [
                                l.remove(e)
                                for l in c.hist.values()
                                for e in list(l)
                                if e in [x[1] for x in oio.values() if x[0] is not None]
                            ]
                            oh, oio = c.h, c.io
                            c.h, c.io, c.dead = nh, nio, False
                        c.stats["old VM kept writing beside the copy"] += 1
                        c.wait_both()
                        continue
                    if ev == "freeze":
                        old.cut()
                    c.r.random() < 0.7 and old.up() or old.p or old.up()
                else:  # the other copy is behind: it must not start
                    assert not r.startswith("ok"), "a stale copy was opened"
                    c.stats["stale copy refused"] += 1
                    if ev == "freeze":
                        old.p.send_signal(signal.SIGCONT)
                        old.cut()
                    old.up()
                    assert c.open(old).startswith("ok")
                    c.verify("flushed", "restarted on its own machine")
            elif ev == "both":  # the rack loses power
                for n in c.nodes:
                    n.cut()
                for n in c.nodes:
                    n.up()
                cur = c.rec_state()["cur"]
                pick = c.r.choice(cur)
                n = [x for x in c.nodes if x.name == pick][0]
                assert c.open(n).startswith("ok")
                c.verify("flushed", "restarted after both lost power")
            if c.dead:
                raise SystemExit("client died")
        c.wait_both()
        c.pump(5)
        assert not c.io, "writes never answered"
        c.verify("answered", "final read")
        r = c.holder.ctl("close v")
        assert r == "ok both=true", r
        fa, fb = (open(n.dir + "/v.raw", "rb").read() for n in c.nodes)
        assert fa == fb, (
            f"copies differ in {sum(fa[i : i + B] != fb[i : i + B] for i in range(0, len(fa), B))} blocks"
        )
        print(f"seed {seed}: ok", dict(c.stats))
    finally:
        for n in c.nodes:
            n.p and n.p.kill()
        c.rec.kill()


if __name__ == "__main__":
    main(int(sys.argv[1]), float(sys.argv[2]))
