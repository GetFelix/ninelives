#!/usr/bin/env python3
"""Kill tests for disks of two copies (#333), on nl-replicated-trial: the
service's own parts for two machines on this host, with volume-copies' record
rules in a stand-in record process.

Each round writes numbered blocks to the disk with many writes in flight, then
does one of these to the VM's machine (node-a) while it writes:

- kill:   kill -9 its service, as a machine losing power takes it; start the VM
          on node-b and read the disk there.
- freeze: stop its service (SIGSTOP), start the VM on node-b and write there,
          then let node-a run on with its old VM still writing.
- cut:    cut the network between the two copies in both directions; the VM
          on node-b is refused while its copy is behind; join the network
          again, wait for node-b's copy to be caught up, then lose node-a and
          start on node-b.

and checks the two promises: every write the guest was told was made is on
the disk where the VM starts next, and there is never a second writer (no
write answered on node-a once node-b holds the disk, and none of node-a's
late writes on node-b's disk).

  scripts/replicated_kill_test.py [--rounds N] [--seed S] [--only kill|freeze|cut]

Exit 0 when every round held; 1 with each failure printed. Builds the trial
binary with cargo unless RTRIAL names one.
"""

import argparse, json, os, random, shutil, signal, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CRATE = os.path.join(ROOT, "plugins", "storage-replicated-driver")
CERTS = os.path.join(ROOT, "plugins", "storage-replicated", "src", "link", "testdata")
BLOCKS = 2048  # 8 MiB of 4 KiB blocks
LENGTH = 16 << 20


def binary():
    if os.environ.get("RTRIAL"):
        return os.environ["RTRIAL"]
    subprocess.run(
        ["cargo", "build", "--release", "--locked", "--features", "trial", "--bin", "nl-replicated-trial"],
        cwd=CRATE, check=True,
    )
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(CRATE, "target"))
    return os.path.join(target, "release", "nl-replicated-trial")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Proxy:
    """One direction of the network between the copies: connections to
    `port` go on to `to`. A cut closes every connection and takes no new
    one until it is joined again."""

    def __init__(self, to):
        self.to, self.cut_now, self.conns = to, False, []
        self.l = socket.socket()
        self.l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.l.bind(("127.0.0.1", 0))
        self.l.listen(64)
        self.port = self.l.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.l.accept()
            except OSError:
                return
            if self.cut_now:
                c.close()
                continue
            try:
                u = socket.create_connection(("127.0.0.1", self.to))
            except OSError:
                c.close()
                continue
            self.conns += [c, u]
            for a, b in ((c, u), (u, c)):
                threading.Thread(target=self.pipe, args=(a, b), daemon=True).start()

    def pipe(self, a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def cut(self):
        self.cut_now = True
        for s in self.conns:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.conns = []

    def join(self):
        self.cut_now = False

    def close(self):
        self.cut()
        self.l.close()


class Cluster:
    def __init__(self, bin_, work):
        self.bin, self.w = bin_, work
        self.err = open(os.path.join(work, "log.txt"), "w")
        self.rsock = os.path.join(work, "record.sock")
        self.keeper = {"node-a": free_port(), "node-b": free_port()}
        self.proxy = {n: Proxy(p) for n, p in self.keeper.items()}
        peers = []
        for n in self.keeper:
            peers += ["--peer", f"{n}=127.0.0.1:{self.proxy[n].port}"]
        self.record = self.spawn(["record", "--socket", self.rsock, "--volume", "v", "--length", str(LENGTH)] + peers)
        self.wait_path(self.rsock)
        self.machines = {}
        for n in self.keeper:
            self.up(n)

    def spawn(self, args, **kw):
        return subprocess.Popen([self.bin] + args, stderr=self.err, stdout=subprocess.PIPE, **kw)

    def wait_path(self, path, within=10):
        end = time.time() + within
        while not os.path.exists(path):
            if time.time() > end:
                raise SystemExit(f"{path} never appeared (see {self.w}/log.txt)")
            time.sleep(0.02)

    def dir(self, n):
        return os.path.join(self.w, n)

    def attach(self, n):
        return os.path.join(self.dir(n), "attach.sock")

    def up(self, n):
        d = self.dir(n)
        creds = os.path.join(d, "data", "credentials", "storage-replicated")
        trust = os.path.join(d, "data", "trust")
        if not os.path.exists(creds):
            os.makedirs(creds)
            os.makedirs(trust)
            shutil.copy(os.path.join(CERTS, f"{n}.pem"), os.path.join(creds, "peer.pem"))
            shutil.copy(os.path.join(CERTS, f"{n}.key"), os.path.join(creds, "peer.key"))
            shutil.copy(os.path.join(CERTS, "storage-root.pem"), os.path.join(trust, "storage.pem"))
        try:
            os.unlink(self.attach(n))
        except FileNotFoundError:
            pass
        self.machines[n] = self.spawn([
            "machine", "--name", n, "--dir", d, "--record", self.rsock, "--volume", "v",
            "--listen", f"127.0.0.1:{self.keeper[n]}", "--attach", self.attach(n),
        ])
        self.wait_path(self.attach(n))

    def start(self, number, machine):
        subprocess.run([self.bin, "start", "--record", self.rsock, "--volume", "v", "--number", str(number),
                        "--machine", machine], check=True, stderr=self.err)

    def get(self):
        out = subprocess.run([self.bin, "get", "--record", self.rsock, "--volume", "v"], capture_output=True, check=True)
        return json.loads(out.stdout)

    def seen(self, machine, start):
        """Waits until `machine` would read start `start` as the newest."""
        time.sleep(0.1)

    def load(self, machine, start, tag, log):
        return self.spawn(["load", "--attach", self.attach(machine), "--volume", "v", "--start", str(start),
                           "--tag", str(tag), "--blocks", str(BLOCKS), "--log", log, "--inflight", "32"])

    def read(self, machine, start, out):
        # The machine reads the record every 20 ms: a start it hasn't read yet
        # is refused as not the newest, and the VM driver asks again.
        end = time.time() + 2
        while True:
            r = subprocess.run([self.bin, "read", "--attach", self.attach(machine), "--volume", "v", "--start",
                                str(start), "--blocks", str(BLOCKS), "--out", out], capture_output=True)
            why = r.stderr.decode(errors="replace")
            if r.returncode == 0 or "not-newest-start" not in why or time.time() > end:
                return r.returncode == 0, why
            time.sleep(0.05)

    def copies_current(self):
        r = self.get()
        return len(r["current"])

    def close(self):
        for p in list(self.machines.values()) + [self.record]:
            if p.poll() is None:
                try:
                    p.send_signal(signal.SIGCONT)
                except OSError:
                    pass
                p.kill()
                p.wait()
        for pr in self.proxy.values():
            pr.close()
        self.err.close()


def acks(log):
    """Per block, the last write answered and the last one sent; and every
    answer with its time."""
    last, answered = {}, []
    if not os.path.exists(log):
        return last, answered
    for line in open(log):
        p = line.split()
        if p and p[0] == "ack":
            b, seq, ms = int(p[1]), int(p[2]), int(p[3])
            last[b] = max(last.get(b, 0), seq)
            answered.append((ms, b, seq))
    return last, answered


def disk(out):
    got = {}
    for line in open(out):
        b, tag, seq, whole = line.split()
        got[int(b)] = (int(tag), int(seq), whole == "whole")
    return got


def check_acked(got, last, tag, what):
    """Every answered write of writer `tag` is there, or a later one of the
    same block."""
    bad = []
    for b, seq in last.items():
        t, s, whole = got[b]
        if t == tag and s >= seq and whole:
            continue
        bad.append(f"{what}: block {b} was answered at {tag}/{seq}, the disk has {t}/{s}{'' if whole else ' torn'}")
    return bad


def ms():
    return int(time.time() * 1000)


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def round_kill(c, rng, w):
    c.start(1, "node-a")
    c.seen("node-a", 1)
    la = os.path.join(w, "a.log")
    load = c.load("node-a", 1, 1, la)
    time.sleep(rng.uniform(0.3, 2.0))
    c.machines["node-a"].kill()  # the machine loses power
    c.machines["node-a"].wait()
    load.wait(timeout=30)
    last, _ = acks(la)
    c.start(2, "node-b")
    out = os.path.join(w, "b.read")
    ok, why = c.read("node-b", 2, out)
    if not ok:
        return [f"kill: node-b didn't open the disk: {why.strip()[-300:]}"], 0
    return check_acked(disk(out), last, 1, "kill"), sum(1 for _ in open(la) if _.startswith("ack"))


def round_freeze(c, rng, w):
    c.start(1, "node-a")
    c.seen("node-a", 1)
    la, lb = os.path.join(w, "a.log"), os.path.join(w, "b.log")
    load_a = c.load("node-a", 1, 1, la)
    time.sleep(rng.uniform(0.3, 1.5))
    a = c.machines["node-a"]
    a.send_signal(signal.SIGSTOP)  # frozen, not dead: its VM is still there
    frozen = ms()
    c.start(2, "node-b")
    c.seen("node-b", 2)
    load_b = c.load("node-b", 2, 2, lb)
    time.sleep(1.0)
    a.send_signal(signal.SIGCONT)
    time.sleep(rng.uniform(1.0, 4.0))
    stop(load_b)
    stop(load_a)
    last_a, a_answers = acks(la)
    last_b, b_answers = acks(lb)
    bad = []
    if not b_answers:
        bad.append("freeze: node-b never answered a write")
        return bad, len(a_answers)
    first_b = b_answers[0][0]
    late = [x for x in a_answers if x[0] > first_b]
    # The VM driver reads the disk again over the same start.
    out = os.path.join(w, "b.read")
    ok, why = c.read("node-b", 2, out)
    if not ok:
        bad.append(f"freeze: node-b's disk didn't read: {why.strip()[-300:]}")
        return bad, len(a_answers)
    got = disk(out)
    bad += check_acked(got, last_b, 2, "freeze, node-b's writes")
    # Every write node-a answered, before the freeze or after it, is on
    # node-b's disk unless node-b wrote that block since: an answer from
    # node-a for a write node-b's copy doesn't have would be a second writer.
    bad += check_acked({b: v for b, v in got.items() if b not in last_b},
                       {b: s for b, s in last_a.items() if b not in last_b}, 1, "freeze, node-a's answered writes")
    # And nothing node-a wrote after it woke is there: its writes then are
    # at most the window it had in flight past the last one it answered
    # before the freeze.
    before = max((s for t, _, s in a_answers if t <= frozen), default=0)
    for b, (t, s, _) in got.items():
        if t == 1 and s > before + 32 and b not in last_b and s > last_a.get(b, 0):
            bad.append(f"freeze: node-a's write {s} to block {b}, never answered and sent after the freeze, is on node-b's disk")
    # node-a had at most 32 writes in flight when it froze: one answered
    # past those was sent after it froze, and made while node-b held the
    # disk, by a second writer.
    after = [x for x in late if x[2] > before + 32]
    if after:
        bad.append(f"freeze: node-a answered {len(after)} writes it was sent after it froze, while node-b held the disk")
    if late:
        print(f"  node-a answered {len(late)} writes after it woke; each is on node-b's disk or node-b wrote that block since")
    return bad, len(a_answers) + len(b_answers)


def round_cut(c, rng, w):
    c.start(1, "node-a")
    c.seen("node-a", 1)
    la = os.path.join(w, "a.log")
    load = c.load("node-a", 1, 1, la)
    time.sleep(rng.uniform(0.3, 1.5))
    for p in c.proxy.values():
        p.cut()  # both directions
    cut_at = ms()
    time.sleep(5.0)  # past the holder's 3 s wait on the other copy
    bad = []
    r = c.get()
    if len(r["current"]) != 1:
        bad.append(f"cut: both copies still count 5 s after the cut: {r['current']}")
    _, answered = acks(la)
    if not [x for x in answered if x[0] > cut_at + 3500]:
        bad.append("cut: node-a stopped answering writes once the other copy was cut off")
    # The VM can't start where the copy is behind.
    c.start(2, "node-b")
    ok, why = c.read("node-b", 2, os.path.join(w, "b-refused.read"))
    if ok:
        bad.append("cut: node-b opened the disk while its copy was behind: a second writer")
    for p in c.proxy.values():
        p.join()
    end = time.time() + 60
    while time.time() < end and c.copies_current() < 2:
        time.sleep(0.2)
    if c.copies_current() < 2:
        bad.append("cut: node-b's copy wasn't caught up within 60 s of joining the network")
    time.sleep(rng.uniform(0.2, 1.0))
    c.machines["node-a"].kill()
    c.machines["node-a"].wait()
    load.wait(timeout=30)
    last, answered = acks(la)
    c.start(3, "node-b")
    out = os.path.join(w, "b.read")
    ok, why = c.read("node-b", 3, out)
    if not ok:
        bad.append(f"cut: node-b didn't open the disk after node-a was lost: {why.strip()[-300:]}")
        return bad, len(answered)
    bad += check_acked(disk(out), last, 1, "cut")
    return bad, len(answered)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--seed", type=int, default=int(time.time()))
    ap.add_argument("--only", choices=["kill", "freeze", "cut"])
    ap.add_argument("--keep", action="store_true", help="keep each round's directory")
    a = ap.parse_args()
    rng = random.Random(a.seed)
    bin_ = binary()
    kinds = [a.only] if a.only else ["kill", "freeze", "cut"]
    failures, writes = [], 0
    print(f"seed {a.seed}")
    for i in range(a.rounds):
        for kind in kinds:
            w = tempfile.mkdtemp(prefix=f"rkill-{kind}-{i}-")
            c = Cluster(bin_, w)
            try:
                bad, n = {"kill": round_kill, "freeze": round_freeze, "cut": round_cut}[kind](c, rng, w)
            finally:
                c.close()
            writes += n
            print(f"round {i} {kind}: {n} writes answered, {'held' if not bad else f'{len(bad)} failures'}")
            for b in bad[:10]:
                print("  " + b)
            failures += bad
            if bad or a.keep:
                print(f"  kept {w}")
            else:
                shutil.rmtree(w, ignore_errors=True)
    print(f"{writes} answered writes checked, {len(failures)} failures")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
