#!/usr/bin/env python3
"""A password for an iSCSI box given to qemu-storage-daemon over its QMP socket only."""
import json, os, socket, subprocess, sys, tempfile, time
PW, IQN = "s3cret-Pw-123456", "iqn.2026-12.test:vol1"
d = tempfile.mkdtemp(); disk = d + "/lun"; open(disk, "wb").truncate(64 << 20)
def adm(*a): subprocess.run(["tgtadm", "--lld", "iscsi", *a], check=True)
def target():
    p = subprocess.Popen(["tgtd", "-f", "--iscsi", "portal=127.0.0.1:3260"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(1)
    adm("--mode", "target", "--op", "new", "--tid", "1", "-T", IQN)
    adm("--mode", "logicalunit", "--op", "new", "--tid", "1", "--lun", "1", "-b", disk)
    adm("--mode", "account", "--op", "new", "--user", "nl", "--password", PW)
    adm("--mode", "account", "--op", "bind", "--tid", "1", "--user", "nl")
    adm("--mode", "target", "--op", "bind", "--tid", "1", "-I", "ALL"); return p
class Qmp:
    def __init__(s, path):
        for _ in range(50):
            try: s.s = socket.socket(socket.AF_UNIX); s.s.connect(path); break
            except OSError: time.sleep(.1)
        s.f = s.s.makefile("rw"); s.f.readline(); s("qmp_capabilities")
    def __call__(s, cmd, **a):
        s.f.write(json.dumps({"execute": cmd, "arguments": a}) + "\n"); s.f.flush()
        while True:
            r = json.loads(s.f.readline())
            if "return" in r or "error" in r: return r
def daemon(n):
    q, nbd = f"{d}/q{n}", f"{d}/n{n}"
    p = subprocess.Popen(["qemu-storage-daemon", "--chardev", f"socket,path={q},server=on,wait=off,id=m", "--monitor", "chardev=m"], stderr=open(f"{d}/e{n}", "w"))
    return p, Qmp(q), nbd
t = target()
for n, pw in enumerate([None, "wrong-password-1", PW]):
    p, q, nbd = daemon(n)
    o = {"driver": "iscsi", "node-name": "v", "transport": "tcp", "portal": "127.0.0.1:3260", "target": IQN, "lun": 1}
    if pw:
        r = q("object-add", **{"qom-type": "secret", "id": "s", "data": pw}); o |= {"user": "nl", "password-secret": "s"}
    r = q("blockdev-add", **o); print(["no password", "wrong password", "right password"][n], "->", r.get("error", {}).get("desc", "opened"))
    if n == 2:
        q("object-del", id="s")
        q("nbd-server-start", addr={"type": "unix", "data": {"path": nbd}}); print("export", q("block-export-add", id="e", type="nbd", **{"node-name": "v", "writable": True}))
        r = subprocess.run(["qemu-io", "-f", "raw", f"nbd+unix:///v?socket={nbd}", "-c", "write -P 7 0 64k", "-c", "flush", "-c", "read -P 7 0 64k"], capture_output=True, text=True); print(r.stdout.strip().replace("\n", " | ")[:200])
        for f in ("cmdline", "environ"): print(f, "holds the password:", PW.encode() in open(f"/proc/{p.pid}/{f}", "rb").read())
        # what a dump of its memory would hold, after object-del
        hits = 0
        for l in open(f"/proc/{p.pid}/maps"):
            a, perm = l.split()[:2]
            if perm[0] == "r" and "[v" not in l:
                lo, hi = (int(x, 16) for x in a.split("-"))
                with open(f"/proc/{p.pid}/mem", "rb", 0) as m:
                    try: m.seek(lo); hits += m.read(hi - lo).count(PW.encode())
                    except OSError: pass
        print("copies of the password in its memory after object-del:", hits)
        # the box goes away under a write and comes back
        t.kill(); t.wait(); w = subprocess.Popen(["qemu-io", "-f", "raw", f"nbd+unix:///v?socket={nbd}", "-c", "write -P 9 0 64k", "-c", "flush", "-c", "read -P 9 0 64k"], stdout=subprocess.PIPE, text=True)
        time.sleep(8); print("box away 8 s, write", "waiting" if w.poll() is None else "ended: " + w.stdout.read()[:160]); t = target()
        try: print("box back ->", w.communicate(timeout=60)[0].strip().replace("\n", " | ")[:220])
        except subprocess.TimeoutExpired: print("still waiting after 60 s"); w.kill()
    p.kill(); print(open(f"{d}/e{n}").read().strip()[:300])
t.kill()
