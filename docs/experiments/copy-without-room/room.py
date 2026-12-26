#!/usr/bin/env python3
"""A copy that is promised no room: does the original ever meet a full disk?

Run as root on a machine with loop devices: room.py DIR. Makes an XFS of 4 GiB with a volume of
3 GiB, clones it, and rewrites the original as fast as it goes while a watcher looks at the
free room and deletes the clone when it is under a line."""
import ctypes, fcntl, mmap, os, random, subprocess, sys, threading, time
W = sys.argv[1]; os.makedirs(W, exist_ok=True); IMG, M = W + "/img", W + "/m"; os.makedirs(M, exist_ok=True)
G, S, FICLONE = 1 << 30, 3 << 30, 0x40049409
def run(*a): subprocess.run(a, check=True, stdout=subprocess.DEVNULL)
def free(): s = os.statvfs(M); return s.f_bavail * s.f_frsize
def clone(a, b):
    with open(a, "rb") as x, open(b, "wb") as y: fcntl.ioctl(y, FICLONE, x.fileno())
def trial(name, bs, line, every, order, pieces=False):
    subprocess.run(["umount", M], stderr=subprocess.DEVNULL)
    with open(IMG, "wb") as f: f.truncate(4 * G)
    run("mkfs.xfs", "-q", "-f", "-s", "size=4096", IMG); run("mount", "-o", "loop", IMG, M)
    v, c = M + "/volume", M + "/copy"
    run("fallocate", "-l", str(S), v); run("dd", "if=/dev/zero", "of=" + v, "bs=4M", "count=768", "conv=notrunc,fsync", "status=none")
    if pieces:  # many pieces: small random writes between clones
        fd = os.open(v, os.O_WRONLY)
        clone(v, c)
        for _ in range(pieces): os.pwrite(fd, b"x" * 4096, random.randrange(S // 4096) * 4096)
        os.fsync(fd); os.close(fd); os.unlink(c); os.sync(); time.sleep(2)
    clone(v, c); os.sync(); start = free()
    state = {"low": start, "deleted": None, "gone": None, "stop": False}
    def watch():
        while not state["stop"]:
            f = free(); state["low"] = min(state["low"], f)
            if line and not state["deleted"] and f < line:
                t = time.time(); os.unlink(c); state["deleted"] = (t, f, time.time() - t)
            elif state["deleted"] and not state["gone"] and f > line * 1.5: state["gone"] = time.time() - state["deleted"][0]
            time.sleep(every if not state["deleted"] else .005)
    t = threading.Thread(target=watch); t.start()
    fd = os.open(v, os.O_WRONLY | os.O_DIRECT); m = mmap.mmap(-1, bs); m.write(os.urandom(bs)); blocks = list(range(S // bs))
    if order == "random": random.shuffle(blocks)
    t0 = time.time(); err = None; n = 0; slow = 0
    for b in blocks:
        a = time.time()
        try: os.pwrite(fd, m, b * bs); n += 1
        except OSError as e: err = e.strerror; break
        slow = max(slow, time.time() - a)
        if time.time() - t0 > 60: break
    took = time.time() - t0; time.sleep(1); state["stop"] = True; t.join(); os.close(fd)
    d = state["deleted"]
    print(f"{name:44s} wrote {n*bs/G:4.1f} GiB at {n*bs/took/1e6:5.0f} MB/s  {'FULL: ' + err if err else 'no error'}  lowest free {state['low']>>20} MiB" + (f"  deleted at {d[1]>>20} MiB, unlink {d[2]*1000:.0f} ms, room back after {(state['gone'] or -1)*1000:.0f} ms" if d else "") + f"  slowest write {slow*1000:.0f} ms", flush=True)
MB = 1 << 20
trial("nobody deletes, 1 MiB in order", MB, 0, 1, "order")
for i in range(3): trial(f"line 512 MiB, every 100 ms, 1 MiB, run {i}", MB, 512 * MB, .1, "order")
trial("line 512 MiB, every 100 ms, 4 KiB random", 4096, 512 * MB, .1, "random")
trial("line 512 MiB, 150,000 pieces, 1 MiB random", MB, 512 * MB, .1, "random", 150000)
trial("line 32 MiB, every 1 s, 1 MiB (too late)", MB, 32 * MB, 1, "order")
subprocess.run(["umount", M])
