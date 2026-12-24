"""How long finding a few differences in a big disk takes, and what one trip through the service costs."""

from lib import *
from guest import *

a, b, rec = cluster(4 << 30)
for i in range(4):
    with open(a.d + "/v.raw", "r+b") as f:
        f.seek(i << 30)
        f.write(os.urandom(1 << 20) * 256)  # 1 GiB written of 4
shutil.copy(a.d + "/v.raw", b.d + "/v.raw")
with open(b.d + "/v.raw", "r+b") as f:
    for i in range(100):
        f.seek((i % 4 << 30) + i * (1 << 21))
        f.write(b"z" * 4096)  # 100 blocks differ
sh(
    "ip",
    "netns",
    "exec",
    "c",
    "python3",
    "-c",
    f"import socket; s = socket.create_connection(('{REC}', 7001)); s.sendall(b'open v b 0 0 -\\n'); print(s.recv(99))",
)
print(a.ctl(f"open v b {a.d}/sock"))
t = time.time()
while "mode=Both" not in (st := a.ctl("stat v")):
    time.sleep(0.02)
print(f"compare and repair, 1 GiB written of 4: {time.time() - t:.1f} s", st)
s = a.d + "/sock"
for lab, args in (
    ("file, no service", ["-f", "raw", a.d + "/v.raw"]),
    ("through the service", ["-f", "raw", f"nbd+unix:///v?socket={s}"]),
):
    for w in ([], ["-w"]):
        o = sh(
            "qemu-img", "bench", "-c", "20000", "-d", "1", "-s", "4096", "-t", "writeback", *w, *args
        ).stdout
        print(
            "  qemu-img bench, one at a time,",
            lab,
            "write" if w else "read",
            o.split("\n")[-2] if "Run" in o.split("\n")[-2] else o.split("\n")[-1],
        )
[m.die() for m in (a, b)]
rec.kill()
