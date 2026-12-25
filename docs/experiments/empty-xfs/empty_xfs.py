#!/usr/bin/env python3
"""XFS for a partition with no file system tool on the machine.

build DIR: runs mkfs.xfs in the build for 14 sizes and keeps what it wrote, as a list of
zeroed ranges and the blocks that aren't zero, with the inode times and numbers fixed.
apply DIR PARTITION [CUT]: what the machine does. The largest that fits, block 0 last."""
import json
import os
import struct
import subprocess
import sys
import time
MARK = b"ninelives volumes partition, not formatted, v1\n".ljust(512, b"\0")
UUID, B = "11111111-2222-4333-8444-555555555555", 4096
T = [0] * 256
for i in range(256):
    c = i
    for _ in range(8): c = (c >> 1) ^ (0x82F63B78 if c & 1 else 0)
    T[i] = c
def crc32c(b):
    c = 0xFFFFFFFF
    for x in b: c = T[(c ^ x) & 255] ^ (c >> 8)
    return c ^ 0xFFFFFFFF
def fix(block, epoch):
    """Inodes of 512 bytes: times to the build's, generation to 0, checksum made again."""
    out = bytearray(block)
    for o in range(0, B, 512):
        if out[o:o + 2] != b"IN" or out[o + 4] != 3: continue
        big = struct.unpack(">Q", out[o + 120:o + 128])[0] & 8                       # XFS_DIFLAG2_BIGTIME
        t = struct.pack(">Q", (epoch + (1 << 31)) * 10**9) if big else struct.pack(">II", epoch, 0)
        for at in (32, 40, 48, 144): 
            if out[o + at:o + at + 8] != bytes(8): out[o + at:o + at + 8] = t
        out[o + 92:o + 96] = bytes(4); out[o + 100:o + 104] = bytes(4)
        out[o + 100:o + 104] = struct.pack("<I", crc32c(bytes(out[o:o + 512])))
    return bytes(out)
def extents(fd):
    o = 0
    while True:
        try: a = os.lseek(fd, o, os.SEEK_DATA)
        except OSError: return
        o = os.lseek(fd, a, os.SEEK_HOLE); yield a, o
def build(d):
    total = 0
    for p in range(29, 43):
        size = 1 << p; f = f"{d}/t"; log = min(256, max(64, size >> 24))
        open(f, "wb").truncate(size)
        subprocess.run(["mkfs.xfs", "-q", "-f", "-K", "-L", "nl-volumes", "-m", f"uuid={UUID}", "-s", "size=4096", "-b", "size=4096", "-l", f"size={log}m", "-d", f"file=0,name={f},size={size}"], check=True)
        fd = os.open(f, os.O_RDONLY); zero, blocks, data = [], [], b""
        for a, e in extents(fd):
            for o in range(a, e, B):
                b = os.pread(fd, B, o)
                if b.strip(b"\0"): blocks.append(o // B); data += fix(b, 1766620800)
                elif zero and zero[-1][0] + zero[-1][1] == o // B: zero[-1][1] += 1
                else: zero.append([o // B, 1])
        json.dump({"size": size, "zero": zero, "blocks": blocks}, open(f"{d}/{p}.json", "w")); open(f"{d}/{p}.bin", "wb").write(data); total += len(data); os.close(fd); os.unlink(f)
    print(f"14 sizes, {total/1024:.0f} KiB in all")
def state(p):
    b = os.pread(p, 512, 0)
    if b == MARK: return "blank"
    s = bytearray(b + os.pread(p, B - 512, 512)); c = s[224:228]; s[224:228] = bytes(4)
    if b[:4] == b"XFSB" and b[126] == 0 and struct.pack("<I", crc32c(bytes(s))) == bytes(c): return "xfs"
    return "neither, not touched"
def apply(d, dev, cut=None):
    p = os.open(dev, os.O_RDWR); size = os.lseek(p, 0, os.SEEK_END); s = state(p); t = time.time(); n = 0
    if s != "blank": print(s); return
    k = max(x for x in range(29, 43) if 1 << x <= size); m = json.load(open(f"{d}/{k}.json")); data = open(f"{d}/{k}.bin", "rb").read()
    def put(b, o):
        nonlocal n
        if cut is not None and n >= cut: print(f"cut after {n} writes: {state(p)}"); os._exit(9)
        os.pwrite(p, b, o); n += 1
    for a, c in m["zero"]:
        for o in range(a, a + c, 256): put(bytes(B * min(256, a + c - o)), o * B)
    assert m["blocks"][0] == 0
    for i, b in enumerate(m["blocks"][1:], 1): put(data[i * B:(i + 1) * B], b * B)
    os.fsync(p); put(data[512:B], 512); os.fsync(p); put(data[:512], 0); os.fsync(p)
    print(f"{state(p)}, made for {(1<<k)>>20} MiB of {size>>20}, {n} writes, {time.time()-t:.2f} s")
if __name__ == "__main__": {"build": build}.get(sys.argv[1], lambda *a: apply(a[0], a[1], int(a[2]) if len(a) > 2 else None))(*sys.argv[2:])
