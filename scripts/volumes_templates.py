#!/usr/bin/env python3
"""The volumes partition's empty XFS, for 14 sizes (docs/components/volumes-partition.md).

  volumes_templates.py --out DIR --work TMPFS --source-date-epoch N --uuid UUID

Runs mkfs.xfs for 512 MiB and each doubling to 4 TiB, on a sparse file in TMPFS, and
writes DIR/<power>.tpl: what mkfs.xfs wrote, as the ranges it zeroed and the blocks that
hold something. PID 1 writes the largest that fits the partition (init/src/volumes.rs reads
the format). Every option that decides the bytes is named here, inode times come from
SOURCE_DATE_EPOCH and generation numbers are 0, so two builds write the same templates.

TMPFS has to be a tmpfs: on ext4 or XFS, mkfs.xfs zeroes the log with a call that leaves
holes, and a template made there misses those ranges (docs/experiments/empty-xfs).
"""
import argparse
import os
import pathlib
import struct
import subprocess
import sys

BLOCK = 4096
SMALLEST, LARGEST = 29, 42
MAGIC = b"NLXFS1\0\0"
LABEL = "nl-volumes"
# Every feature by name, so a new xfsprogs with other defaults writes the same file system
# or fails here. reflink is the point (0033): a clone of an open file in a moment.
FEATURES = [
    "-m", "crc=1,finobt=1,rmapbt=1,reflink=1,inobtcount=1,bigtime=1",
    "-i", "size=512,sparse=1,nrext64=1",
    "-n", "size=4096,ftype=1",
    "-s", "size=4096",
    "-b", "size=4096",
]
# XFS's largest allocation group is one block under 1 TiB.
MAX_AG = (1 << 40) - BLOCK
XFS_DIFLAG2_BIGTIME = 8


def log_mib(size: int) -> int:
    """256 MiB of log, 64 MiB under 2 GiB."""
    return 64 if size < 2 << 30 else 256


def agcount(size: int) -> int:
    """4 allocation groups, and 5 at 4 TiB, where 4 would be a block over XFS's limit."""
    return max(4, -(-size // MAX_AG))


def mkfs_args(path: pathlib.Path, size: int, uuid: str) -> list[str]:
    return ["mkfs.xfs", "-q", "-f", "-K", "-L", LABEL, "-m", f"uuid={uuid}", *FEATURES,
            "-l", f"size={log_mib(size)}m", "-d", f"agcount={agcount(size)},file=0,name={path},size={size}"]


def crc32c(data: bytes) -> int:
    c = 0xFFFFFFFF
    for x in data:
        c ^= x
        for _ in range(8):
            c = (c >> 1) ^ 0x82F63B78 if c & 1 else c >> 1
    return c ^ 0xFFFFFFFF


def fix(block: bytes, epoch: int) -> bytes:
    """Each v3 inode of 512 bytes in the block: its times to the build's, its generation to
    0, and its checksum made again. Nothing else in the block changes."""
    out = bytearray(block)
    for o in range(0, BLOCK, 512):
        if out[o:o + 2] != b"IN" or out[o + 4] != 3:
            continue
        flags2 = struct.unpack(">Q", out[o + 120:o + 128])[0]
        if flags2 & XFS_DIFLAG2_BIGTIME:
            t = struct.pack(">Q", (epoch + (1 << 31)) * 10**9)
        else:
            t = struct.pack(">II", epoch, 0)
        for at in (32, 40, 48, 144):  # atime, mtime, ctime, crtime
            if out[o + at:o + at + 8] != bytes(8):
                out[o + at:o + at + 8] = t
        out[o + 92:o + 96] = bytes(4)  # generation
        out[o + 100:o + 104] = bytes(4)
        out[o + 100:o + 104] = struct.pack("<I", crc32c(bytes(out[o:o + 512])))
    return bytes(out)


def encode(size: int, zero: list[tuple[int, int]], blocks: list[int], data: bytes) -> bytes:
    """The template's bytes, as init/src/volumes.rs reads them."""
    if not blocks or blocks[0] != 0 or len(data) != len(blocks) * BLOCK:
        raise ValueError("a template starts at block 0 and has a block for each number")
    out = bytearray(MAGIC)
    out += struct.pack("<QII", size, len(zero), len(blocks))
    for first, n in zero:
        out += struct.pack("<QQ", first, n)
    for b in blocks:
        out += struct.pack("<Q", b)
    return bytes(out + data)


def extents(fd: int):
    """The file's data ranges, in bytes, as the file system holds them."""
    o = 0
    while True:
        try:
            a = os.lseek(fd, o, os.SEEK_DATA)
        except OSError:
            return
        o = os.lseek(fd, a, os.SEEK_HOLE)
        yield a, o


def scan(fd: int, epoch: int) -> tuple[list[tuple[int, int]], list[int], bytes]:
    zero: list[list[int]] = []
    blocks: list[int] = []
    data = bytearray()
    for a, e in extents(fd):
        for o in range(a, e, BLOCK):
            b = os.pread(fd, BLOCK, o)
            n = o // BLOCK
            if b.strip(b"\0"):
                blocks.append(n)
                data += fix(b, epoch)
            elif zero and zero[-1][0] + zero[-1][1] == n:
                zero[-1][1] += 1
            else:
                zero.append([n, 1])
    return [(f, n) for f, n in zero], blocks, bytes(data)


def build(out: pathlib.Path, work: pathlib.Path, epoch: int, uuid: str) -> int:
    out.mkdir(parents=True, exist_ok=True)
    total = 0
    for p in range(SMALLEST, LARGEST + 1):
        size = 1 << p
        f = work / "volumes.xfs"
        f.unlink(missing_ok=True)
        with f.open("wb") as h:
            h.truncate(size)
        subprocess.run(mkfs_args(f, size, uuid), check=True, env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)})
        fd = os.open(f, os.O_RDONLY)
        try:
            zero, blocks, data = scan(fd, epoch)
        finally:
            os.close(fd)
            f.unlink()
        (out / f"{p}.tpl").write_bytes(encode(size, zero, blocks, data))
        total += len(data)
    return total


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=pathlib.Path, required=True)
    ap.add_argument("--work", type=pathlib.Path, required=True)
    ap.add_argument("--source-date-epoch", type=int, required=True)
    ap.add_argument("--uuid", required=True)
    args = ap.parse_args()
    total = build(args.out, args.work, args.source_date_epoch, args.uuid)
    print(f"{LARGEST - SMALLEST + 1} templates, {total // 1024} KiB of blocks")
    return 0


if __name__ == "__main__":
    sys.exit(main())
