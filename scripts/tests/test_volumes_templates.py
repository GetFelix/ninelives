"""The volumes partition's templates: the format init reads, the inode fix, and two builds
that give the same bytes (where mkfs.xfs and a tmpfs are there)."""
import os
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))
import volumes_templates as vt  # noqa: E402

UUID = "11111111-2222-4333-8444-555555555555"


def inode(bigtime: bool) -> bytes:
    """A v3 inode with times, a generation and flags2."""
    b = bytearray(512)
    b[0:2] = b"IN"
    b[4] = 3
    for at in (32, 40, 48, 144):
        b[at:at + 8] = struct.pack(">II", 1_766_000_000, 123)
    b[92:96] = struct.pack(">I", 0xDEADBEEF)
    b[120:128] = struct.pack(">Q", vt.XFS_DIFLAG2_BIGTIME if bigtime else 0)
    return bytes(b)


class Format(unittest.TestCase):
    def test_crc32c_is_castagnoli(self):
        self.assertEqual(vt.crc32c(b"123456789"), 0xE3069283)

    def test_the_layout_init_reads(self):
        data = bytes([7]) * vt.BLOCK + bytes([8]) * vt.BLOCK
        got = vt.encode(1 << 29, [(1, 10), (40, 2)], [0, 20], data)
        self.assertEqual(got[:8], b"NLXFS1\0\0")
        self.assertEqual(struct.unpack("<QII", got[8:24]), (1 << 29, 2, 2))
        self.assertEqual(struct.unpack("<QQQQ", got[24:56]), (1, 10, 40, 2))
        self.assertEqual(struct.unpack("<QQ", got[56:72]), (0, 20))
        self.assertEqual(got[72:], data)
        with self.assertRaises(ValueError):
            vt.encode(1 << 29, [], [3], bytes(vt.BLOCK))

    def test_the_fix_sets_times_and_generation_and_keeps_the_checksum_good(self):
        for big in (False, True):
            block = inode(big) + bytes(512) * 7
            fixed = vt.fix(block, 1_766_620_800)
            self.assertEqual(fixed[92:96], bytes(4))
            if big:
                self.assertEqual(fixed[32:40], struct.pack(">Q", (1_766_620_800 + (1 << 31)) * 10**9))
            else:
                self.assertEqual(fixed[32:40], struct.pack(">II", 1_766_620_800, 0))
            check = bytearray(fixed[:512])
            stored = check[100:104]
            check[100:104] = bytes(4)
            self.assertEqual(struct.pack("<I", vt.crc32c(bytes(check))), stored)
            # What isn't an inode is left as it is.
            self.assertEqual(fixed[512:], block[512:])
            self.assertEqual(vt.fix(fixed, 1_766_620_800), fixed)

    def test_every_option_is_named(self):
        args = " ".join(vt.mkfs_args(pathlib.Path("/t/x"), 1 << 30, UUID))
        for want in ("reflink=1", "size=4096", "agcount=4", f"uuid={UUID}", "-L nl-volumes", "-K", "size=64m"):
            self.assertIn(want, args)
        self.assertIn("size=256m", " ".join(vt.mkfs_args(pathlib.Path("/t/x"), 4 << 30, UUID)))

    def test_every_size_has_groups_xfs_takes(self):
        # A group holds at most one block under 1 TiB: 4 TiB needs 5.
        for p in range(vt.SMALLEST, vt.LARGEST + 1):
            n = vt.agcount(1 << p)
            self.assertLessEqual(-(-(1 << p) // n), vt.MAX_AG)
            self.assertEqual(n, 5 if p == 42 else 4)


def tmpfs() -> str | None:
    for d in ("/dev/shm", "/run/user"):
        if os.path.isdir(d) and os.access(d, os.W_OK):
            return d
    return None


@unittest.skipUnless(shutil.which("mkfs.xfs") and tmpfs(), "needs mkfs.xfs and a tmpfs")
class Build(unittest.TestCase):
    def test_two_builds_give_the_same_bytes(self):
        outs = []
        for _ in range(2):
            work = pathlib.Path(tempfile.mkdtemp(dir=tmpfs()))
            try:
                p = vt.SMALLEST
                f = work / "volumes.xfs"
                with f.open("wb") as h:
                    h.truncate(1 << p)
                subprocess.run(vt.mkfs_args(f, 1 << p, UUID), check=True)
                fd = os.open(f, os.O_RDONLY)
                zero, blocks, data = vt.scan(fd, 1_766_620_800)
                os.close(fd)
                outs.append(vt.encode(1 << p, zero, blocks, data))
            finally:
                shutil.rmtree(work)
        self.assertEqual(outs[0], outs[1])
        # Block 0 is the superblock.
        count = struct.unpack("<I", outs[0][20:24])[0]
        ranges = struct.unpack("<I", outs[0][16:20])[0]
        data_at = 24 + 16 * ranges + 8 * count
        self.assertEqual(outs[0][data_at:data_at + 4], b"XFSB")


if __name__ == "__main__":
    unittest.main()
