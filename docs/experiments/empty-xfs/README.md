# An empty XFS from the build, put on a disk of any size

Tried 2026-12-25 for [volumes-partition.md](../../components/volumes-partition.md).
`empty_xfs.py build` runs `mkfs.xfs` for 14 sizes from 512 MiB to 4 TiB and keeps what
it wrote: the ranges it zeroed and the 49 blocks that hold something. `empty_xfs.py
apply` writes that to a partition as the init would. `junk.py` first puts random bytes
at every place that the template writes, and at 700 MiB on the whole partition. `try.sh`
runs it all, `damage.py` the last row. xfsprogs 6.6, Linux 6.18.44, loop devices on a
virtual disk, as root.

| | Result |
|---|---|
| All 14 templates | 2.7 MiB, of which about 480 KiB isn't zeros |
| Two builds, seconds apart | The same bytes, once inode times and generation numbers are set |
| 700 MiB, 20 GiB, 900 GiB, 3.9 TiB, 14 TiB, over random bytes | At most 0.6 s. `xfs_repair -n` finds nothing, before growing and after |
| Allocation groups after growing | 6, 5, 8, 8, 14 |
| A clone after growing | Works |
| Stopped after 0, 1, 20 and 60 writes | Still reads as not formatted; the next run finishes |
| One bit changed in each of the superblock block's 4,096 bytes; zeros; half a sector; another marker | Never read as not formatted, never written to |

**A trap.** On ext4 or XFS, `mkfs.xfs` zeroes the log of an image file with a call that
leaves holes. A template made there doesn't list those ranges, and old bytes on a disk
then break the log. On a tmpfs the zeros are written, so that is where the build runs
it. A test on an empty file doesn't show this.

Not tried: xfsprogs 6.13 (Debian's), the kernel of the image, a real disk, a power cut
instead of a program that stops.
