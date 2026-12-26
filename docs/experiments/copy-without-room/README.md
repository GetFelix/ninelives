# A copy that is promised no room

Measured 2026-12-25 for [0035](../../decisions/0035-a-copy-is-promised-no-room.md).
`room.py` makes an XFS of 4 GiB with a volume of 3 GiB, clones it, and rewrites the
original with direct writes as fast as it goes. Each block rewritten needs a new one,
since the clone keeps the old. A watcher looks at the free room and deletes the clone
when it is under a line. Linux 6.18.44, a loop device on a virtual disk, as root.

| | The original | Lowest free room | Room back after the delete |
|---|---|---|---|
| Nobody deletes | **Disk full** after 0.8 GiB | 0 | |
| Line at 512 MiB, looked at every 100 ms, 1 MiB writes at 2.8 to 3.1 GB/s, 3 runs | No error | 389 to 451 MiB | 10 ms |
| The same, 4 KiB writes at random, 34 MB/s | No error. **One write waited 28 s** | 387 MiB | More than the run |
| The same, a volume in some 150,000 pieces, 1 MiB at random, 61 MB/s | No error. One write waited 1.1 s | 437 MiB | **24 s** |
| Line at 32 MiB, looked at every second | **Disk full** | 0 | 5 ms, too late |

So the line has to be above what the original can write between two looks and until the
room is back. That time follows from the number of pieces, about 0.16 ms for each here.
The delete itself returns at once, and XFS gives the blocks back afterwards.

Not tried: several originals at once, a real disk, real guests, and QEMU's own way of
pausing a VM when the disk is full, which stands behind this.
