# Snapshots of a disk that is being written

What [0033](../../decisions/0033-vm-volumes-on-xfs.md) rests on: XFS can copy a whole
file by sharing its blocks (`FICLONE`), and an ordinary user without any capability can
ask for that on a file it has open. The questions were whether such a copy is one
moment of a disk that is being written, and how long the writes wait.

`clone.c` writes numbered 4 KiB blocks to random places in a 4 GiB file with
`O_DIRECT`, each after the one before has been answered. While it writes, it clones the
file, reads the clone and checks that it holds exactly the writes 1 to N, none missing
and none later. It ran as uid 65534 with no groups, no capabilities and
`no_new_privs`:

```
setpriv --reuid 65534 --regid 65534 --clear-groups --no-new-privs --bounding-set=-all ./clone vol 6 5
```

Linux 6.18.44, XFS on a loop device over a virtual disk, Dec 25, 2026.

| Start | Clones, all kept | Every clone was one moment | How long writes waited |
|---|---|---|---|
| A fully written volume, first clone | 1 | yes | 0.5 ms |
| The same, after 5 s of random writes more each time | 4 more | yes | 1.7 s, 2.6 s, 4.6 s, 4.6 s |
| An empty sparse volume, filled by random writes | 6 | yes | 1.2 s to 9.6 s |
| The same with an allocation hint of 1 MiB | 4 | yes | 1.1 s to 3.7 s |

**What it shows.** All 15 clones were exactly one moment. What decides the wait is how many
pieces the file is in, about 25 us for each: the last row but one ended with 244,000
pieces in 4 GiB. A disk written in larger runs has few, and its wait can't be felt.
This load is close to the worst there is, 4 KiB at random with nothing else.

**What it doesn't show.** A real guest's pattern, a real disk, or how the pieces grow over
months. All three have to be measured before live snapshots are offered. The numbers
are from a sandbox and say nothing about speed on hardware.
