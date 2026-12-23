# Replicated disk experiments

What [0022](../../decisions/0022-vm-disks-on-two-machines.md) and the
[storage-replicated design](../../components/storage-replicated.md) rest on:
tests of QEMU's own ways to write a disk twice, a throwaway prototype of the
design, a model of its protocol, and what each showed. None of this is
product code, and CI builds none of it. The prototype has no TLS, no
authentication and no limits on what it reads from the network.

| File | What it does |
|---|---|
| `qemu_paths.py` | QEMU's `blockdev-mirror` (write-blocking) and `quorum` over a file and an NBD peer: kills the peer under load, counts flushes the peer sees, compares the copies after overlapping writes |
| `prototype/` | One process per machine, about 1,300 lines of Rust: the disk as NBD on a Unix socket, the local copy, the peer's copy over TCP, and a small record server in place of the log and its controller |
| `torture.py` | Random failures against the prototype under load, with the guarantee checked after each |
| `model.py` | Every order of events in the protocol, up to small bounds |
| `guest.py`, `guest/init.c` | A Linux guest writing numbered, flushed records across machine loss, peer loss, a restart of the disk service, and live migration |
| `speed.py`, `compare.py` | What each path adds to a request, and how long finding a few differences takes |

## The machine

One 4 vCPU virtual machine with no KVM, no device-mapper and no network
emulation. "Two machines" are two network namespaces (or two ports on
loopback, in `torture.py`), so both copies share one kernel, one page cache
and four CPUs. QEMU was Ubuntu's 8.2.2, and `qemu_paths.py` was repeated on
10.1.0. The image pins Debian's 10.0.13, which was not run: its
`block/mirror.c`, `block/quorum.c` and `block/nbd.c` were read instead, and
the code behind each finding is the same in all three.

**No time here says how fast real hardware is.** There is no disk latency in
the numbers (the page cache absorbs writes) and no wire. What they show is the
difference between two paths measured the same way.

## QEMU's own replication

Results in full: [8.2.2](results/qemu-8.2.2.txt), [10.1.0](results/qemu-10.1.0.txt).

| Question | `blockdev-mirror`, `copy-mode=write-blocking` | `quorum`, 2 of 2, `read-pattern=fifo` |
|---|---|---|
| The peer is killed. What happens to writes? | The next one fails on the peer, the job ends, and **the guest's writes keep being answered with one copy**: 1,373 in the next two seconds | Fail with `EIO` |
| Same, with the NBD client's `reconnect-delay` set very long | Held until the peer is back, then finished | Held until the peer is back, then finished |
| Does the peer see the guest's flushes? | **None of 50** | All 50 |
| 32 writes at once to 4 blocks: are the copies the same afterwards? | Always | **Different at 687 of 866 checks** |

The source says why. The mirror job returns the local write's result to the
guest whatever happened on the target (`bdrv_mirror_top_do_write`), and its
flush goes only to the source (`bdrv_mirror_top_flush`). The long
`reconnect-delay` hides the first only while the connection is down: an error
the target answers with is still swallowed. Quorum sends each child the
guest's own buffer with no ordering between overlapping writes. It also has
no discard, so a guest's trims never give space back on either copy.

## The prototype under random failures

`torture.py` writes numbered blocks to a 64 MiB disk with up to a hundred in
flight, and picks failures at random: the second machine loses power, the
VM's machine loses power, both do, the VM's machine freezes and wakes after
the other has taken over (sometimes with its old VM still writing), the
record is unreachable while the peer dies, the connection drops, the VM's
machine dies while the other is catching up. Losing power loses writes that
were never flushed: the prototype holds them in memory and lets a random
quarter through.

After each it checks that a takeover on the other machine has every answered
write, that a restart after power loss has every write a flush covered, that a
copy which is behind is refused, and that the old holder answers nothing new.
At the end the two files must be identical.

Four runs of a minute each ([torture.txt](results/torture.txt), seeds 101 to
104): 413,545 answered writes, 70 takeovers, 26 losses of both machines, 36
refusals of a stale copy, nothing lost. The same test with one rule left out, by `RDISK_BREAK`:

| Left out | What happens |
|---|---|
| `hold`: wait for the record before going on with one copy | An answered write is lost at the next takeover |
| `unflushed`: send again what the peer had answered but not flushed | An answered write is lost at a later takeover |
| `fence`: end the old session when a new one opens | An answered write is lost |
| `overlap`: keep overlapping writes in order | The copies end up different |
| `compare`: compare whole copies after an unclean end | A copy that is behind counts as current |
| `own gate`, `generation` | Not caught by this test in the runs made: the windows are microseconds wide. The model finds both |

## The model

`model.py` explores one volume, one block and two machines, in every order:
placing the VM on either machine, rightly or not, opens, writes, clean
closes, machine crashes, restarts of the service alone, lost answers, late
messages and late requests. A VM that was replaced is never stopped: its QEMU
waits for its disk as long as its machine is up. It checks that

- no holder serves a copy that lacks an answered write,
- no write of a replaced VM is answered, unless the new one's copy had it,
- a disk is never offered to an older start after a newer one has run,
- every copy the record calls current has every answered write, and
- two copies in step, with nothing in flight, are the same.

| Bounds | States | Result |
|---|---|---|
| 2 opens, 2 starts, 1 crash, 1 timeout | 271,602 | Holds |
| 3 opens, 3 starts, 1 service restart | 174,423 | Holds |
| 3 opens, 3 starts, 1 crash, clean closes | 3,624,241 | Holds |
| 3 opens, 3 starts, 1 crash, 1 timeout, 1 service restart | 12,863,913 | Holds |
| 4 opens, 2 starts, 1 timeout, 2 service restarts, 3 sessions | 1,459,895 | Holds |
| 3 opens, 2 starts, 1 service restart, clean closes, 3 sessions | 462,642 | Holds |

All have 2 writes, and 2 sessions unless it says otherwise. Each rule left out
makes it fail, and the steps are in [model.txt](results/model.txt):

| Left out | What goes wrong |
|---|---|
| `hold`, `fence`, `generation` | A copy that lacks an answered write counts, or a replaced VM's write is answered |
| `own gate` | A replaced VM writes into the copy its machine now keeps for the new one |
| `compare`, `clean` (an open clears the flag that says the copies are equal) | Two copies count as in step and differ |
| `start`: open only for the newest start of the VM | A replaced VM gets its disk back and its writes are answered |
| `socket`: one socket for each start | The same, on a machine the VM has come back to |

The sequence below that the prototype gets wrong is also in the model as a
fixed order of events. Without starts, the replaced VM's write is answered.
With them, the record refuses the open and the new VM keeps the disk.

The model leaves out flushes, so also failed ones (V11), overlapping writes,
an operator's `use-copy`, a VM that goes back to its old memory after a failed
migration, and a third copy. `torture.py` covers the first of a flush's jobs,
surviving a power loss, and overlapping writes. Nothing here covers the rest.

It changed the design twice before the review. A disk must not be offered to
its VM until the peer or the record has confirmed the open, or a holder that
was replaced while it was opening serves an old copy. And the writes of a machine's own VM
have to pass the same fence as its peer's, or a VM that was replaced writes
into the copy its machine now keeps for the new one.

## What the prototype gets wrong

Its record takes an open from any machine whose copy is current, and does not
ask which VM it is for. Tried by hand: the VM's machine was frozen, the VM was
opened on the other, the first woke and its copy caught up. Then the first
machine's service was restarted and asked to open the volume again, as after a
crash. It got it. The old VM's write was answered over a newer one, and the
new VM got I/O errors. The random test does not look for this, because it
gives up the old VM when its service restarts. The design's V10 is the rule
that is missing.

It also shows the limit of the promise. With 200 blocks answered and not
flushed, the VM's machine lost power. Opened on the other machine, none were
missing; opened again on its own, 149 were.

## A guest

[guest.txt](results/guest.txt). The guest appends a numbered record, flushes
it, and only then says so on its serial port.

- **Six losses of the VM's machine:** the guest on the other machine found
  every record each time. The disk was open there 11 to 18 ms after the cut.
  That is the disk alone: finding out that a machine is dead takes its
  lease's expiry, which this does not measure.
- **Loss of the second machine:** the guest paused for the request timeout,
  1.5 s in the prototype, and went on. When the machine came back it was sent
  only what had changed.
- **The disk service killed under a running guest:** QEMU waited, reconnected
  to the restarted service and lost nothing. The guest saw no error.
- **Live migration:** the guest moved with its memory and no disk copy. The
  disk's handover took 4 ms of a 17 ms pause, and no record was lost or
  repeated.

## Cost

[speed.txt](results/speed.txt) and [compare.txt](results/compare.txt), with
the limits above. Every row goes through one NBD Unix socket.

| Path | 4 KiB write, one at a time (median) | 4 KiB writes, 32 at once | 4 KiB read, one at a time | 1 MiB writes |
|---|---|---|---|---|
| QEMU, one file | 70 us | 49.5k/s | 55 us | 2,516 MB/s |
| QEMU mirror | 175 us | 15.9k/s | 53 us | 747 MB/s |
| QEMU quorum | 121 us | 16.4k/s | 103 us | 964 MB/s |
| Prototype, one copy left | 77 us | 104.3k/s | 55 us | 2,763 MB/s |
| Prototype, both copies | 134 us | 35.8k/s | 60 us | 1,367 MB/s |
| Same, peer's answers delayed 100 us | 272 us | 32.8k/s | 59 us | 1,335 MB/s |
| Same, delayed 500 us | 848 us | 26.7k/s | 59 us | 1,290 MB/s |

(The delay is made with short sleeps, so it runs longer than its name.)

QEMU reading a file itself against reading it through the service: 33 us
and 69 us a request, one at a time. That difference, a trip through a Unix
socket and another process, is what a VM pays on every read for having the
service in the path.

Finding 100 changed blocks in a 4 GiB disk by comparing BLAKE3 hashes of
each 64 KiB took about 2 s and sent 6.5 MB of data.

## Running it

Linux, root (for the network namespaces), QEMU, nbdkit, fio, libnbd's Python
module, Rust, and PyPy for the model.

```
(cd prototype && cargo build --release)
python3 qemu_paths.py
python3 torture.py 101 60                     # seed, seconds
RDISK_BREAK=hold python3 torture.py 201 60    # must fail
pypy3 model.py            # about five minutes, 3 GB of memory
pypy3 model.py wide 1     # wider bounds: 0, 1 or 2; 0 takes much longer
python3 speed.py
python3 compare.py
```

`guest.py` needs a kernel with virtio-blk and the serial console built in
(Ubuntu's generic kernel works) as `guest/vmlinuz`, and the guest as
`guest/initrd.gz`:

```
cd guest && gcc -O1 -static init.c -o init && mkdir -p dev
printf 'init\ndev\n' | cpio -o -H newc | gzip > initrd.gz
```
