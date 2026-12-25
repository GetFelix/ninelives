# A storage box's password without a file or a command line

Measured 2026-12-25 for
[0034](../../decisions/0034-credentials-are-sealed-to-the-core-machines.md). `probe.py`
starts an iSCSI target (tgt) that asks for a password, and gives it to
`qemu-storage-daemon` over its control socket only. Ubuntu 24.04, QEMU 8.2.2, on one
machine. The QEMU we pin is 10.0.13, whose options for this are the same.

| What | Result |
|---|---|
| No password, or a wrong one | Refused when the volume is opened: "Authentication failure" |
| The right one, as a `secret` object over the control socket | Opens. A write, a flush and a read through the daemon's NBD socket are right |
| The daemon's command line and environment | The password isn't in either |
| The daemon's memory after the `secret` object is deleted | One copy is left. The iSCSI library keeps it to sign in again |
| The box is killed under a write and comes back after 8 s | The write waits, then ends as done, with no error, and reads back right |

Not tried: Ceph, NFS, a password that changes while a volume is open, a box that stays
away for long, and QEMU 10.0.13 itself.
