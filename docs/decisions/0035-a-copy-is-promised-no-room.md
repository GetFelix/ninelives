# 0035: A copy made for a try is promised no room, and is the first to go

**Status:** Accepted, 2026-12-25. Not built. It answers the open question in
[0033](0033-vm-volumes-on-xfs.md) and changes one rule there and in
[0021](0021-vm-disks-are-files.md): that whatever has a file is promised that file's
whole size. The design is [copies-and-undo.md](../components/copies-and-undo.md).

## Context

A clone takes a moment and next to no room (0033). It is still counted at its volume's
whole size, so that no guest ever meets a full disk. For a snapshot that is kept that is
right. For an app that is copied for an hour to try an update, it rules the copy out on
any machine that is more than half promised, which is most machines in a home.

A smaller promise looked like the answer and isn't. Two things fill the disk after a
clone. The copy's writes could be held to a limit. The original's can't: each block it
rewrites needs a new one, because the copy keeps the old. How much the original will
write nobody knows, and it was promised that it may.

## Decision

**A copy made for a try is promised no room. It can be made when the machine has enough
free at that moment. `nl-storage-local` looks at the free room several times a second
while there is such a copy, and when it falls under a line, deletes the copy. What was
promised to every other volume holds, as if the copy had never been there.**

- **That works because of what a delete gives back.** Without the copy, every block the
  original holds is its own again, and the promises to all volumes fit the disk by
  0021's rule.
- **The line** is 2 GiB, or what the disk can write between two looks and until the room
  is back, if that is more. Measured
  ([copy-without-room](../experiments/copy-without-room/README.md)): 512 MiB was enough
  at 3 GB/s with a look every 100 ms. The time until the room is back grows with the
  number of pieces, about 0.16 ms for each. So a volume in more than 20,000 pieces,
  which is about 3 s, can't be copied this way.
- **It is told first.** At twice the line the copy is paused and its owner is told, on
  its page and by the alert they chose. At the line it goes.
- **Behind it** is what QEMU does when a disk is full: it pauses the guest and doesn't
  give it an error.
- **Only for copies that end.** Each has a time when it goes by itself, a day unless
  changed. Someone who wants to keep one turns its volumes into ordinary ones, which
  takes the full promise, or is refused.
- **Snapshots stay as they are,** counted in full. Somebody rests on a snapshot, and
  nobody should rest on a try.

## Options considered

- **The full promise, as today.** Safe and simple, and it says no to most tries.
- **A part, such as a tenth, held by a quota.** XFS counts shared blocks in full for
  each file, so a quota can't hold it. And it leaves out the original's writes.
- **The copy's writes in a layer of its own** (qcow2 over the clone), whose size a quota
  can hold. It bounds the copy and not the original, and brings back a format that a
  guest's QEMU writes and others parse (0021).
- **Copy the blocks for real.** No sharing, so no question. Minutes in place of a
  moment, and the full room.

## Consequences

- A try can end early because the machine needed the room. The page says so before it
  starts, with the room there is.
- `nl-storage-local` has a clock and a rule that deletes data by itself. It can delete
  only volumes that carry the mark of a try, which is set when they are made and never
  later. That check is in one place, with a test for each way in.
- A backup never has a try's volumes in it.

## Reopen when

- Real guests on real disks bring the free room under the line faster than a delete
  gives it back.
- XFS learns to count shared blocks once.
