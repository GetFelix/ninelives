# 0028: Small VMs run existing software before felixd's native tier does

**Status:** Accepted, 2026-12-25. It carries [0024](0024-workload-library.md)'s choice for
library apps over to all existing software, and brings the design in step with
it.

## Context

Plan 9 asked people to leave their software behind, and it lost to systems that
were good enough. The [design](../design.md#lessons-from-plan-9) draws from that
that NineLives has to run existing programs unmodified, and names felixd's
native tier ([felixd #75](https://github.com/GetFelix/felixd/issues/75)) as the
way: a supervised process from a container image, under the same lease and fence
as a workload. Its test is an unmodified database that moves to another machine
when its own dies.

That tier is not built and is marked "Later". Since then VMs have become a
milestone of their own, and most of their parts are merged. 0024 chose to run
library apps in small VMs. The design still says that nothing but Wasm runs
until the native tier does.

Two ways to run the same database is one too many to build now.

## Decision

**Existing software runs in a VM: a full one from a disk image, or a small one
of our own that starts container images. felixd's native tier stays in the
design and is not started until a measured cost of small VMs calls for it. When
it comes, it takes the same entry format, the same names and the same rule that
questions are records (0027).**

- **The test stays the native tier's own.** An unmodified database, started
  from an entry, answers again on another machine after its own has died. With
  one copy of its disk that means from its last backup, and with two copies
  (0022) from where it was.
- **The wall is the VM's.** A program from someone else shares no kernel with
  the host or another tenant.
- **What a VM cannot give is said plainly.** Its inside is not on the log. It
  is not replayed, and it goes back in time only to a backup.

## Options considered

- **The native tier first.** Less memory per program and a faster start.
  Turned down: the host has no namespaces for its services by design (0017), a
  container shares the host's kernel, and the VM parts are nearly there.
- **Both now.** Turned down: two isolation stories, two sets of faults, two
  ways to write an entry.
- **Drop the native tier.** Turned down: a VM for a program of 20 MiB is mostly
  VM. On a small home cluster that may decide what fits.
- **A layer that lets ported programs run as Wasm.** Useful for new code, and
  no answer for a database.

## Consequences

- The [design](../design.md)'s lesson from Plan 9, its line on what a
  workload can be and its order of what felixd needs next say so too. felixd's
  design gets a line under its native tier.
- The app runner ([#508](https://github.com/GetFelix/ninelives/issues/508)) is
  what makes this true for container images. Its memory and start time per app
  have to be measured on real hardware, and published.
- A machine without virtualisation runs durable workloads and no existing
  software.
- An app with ten small programs is ten VMs, or one VM that holds them all.

## Reopen when

- The runner's measured overhead is more than the programs it runs, for a
  common set of apps on a small cluster.
- felixd can isolate a container well enough for other people's code.
- People need machines without virtualisation, such as small cloud instances,
  to run existing software.
