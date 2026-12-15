<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/horizontal-dark.svg">
    <img src="docs/brand/horizontal-light.svg" alt="NineLives" width="520">
  </picture>
</p>

# NineLives

<p align="center">
  <a href="https://github.com/GetFelix/ninelives/actions/workflows/ci.yml">
    <img src="https://github.com/GetFelix/ninelives/actions/workflows/ci.yml/badge.svg?branch=main&event=push" alt="CI" />
  </a>
  <a href="https://github.com/GetFelix/ninelives/blob/main/LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT" />
  </a>
  <a href="https://ninelives.getfelix.dev">
    <img src="https://img.shields.io/badge/Documentation-8A2BE2" alt="Documentation" />
  </a>
</p>

A distributed operating system built on the [Felix](https://github.com/GetFelix/felix) log.

> **Status:** early build. An image builds and boots in qemu in CI (x86_64 and
> aarch64), with our init as PID 1. The init is written as far as starting
> services, but the image's config lists none yet, so a booted machine runs no
> services and has not joined a cluster. The choices for the first three
> milestones are made and recorded in [docs/decisions](docs/decisions/). The
> plan, the questions still open and what each milestone needs from felixd are
> in [docs/design.md](docs/design.md), and the work is tracked in
> [milestones](https://github.com/GetFelix/ninelives/milestones).

## What it is

NineLives treats a cluster as one machine. Every change to the system is a
durable, ordered record in a Felix log: what should run, where it runs, what
each program received and what it produced. A program's state can be rebuilt
from that log on any machine, so when a machine dies its programs carry on
somewhere else. That is where the name comes from.

The pieces:

- **A bootable image** for each machine: a Linux kernel built from upstream
  source with a hardened, network-tuned config, our own init as PID 1, a
  minimal read-only Debian root, and atomic upgrades that can roll back
  (A/B partitions are the current proposal).
- **[felixd](https://github.com/GetFelix/felixd)**, the node agent that runs
  workloads from the log. It has its own repo; the image ships its
  releases, pinned by hash and checked against felixd's signature.
- **Felix brokers** on some of the machines.
- **System programs on the log:** the scheduler, the name service and the
  `fx` shell.

The kernel would handle drivers, memory and local processes. NineLives is for
what a single machine's kernel can't do across machines: processes that
outlive a machine, pipes and files that are durable streams, and a history you
can replay.

Existing programs are meant to run unmodified through felixd's native tier,
which is not built yet; until then workloads are WebAssembly. Failures are
reported, never hidden behind a hang. The reasoning, from what held Plan 9 back, is in
[Lessons from Plan 9](docs/design.md#lessons-from-plan-9), with a second
look at one machine as a failure domain in
[Lessons from Barrelfish](docs/design.md#lessons-from-barrelfish).

## Layout

| Directory | What it holds |
|---|---|
| `boot/` | The boot splash, and later bootloader configuration, UEFI and secure-boot signing |
| `kernel/` | The pinned Linux version and the config fragments we change |
| `init/` | Our init (PID 1), in Rust: mounts, the data partition, cgroups, the packet filter, one sandboxed launcher per service, restart and ordered shutdown. See [init/README.md](init/README.md) |
| `rootfs/` | The image definition: read-only root, data partition, A/B partitions (proposed) |
| `join/` | `nl-join`, the first-boot join, in Rust. So far the join config partition, the clock rules, the run's steps around the exchange with the issuer, the exchange's messages, the machine's keys, the checks on the issuer's answer, the TLS connection to the issuer, the order of the exchange, the credential writes, and the `nl-join` binary that runs them; no image runs it yet. See [join/README.md](join/README.md) |
| `system/` | Programs that run on the log: scheduler, name service, `fx` shell |
| `tools/` | Image build and qemu boot wrappers (`image.sh`, `boot.sh`); later the `fx` CLI and flashing |
| `images/` | Build targets (qemu x86_64 and aarch64, later clouds and Raspberry Pi) and `components.toml`, the pinned Felix and felixd releases |
| `docs/` | The design, [decision records](docs/decisions/), [security and networking requirements](docs/requirements.md), [component designs](docs/components/) and the [felixd contract](docs/felixd-contract.md) |

Images are built with [mkosi](https://github.com/systemd/mkosi), in CI.

## Website

[ninelives.getfelix.dev](https://ninelives.getfelix.dev) is built from [`site/`](site/). See its README.

## Building

The first milestone's image builds and boots in qemu, x86_64 and aarch64, in CI
(`tools/image.sh` and `tools/boot.sh` run the same on a Linux host with docker
or podman, aarch64 on an arm64 host). Images build on Linux only.

### What the image does today

The kernel starts our init as PID 1. It mounts the system, reads and checks
its config (`init check` runs the same checks), sets the host name and
loopback, builds the cgroup tree and mounts the data partition. Without the
data partition the machine comes up `degraded` instead of `up`. On the data
partition it makes the init's and each service's directories with project ids
and quotas. It makes `/run/ninelives/init` and the request FIFO, then drops
root. For each service in the config it forks a launcher that builds and enters
the service's sandbox (Landlock and seccomp) and drops to the service's ids,
and PID 1 starts the services by phase, choosing them by role and, on first
boot, waiting for the role the join writes. It loads the packet filter in phase 0, reads the
join's env, keeps an output pipe per service and writes service output to
`$DATA/init/output` and its own records to `$DATA/init/records.jsonl`. The
power button and the request FIFO start an ordered shutdown, which is recorded,
and the next boot reports how the previous one ended. The details are in
[init/README.md](init/README.md) and [docs/components/init.md](docs/components/init.md).

The image's `init.toml` has no services in it yet, so on the image none of the
service steps run. Felix and felixd are pinned in `images/components.toml` but
are not started. The first-boot join, and the third milestone, which boots
three machines into a cluster that survives losing one, are not built.

On the console the init prints a banner naming the variant, build and kernel
before its first record. On x86_64 the kernel image also draws the NineLives
mark as a boot splash on a display (`boot/splash.bmp`); the aarch64 qemu
machine has no display, so it has no splash. CI checks the banner on both and
the splash on x86_64.

### Booting an image

`tools/boot.sh --image FILE.raw --out DIR` boots an image CI built, on a Linux
host with docker or podman, and checks the console: a clean boot, then one byte
flipped in the root and one in the hash tree, then the power button and, on
x86_64, the splash. It uses KVM when `/dev/kvm`
exists and emulates otherwise, where a boot takes minutes. `scripts/boot_image.py`
is what it runs inside the container. It boots with qemu's `q35` machine on
x86_64 and `virt` on aarch64, and has `--corrupt`, `--powerdown` and, on x86_64,
`--splash OUT.png` modes. It takes `--qemu`, `--ovmf-code` and `--ovmf-vars`, and its
accelerator is `kvm` or `tcg` (there is no macOS hypervisor option), so on a
Mac a boot is emulated (`tcg`) and slow, but it works: the x86_64 image boots
to `"machine":"up"` under qemu on an Apple silicon Mac.

To use a machine rather than test it, boot the development image (CI's
`image-development` and `image-development-aarch64` artifacts) with
`tools/boot.sh --console --image FILE.raw --out DIR`: its serial console is
your terminal, with an unprivileged shell on it, and
`printf p > /run/ninelives/init/request` powers it off (`printf r` reboots).

How work moves from decision to design to code, and the standards code is
held to, are in [CONTRIBUTING.md](CONTRIBUTING.md).

## The logo

A cat whose head and tail make a 9. The tail is the tail of the log: nine
records, one of them lost after a machine died, and the newest glowing amber
like the eyes. The files and how to regenerate them are in
[docs/brand](docs/brand/). The machine shows the mark as its boot splash
([Boot](docs/brand/README.md#boot)).

## Security

Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## License

MIT for everything in this repository. Built images also contain Linux and
other GPL software, and Felix (AGPL-3.0), which keep their own licenses; see
[docs/design.md](docs/design.md#licensing).
