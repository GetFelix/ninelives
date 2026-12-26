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

A distributed operating system built on the [Felix](https://github.com/GetFelix/felix)
log: a cluster that can show you why it did something, and replay it.

## The problem

At 3 AM something on the cluster goes wrong. An alert that should have fired
doesn't, a valve closes that should have stayed open, a workload moves to
another machine and starts making different decisions. In the morning someone
asks what happened, and the answer is spread across a scheduler's memory, a
dead machine's disk and whatever log lines someone chose to write, from code
that has been redeployed since.

On NineLives every change to the system is a record in one Felix log: what was
asked for, what admission allowed, which module ran, every input each program
read and every output it wrote. So the morning goes like this:

```sh
# Walk back from the bad record to where it came from
fx why /proc/alerts@41

# Rebuild the program as it was at 3:12, with the same result every time
felixd replay --id alerts --to 2026-12-19T03:12:00Z

# List every decision the fix would have changed, before it ships
felixd replay --id alerts --what-if --module alerts-fixed.wasm --from 2026-12-18T00:00:00Z
```

`fx why` prints the step that wrote record 41, the module and admission
decision it ran under, and each input upstream until it reaches a record no
program wrote. Replay rebuilds the program from those same records, so it lands
on the same decision every time. What-if runs the fixed module over the real
history and lists each decision it would change.

## Where it fits

- **A few machines you run yourself.** A homelab, a lab or a small on-prem
  rack, where you want to know why a program moved or restarted without
  running a platform team's worth of tooling to find out.
- **Edge sites with a weak uplink.** Shops, plants or clinics with a handful
  of servers. When a machine stops answering, its programs move within one
  lease TTL, and a machine that was only frozen writes nothing when it wakes,
  because the new owner fenced its output. The same fencing extends to what a
  program acts on, so a frozen machine can't power off a server or start a VM
  a second time. felixd has that path with a test target; real targets
  (hypervisors, disk arrays, BMCs) are not written yet.
- **Teams that answer to auditors.** Who asked for what, what admission
  allowed and what each program did are records in order, not log lines put
  back together afterwards.
- **Changing a policy without guessing.** Run a new scheduler or admission rule
  over last month's real inputs and see each decision it would have changed.
- **Letting an AI agent act on infrastructure** (planned). A model call becomes
  an effect whose answer is recorded, so an agent's actions can be reviewed,
  replayed without asking the model again, or refused by admission. The design
  is [inference as an effect](docs/inference-as-effect.md).

> **Status:** early build, so most of the above is the design, not something
> you can run on NineLives yet. An image builds and boots in qemu in CI (x86_64
> and aarch64), with our init as PID 1. The init is written as far as starting
> services, but the production image's config lists none yet, so a booted
> machine runs no services and has not joined a cluster. The test image runs
> Felix and felixd on three VMs in CI and checks a failover. What runs today is in
> [felixd](https://github.com/GetFelix/felixd) and here: leases, fenced output
> and failover, `felixd replay` with `--diff` and `--what-if` (felixd
> 0.2.0-preview.5), and `fx why`, `fx at` and `fx what-if` in
> [tools/fx](tools/fx/), tested against an in-memory log with felixd's own
> record formats and runtime. VMs need hypervisor
> effects, which are not built. The choices for the first
> three milestones are recorded in [docs/decisions](docs/decisions/), the plan
> and open questions are in [docs/design.md](docs/design.md), and the work is
> tracked in [milestones](https://github.com/GetFelix/ninelives/milestones).

## How it works

A program on NineLives is a workload: a WebAssembly module whose only inputs
are records on Felix streams. It has no clock, no random numbers and no
network of its own. Anything it needs from outside, such as the time, a disk,
a VM or a model's answer, it asks for as an effect: it writes a request, an
executor carries it out, and the answer comes back as one more recorded input.
So a workload's state is a fold over its records, and the same records always
produce the same state. That one property is what makes the use cases above
work: failover, migration, replay and what-if are all the same operation,
running the module over the log from a known point.

Each workload has a lease. The machine holding it runs it, and when that
machine dies or freezes another one claims the lease, restores the last
snapshot and carries on from the recorded inputs, writing each output once.
That is where the name comes from.

The pieces:

- **A bootable image** for each machine: a Linux kernel built from upstream
  source with a hardened, network-tuned config, our own init as PID 1, a
  minimal read-only Debian root, and atomic upgrades that can roll back
  (A/B partitions are the current proposal).
- **[felixd](https://github.com/GetFelix/felixd)**, the node agent that runs
  workloads from the log. It has its own repo; the image ships its
  releases, pinned by hash and checked against felixd's signature.
- **Felix brokers** on some of the machines.
- **System programs on the log:** the scheduler and the name service, so the
  system's own decisions can be replayed like any other workload's.
- **`fx`**, the command people use to ask the cluster questions. It runs on
  their own computer as a client
  ([0011](docs/decisions/0011-fx-is-a-client.md)), not on the machines.

The kernel still handles drivers, memory and local processes. NineLives is for
what a single machine's kernel can't do across machines: programs that outlive
a machine, pipes and files that are durable streams, and a history you can
replay.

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
| `system/` | Programs that run on the log: scheduler and name service (M5) |
| `library/` | The workload library's entries, and the crate that reads and checks one ([library.md](docs/components/library.md)) |
| `tools/` | Image build and qemu boot wrappers (`image.sh`, `boot.sh`), the `fx` client in `tools/fx/` ([0011](docs/decisions/0011-fx-is-a-client.md)) and the crate it reads the log through in `tools/reader/`, and later flashing |
| `images/` | Build targets (qemu x86_64 and aarch64, later clouds and Raspberry Pi) and `components.toml`, the pinned Felix and felixd releases |
| `docs/` | The design, [decision records](docs/decisions/), [security and networking requirements](docs/requirements.md), [component designs](docs/components/), the [workload library](docs/workload-library.md), the [felixd contract](docs/felixd-contract.md) and the [Mission Control user guide](docs/mission-control-guide.md) |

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

The production image's `init.toml` has no services in it yet, so on that
image none of the service steps run. The test image starts Felix and felixd
as services for the three-VM failover check in CI
([#265](https://github.com/GetFelix/ninelives/issues/265)), and the issuer
image runs the issuer. The first-boot join, and M2, which boots five machines
into a cluster that survives losing one, are not built.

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
