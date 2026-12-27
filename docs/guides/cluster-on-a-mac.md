# A cluster on your Mac

`tools/cluster.sh up` starts a small NineLives cluster on an Apple silicon
Mac, from the images a real machine boots: five VMs, formed the way an
operator forms a cluster, on a network that only this Mac is on. Mission
control connects to it. The short version, for someone who has never seen
NineLives, is the [quick start](https://ninelives.getfelix.dev/quick-start/).
This page has the rest: what runs where, why, and what to do when it doesn't
work.

> **For development only.** The cluster's root keys are made on this Mac by
> `nl-test-ceremony` and lie there in the clear, in
> `~/.ninelives-dev/ceremony`. A real cluster's are made apart and kept
> offline ([issuer.md](../components/issuer.md)). Its keys are good for this
> cluster alone, and only this Mac reaches it.

> **Not in a release yet.** The images and tools come from CI's last good run
> on main, which GitHub gives only to someone who is signed in, and keeps for
> 90 days ([#620](https://github.com/GetFelix/ninelives/issues/620)).

- [What you need](#what-you-need)
- [What `up` does](#what-up-does)
- [The machines](#the-machines)
- [The network](#the-network)
- [The clock](#the-clock)
- [Mission control](#mission-control)
- [fx](#fx)
- [Stopping and starting](#stopping-and-starting)
- [When it doesn't work](#when-it-doesnt-work)
- [Images and tools of your own](#images-and-tools-of-your-own)
- [On Linux](#on-linux)
- [What isn't there](#what-isnt-there)

## What you need

| | |
|---|---|
| Mac | Apple silicon, with 16 GB of memory. The five VMs may take 7 GB between them |
| macOS | 26 or later needs no password. Before that, macOS asks for yours once at each `up`, for [one small program](#the-network) |
| Disk | 10 GB free |
| Command Line Tools | `xcode-select --install`: git, clang and Python 3 |
| Homebrew packages | `brew install qemu gh` |
| GitHub | An account, and `gh auth login` |

## What `up` does

The first `up` fetches the kit, about 250 MB, and forms the cluster. Each
step is one an operator takes for a real cluster, with the same tools, and
nothing is put on a machine's disk but what those tools write there:

1. The issuer boots with the ceremony's request on its config partition, makes
   its keys, and shows a block on its console. The ceremony signs the answer,
   and the issuer serves from its next boot on
   ([issuer.md](../components/issuer.md)).
2. The core machine boots with a token for its place in the cluster. Its join
   waits until someone approves the fingerprint on its console, and `up` reads
   it there and does ([join.md](../components/join.md)). Then the machine forms
   the cluster ([formation.md](../components/formation.md)).
3. fx makes the storage machine's token, and it joins.
4. `fx cluster init` makes felixd's namespace, its caches and its admission.
5. The modules of the [workload library](../workload-library.md) go into the
   cluster, so that mission control can start its entries. The workers join.
6. `up` waits until every machine reports in.

An `up` after a `down` boots the same machines again, with their disks as they
were. One that was cut off half way is made again from the start.

Everything is in `~/.ninelives-dev`, or in the folder that `NINELIVES_DEV`
names:

| | |
|---|---|
| `kit/` | The images and tools, with their `SHA256SUMS`, which `up` checks |
| `disks/` | Each machine's disk. They share the image's blocks and grow as the machines write |
| `logs/` | Each machine's console, `console-<machine>.log`, and the one of its boot before that |
| `ceremony/`, `operator/` | The throwaway root keys, and the operator's certificate and tokens |
| `run/` | Sockets and process ids |

## The machines

| Machine | Address | Memory | What it runs |
|---|---|---|---|
| `issuer` | 10.77.0.2 | 1 GiB | The cluster's certificate issuer, `nl-issuer`, and `nl-people` for its operators |
| `core-1` | 10.77.0.11 | 2 GiB | Felix's control plane, a broker of its own, felixd |
| `storage-1` | 10.77.0.21 | 2 GiB | The Felix broker that programs and people use, felixd |
| `worker-1`, `worker-2` | 10.77.0.31, .32 | 1 GiB each | felixd |

It is the smallest cluster in which a program can move: any machine with felixd
takes a program whose machine is gone. What it isn't is safe. There is one
storage machine, and one copy of every record, so a real cluster has three or
more. `up --workers N` starts with another number of workers, 0 to 8.

## The network

The machines have an Ethernet of their own, and this Mac is on it as 10.77.0.1.
Nothing else is: it is not joined to your Wi-Fi or your LAN, the machines have
no way out to the internet, and no port of the Mac's is opened.

- [`scripts/dev_switch.py`](../../scripts/dev_switch.py) is the switch. qemu
  connects each machine's network card to it over a unix socket in
  `~/.ninelives-dev/run`, which only you can open. It also answers DHCP, with
  the address that each machine's token names.
- [`scripts/dev_vmnet.c`](../../scripts/dev_vmnet.c) is this Mac's own end,
  made with macOS's vmnet framework as a host-only network. `up` compiles it
  with clang. From macOS 26 on any user may run such a program, once it is
  signed with the virtualization entitlement, which `up` does on this Mac.
  Before macOS 26 it needs root, so `up` runs this one program with `sudo`.

Forwarding a few ports would not do. A Felix client goes on from the broker it
first asked to the address that broker advertises, which is one on the
machines' own network.

## The clock

A join needs a clock that it can trust. The images take theirs from KVM's, and
macOS's hypervisor has none, so each machine gets a second disk whose serial
says that its RTC is this Mac's clock
([init.md](../components/init.md#the-hosts-clock-without-kvm)).

Nothing sets it right after the boot. When the Mac sleeps the machines' clocks
stand still, and they are behind when it wakes. `status` then says so, and
`down` and `up` put it right.

## Mission control

`tools/cluster.sh app` opens it, from the kit or from `/Applications`, with this
cluster's settings in its form. Press Connect.

It starts from the terminal and not from the Finder for two reasons: the app
takes the settings from its environment, and macOS lets a program that a
terminal started use the local network. An app opened from the Finder is asked
first, "allow to find devices on local networks", and has to be allowed.
The app isn't signed by a known developer yet, which macOS holds against
apps that a browser downloaded, and not against this one.

A process beside the machines renews the operator's token, which mission
control reads again when it changes.

## fx

`tools/cluster.sh fx` is fx as the cluster's operator:

```sh
tools/cluster.sh fx ls /node
tools/cluster.sh fx library list
tools/cluster.sh fx cat /proc/load-alert
```

What each command does is in [fx.md](../components/fx.md).

## Stopping and starting

```sh
tools/cluster.sh stop worker-1     # its power button; `start worker-1` boots it again
tools/cluster.sh down              # every machine off; the disks stay
tools/cluster.sh up                # the same cluster again
tools/cluster.sh reset             # the cluster is deleted; the kit stays
rm -r ~/.ninelives-dev             # everything
```

## When it doesn't work

| What you see | Why, and what to do |
|---|---|
| `qemu isn't installed` | `brew install qemu` |
| `clang failed on dev_vmnet.c` | The Command Line Tools are missing: `xcode-select --install` |
| `this Mac didn't get its address on the machines' network` | Another program has 10.77.0.0/24, such as a VPN. Turn it off and `up` again |
| Mission control or fx says `No route to host` | macOS keeps the program off the local network. Start it from Terminal, or allow it in System Settings, Privacy & Security, Local Network |
| `<machine>: it didn't join` | Its console says why: `~/.ninelives-dev/logs/console-<machine>.log` |
| The machines were on and programs have stopped | The Mac slept: see [the clock](#the-clock) |
| It takes half an hour | qemu found no hypervisor and emulates the processor. `sysctl kern.hv_support` says 1 on a Mac that has one |

## Images and tools of your own

`up --kit DIR` takes them from a folder. `scripts/dev_kit.sh` makes one from
this checkout, given the two images, which
[`tools/image.sh`](../../tools/image.sh) builds on Linux:

```sh
scripts/dev_kit.sh --image production.raw --issuer issuer.raw --out my-kit
tools/cluster.sh reset
tools/cluster.sh up --kit my-kit
```

It needs [rustup](https://rustup.rs) and takes some minutes.

## On Linux

The same script runs on Linux, with KVM and x86_64 or aarch64 images. CI has no
kit for it, so make one as above. The host's end of the network is a tap that
you make once:

```sh
sudo ip tuntap add dev nldev0 mode tap user "$USER"
sudo ip addr add 10.77.0.1/24 dev nldev0
sudo ip link set nldev0 up
```

## What isn't there

- **VMs on the cluster.** The workers here are not of the compute image, and
  its VMs would have to run inside a VM. [Your first VM](first-vm.md) is for
  machines with KVM.
- **The namespace `system`,** with admission of its own and the controllers for
  VMs, volumes and networks. Programs, the library and names in `default` work.
- **A cluster that runs for days.** The machines' certificates are good for a
  day, and not every service takes up a renewed one yet
  ([#63](https://github.com/GetFelix/ninelives/issues/63)), so expect one to
  stop working about a day after it was formed. `reset` and `up` make a new one.
- **More than one copy** of a record, and what a real cluster does when a
  storage machine is lost.
- **Encryption, a TPM, Secure Boot.** The VMs have none.
