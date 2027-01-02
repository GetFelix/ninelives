# A cluster on your own computer

`tools/cluster.sh up` starts a small NineLives cluster on an Apple silicon
Mac, or [in WSL2 on Windows](#on-windows-in-wsl2) or [on Linux](#on-linux), from the images a real machine boots: five VMs, formed the way an
operator forms a cluster, on a network that only your computer is on. Mission
control connects to it, and starts programs that you can watch as they run.

```sh
xcode-select --install; brew install qemu
git clone -b v0.1.0-preview.5 https://github.com/GetFelix/ninelives && cd ninelives
tools/cluster.sh up
tools/cluster.sh app
```

> **For development only.** The cluster's root keys are made on this Mac by
> `nl-test-ceremony` and lie there in the clear, in
> `~/.ninelives-dev/ceremony`. A real cluster's are made apart and kept
> offline ([issuer.md](../components/issuer.md)). Its keys are good for this
> cluster alone, and only this Mac reaches it.

The short version, for someone who has never seen NineLives, is the
[quick start](https://ninelives.getfelix.dev/quick-start/).

A checkout at a release's tag takes the images and tools of that release, and
`up --release TAG` those of another. A checkout of main takes them from CI's last
good run there. GitHub gives those only to someone who is signed in, so that
needs `gh` and `gh auth login`.

- [What you need](#what-you-need)
- [A program, start to finish](#a-program-start-to-finish)
- [What `up` does](#what-up-does)
- [The machines](#the-machines)
- [The network](#the-network)
- [The clock](#the-clock)
- [Mission control](#mission-control)
- [fx](#fx)
- [Stopping and starting](#stopping-and-starting)
- [When it doesn't work](#when-it-doesnt-work)
- [Images and tools of your own](#images-and-tools-of-your-own)
- [On Windows, in WSL2](#on-windows-in-wsl2)
- [On Linux](#on-linux)
- [What isn't there](#what-isnt-there)

The rest of this page is written for a Mac. On Windows and Linux the commands
are the same once those two sections are done.

## What you need

| | |
|---|---|
| Mac | Apple silicon, with 16 GB of memory. The five VMs take 7 GB between them |
| macOS | 26 or later needs no password. Before that, macOS asks for yours once at each `up`, for [one small program](#the-network) |
| Disk | 10 GB free |
| Command Line Tools | `xcode-select --install`: git, clang and Python 3 |
| Homebrew packages | `brew install qemu`, and `gh` for a checkout of main |

## A program, start to finish

`up` ends with the machines and what each does:

```
machine    address       power  what it does
issuer     10.77.0.2     on     signs the cluster's certificates
core-1     10.77.0.11    on     runs programs: 0 now
core-2     10.77.0.12    on     runs programs: 1 now
core-3     10.77.0.13    on     runs programs
storage-1  10.77.0.21    on     keeps the log
```

Two programs are on it by then. `admission` decides what may start. The other,
`order-check`, is the library's
[order fraud check](../../library/programs/order-check/), and a
[sample shop](../../examples/order-shop/) on this computer sends it an order a
second for a minute.

1. `tools/cluster.sh app` opens mission control. The top right says LIVE.
   Programs lists `order-check`, with the machine that holds it, and pressing it
   shows what it wrote.
2. `tools/cluster.sh shop --order 1450` sends one large first order and prints
   the decision:

   ```
   A-413037208  held      $1450.00   2 espresso machines, Theo
                This card has no approved order yet, and $1,450.00 is over $500.00, the most for a first one.
   ```

3. `tools/cluster.sh shop --orders 20` sends twenty. While it does, stop the
   machine that holds the check, such as `tools/cluster.sh stop core-2`. Within
   seconds Programs shows another holder and a higher epoch, and each of the
   twenty orders gets its one decision. `tools/cluster.sh start core-2` brings
   the machine back.
4. `tools/cluster.sh fx what-if /proc/order-check --set first-order-over=300
   --output decision` runs every past order again under another limit, and
   lists the decisions that would change.

To start one yourself, take Threshold alert. It watches one number in the
records of a stream, whatever the number measures, and says when it goes past a
limit and when it is back. It knows nothing of load by itself: here you send it
this computer's.

1. Under Library, open Threshold alert and press Start. Name it `load` and set
   Alert above to `5`. Leave Copies empty: it takes what the cluster has room
   for, 1 here, as there is one storage machine. Press Start again.
2. Programs lists it as `load-alert`, the name you gave and the entry's own. Its
   stream, `wl.load-alert.in`, was made with it and is empty.
3. In a terminal, `tools/cluster.sh readings` sends this computer's load there
   once a second, as records such as `{"value": 12.5}`, and
   `tools/cluster.sh fx cat /proc/load-alert` reads what it wrote. Until a
   reading is over 5 percent it writes nothing.
   Mission control doesn't show what goes in:
   `tools/cluster.sh fx cat /stream/wl.load-alert.in` does.

To feed one app from another:

1. Under Library, start Only changes. Name it `load`, set What decides to
   `/value`, A number moved by at least to `2` and Copies to `1`. It drops every
   reading that is close to the last one it let through. In a terminal,
   `tools/cluster.sh readings load-changes` sends it this computer's load.
2. Open Connections. It draws `load-changes` and the stream it reads. Press the
   + on it, pick Threshold alert and press Set up. The form has `load-changes`
   as its source and shows its newest record.
3. Under Number to read, press `/value`: beside it is what that is in the newest
   record. Set Alert above to `5` and Copies to `1`, and press Start.
4. Connections draws both, with a line from one to the other. The + on
   `threshold-alert` adds a third.

What an app reads is fixed once it has run. To feed one that runs from somewhere
else, press Connect two apps: a second one starts beside it with the same
settings, and the old one goes on until you stop it. Threshold alert, Rolling
summary, Latest value, Filter and route and the order fraud check write outputs
with names of their own. Reading one of those takes a felixd that reads record level
21; on an older one the form says so and starts nothing
([connecting.md](../components/connecting.md)).

## What `up` does

The first `up` fetches the kit, about 180 MB, and forms the cluster. Each
step is one an operator takes for a real cluster, with the same tools, and
nothing is put on a machine's disk but what those tools write there:

1. The issuer boots with the ceremony's request on its config partition, makes
   its keys, and shows a block on its console. The ceremony signs the answer,
   and the issuer serves from its next boot on
   ([issuer.md](../components/issuer.md)).
2. The core machines boot, each with a token for its place in the cluster. A
   core machine's join waits until someone approves the fingerprint on its
   console, and `up` reads it there and does
   ([join.md](../components/join.md)). Then the first of them forms the cluster
   ([formation.md](../components/formation.md)).
3. fx makes the storage machine's token, and it joins.
4. `fx cluster init` makes felixd's caches, the machines' rights and the
   admission of the namespace `system`.
5. The modules of the [workload library](../workload-library.md) go into the
   cluster, so that mission control can start its entries.
6. Admission is a program too, and `up` waits until a core machine runs it.
7. The order fraud check starts, and the sample shop sends it sixty orders.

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
| `issuer` | 10.77.0.2 | 768 MiB | The cluster's certificate issuer, `nl-issuer`, and `nl-people` for its operators |
| `core-1`, `core-2`, `core-3` | 10.77.0.11 to .13 | 1.5 GiB each | Felix's control plane, and felixd, which runs the programs |
| `storage-1` | 10.77.0.21 | 1.5 GiB | The Felix broker that keeps the log |

Programs run in the namespace `system`, on the core machines. A worker takes
programs of the other namespaces, and those have no admission to let one in
until decision [0036](../decisions/) is built, so there are no workers unless
`up --workers N` asks for some. `up --cores 1` makes a smaller cluster, in
which a program has nowhere to go when its machine stops.

There is one storage machine, so one copy of every record: a program's streams
are made with 1 copy, and a start that asks for more is refused, as Felix would
never open them. Stopping `storage-1` stops the cluster until it is back. A real
cluster has three or more.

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

`tools/cluster.sh app` opens Mission Control, from the kit or from
`/Applications`, connected directly to this cluster. Launching the desktop app
directly also auto-discovers a running `~/.ninelives-dev` cluster when one is
present.

`tools/cluster.sh status` lists every machine (`issuer`, `core-1..3`,
`storage-1`, plus `compute-1..N` and `s3-store` when started with
`--compute`).

Starting from Terminal via `tools/cluster.sh app` passes the cluster settings
through the environment and inherits Terminal's local-network permission. An
app opened from the Finder is asked once, "allow to find devices on local
networks", and has to be allowed. The app isn't signed by a known developer
yet, which macOS holds against apps that a browser downloaded, and not against
this one.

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
tools/cluster.sh stop core-2       # its power button; `start core-2` boots it again
tools/cluster.sh down              # every machine off; the disks stay
tools/cluster.sh up                # the same cluster again
tools/cluster.sh reset             # the cluster is deleted; the kit stays
rm -r ~/.ninelives-dev             # everything
```

## When it doesn't work

| What you see | Why, and what to do |
|---|---|
| `qemu isn't installed` | `brew install qemu`, or the first line under [On Linux](#on-linux) |
| `clang failed on dev_vmnet.c` | The Command Line Tools are missing: `xcode-select --install` |
| `this Mac didn't get its address on the machines' network` | Another program has 10.77.0.0/24, such as a VPN. Turn it off and `up` again |
| Mission control or fx says `No route to host` | macOS keeps the program off the local network. Start it from Terminal, or allow it in System Settings, Privacy & Security, Local Network |
| `<machine>: it didn't join` | Its console says why: `~/.ninelives-dev/logs/console-<machine>.log` |
| The machines were on and programs have stopped | The Mac slept: see [the clock](#the-clock) |
| It says that it takes many times longer | qemu found no hypervisor and emulates the processor. A Mac that has one says 1 to `sysctl kern.hv_support`. In WSL2 and on Linux there is no `/dev/kvm`: virtualization is off in the PC's firmware settings, or nested virtualization is off in `.wslconfig` |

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

## On Windows, in WSL2

> **Not tested on Windows yet.** The same steps have run on Ubuntu 24.04.

You need Windows 11 on an Intel or AMD PC with 16 GB of memory. The VMs run
inside WSL's own, which Windows 11 allows unless it was turned off.

1. In PowerShell as administrator. WSL takes half the PC's memory unless told
   otherwise, which is too little here. If you have a `.wslconfig`, set
   `memory=12GB` under `[wsl2]` in it yourself and leave out the first line.
   Restart Windows if it asks.

   ```powershell
   "[wsl2]`nmemory=12GB" | Set-Content "$env:USERPROFILE\.wslconfig"
   wsl --install -d Ubuntu-24.04
   wsl --shutdown
   ```

2. In Ubuntu, do what [On Linux](#on-linux) says. The network has to be made
   again each time WSL restarts. Keep the Ubuntu window open, since WSL stops
   when nothing uses it, and the machines with it.

## On Linux

The same script runs on Linux with KVM. CI makes a kit for x86_64; for aarch64
make one as above. On Debian and Ubuntu:

```sh
sudo apt update && sudo apt install -y qemu-system-x86 ovmf gh git curl python3
sudo usermod -aG kvm "$USER"    # then sign out and in again; in WSL, close the window and open it
gh auth login
git clone https://github.com/GetFelix/ninelives && cd ninelives
```

Mission control is a package of its own there. A release has it, as
`mission-control-<version>-amd64.deb`. For a checkout of main, CI does:

```sh
run=$(gh run list -w mission-control-packages.yml -b main -e push -s success -L 1 --json databaseId --jq '.[0].databaseId')
gh run download "$run" -n mission-control-deb -D mission-control && sudo apt install -y ./mission-control/*.deb
```

Your computer's end of the network is a tap, to be made again after each
restart. Then `tools/cluster.sh up` and `app` work as on a Mac:

```sh
sudo ip tuntap add dev nldev0 mode tap user "$USER"
sudo ip addr add 10.77.0.1/24 dev nldev0
sudo ip link set nldev0 up
```

## VMs on the cluster (nested virtualization)

`tools/cluster.sh up --compute 2` (or `--vms`, up to 8 compute workers) adds
compute worker machines (`compute-1` at `10.77.0.41`, `compute-2` at
`10.77.0.42`, etc.) booted from the kit's `images/compute.raw` with 4 vCPUs,
**4 GiB of memory**, a **64 GiB thin-provisioned disk**, the system VM, volume,
and network controllers started by `fx cluster init --programs`, a built-in
HTTPS S3 image store (`s3-store` at `https://10.77.0.1:9443/ninelives`, signed
by the cluster's CA), and the `app-net` VLAN 120 network:

- **Automatic seeding:** `up --compute 2` automatically uploads `system/nl-runner`,
  every advertised Library container app (**OpenBao**, **Forgejo**,
  **PostgreSQL**, **Caddy**), and **`default/debian-13`** (cached across resets
  in `~/.ninelives-dev/os-images`).
- **Additional OS cloud images:** seed Ubuntu 24.04 or Fedora 45 at any time with:

  ```sh
  tools/cluster.sh seed-os ubuntu-24.04
  tools/cluster.sh seed-os fedora-45
  ```

- **Port forwarding into VLAN guests:** reach any container app UI, database, or
  OS VM SSH server on `127.0.0.1` without configuring host routes:

  ```sh
  tools/cluster.sh forward openbao-vault 8200   # http://127.0.0.1:8200/ui/
  tools/cluster.sh forward repo-forgejo 3000    # http://127.0.0.1:3000/
  tools/cluster.sh forward app-postgres 5432    # 127.0.0.1:5432
  tools/cluster.sh forward web-caddy 80         # http://127.0.0.1:8080/
  tools/cluster.sh forward demo-vm 22           # ssh debian@127.0.0.1 -p 2222
  ```

- **Apple silicon M3/M4 (including M4 Max) on macOS 15+:** requires QEMU 11.1
  or later (`brew upgrade qemu`). `dev_cluster.py` checks
  `Hypervisor.framework`'s `hv_vm_config_get_el2_supported` and boots compute
  machines with `-machine virt,accel=hvf,gic-version=3,virtualization=on,highmem=on -cpu host`,
  giving the guest Linux kernel hardware KVM for nested VMs.
- **Apple silicon M1/M2:** lacks hardware EL2 virtualization; compute machines
  boot without `virtualization=on` and nested VMs run without KVM.
- **Linux with KVM:** enables nested KVM automatically when the host's
  `kvm_intel`/`kvm_amd`/`kvm` module has `nested=1` (`-cpu host`).

To bundle a compute image and the system controllers into a local kit:

```sh
scripts/dev_kit.sh --image production.raw --issuer issuer.raw --compute compute.raw --out my-kit
tools/cluster.sh reset
tools/cluster.sh up --kit my-kit --compute 2
```

## What isn't there

- **Namespaces other than `system`.** Nothing starts in them yet.
- **A cluster that runs for days.** The machines' certificates are good for a
  day and are renewed as they run
  ([#63](https://github.com/GetFelix/ninelives/issues/63)). That is tested on
  one cluster in CI, and not on this one. `reset` and `up` make a new one.
- **More than one copy** of a record, and what a real cluster does when a
  storage machine is lost.
- **Encryption, a TPM, Secure Boot.** The VMs have none.
