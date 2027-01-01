+++
title = "Try it on your computer"
description = "Start a small NineLives cluster in VMs, watch a program check a shop's orders for fraud, and turn off the machine it runs on."
template = "quick_start.html"

[extra]
kicker = "Quick start"
+++

You get five VMs that boot the same images a real machine does, and Mission Control to watch them with. Nothing is installed on your computer but qemu, and one command deletes it all again. Allow about 15 minutes, most of it downloading.

You need a Mac with **Apple silicon**, **16 GB** of memory, 10 GB of free disk and [Homebrew](https://brew.sh). On macOS 26 or later nothing asks for your password. Before that, step 2 asks once, to make the VMs' network. On a Windows PC, [start here](#on-windows).

## 1. Get the tools

```sh
brew install qemu
git clone -b v0.1.0-preview.4 https://github.com/GetFelix/ninelives
cd ninelives
```

If your Mac says it needs the command line developer tools, let it install them and run the line again.

## 2. Start the cluster

```sh
tools/cluster.sh up
```

The first time, it fetches about 180 MB. Then it forms a cluster the way an operator would, which takes a few minutes, and ends like this:

```
machine    address       power  what it does
issuer     10.77.0.2     on     signs the cluster's certificates
core-1     10.77.0.11    on     runs programs: 0 now
core-2     10.77.0.12    on     runs programs: 1 now
core-3     10.77.0.13    on     runs programs
storage-1  10.77.0.21    on     keeps the log

Next: `tools/cluster.sh app` opens mission control on it.
```

It has also started something to watch: a program that checks a shop's orders for fraud, and a small sample shop on your computer that sends it an order a second for a minute.

## 3. Open Mission Control

```sh
tools/cluster.sh app
```

It is connected already: the top right says **LIVE**. Explore **Overview → Cluster** (live machine placement and log tail), **Capacity** (live allocations and an interactive single-machine failover simulator backed by `vm-ha`), and **Stats** (live admission outcomes and program lag). Press **Programs**, then **order-check**. That is the fraud check. **Holder** is the machine it runs on, and **Last output** goes up as orders come in.

{{ <figure src="/img/quick-start/programs.webp" alt="Mission Control's Programs page. Two programs are running, order-check and admission, both on the machine core-2. Order-check is open below, with its state, its holder and its last output." caption="The fraud check runs on core-2. Yours may be on another machine." /> }}

## 4. Place a suspicious order

In the same terminal, order two espresso machines for $1,450 on a card the shop has never seen:

```sh
tools/cluster.sh shop --order 1450
```

It is held, and the program says why:

```text
A-413037208  held      $1450.00   2 espresso machines, Theo
             This card has no approved order yet, and $1,450.00 is over $500.00, the most for a first one.
```

## 5. Turn off the machine it runs on

Send twenty more orders:

```sh
tools/cluster.sh shop --orders 20
```

While they go, open a second terminal and turn off the holder that Mission Control names, here core-2:

```sh
cd ninelives
tools/cluster.sh stop core-2
```

Within seconds another machine holds the program, and the orders go on. Each of the twenty gets one decision, because the program's state is in the log and not on the machine that went away.

{{ <figure src="/img/quick-start/moved.webp" alt="The same page after core-2 was turned off. Order-check is running on core-3 with epoch 2, and the list of machines says that one is lost." caption="The same program on core-3. Epoch 2 means that a second machine has taken it." /> }}

`tools/cluster.sh start core-2` turns the machine on again.

## 6. Ask what another rule would have done

Every order is still in the log, so you can run them all again under a stricter limit and see which decisions change. Nothing in the cluster does.

Open **Activity → Why → Speculative Replay & Diff (`fx what-if`)** in Mission Control to adjust rules interactively and inspect every diverged output side by side (including hybrid `nl-door` + container VM trails with zero VMs running and zero side effects), or run the same check from your terminal:

```sh
tools/cluster.sh fx what-if /proc/order-check \
  --set first-order-over=50 --output decision
```

```text
inputs 0 below 58: 55 inputs, 42 with a changed decision; 42 changed
  decision: 42 changed
input 2 output 0, decision A-412982306: changed
  decision: approved -> held
  rule: none -> Large first order
  ...
```

## 7. Boot and manage a replicated Debian 13 VM (optional)

To run KVM virtual machines alongside durable WebAssembly programs, start the cluster with two compute workers (`compute-1` and `compute-2`, prebuilt for both Apple silicon `aarch64` and Linux `x86_64`):

```sh
tools/cluster.sh up --compute 2
```

First, create a private VLAN network and a 2-copy replicated volume across both compute nodes:

```sh
tools/cluster.sh fx network create demo-net \
  --subnet 10.20.0.0/24 --pool 10.20.0.10-10.20.0.50 \
  --gateway 10.20.0.1 --vlan 120

# If your cluster has an image library with Debian 13 uploaded (`fx image upload ... --name debian-13`),
# pass `--image default/debian-13` here to populate the volume automatically:
tools/cluster.sh fx volume create demo-os --size 4 --copies 2 --image default/debian-13
```

*(Without an object store, omit `--image default/debian-13` to allocate a blank 4 GiB replicated volume, stop the compute nodes briefly, and write the raw Debian 13 cloud image from [cloud.debian.org](https://cloud.debian.org/images/cloud/trixie/latest/) into both replicas' volume files before starting the VM.)*

Next, create and start a high-availability VM attached to that replicated disk and VLAN network:

```sh
tools/cluster.sh fx vm create demo-vm \
  --vcpus 2 --memory 1024 \
  --disk demo-os,boot \
  --network demo-net \
  --user ops --ssh-key ~/.ssh/id_ed25519.pub \
  --priority critical --grace 20

tools/cluster.sh fx ls /vol
tools/cluster.sh fx ls /vm --namespace default
```

Open **Virtual machines → demo-vm** in Mission Control:

- **Summary & Hardware:** Start, Stop, Restart, Force stop, **Live migrate…** (QMP RAM streaming with `pause-before-switchover` and claim-epoch fencing), and Delete directly from the UI.
- **Metrics & Graphs:** Live CPU, memory, disk I/O, and network telemetry (`1h / 24h / 7d`).
- **Snapshots & Clones:** Instant copy-on-write snapshots and rollback, auto-expiring staging clones (`ninelives:vm/copy@1`), and client-side encrypted off-node backups.
- **Console & Access:** Interactive **Serial Console (UART)**, pure-Rust **Graphical Screen (VNC / RFB 3.8)** over mTLS Felix streams (zero open VNC TCP ports), and **Short-Lived Cert SSH** (`nl-credentials`).

Now turn off the compute host running `demo-vm` (for example `compute-2`):

```sh
tools/cluster.sh stop compute-2
```

Mission Control flags the lost host and marks `demo-vm` **machine down**; after the 20-second grace period, `vm-ha` fences the dead host, promotes the up-to-date disk copy on `compute-1`, and starts `demo-vm` automatically on the surviving machine with the same IP address and disk contents. Trace the placement decision back to the Felix log at any time:

```sh
tools/cluster.sh fx why /vm/demo-vm
```

## 8. Launch a 1-click container app with `nl-runner` (optional)

`tools/cluster.sh up --compute 2` automatically starts a built-in HTTPS S3 image store signed by your cluster's CA, uploads `system/nl-runner`, and seeds every advertised container app in the Library (**OpenBao**, **PostgreSQL**, **Forgejo**, and **Caddy**) with zero Docker required.

Open **Library** in Mission Control, pick any container app (for example **OpenBao** or **PostgreSQL**), fill in its settings (such as `vault.internal`), click **Start**, and then click **Open VM & Containers** to watch live container status and rate-limited guest logs (`plg.vm.app.<vm>.{state,log}`) in the **App & Containers** tab.

To flatten any local OCI image directory offline into a read-only EROFS disk for `nl-runner`:

```sh
tools/cluster.sh fx image flatten ./my-app-oci ./my-app.erofs --arch arm64
```

## 9. Clean up

```sh
tools/cluster.sh down     # turn it all off; `up` brings it back as it was
tools/cluster.sh reset    # delete the cluster
rm -r ~/.ninelives-dev    # and everything it downloaded
```

## On Windows

> Not tested on Windows yet. The same steps have run on Ubuntu.

You need **Windows 11** on an Intel or AMD PC with 16 GB of memory. In PowerShell as administrator, install Ubuntu and give it enough memory. If you have a `.wslconfig` already, set `memory=12GB` in it yourself instead of the first line.

```powershell
"[wsl2]`nmemory=12GB" | Set-Content "$env:USERPROFILE\.wslconfig"
wsl --install -d Ubuntu-24.04
wsl --shutdown
```

Open Ubuntu and run this in place of step 1, then close the window and open it again:

```sh
sudo apt update && sudo apt install -y qemu-system-x86 ovmf git curl python3
sudo usermod -aG kvm $USER
git clone -b v0.1.0-preview.4 https://github.com/GetFelix/ninelives
curl -LO https://github.com/GetFelix/ninelives/releases/download/v0.1.0-preview.4/mission-control-v0.1.0-preview.4-amd64.deb
sudo apt install -y ./mission-control-*.deb
```

Each time Ubuntu starts, make the VMs' network. Then go on from step 2, and keep the window open while the cluster runs.

```sh
cd ~/ninelives
sudo ip tuntap add dev nldev0 mode tap user $USER
sudo ip addr add 10.77.0.1/24 dev nldev0
sudo ip link set nldev0 up
```

## If it doesn't work, or you want to know more

- [A cluster on your own computer](https://github.com/GetFelix/ninelives/blob/main/docs/guides/cluster-in-vms.md) says what runs where, what each step does, and what to do about the errors you might see.
- It is for trying things out. The keys are throwaway ones, there is one copy of the log, and only your computer can reach the machines.
- Something odd? Say so in [Discussions](https://github.com/GetFelix/ninelives/discussions).
