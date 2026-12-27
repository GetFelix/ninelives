+++
title = "Try it on your computer"
description = "Start a small NineLives cluster in VMs, run a program on it, and turn off the machine it runs on."
template = "page.html"

[extra]
kicker = "Quick start"
+++

You get five VMs that boot the same images a real machine does, and Mission Control to watch them with. Nothing is installed on your computer but qemu, and one command deletes it all again. Allow about 15 minutes, most of it downloading.

You need a Mac with **Apple silicon**, **16 GB** of memory, 10 GB of free disk and [Homebrew](https://brew.sh). On macOS 26 or later nothing asks for your password. Before that, step 2 asks once, to make the VMs' network. On a Windows PC, [start here](#on-windows).

## 1. Get the tools

```sh
brew install qemu
git clone --depth 1 --branch v0.1.0-preview.1 https://github.com/GetFelix/ninelives
cd ninelives
```

If your Mac says it needs the command line developer tools, let it install them and run the line again.

## 2. Start the cluster

```sh
tools/cluster.sh up
```

The first time, it fetches about 250 MB. Then it forms a cluster the way an operator would, which takes a few minutes, and ends like this:

```
machine    address       power  what it does
issuer     10.77.0.2     on     signs the cluster's certificates
core-1     10.77.0.11    on     runs programs: 1 now
core-2     10.77.0.12    on     runs programs
core-3     10.77.0.13    on     runs programs
storage-1  10.77.0.21    on     keeps the log

Next: `tools/cluster.sh app` opens mission control on it.
```

The one program already running is the cluster's own: it decides what may start.

## 3. Open Mission Control

```sh
tools/cluster.sh app
```

@@ screenshot: overview @@

It is connected already. The dot at the top right says **LIVE**, and your three core machines are listed on the left.

## 4. Start a program that checks orders for fraud

@@ library, Order fraud check, Start; Open the shop @@

## 5. Place a suspicious order

@@ held, and why @@

## 6. Turn off the machine it runs on

@@ stop core-N, moved, orders go on @@

## 7. Clean up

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
git clone --depth 1 --branch v0.1.0-preview.1 https://github.com/GetFelix/ninelives
curl -LO https://github.com/GetFelix/ninelives/releases/download/v0.1.0-preview.1/mission-control-v0.1.0-preview.1-amd64.deb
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
