+++
title = "Try it on your computer"
description = "Start a NineLives cluster in VMs, watch durable WebAssembly failover, launch 1-click OpenBao, Forgejo, PostgreSQL, or Debian 13 VMs, and replay history."
template = "quick_start.html"

[extra]
kicker = "Quick start"
+++

You get a full NineLives cluster that boots the same images a real machine does, plus the **Mission Control** desktop app to operate it. Nothing is installed on your computer except QEMU, and one command deletes it all again. Allow about 10–15 minutes, most of it downloading.

You need a Mac with **Apple silicon**, **16 GB** of memory, 15 GB of free disk and [Homebrew](https://brew.sh). On macOS 26 or later nothing asks for your password. Before that, step 2 asks once to create the VMs' private host-only network. On a Windows PC, [start here](#on-windows).

## 1. Get the tools

```sh
brew install qemu
git clone -b v0.1.0-preview.5 https://github.com/GetFelix/ninelives
cd ninelives
```

If your Mac says it needs the command line developer tools, let it install them and run the line again. On M3/M4 Macs running macOS 15+, QEMU 11.1 or later (`brew upgrade qemu`) enables hardware nested KVM for guest VMs.

## 2. Start the cluster

Start a 7-machine cluster with two compute workers (for both WebAssembly programs and KVM / container VMs):

```sh
tools/cluster.sh up --compute 2
```

*(If you only want the 5-VM WebAssembly cluster without compute workers, run `tools/cluster.sh up` instead.)*

The first run fetches the `v0.1.0-preview.5` release kit, boots and joins every machine the way an operator does, starts the built-in HTTPS S3 image store signed by the cluster's CA, seeds `system/nl-runner`, all four 1-click container apps (**OpenBao**, **Forgejo**, **PostgreSQL**, **Caddy**), and the **Debian 13** cloud image (`default/debian-13`), creates the `app-net` VLAN 120 network, and ends like this:

```
machine    address         power  what it does
issuer     10.77.0.2       on     signs the cluster's certificates
core-1     10.77.0.11      on     runs programs: 0 now
core-2     10.77.0.12      on     runs programs: 7 now
core-3     10.77.0.13      on     runs programs: 4 now
storage-1  10.77.0.21      on     keeps the log
compute-1  10.77.0.41      on     runs VMs (nested KVM)
compute-2  10.77.0.42      on     runs VMs (nested KVM)
s3-store   10.77.0.1:9443  on     holds VM & app images (https://10.77.0.1:9443/ninelives)

Next: `tools/cluster.sh app` opens mission control on it.
```

It also starts a sample workload to watch: `order-check`, a durable WebAssembly program that checks a shop's orders for fraud, and a sample shop on your computer that sends it an order a second for a minute.

## 3. Open Mission Control

```sh
tools/cluster.sh app
```

Mission Control opens in the **Midnight Sky** Cloud Console workspace and connects automatically to your local cluster: the top right says **LIVE**.

- Use the grouped left navigation rail (**Workloads & Apps**, **Infrastructure**, **Observability**, **Security**), toggle the collapsible **Explorer** tree, or press **`⌘K`** (`Ctrl+K` on Linux) to jump anywhere.
- **Overview** summarizes live cluster health, Felix & `felixd` telemetry, items needing attention, and capacity.
- Open **Workloads & Apps → Programs**, then click **`order-check`**. **Holder** names the core machine running it, and **Last output** climbs as orders arrive.

{{ <figure src="/img/quick-start/programs.webp" alt="Mission Control's Programs page in the Midnight Sky theme, listing order-check and the cluster controllers with their live holder machine and state." caption="Mission Control connected live to the local cluster. Your order-check holder may be on another core machine." /> }}

## 4. Place a suspicious order

In your terminal, send an order for two espresso machines totaling $1,450 on a card the shop has never seen:

```sh
tools/cluster.sh shop --order 1450
```

It is held, and the program explains why:

```text
A-413037208  held      $1450.00   2 espresso machines, Theo
             This card has no approved order yet, and $1,450.00 is over $500.00, the most for a first one.
```

## 5. Turn off the machine it runs on

Send twenty more orders:

```sh
tools/cluster.sh shop --orders 20
```

While they flow, open a second terminal and power off the holder machine that Mission Control names (for example `core-2`):

```sh
cd ninelives
tools/cluster.sh stop core-2
```

Within seconds another core machine claims the lease and resumes `order-check` from its exact offset. Every order gets exactly one decision because the program's state lives in the Felix log rather than on the dead machine.

{{ <figure src="/img/quick-start/moved.webp" alt="Mission Control after core-2 is powered off, showing order-check resumed on another core machine at a higher epoch while the cluster flags the stopped node." caption="After stopping its holder, order-check resumes on a surviving core machine at a higher epoch with zero dropped or duplicate decisions." /> }}

Bring the machine back anytime:

```sh
tools/cluster.sh start core-2
```

## 6. Ask what another rule would have done

Every order stays in the log, so you can replay history under a stricter policy and inspect every decision that would change — without affecting the live cluster.

Open **Observability → Activity → Why → Speculative Replay & Diff (`fx what-if`)** in Mission Control to adjust rules interactively and diff every diverged output side by side (including hybrid `nl-door` + container VM trails with zero VMs running and zero side effects), or run the same check from your terminal:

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

## 7. Launch a 1-click container app (OpenBao, Forgejo, PostgreSQL, or Caddy)

Because `tools/cluster.sh up --compute 2` pre-seeds `system/nl-runner` and all four container apps into your cluster's S3 store, you can launch full container workloads inside hardware-isolated micro-VMs with zero Docker required:

1. In Mission Control, open **Workloads & Apps → Library** and pick **OpenBao**, **Forgejo**, **PostgreSQL**, or **Caddy**.
2. Review the pre-populated form (`app-net` on VLAN 120 is selected automatically, defaults fit comfortably alongside other apps on your 4 GiB compute workers), enter a hostname such as `vault.internal`, and click **Start**.
3. Open the running app under **Workloads & Apps → Apps** (or **Open VM & Containers**) to watch live container status and rate-limited guest logs (`plg.vm.app.<vm>.{state,log}`).

Reach any app's web UI or TCP port from your computer using the built-in VLAN port forwarder:

```sh
# OpenBao UI -> http://127.0.0.1:8200/ui/
tools/cluster.sh forward openbao-vault 8200

# Forgejo Git web UI -> http://127.0.0.1:3000/
tools/cluster.sh forward repo-forgejo 3000

# PostgreSQL -> psql postgres://postgres@127.0.0.1:5432/app
tools/cluster.sh forward app-postgres 5432

# Caddy web server -> http://127.0.0.1:8080/
tools/cluster.sh forward web-caddy 80
```

To package your own OCI image directory offline into a read-only EROFS disk for `nl-runner`:

```sh
tools/cluster.sh fx image flatten ./my-app-oci ./my-app.erofs --arch arm64
```

## 8. Boot, SSH into, and live-migrate a replicated Linux VM

`tools/cluster.sh up --compute 2` automatically seeds **`default/debian-13`** (cached across resets in `~/.ninelives-dev/os-images`). You can also seed **Ubuntu 24.04** or **Fedora 41** in one command:

```sh
tools/cluster.sh seed-os ubuntu-24.04
tools/cluster.sh seed-os fedora-41
```

Create a replicated Debian 13 VM either in Mission Control (**Workloads & Apps → Library → Debian 13**, which shows a live **image ready** badge, or **Infrastructure → Virtual machines → Create VM** with `default/debian-13` and `app-net` pre-selected) or from your terminal:

```sh
tools/cluster.sh fx volume create demo-os --size 10 --copies 2 --image default/debian-13

tools/cluster.sh fx vm create demo-vm \
  --vcpus 2 --memory 1024 \
  --disk demo-os,boot \
  --network app-net \
  --user debian --ssh-key ~/.ssh/id_ed25519.pub \
  --priority critical --grace 20

tools/cluster.sh fx ls /vol
tools/cluster.sh fx ls /vm --namespace default
```

Forward SSH from your computer straight into the guest on VLAN 120:

```sh
tools/cluster.sh forward demo-vm 22
# Prints: ssh debian@127.0.0.1 -p 2222
```

Open **Infrastructure → Virtual machines → `demo-vm`** in Mission Control to explore all six tabs:

- **Overview:** Start, Stop, Restart, Force stop, **Live migrate…** (real inter-node TLS 1.3 mTLS RAM streaming on port `7440` with `pause-before-switchover` and epoch-fenced handover), and Delete.
- **Monitoring:** Live CPU, memory, disk I/O, and network telemetry (`1h / 24h / 7d`).
- **Console & Access:** Interactive **Serial Console (UART)**, pure-Rust **Graphical Screen (VNC / RFB 3.8)** over mTLS Felix streams (zero open VNC TCP ports), **1-click SSH forward**, and **Short-Lived Cert SSH** (`nl-credentials`).
- **Storage & Network:** Attached volumes, copy-on-write snapshots and rollback, auto-expiring staging clones (`ninelives:vm/copy@1`), client-side encrypted off-node backups, and VLAN IPAM leases.
- **Spec:** Complete desired and observed machine configuration.
- **Why:** Full audit log and causal provenance (`fx why /vm/demo-vm`).

Try a live failover by powering off the compute worker running `demo-vm` (for example `compute-2`):

```sh
tools/cluster.sh stop compute-2
```

Mission Control flags the lost worker; after the 20-second grace period, `vm-ha` fences the dead host, promotes the surviving replica on `compute-1`, and boots `demo-vm` automatically with the same IP address and disk contents. Trace the placement decision back to the Felix log at any time:

```sh
tools/cluster.sh fx why /vm/demo-vm
```

You can also inspect **Observability → Stats** (live Felix & `felixd` cluster telemetry), **Security → Access** (OIDC PKCE S256 sign-in, live grants, RBAC, and tenant quotas), and **Infrastructure → Machines → `<machine>` → Replace node** (quorum- and replica-safe compromised-node replacement).

## 9. Clean up

```sh
tools/cluster.sh down     # turn it all off; `up` brings it back as it was
tools/cluster.sh reset    # delete the cluster (keeps downloaded kit and OS image cache)
rm -r ~/.ninelives-dev    # remove everything downloaded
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
git clone -b v0.1.0-preview.5 https://github.com/GetFelix/ninelives
curl -LO https://github.com/GetFelix/ninelives/releases/download/v0.1.0-preview.5/mission-control-v0.1.0-preview.5-amd64.deb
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

- [A cluster on your own computer](https://github.com/GetFelix/ninelives/blob/main/docs/guides/cluster-in-vms.md) explains what runs where, what each step does, how `forward` and `seed-os` work, and how to troubleshoot common errors.
- **Exploring `v0.1.0-preview.6` (staged on `main`):** check out the new [MQTT & Sensor Pipelines](/sensors/) guide covering the 10-module **Sensors & IoT** Durable Wasm Suite and `fx stream mount` ([full guide](https://github.com/GetFelix/ninelives/blob/main/docs/guides/mqtt-sensors.md)), plus per-VM NIC firewall rules & security groups (`fx vm firewall`), the stateless `nl-web` edge gateway (`fx web open`), human-in-the-loop approvals (`fx waiting` / `fx say`), and call-level update comparisons (`fx try`).
- It is for trying things out. The keys are throwaway ones, there is one copy of the log, and only your computer can reach the machines.
- Something odd? Say so in [Discussions](https://github.com/GetFelix/ninelives/discussions).
