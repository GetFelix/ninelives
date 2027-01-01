# A private network over a tunnel between machines

What the tunnel in [volumes-and-networks](../../components/volumes-and-networks.md)
rests on. `probe.py` makes two machines on two subnets with a router between them, a
laptop on the first subnet, and one guest on each machine. A VXLAN device on each
machine's guest bridge carries the guests' frames to the other. Each machine takes
VXLAN packets only from the other's address.

```
unshare --mount --net sh -c 'mount -t tmpfs none /run && python3 probe.py'
```

It needs Python with `pyroute2`, `nft`, and root in namespaces of its own.

| Try | Result |
|---|---|
| A guest sends 3 MB to the guest on the other machine, across the router | arrives |
| The laptop writes a frame into the network under its own address | dropped |
| The laptop writes one under the other machine's address | **the guest gets it** |

So VXLAN needs nothing from the switches and works across a router, where a VLAN
doesn't. And a filter on addresses doesn't protect it: anyone on the machines' network
can write into every guest network. That is why the design puts it inside WireGuard.

**Not tried here:** WireGuard itself, since this kernel had none, guests that are VMs, and
speed. WireGuard is tried in net-bridge's own tests since, which found that VXLAN over
ordinary addresses sends some frames around it
([net-bridge.md](../../components/net-bridge.md#the-tunnel)).

## Two-machine real-hardware benchmark plan ([#585](https://github.com/GetFelix/ninelives/issues/585) Piece 6)

Measure the throughput and host CPU cost of a tunnel-backed private network
(`nl-net-bridge` WireGuard + VXLAN) against direct host networking and a VLAN-backed
private network on two physical compute machines so we know when operators need a
hardware VLAN vs. the default encrypted tunnel.

### Setup

- **Machines:** two physical x86_64 (and optionally aarch64) compute machines (`worker-1`,
  `worker-2`) running the same compute image, linked at 1 GbE or 10 GbE (record NIC model,
  driver, link speed, CPU model, and AES-NI / AVX2 / ChaCha20 SIMD flags).
- **Guests:** one identical 2-vCPU / 2 GiB Debian VM on each machine (`vm-1` on `worker-1`,
  `vm-2` on `worker-2`) with `iperf3` installed.
- **MTU note:** decision 0032 budgeted 1390 B for an IPv4 inner header; the built tunnel
  uses IPv6 link-local inner addresses to prevent Linux routing leaks
  ([volumes-and-networks.md](../../components/volumes-and-networks.md#the-tunnel)), so
  DHCP hands guests **1370 B** (`<= 1390 B`). Confirm `ip -o link show` inside both VMs
  reports `mtu 1370` on the tunnel network and `mtu 1500` on the VLAN network before
  recording numbers.
- **NIC offload baseline:** capture `ethtool -k <nic>` on both hosts before and after
  tuning, paying special attention to:
  - `generic-receive-offload` (GRO) and `rx-gro-list`
  - `generic-segmentation-offload` (GSO) and `tcp-segmentation-offload` (TSO)
  - `tx-udp_tnl-segmentation` and `tx-udp_tnl-csum-segmentation` (VXLAN UDP tunnel offloads)
  - `tx-checksumming` / `rx-checksumming` and `virtio_net` queue count (`ethtool -l`)

### Procedure

Warm up each path for 10 s, then run **3 × 60 s** trials and report the median and min/max.
Record host CPU concurrently on both machines with `mpstat -P ALL 1 60` (noting `%usr`,
`%sys`, `%soft`, and idle) and `perf stat -a -e cycles,instructions -- sleep 60`:

1. **Host-to-host direct (1500 B MTU baseline):**
   ```sh
   # worker-2
   iperf3 -s
   # worker-1 (single-stream and 4-stream TCP, then UDP)
   iperf3 -c <worker-2-ip> -t 60 -P 1
   iperf3 -c <worker-2-ip> -t 60 -P 4
   iperf3 -c <worker-2-ip> -u -b 0 -l 1472 -t 60
   ```
2. **VM-to-VM VLAN private network (1500 B MTU):**
   Create a VLAN network (`fx network create bench-vlan --private --vlan 120 ...`), attach
   `vm-1` and `vm-2`, and run the same `iperf3` TCP (`-P 1`, `-P 4`) and UDP (`-l 1472`)
   trials between the two VMs.
3. **VM-to-VM WireGuard + VXLAN tunnel (1370 B guest MTU, default offloads):**
   Create a tunnel network (`fx network create bench-tun --private ...`, no `--vlan`),
   attach `vm-1` and `vm-2`, verify `mtu 1370` on both guests, and run:
   ```sh
   # vm-2
   iperf3 -s
   # vm-1 (TCP 1-stream, TCP 4-stream, and UDP sized below 1370 B MTU to avoid fragmentation)
   iperf3 -c <vm-2-ip> -t 60 -P 1
   iperf3 -c <vm-2-ip> -t 60 -P 4
   iperf3 -c <vm-2-ip> -u -b 0 -l 1320 -t 60
   ```
   Also run `iperf3 -c <vm-2-ip> -M 1330` if comparing against an explicit TCP MSS clamp.
4. **NIC offload comparison (optional sensitivity pass):**
   Repeat step 3 with `rx-gro-list` toggled (`ethtool -K <nic> rx-gro-list on|off`) and
   note whether UDP tunnel segmentation offload improves single-stream throughput or
   reduces `%soft` CPU on the host NIC.

### Reporting template

Record results in `#585` with hardware specs and kernel version:

| Path | Guest MTU | TCP `-P 1` (Gbps) | TCP `-P 4` (Gbps) | UDP (Gbps / % loss) | Host CPU `%sys+%soft` (TX / RX) | Gbps / host core |
|---|---:|---:|---:|---:|---:|---:|
| Host direct | 1500 | | | | | |
| VM VLAN | 1500 | | | | | |
| VM WireGuard + VXLAN (default) | 1370 | | | | | |
| VM WireGuard + VXLAN (offload tuned) | 1370 | | | | | |

