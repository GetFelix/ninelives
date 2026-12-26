# Guest bridges and taps (`net-bridge`)

Status: design, in review ([#330](https://github.com/GetFelix/ninelives/issues/330)). It builds the devices that [guest-network.md](guest-network.md) (accepted) describes, and decides how the VM driver and the guest DHCP responder get their taps. The helper's capability is [#349](https://github.com/GetFelix/ninelives/issues/349)'s to decide; this page assumes the narrowest that works, `CAP_NET_ADMIN`. The device steps, the tunnel and the taps socket are built in [`plugins/net-bridge/`](../../plugins/net-bridge/); its program, `nl-net-bridge`, is too; the service in the image and the VM driver's side are not.

## What it does

`nl-net-bridge` runs on each compute machine. When the VM driver starts a
VM, it asks `nl-net-bridge`, on a local socket, for one tap per NIC of the
VM, each naming its VLAN and MAC. The helper makes the VLAN's bridge and
uplink the first time a VLAN is asked for, makes the tap as a port of that
bridge, pins the MAC on it, and sends the tap's descriptor back. The pool
hands it to QEMU. The tap is not persistent: it goes when QEMU's descriptor
closes, however QEMU ends, and its forwarding entry goes with it. The guest
DHCP responder asks for its own tap on each VLAN the same way.

## What it does not do

- Write the packet filter. The guest rules are loaded at boot with the
  host's ([guest-network.md](guest-network.md), G1), and nothing here can
  open `NETLINK_NETFILTER`.
- Give any device an address or a route, but for the one link-local address
  that the [tunnel](#the-tunnel) needs on its own interface. No request carries
  one.
- Keep a tap open. It holds no descriptor after a reply is sent, so a tap
  lives exactly as long as its QEMU's.
- Decide which VLANs a VM may use. The VM's entry names them, and placement
  and the tenant's quota are the control plane's (#264, #331).

## Interfaces

### A NIC names its network

A NIC in the VM's desired entry has `vlan`, the network's number, or `null` for a card with
its cable out, which gets no tap and has nothing behind it. 1 to 4094 is
a VLAN, from 4096 up the network goes through the
[tunnel](#the-tunnel), and `0` is the machines' own network:

```json
"nics": [{"mac": "52:54:00:12:34:56", "vlan": 120}]
```

Two NICs of one VM may share a VLAN; two NICs, of one VM or two, never
share a MAC on one VLAN on one machine, which the helper refuses.

### The helper's configuration

The image's compute profile names the uplink NIC, by its kernel name or its
MAC, on the service's command line in `init.toml`, as `nl-network` takes its
NIC: `--uplink name:NAME`, `--uplink mac:MAC` or `--uplink only`, with the limit on learned
entries per bridge (`--max-learned`, 4096 by default) and the peers' uids
from `users.toml`. A MAC names the one NIC with a device that has it
(VLANs, bridges and taps carry a NIC's address too), looked up when the
helper starts. `only` is the machine's one network card, for an image that many
machines run: an Ethernet link on a device of its own, which no bridge, VLAN or
tap is. With more than one card the helper guesses none. It says so, and VLANs
are refused until the image names the card. A machine with no uplink, or whose uplink's MAC no NIC has,
refuses every VLAN with `no uplink`; the machines' own network and the
tunnel's networks still work. There is no configuration file: every value
is the image's, and the command line is where `init.toml` reviews it.

The compute image runs it as the `net-bridge` service (`images/profiles/compute/production/init.toml`)
with no `--uplink` yet: the NIC a VLAN goes out on is the machine's, which
one image can't name for every machine, so its VLANs are refused `no
uplink` and private networks go through the tunnel until a machine's own
config can name it.


### Devices

As [guest-network.md](guest-network.md) names them: `nlb<vlan>` the bridge,
`nlu<vlan>` the uplink, `nld<vlan>` the responder's tap, `nlt<12 hex>` a
guest port, named by `CLOCK_BOOTTIME` in microseconds when it is made. The
helper makes them in this order, each step over rtnetlink unless it says
otherwise, and brings nothing up before everything about it is set:

1. **Bridge**, once per VLAN: `RTM_NEWLINK` kind `bridge`, IPv6 address
   generation off (`IFLA_INET6_ADDR_GEN_MODE` none, so no link-local
   address appears), VLAN filtering off, `fdb_max_learned` set, then up.
2. **Uplink**, once per VLAN: `RTM_NEWLINK` kind `vlan` on the uplink NIC
   with the VLAN's id, address generation off, master the bridge, then up.
   The uplink NIC itself is brought up if it is not.
3. **Tap**, per request: `/dev/net/tun` opened and `TUNSETIFF` with
   `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR` and the port's name, the one ioctl
   the helper makes. Then address generation off and master the bridge;
   the bridge port flags `locked` on, `learning` off, `flood` and
   `mcast_flood` off; a static, sticky forwarding entry for the MAC
   (`RTM_NEWNEIGH`, `NTF_MASTER | NTF_STICKY`, `NUD_NOARP`), refused with
   `EEXIST` if the bridge already has an entry for that MAC from another
   port; then up. A failure at any step deletes the tap (closing the
   descriptor does it) and refuses the request.

On **the machines' own network**, number 0, the bridge is `nll0`, which the init makes
with the NIC as a port and the machine's address. The helper only looks it up, and
changes nothing about it: without one it refuses. There is no uplink to make. A guest
port is `nla<12 hex>` there and not `nlt`, since it has rules of its own
([guest-network.md](guest-network.md#on-the-machines-own-network)), and its MAC has to
begin with `02:4e`, by which every machine knows a guest.

A responder tap is the same with no MAC pin and `locked` off: the
responder sends from its own MAC on each VLAN, and guest-network.md's rules
fence what it sends.

### The taps socket

`nl-net-bridge` listens on a `SOCK_SEQPACKET` socket at
`/run/ninelives/net-bridge/taps`, in a directory whose group only the VM
driver's and the responder's users are in. It reads the peer's uid with
`SO_PEERCRED` on every connection and drops any but those two. Messages are
one datagram each, fixed fields, little-endian, as storage-local's attach
socket:

| Type | From | Body |
|---|---|---|
| `tap` (1) | driver | VM id (`u8` length and bytes), NIC index (`u8`), the network's number (`u16`), MAC (6 bytes), epoch (`u64`) |
| `close` (2) | driver | VM id, epoch (`u64`) |
| `opened` (3) | helper | the port's name (`u8` length and bytes); the tap as `SCM_RIGHTS` |
| `refused` (4) | helper | reason (`u8`): fenced, the MAC is in use on the VLAN, 4095 as a number, a MAC that is multicast or zero, or on number 0 one that doesn't begin with `02:4e`, no uplink, the request's layout, not this peer's to ask, failed (a netlink or tun error; tried again), a list of machines with one key twice, this machine's key, or an address that no machine has, or no `nll0` for number 0 |
| `closed` (5) | helper | (empty) |
| `responder` (6) | responder | the network's number (`u16`) |
| `key` (7) | tunnel service | (empty) |
| `public` (8) | helper | this machine's public key for the tunnel (32 bytes) |
| `machines` (9) | tunnel service | each other machine's public key (32 bytes) and IPv4 address (4 bytes); at most 1,024 |
| `reached` (10) | helper | (empty) |

- **tap** is fenced per VM: the helper keeps the highest epoch a `tap` or
  `close` carried for each VM in `/run/ninelives/net-bridge/epochs/<vm>`,
  written before the tap is made, so a newer holder fences an older one
  across a restart of the helper, within a boot. A lower epoch is refused
  `fenced`. Only the VM driver's uid may send it.
- **close** raises the VM's epoch, so an older claim can make no more taps
  for it. It removes nothing: the taps go with QEMU's descriptors. It is
  refused `fenced` below the highest epoch.
- **responder** is taken only from the responder's uid, and gives it the
  VLAN's `nld<vlan>`, made with the bridge if it is not there yet. Asked
  again, after the responder restarts, the old tap is deleted and a new one
  made under the same name, since only one responder runs.

- **key** and **machines** are taken only from the tunnel service's uid.
  `machines` is the whole list each time: one that isn't in it any more is cut
  off before the reply is sent.

The VM driver's `Taps` (`plugins/vm-driver/src/qemu.rs`) maps onto this:
`open(spec, epoch)` sends one `tap` per NIC in order and returns the
descriptors in that order; a `fenced` refusal is its `Fenced`; `close` is
`close`. The VM driver drops any tap it was given if a later NIC is
refused, so nothing is left half made.

### The tunnel

A network with a number from 4096 up needs nothing from the switches
([volumes-and-networks.md](volumes-and-networks.md#the-tunnel)). Its way to the
other machines is a VXLAN interface, `nlx<number>`, on its bridge in place of
`nlu<vlan>`, and every VXLAN packet goes through one WireGuard interface per
machine, `nlw0`.

- **The key** is made by the first `key` or `machines` request in a boot, from
  the kernel's random numbers, and handed to WireGuard. The helper keeps no copy
  and answers with the public half. After a restart it finds the interface and
  asks the kernel for the same public key.
- **Where a machine is inside** follows from its key: the link-local address
  `fe80::` with the key's first 8 bytes. Nobody hands these out, and a machine
  can't make a key for another's place. WireGuard lets each machine send from
  its own and no other.
- **Link-local, because of what Linux does with any other kind.** VXLAN learns
  which machine a guest's MAC is behind. For an ordinary address, v4 or v6, it
  notes the address alone and forgets the interface, so frames to that guest go
  out by the routing table: past WireGuard, readable, on the machines' own
  network. The first version did that, and the test that reads the wire showed
  it. A link-local address means nothing without its interface, so the kernel
  keeps the two together, and takes VXLAN packets for these networks from `nlw0`
  alone.
- **A list of machines** replaces the one before. A machine that is gone loses
  its entries on every `nlx`, the learned ones too, and then its place in
  WireGuard. A new one is added to both. One that stays keeps its session. What
  the kernel holds is the only state, so a list that was half done is finished
  by the next.
- **Frames for everybody**, and for a MAC that isn't learned yet, go to each
  machine of the list, also when it has no guest on the network.
- **1370 bytes** is the largest packet a guest may send: 1500, less 60 for
  WireGuard over IPv4 and 70 for VXLAN over IPv6 with the guest's Ethernet
  header. The guest hears it from its network card (`host_mtu`) and from its
  lease (option 26). A bridge drops what is larger.
- **WireGuard's packets carry the mark `0x4e4c`**, which a program without
  `CAP_NET_ADMIN` or `CAP_NET_RAW` can't set, so the packet filter can tell them
  from a program's on UDP 51820.

The machines' own addresses are IPv4 here, as they are everywhere in the first
version.

## Invariants

- **N1.** No message the helper sends over rtnetlink adds a route, or an
  address other than the link-local one of `nlw0`, or sets a link's addresses'
  generation to anything but none.
- **N2.** A guest port is up only after its MAC is pinned on it and it is
  locked, with learning and flooding off.
- **N3.** On one bridge, a MAC is pinned to one port at most.
- **N4.** A tap's descriptor goes only to the VM driver's uid, and a
  responder tap only to the responder's.
- **N5.** A `tap` with an epoch below the highest its VM has seen in this
  boot makes nothing.
- **N6.** The helper holds no tap's descriptor once its reply is sent.
- **N7.** A frame of a network from 4096 up leaves the machine through `nlw0`
  only.
- **N8.** After `reached`, a machine that wasn't in the list neither gets a
  frame of any such network nor gets one in.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The helper is down | The driver's `open` fails; the start fails and is tried again | Nothing starts without its network |
| The helper restarts | The epochs survive in `/run`; taps in use are QEMU's and stay | Taps are descriptors, not helper state |
| The helper stops, or a request fails, with a VLAN's bridge or uplink part made | The next request for the VLAN repeats the steps after making them, which do nothing on a whole one | Otherwise the VLAN would stay down for the boot |
| QEMU dies | Its taps and their forwarding entries go with its descriptors | No cleanup step to forget (G5) |
| The machine reboots | Every tap and bridge is gone; epochs start again with the boot | A VM's claim is re-won after a reboot at a new epoch anyway |
| Nobody has sent a list of machines | A network from 4096 up works on its own machine and reaches no other | The VMs start; the list joins them |
| The tunnel service ([tunnel.md](tunnel.md)) is down | The last list stays | A machine that left meanwhile stays in it until the service is back |
| Two VMs ask for one MAC on one VLAN | The second is refused `in use` | N3; the control plane gives each NIC its own MAC |

## Security

The helper runs as its own user with `CAP_NET_ADMIN` as its only
capability, ambient, for rtnetlink and `/dev/net/tun`, and a seccomp filter
that refuses `socket(AF_NETLINK, …, NETLINK_NETFILTER)` (guest-network.md,
G1). Landlock gives it `/dev/net/tun` read and write, its socket's and its
epochs' directories, and nothing else. A compromised helper can make and
remove bridges and taps and add host addresses (T70); it cannot change the
packet filter, so a guest it mis-ports reaches only what the host's own
rules give any machine on the network (T90). For the tunnel it also opens
`NETLINK_GENERIC`, where WireGuard is one of the kernel's families. `SO_PEERCRED` is checked
against uids from the machine's `users.toml`.

## Test plan

| Check | Where |
|---|---|
| The messages' layouts, and every refusal | Unit, both sides |
| The rtnetlink messages each step sends, byte for byte | Unit |
| N1 to N3 and N5 on devices made in a network namespace of the test's own | Unit, where the test may make one; the CI job runs these with the capability |
| N1, N7 and N8, with three machines in namespaces of their own on one wire: guests on them reach each other with packets up to the largest, nothing on the wire can be read, a machine off the list is cut off both ways, and a helper or a machine that starts again is back. *Built:* `devices/tunnel/tests.rs` | Unit, in CI's job with the capability, on a kernel with WireGuard and VXLAN |
| N4: a peer with another uid is dropped | Integration, two users in the test image |
| Two VMs on one VLAN on two machines reach each other, and one on another VLAN does not | The test image, with QEMU in the pool (#330's done line) |

## Open questions

- [plugins.md](../plugins.md) lists `ninelives:net/port@1` as a driver kind
  whose `create` makes a tap owned by the VM's user. This page makes the tap
  at each start instead and hands it over as a descriptor, so no tap exists
  without a QEMU and none needs deleting. A `port` resource can still carry
  what outlives a start, the NIC's VLAN, MAC and lease (#331); its `create`
  then makes no device. The interface's description changes with this page
  if it is accepted.

- Whether the helper's capability is `CAP_NET_ADMIN` ambient for its whole
  life or held only by a smaller child that makes devices: #349 decides.
- Whether bridges for VLANs no VM uses any more are removed. Not yet: an
  empty bridge costs nothing, and removing one races a VM asking for it.
