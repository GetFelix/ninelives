# Guest network floor

The floor under guest networking on a machine built with the compute
profile ([#347](https://github.com/GetFelix/ninelives/issues/347)): what
keeps a guest, which its tenant controls as root, off the host and off
other guests' addresses ([#346](https://github.com/GetFelix/ninelives/issues/346)).
Per-VM firewall rules ([#340](https://github.com/GetFelix/ninelives/issues/340))
sit on top of it; leases come from the IPAM controller
([#331](https://github.com/GetFelix/ninelives/issues/331)); bridges and
VLANs are `ninelives:net-bridge`'s ([#330](https://github.com/GetFelix/ninelives/issues/330),
[0015](../decisions/0015-plugins.md)).

**Status:** design accepted, 2026-12-23: a guest uses only addresses
NineLives records, fixed ones as reserved leases, and IPv6 comes later.
[The rules](#the-rules) are built in the init and tried with frames in a real
kernel. The devices are net-bridge's ([net-bridge.md](net-bridge.md)) and the
responder is `nl-guest-dhcp` ([guest-leases.md](guest-leases.md)). No image
turns the rules on yet: that comes with the compute image
([#347](https://github.com/GetFelix/ninelives/issues/347)), whose kernel
profile carries what they need: bridge, 802.1Q, TUN and nftables' bridge
family.

[0032](../decisions/0032-volumes-and-networks-stand-alone.md) adds one more bridge,
`nll0`, for guests on the machines' own network, with
[rules of its own](#on-the-machines-own-network). Private networks may also go between
machines through a tunnel, with numbers from 4096 up in place of a VLAN. See
[volumes-and-networks.md](volumes-and-networks.md#lan-how).

## What it does

Each guest VLAN on a compute machine is a bridge with no host address, whose
ports are the machine's 802.1Q uplink, one tap for NineLives' guest DHCP
responder, and one tap per VM. Rules loaded at boot with the host's packet
filter let a VM's tap send only ARP and IPv4 from the MAC and address its
lease gave it, and drop anything a guest sends to the host, to the
deployment's machines, to link-local or metadata addresses, or as a DHCP
server. The MAC is fixed on the port by the bridge when the helper makes
the port; the address is learned in the kernel's datapath from the
responder's DHCPACK to that MAC. Nothing writes the packet filter after
boot.

## What it does not do

- Per-VM rules and security groups: #340.
- IPv6 for guests. A guest port sends ARP and IPv4 only until IPv6 has a
  design of its own (router advertisements and DHCPv6 need the same
  treatment as DHCPv4 here).
- Addresses NineLives does not record. A guest may set its address itself
  (by hand, by cloud-init, or because it was imported that way), but only
  to its lease's address; any other address has no pin. See
  [Guests that set their own address](#guests-that-set-their-own-address).
- Choosing addresses. The IPAM controller (#331) does; the responder only
  answers from the leases it reads.
- Keeping guest traffic off the physical network's other hosts. The uplink
  carries each VLAN tagged; what the network routes between VLANs is the
  network's.

## The constraint it is built around

The host's packet filter is loaded once, in phase 0, and after that no
process holds both `CAP_NET_ADMIN` and a way to open `NETLINK_NETFILTER`
([kernel.md](kernel.md), "Who can reach `NETLINK_NETFILTER`"). The kernel
cannot freeze a ruleset, so that is the whole guarantee behind S7 and S18.
Pinning each port to its lease looks like it needs a writer that adds a
VM's MAC and address to a set when it starts. This design learns the pins
instead, from the one DHCP server a guest port can hear.

An ACK alone does not say which VM asked. The client's MAC in a request is
whatever the guest wrote there, and a bridge that learns sends the reply to
the port that last used that MAC, so a guest could ask with another guest's
MAC, be sent its ACK and get its pin. The bridge therefore has to hold each
port to one MAC first. That needs `NETLINK_ROUTE` only, which the helper
has.

## Interfaces

### Devices

Made by the net-bridge helper over rtnetlink, per guest VLAN:

| Device | Name | What it is |
|---|---|---|
| Bridge | `nlb<vlan>` | The VLAN's bridge. Never given an address: the helper has no request type that adds one |
| Uplink | `nlu<vlan>` | The 802.1Q interface on the machine's NIC, a port of the bridge. Not `<nic>.<vlan>`: the rules are compiled before the NIC's name is known, and a long one would not fit in 15 characters |
| Tunnel port | `nlx<number>` | For a network with a number from 4096 up, in place of the uplink: its VXLAN interface ([net-bridge.md](net-bridge.md#the-tunnel)) |
| Tunnel | `nlw0` | WireGuard's interface, one per machine, which carries every such network. Not a port of any bridge |
| Responder port | `nld<vlan>` | A tap handed to `nl-guest-dhcp` as a descriptor, a port of the bridge |
| Guest port | `nlt<12 hex digits>` | A VM's tap, handed to its QEMU as a descriptor ([#345](https://github.com/GetFelix/ninelives/issues/345)) |
| The machine's own bridge | `nll0` | Made by the init and not by the helper, with the machine's NIC as a port and the machine's address, when its guests may be on the machines' own network |
| Guest port there | `nla<12 hex digits>` | As `nlt`, on `nll0`. The rules tell the two apart by the name. The responder's port there is `nld0` |

A guest port's name is the time since boot, in microseconds, at which the
helper made it. It is never used twice in a boot, also when the helper
restarts, which a counter it kept in memory would not survive. A pin left by
a deleted VM so names a port that will not exist again, and pins can expire
by timeout instead of being removed.

Before a guest port is up, the helper sets on it, over rtnetlink:

- a static, sticky forwarding entry for the VM's MAC, which the request to
  the helper names; it refuses a MAC that already has an entry on that
  bridge. Sticky, because the uplink still learns, and a frame from the
  network with that MAC would otherwise move the entry there;
- `locked` on and `learning` off, so the bridge drops every frame from the
  port whose source MAC is not that one;
- `flood` and `mcast_flood` off, so a unicast frame for a MAC the bridge
  does not know is not copied to guests.

It also turns IPv6 off on the bridge and its ports before they are up. The
kernel is built with IPv6, and would give each of them a link-local address.

### The guest DHCP responder

`nl-guest-dhcp` is a service with no capabilities. It reads this machine's
VMs' leases from Felix, gets its taps from the helper as descriptors, and
reads and writes whole Ethernet frames on them. It answers DISCOVER and
REQUEST only for a client MAC that a lease names, only with that lease's
address, and with a lease time fixed by the compute profile. It answers ARP
for its own address, which clients renew to. The filter relies on three
things in its replies:

- It drops a request whose Ethernet source is not its `chaddr`. The bridge
  vouches for the first and nothing vouches for the second.
- Every reply's Ethernet destination is that MAC, also when the client set
  the broadcast flag. A broadcast frame goes to every port, so a broadcast
  ACK never adds a pin.
- Option 53 (message type) is the first option of every reply, right after
  the magic cookie, so a rule can tell an ACK without parsing options.

### The rules

A machine runs guests when its `init.toml` has a `[guest]` table:

```toml
[guest]
subnets = ["10.20.0.0/16"]        # where guests get their addresses
machines = ["10.77.0.0/20"]       # the machines' own networks, Felix's and the operators'
lease_s = 600                     # the responder's lease, and so how long a pin lasts
```

Its batch then has a second table, `bridge nl-guests`, compiled at image
build with the rest ([firewall.md](firewall.md)) and loaded in the same
transaction. The loader's check takes this table after `inet ninelives` and
no other, and a kernel without the bridge family refuses the whole batch, so
a machine doesn't come up with half of its filter. The forward chain has
policy drop. In order, with names matched as prefixes:

| From | Frames | Verdict |
|---|---|---|
| A guest port | UDP 68 to 67, source 0.0.0.0 or pinned, to a responder port | accept |
| A guest port | UDP source port 67 | drop |
| A guest port | ARP whose sender MAC and sender address are pinned for the port | accept |
| A guest port | IPv4 to 169.254.0.0/16, or to one of the deployment's machine networks | drop |
| A guest port | IPv4 that the kernel can read, whose source MAC and source address are pinned for the port | accept |
| A guest port | Anything else | drop |
| A responder port | UDP 67 to 68, option 53 = 5 (ACK), unicast, to a guest port | add a pin, accept |
| A responder port | UDP 67 to 68, or ARP, to a guest port | accept |
| The uplink or a tunnel port | UDP source port 67 | drop |
| The uplink or a tunnel port | IPv4 that the kernel can read, or ARP, to a guest port | accept |

So the responder sends nothing to the uplink and hears nothing from it: two
machines with guests on one VLAN each answer their own. Nothing else reaches a
guest from the network: no IPv6, so a router on the VLAN gives a guest no
address or route of its own, and no frame that the kernel can't read as IPv4,
which a DHCP client reading whole frames might take for one. The LAN's rules
below do the same.

ARP and IPv4 are matched by the EtherType in the frame, not by the kernel's
idea of the packet's protocol, so a frame a guest tagged with a VLAN of its
own is neither and is dropped. An ARP packet must also say that it maps IPv4
to Ethernet, with addresses of 4 and 6 bytes, before its sender is read. IPv4
with another version, or longer than its frame, has no protocol or ports to the
kernel, so the rule about port 67 would miss it, while a DHCP client that reads
whole frames may still take it. `meta l4proto != 255` matches only what the
kernel could read.

The pin set is `ifname . ether_addr . ipv4_addr`, dynamic, with timeouts.
The rule that adds a pin takes the port from `oifname`, the MAC from the
frame's destination, which is what the bridge chose the port by, and the
address from `yiaddr` (transport header bit 192, 32 bits), with
`guest.lease_s` as its timeout. At most 65,536 pins are held; an ACK past that
still reaches its guest, but pins nothing. A renewal's ACK refreshes the pin; a
lease that lapses takes its pin with it.

A second chain, on the bridge family's input hook, drops everything that
arrives on a guest, responder, uplink or tunnel port and would go up to the host. Its
policy is accept, for a bridge that isn't the guests'.
The `inet` table cannot do this alone: it never sees ARP, and Linux answers
ARP for any of the host's addresses on any interface. `nll0` itself is no guest's
device: the machine's NIC is a port of it, and what comes in there is for the host
as before.

The host's `inet ninelives` table begins its input chain with the same: it
drops anything that arrives on a device named `nlb*`, `nlt*`, `nld*`, `nlu*` or
`nlx*`, and sources in a guest subnet on any interface, before it looks at the
connections it has. `init check` refuses a `[guest]` whose subnets overlap
its machines' networks, since the host would then drop the other machines; a
network with bits after its prefix, shorter than /8 or listed twice; a lease
outside 60 to 86,400 seconds; and the table on a machine with a fixed role.
Adding a network is a new image, as for any other profile change.

`init firewall print` shows both tables. nft can't read back one rule of the
text, the one that adds a pin: it takes no raw bytes as an address in a set.

### Tunnels

What goes between the machines for a tunnelled network passes the host's own
filter twice, as VXLAN on `nlw0` and as WireGuard's packets on the machines'
network. The rules for both come with `[guest]`:

| Chain | What | Verdict |
|---|---|---|
| Input | On `nlw*`, UDP port 4789 | accept |
| Input | On `nlw*`, anything else | drop |
| Input | From one of `guest.machines`, UDP port 51820 | accept |
| Output | To `nlw*`, marked, UDP port 4789 | accept |
| Output | To `nlw*`, anything else | drop |
| Output | To one of `guest.machines`, marked, UDP port 51820 | accept |

- **The mark** (`0x4e4c`) tells the kernel's packets from a program's. Neither
  has a uid to go by: VXLAN's are the guest's frames, wrapped, and WireGuard's
  are its own. The bridge table gives it to a frame from a guest's port on its way
  to a tunnel port, and VXLAN keeps it; WireGuard is told to set it by
  net-bridge. Setting one takes `CAP_NET_ADMIN` or `CAP_NET_RAW`, which no
  service but net-bridge and the network service has after phase 0. So a service
  that binds a socket to `nlw0`, which anyone may, sends nothing on it.
- **From `nlw0` the host takes guests' frames and nothing for itself**, also from
  a machine that was broken into. Whatever such a machine sends to a guest is held
  to what an uplink may: no DHCP answers. It can use any guest's address there, as
  on a VLAN.
- **WireGuard's port is open to the machines' networks**, not to the cluster's
  machines one by one, since the filter is made with the image. To a packet
  that isn't from a machine's key WireGuard gives no answer.
- **VXLAN's port is open on `nlw0` alone.** The
  [probe](../experiments/private-tunnel/README.md) showed what it is for: any
  computer on the machines' network could write into a guest network otherwise.

### On the machines' own network

A VM on the LAN ([volumes-and-networks.md](volumes-and-networks.md#lan-how)) is on the
wire that the machines are on, so no port can keep it from them. What keeps it from
them is that each machine takes nothing from it. Every image of such a cluster says so,
core machines' and issuers' too:

```toml
[lan]
guests = ["10.77.12.0/22"]        # what the network's router gives nobody, for guests alone
```

Every machine's `inet ninelives` then begins by dropping two kinds of packet, before
it looks at the connections it has:

- **From a MAC that begins with `02:4e`**, which is every guest's and no machine's.
- **From an address of these ranges.** A guest can hand the router a packet for a
  machine, and the router passes it on with its own MAC and the guest's address. A
  router that puts its own address on what it passes back within one network hides that,
  and to a machine such a packet is from the router. Then a guest finds what a laptop
  there finds: open ports, and none that lets it in without a certificate.

With `[guest]` beside it the machine has `nll0`, and the forward chain goes on with:

| From | Frames | Verdict |
|---|---|---|
| A guest port (`nla`) | A source MAC that doesn't begin with `02:4e` | drop |
| A guest port | As in [the rules](#the-rules), but IPv4 only from an address of `lan.guests`, and to the machines' other networks not at all | |
| `nld0` | To a guest port, as in the rules. Anything else | drop |
| Anything else, so the network or the host | To a guest port, UDP source port 67 | drop |
| Anything else | To a guest port, IPv4 that the kernel can read, or ARP | accept |

The rule against the machines' networks is out for the one the ranges are in, since
that is where a guest's printer and router are. A pin for an address outside the
ranges lets nothing through, so a range in the address controller's settings that the
image doesn't have gives VMs without a network, and none with a way to the machines.

`init check` refuses a range with bits after its prefix or listed twice, and with
`[guest]` one that isn't a part of one of `guest.machines`, or is all of it. No
machine may have an address in a range: the others would take nothing from it.

### Guests that set their own address

A guest with no DHCP client never sends a DISCOVER, so the responder also
sends each guest an unsolicited DHCPACK for its lease when the guest's port
has carrier, and again every third of the lease time while the VM runs, so
one lost announcement does not let the pin lapse. (A port with no carrier
is not forwarding, so an ACK sent before QEMU opens the tap is lost.) The
ACK goes to the guest's MAC with a transaction id no client asked for; a
DHCP client drops it, and a guest without one has nothing listening on port
68. The port's static forwarding entry is what sends it to that port alone,
before the guest has sent anything. The bridge rule learns the pin from it
all the same. So a guest whose address was set inside it is pinned as long
as that address is its lease.

- **Imported VMs** ([#341](https://github.com/GetFelix/ninelives/issues/341)),
  which often come from Proxmox or ESXi with addresses set by hand: the
  import reads the guest's address (from the source's configuration or the
  guest agent) and records it, with the NIC's MAC, as the VM's lease, so
  the guest keeps both. The announcement pins it without the guest ever
  asking, so nothing in the guest has to change first. Keeping the MAC
  matters as much as the address: a guest that sees a new MAC often treats
  the NIC as new and drops the address configured on the old one.
- **A VM restarted on another machine**
  ([#333](https://github.com/GetFelix/ninelives/issues/333), and later
  replicated disks): the lease is the VM's on the log, not the machine's.
  The new machine's responder reads it, announces it on the new port, and
  the guest keeps its address. The old machine's pin names a port that is
  gone (G5) and expires there.
- **A live migration**, later: the target's responder announces the lease
  on the target port at switch-over, before the guest's first frame there.

## Invariants

- **G1.** After phase 0 no process on a compute machine can open
  `NETLINK_NETFILTER`; the net-bridge helper's seccomp filter refuses it as
  the DHCP client's does.
- **G2.** A frame from a guest port is forwarded only if it is DHCP to a
  responder port, or ARP or IPv4 whose source MAC and address are pinned
  for that port.
- **G3.** A pin exists only after a responder's ACK to that port, asked
  for or announced, named that address, only for the MAC the helper fixed on
  that port, and for no longer than the lease time after the last such ACK.
- **G4.** No guest bridge or port has an address, IPv6 link-local included,
  and nothing arriving on one reaches the host, ARP included. `nll0` has the
  machine's, and there it holds for what arrives on a guest's port.
- **G5.** A guest port's name is never used twice in one boot.
- **G6.** No DHCP server frame reaches a guest port except from a responder
  port.
- **G7.** A guest port sends from one MAC for as long as it exists, and no
  other port of its bridge sends from that MAC except the uplink.

- **G8.** Into the machines' tunnel go frames of guests, and of what comes out
  only frames for guests get past it. No service sends or hears there.
- **G9.** In a cluster with guests on the machines' own network, no machine takes a
  packet with a guest's MAC or with an address of the ranges set aside for them, and
  such a guest sends IPv4 only with both.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The responder is down | No new pins; running guests keep theirs until their leases lapse, then send nothing but DHCP | Fails closed; the responder restarts as any service does, and lease time bounds the gap |
| The responder is compromised | It can pin any address to any port on its VLANs, and answer guests' ARP as their gateway | It holds no capability and reads only leases; it cannot reach the host's filter or give a port another MAC, and #340's rules do not depend on it |
| The helper is compromised | It can make and remove bridges, VLANs and taps, and add host addresses and routes (T70) | It cannot change the packet filter (G1). It can name a tap something the guest rules do not match, or unlock a port, so its guests could then reach what the host's own `listen` rules give any machine on the network, and no more; T90 is the gap |
| A guest floods DISCOVERs from random MACs | The locked port drops them; the bridge learns nothing from a guest port | The network can still fill the table from the uplink, so the helper sets the bridge's limit on learned entries |
| A lease is revoked while the VM runs | The responder stops renewing; the pin lapses at the lease time | Revocation takes up to one lease time, which the profile sets short. The IPAM controller holds a revoked address that long before it leases it again, or two ports would be pinned to it |
| A VM is deleted | Its tap goes; its pin names a port that never returns (G5) and expires | No cleanup step to forget |
| Power cut | Pins are kernel state and go; guests renew or rediscover on boot | Nothing to repair |

## Security

The helper runs with `CAP_NET_ADMIN` for rtnetlink and tun only, as its own
user, with no file access beyond what its Landlock rules list; its
capability is decided in its own record (#349). The responder runs with no
capability. Neither can change the filter (G1), which is what this design
was chosen for:

- **A run-time writer in the helper**, adding and removing pins as VMs
  start and stop, was turned down. It needs `CAP_NET_ADMIN` with nfnetlink
  after boot, and a compromised helper could then flush or replace the
  host's whole filter, lifting S7 and S18 for every service, not only for
  guests. nftables offers nothing narrower: an owner-flagged table goes with
  its owner's socket, and a persistent one can be taken over.
- **Bridge locked ports with static FDB entries alone** pin the MAC with
  rtnetlink, but not the address. They are the first half of this design.
- **Learning from ACKs alone**, on a bridge that learns MACs, pins whatever
  a guest asks for: one request with another guest's MAC is enough.
- **Learning from a guest's own first frame** needs no responder, but a
  guest that boots first could claim another guest's address.
- **Static rules per child-pool slot** cannot work: addresses come from
  leases at run time, not from slots.

Requirements and threats: S7 and S18 (nothing changes the filter after
boot), T88 (guests off the host, Felix, metadata and each other's
addresses), T90 (the helper's reach, bounded by G1).

## Test plan

| Check | Where | Proves |
|---|---|---|
| The `bridge nl-guests` table for a compute config, the host's input rules, and that a batch reaches no other table. *Built:* `init/src/firewall/guests/tests.rs` | Unit, beside the firewall's | G2, G4, G6 as rules |
| Two machines with the whole filter, a guest on each and WireGuard between them, and a third computer beside them: the guests reach each other; a program, root's too, gets "not permitted" for the tunnel and for both its ports; a VXLAN packet the third computer sends as if it were a machine goes nowhere; a machine whose filter is gone reaches no port of the other through the tunnel that it reaches beside it, and its guest answers no DHCP. *Built:* `init/tests/firewall.rs` | Root, in network namespaces, on a kernel with WireGuard | G6, G8 |
| What the kernel holds after loading equals what `init firewall print` prints, and its expressions are the ones `nft` builds from that text. *Built:* `init/tests/firewall.rs` | Root, in a network namespace | The batch is what loads |
| Real frames on a bridge with two guests, a responder and an uplink: DHCP reaches the responder alone; an offer or an ACK to everybody pins nothing, an ACK to one port pins it; another address, another MAC, a machine's address, metadata, a VLAN tag, IPv6 and a DHCP answer from a guest or the uplink go nowhere; from the uplink, ARP and IPv4 reach a guest, and IPv6 and IPv4 that the kernel can't read don't; the host answers none of them, and does without the rules. *Built:* `init/tests/firewall.rs` | Root, in a network namespace | G2, G3, G4, G6 |
| The helper's attempt to open `NETLINK_NETFILTER` is refused | qemu, as for the DHCP client | G1 |
| Real frames on `nll0` with a machine's own address, three guests, the responder and the network: a guest reaches a laptop, the laptop the guest, and a guest another; none reaches the machine, its own or another's guest, also by way of a router; a laptop still does; nobody but the responder answers a guest's DHCP; an address outside the ranges, though pinned, sends nothing; without the rules the machine hears all of them. *Built:* `init/tests/firewall.rs` | Root, in a network namespace | G2, G4, G6, G9 |
| Two guests on two tenants' VLANs: neither reaches the other, the host, Felix's ports or 169.254.169.254; one that sends with the other's MAC or address, a static address, or as a DHCP server gets nothing through | qemu, three machines (#346's done criterion) | G2, G4, G6 |
| A guest that asks for a lease with another guest's MAC, as the frame's source, as `chaddr` only, and with the broadcast flag set, gets no pin; a frame with a guest's MAC from the uplink does not move its entry | qemu, two guests on one VLAN | G3, G7 |
| A guest's ARP for each of the host's addresses gets no answer; the bridge and its ports have no address, IPv6 included | qemu | G4 |
| A pin appears on ACK, refreshes on renewal and lapses without one; a deleted VM's port name never returns, also after the helper restarts | qemu | G3, G5 |
| A guest with no DHCP client and its lease's address set by hand is pinned by the announcement and reachable; with any other address it gets nothing through | qemu | G2, G3 |
| A VM stopped on one machine and started on another keeps its address and is reachable there | qemu, two machines | G3 |
| The responder stopped: guests keep sending until lapse, then only DHCP | fault | Failure modes |

## Open questions

- IPv6 for guests: its own design, before any guest needs it.
- The lease time the profile sets (`guest.lease_s`), which bounds how long a
  revoked or lapsed lease keeps its pin. Proposed: 10 minutes, renewed at
  half. The responder has to be given the same number.
