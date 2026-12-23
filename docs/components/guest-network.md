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

**Status:** proposed; whether a guest may keep an address it set itself
is waiting on a decision (see [Open questions](#open-questions)). Nothing
here is built. The compute kernel profile in
#347 carries what it needs: bridge, 802.1Q, TUN and nftables' bridge
family.

## What it does

Each guest VLAN on a compute machine is a bridge with no host address, whose
ports are the machine's 802.1Q uplink, one tap for NineLives' guest DHCP
responder, and one tap per VM. Rules loaded at boot with the host's packet
filter let a VM's tap send only ARP and IPv4 from the MAC and address its
lease gave it, and drop anything a guest sends to the host, to link-local
or metadata addresses, or as a DHCP server. The pins are learned in the
kernel's datapath from the responder's DHCPACKs, so nothing writes the
packet filter after boot.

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

## Interfaces

### Devices

Made by the net-bridge helper over rtnetlink, per guest VLAN:

| Device | Name | What it is |
|---|---|---|
| Bridge | `nlb<vlan>` | The VLAN's bridge. Never given an address: the helper has no request type that adds one |
| Uplink | `<nic>.<vlan>` | The 802.1Q interface on the machine's NIC, a port of the bridge |
| Responder port | `nld<vlan>` | A tap handed to `nl-guest-dhcp` as a descriptor, a port of the bridge |
| Guest port | `nlt<12 hex digits>` | A VM's tap, handed to its QEMU as a descriptor ([#345](https://github.com/GetFelix/ninelives/issues/345)) |

A guest port's name comes from a counter the helper keeps for the boot and
never reuses, so a pin left by a deleted VM names a port that will not
exist again. That lets pins expire by timeout instead of being removed.

### The guest DHCP responder

`nl-guest-dhcp` is a service with no capabilities. It reads this machine's
VMs' leases from Felix, gets its taps from the helper as descriptors, and
reads and writes whole Ethernet frames on them. It answers DISCOVER and
REQUEST only for a client MAC that a lease names, only with that lease's
address, and with a lease time fixed by the compute profile. Option 53
(message type) is the first option of every reply, right after the magic
cookie, so a rule can tell an ACK without parsing options. That layout is
part of the filter's contract.

### The rules

The compute profile's batch adds a table `bridge nl-guests`, compiled at
image build with the rest ([firewall.md](firewall.md)) and loaded with it.
Its forward chain, in order, with names matched as prefixes:

| From | Frames | Verdict |
|---|---|---|
| A guest port | UDP 68 to 67, source 0.0.0.0 or pinned, to a responder port | accept |
| A guest port | UDP source port 67 | drop |
| A guest port | ARP whose sender MAC and sender address are pinned for the port | accept |
| A guest port | IPv4 to 169.254.0.0/16 | drop |
| A guest port | IPv4 whose source MAC and source address are pinned for the port | accept |
| A guest port | Anything else | drop |
| A responder port | UDP 67 to 68, option 53 = 5 (ACK), to a guest port | add a pin, accept |
| A responder port | Anything else to a guest port | accept |
| A responder port | Anything to the uplink | drop |
| The uplink | UDP source port 67 | drop |

The pin set is `ifname . ether_addr . ipv4_addr`, dynamic, with timeouts.
The rule that adds a pin takes the port from `oifname`, the MAC from the
BOOTP header's `chaddr` (transport header bit 288, 48 bits) and the address
from `yiaddr` (bit 192, 32 bits), with the profile's lease time as its
timeout. A renewal's ACK refreshes the pin; a lease that lapses takes its
pin with it.

### Guests that set their own address

A guest with no DHCP client never sends a DISCOVER, so the responder also
sends each guest an unsolicited DHCPACK for its lease when the guest's port
appears, and again at half the lease time while the VM runs. The ACK goes
to the guest's MAC with a transaction id no client asked for; a DHCP client
drops it, and a guest without one has nothing listening on port 68. The
bridge rule learns the pin from it all the same. So a guest whose address
was set inside it is pinned as long as that address is its lease.

- **Imported VMs** ([#341](https://github.com/GetFelix/ninelives/issues/341)),
  which often come from Proxmox or ESXi with addresses set by hand: the
  import reads the guest's address (from the source's configuration or the
  guest agent) and records it as the VM's lease, so the guest keeps it
  unchanged.
- **A VM restarted on another machine**
  ([#333](https://github.com/GetFelix/ninelives/issues/333), and later
  replicated disks): the lease is the VM's on the log, not the machine's.
  The new machine's responder reads it, announces it on the new port, and
  the guest keeps its address. The old machine's pin names a port that is
  gone (G5) and expires there.
- **A live migration**, later: the target's responder announces the lease
  on the target port at switch-over, before the guest's first frame there.

The host's `inet ninelives` table gains two rules at the top of its input
chain: drop anything arriving on a guest bridge or port, and drop sources
in the deployment's guest subnets on any interface. The subnets are listed
in the compute profile's `init.toml` (`guest.subnets`) and compiled like
`machine.metadata`; adding one is a new image, as for any other profile
change.

## Invariants

- **G1.** After phase 0 no process on a compute machine can open
  `NETLINK_NETFILTER`; the net-bridge helper's seccomp filter refuses it as
  the DHCP client's does.
- **G2.** A frame from a guest port is forwarded only if it is DHCP to a
  responder port, or ARP or IPv4 whose source MAC and address are pinned
  for that port.
- **G3.** A pin exists only after a responder's ACK to that port, asked
  for or announced, named that MAC and address, and for no longer than the
  lease time after the last such ACK.
- **G4.** No guest bridge or guest port has an address, and the host's input
  chain drops anything arriving on one.
- **G5.** A guest port's name is never used twice in one boot.
- **G6.** No DHCP server frame reaches a guest port except from a responder
  port.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The responder is down | No new pins; running guests keep theirs until their leases lapse, then send nothing but DHCP | Fails closed; the responder restarts as any service does, and lease time bounds the gap |
| The responder is compromised | It can pin any address to any port on its VLANs | It holds no capability and reads only leases; it cannot reach the host's filter, and #340's rules do not depend on it |
| The helper is compromised | It can make and remove bridges, VLANs and taps, and add host addresses and routes (T70) | It cannot change the packet filter (G1), so guests stay off the host's input chain and pins stay the responder's |
| A guest floods DISCOVERs from random MACs | Each is forwarded to the responder only; the bridge learns the MACs | The responder answers only leased MACs; the bridge's FDB limit, set by the helper, bounds the table |
| A lease is revoked while the VM runs | The responder stops renewing; the pin lapses at the lease time | Revocation takes up to one lease time, which the profile sets short |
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
- **Bridge locked ports with static FDB entries** pin the MAC with rtnetlink
  alone, but not the address. Kept as a possible second layer.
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
| The `bridge nl-guests` batch, byte for byte, for a compute config; the host's two input rules and the guest subnets | Unit, beside the firewall's | G2, G4, G6 as rules |
| What the kernel holds after loading equals what `init firewall print` prints | qemu, as for `inet ninelives` | The batch is what loads |
| The helper's attempt to open `NETLINK_NETFILTER` is refused | qemu, as for the DHCP client | G1 |
| Two guests on two tenants' VLANs: neither reaches the other, the host, Felix's ports or 169.254.169.254; one that sends with the other's MAC or address, a static address, or as a DHCP server gets nothing through | qemu, three machines (#346's done criterion) | G2, G4, G6 |
| A pin appears on ACK, refreshes on renewal and lapses without one; a deleted VM's port name never returns | qemu | G3, G5 |
| A guest with no DHCP client and its lease's address set by hand is pinned by the announcement and reachable; with any other address it gets nothing through | qemu | G2, G3 |
| A VM stopped on one machine and started on another keeps its address and is reachable there | qemu, two machines | G3 |
| The responder stopped: guests keep sending until lapse, then only DHCP | fault | Failure modes |

## Open questions

- Whether a guest may use an address NineLives has not recorded. This
  design says no: a guest's address is its lease, whether DHCP or the guest
  itself sets it, and imports record the address they find. Allowing
  unrecorded addresses would need a writer after boot or trust in the
  guest's first frame, both turned down above. Gabriel decides.

- IPv6 for guests: its own design, before any guest needs it.
- The lease time the profile sets, which bounds how long a revoked or
  lapsed lease keeps its pin. Proposed: 10 minutes, renewed at half.
  Decided with #331.
