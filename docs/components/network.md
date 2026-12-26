# Network service (`nl-network`)

Status: **Accepted**, 2026-12-25, with the picks under [Decided](#decided). Answers the open question in
[init.md](init.md#open-questions), "Which DHCP client, and whether it
splits", and the DNS row under it, within what
[#69](https://github.com/GetFelix/ninelives/issues/69) decided for the
applier ([Bounding the clock and the network helpers](init.md#bounding-the-clock-and-the-network-helpers)).
The choices that are Gabriel's are at the end, each with a pick. Built in
[`network/`](../../network/), and every image runs both services
([Changes elsewhere](#changes-elsewhere)).

## What it does

Every image brings up loopback and nothing else, so a machine cannot reach
its issuer, its peers or the join's cloud metadata. `nl-network` gets an
IPv4 lease by DHCP on each NIC the image allows and applies it: one address
and prefix, a default route, classless static routes, the MTU, and up to
three DNS servers in `/run/resolv/resolv.conf`. It renews and rebinds the
lease, and takes the address away when the lease ends. It is two services:
`network-parse`, which reads every byte that came off the wire and holds
nothing, and `network`, the applier, which holds `CAP_NET_ADMIN` and reads
only the parser's typed answers.

## What it does not do

- **No DHCPv6, no SLAAC, no router advertisements.** IPv6 stays link-local.
  S7's input chain accepts neighbour discovery only, so a router
  advertisement is dropped before the kernel sees it, and `/proc/sys` is
  read-only, so nothing turns `accept_ra` on. The join, Felix and the issuer
  all work over IPv4 today; IPv6 waits for a cluster that needs it, and
  then for its own design (firewall.md's open row).
- **No hook script, no shell** (S1). What a lease changes is fixed in code.
- **No option it does not apply.** Hostname (12), domain and search list
  (15, 119), NTP servers (42), static routes (33), vendor options (43),
  proxy and boot options are read past and dropped. A search domain from
  the network would make short names resolve somewhere the network chose.
- **No RELEASE.** A restart or a reboot asks for the same address again,
  which the cluster's records of peer addresses rely on.
- **No lease kept across boots** (no INIT-REBOOT). Each boot starts with a
  DISCOVER; a cloud's server gives the same address back. The service
  writes nothing to `$DATA` and runs with or without the data partition.
- **No ARP probe and no DECLINE** before using an address. A conflict shows
  as connections failing; on the clouds and qemu networks of M1 the server
  owns the subnet.
- **No configuration from the kernel command line.** `CONFIG_IP_PNP` is not
  built and the init reads no command line, so init.md's "except where the
  kernel command line configures the network" has nothing behind it; this
  design drops that clause.
- **No interfaces it did not choose.** Bridges, VLANs, taps and veths
  (net-bridge's, and any other) are never touched (below).

## Interfaces

### Two services, one socket

| Service | uid | Capabilities | Reads | Writes |
|---|---|---|---|---|
| `network-parse` | its own | none | frames from its socket | typed answers on its socket |
| `network` | its own | `CAP_NET_ADMIN`, ambient; `CAP_NET_RAW` until its packet sockets are open | routing netlink, typed answers | routing netlink, its packet sockets, `/run/resolv/resolv.conf` |

Both are phase 1 long-running services. The parser listens on
`/run/ninelives/network/parse`, a `SOCK_SEQPACKET` socket in a directory
the init makes for it, 0755, the socket 0666, as `nl-tpm` does
([attested-join.md](attested-join.md)). It answers only a peer whose
`SO_PEERCRED` uid is the applier's, given as `--caller <uid>`, which
`init check` holds to the `network` service's uid. A parser that is not up
yet, or restarts, is reconnected to every second.

This is the split init.md describes with one change: the applier keeps its
sockets rather than passing them to the parser. A parser holding a packet
socket could send any frame on the link and read whatever the socket's
filter lets through; one holding only its Unix socket can send nothing to
the network. The applier copies frames to the parser without reading them,
and builds the few frames it sends itself from typed fields.

### The applier's sockets

- **One packet socket per NIC**: `AF_PACKET`, `SOCK_RAW`, protocol IPv4,
  bound to the NIC's index, with a classic BPF filter that passes only
  unfragmented IPv4 UDP to port 68 that is for this NIC and is locked
  (`SO_LOCK_FILTER`), so not even the applier can widen it later. The kernel
  takes an 802.1Q tag off before a packet socket sees the frame and marks
  one whose VLAN the machine has no link for as another host's, so a tagged
  frame is dropped here, by its packet type. Packet sockets see frames below
  netfilter's IP hooks, which is why DHCP works before the address exists
  and why S7 and S18 do not cover this traffic: the filter and the frame
  builder are what bound it. No UDP socket and no port 68 listener, so no
  `CAP_NET_BIND_SERVICE` and no `listen` row in the packet filter.
- **One routing netlink socket**, joined to the link group: the NICs, their
  carrier, and the address and route requests.
- Once every packet socket is open, the applier drops `CAP_NET_RAW` from
  its ambient, permitted and effective sets, before it reads any answer.
  A NIC that appears later gets no lease until the service restarts (see
  Failure modes).

### Messages on the parser's socket

Fixed layouts, one per datagram, little-endian, version byte first.

| Message | From | Body |
|---|---|---|
| `frame` (1) | applier | a flag byte, whose one bit says the kernel marked the frame's UDP checksum as not filled in yet (below), then the whole Ethernet frame, at most 1518 bytes |
| `reply` (2) | parser | kind (offer, ack, nak), xid, chaddr, the frame's Ethernet source, yiaddr, server id, lease, T1, T2 (seconds, absent as 0), prefix length, router, up to 16 routes (destination, prefix, gateway), MTU, up to 3 DNS servers, each list with its count |
| `ignored` (3) | parser | a reason code, for the record |

One frame is in flight at a time; no answer within a second closes the
connection and the frame is dropped. The applier checks the layout,
then checks the reply against the [lease bounds](#what-a-lease-may-say)
again, so a parser bug reaches no further than a typed lease would.

### Which NICs

A NIC is one rtnetlink reports as `ARPHRD_ETHER` with a MAC, never
loopback, that the service's `--nic` arguments allow. `--nic any`, on
every image today, takes a link with a parent device
(`IFLA_PARENT_DEV_NAME`, which bridges, VLANs, taps and veths lack) and no
`IFLA_INFO_KIND`; `name:<name>` and `mac:<MAC>` take that link as the
image names it. A link that is a bridge's port is never one. On a machine
whose guests are on the machines' own network the init has made the NIC a
port of `nll0`, with the NIC's MAC
([volumes-and-networks.md](volumes-and-networks.md#lan-how)): `any` and
the NIC's MAC take `nll0` in its place, and `name:nll0` names it. Each gets its own lease. Default
routes carry metric 100 plus the NIC's position in index order, so the
first NIC's wins and the next takes over if that lease ends.

### What a lease may say

Checked by the parser, and again by the applier; one failure refuses the
lease whole, except where a field is said to be dropped.

- **Address**: unicast, not in 0/8, 127/8, 169.254/16, 224/4 or 240/4.
  With a prefix under 31, neither the subnet's address nor its broadcast.
- **Prefix**: from option 1, contiguous, 1 to 32. No option 1, no lease.
- **Routes**: option 121, at most 16, each destination with no bits past its
  prefix and not in 127/8, 224/4 or 240/4. Gateway 0.0.0.0 means on-link
  (prefix 8 or longer). Any other gateway must be on-link: inside the
  lease's prefix or a /32 or wider on-link route of the same option, as
  clouds that hand out a /32 do. With option 121, option 3 is ignored
  (RFC 3442); without it, the first router of option 3, on-link the same
  way, gives the default route.
- **MTU**: option 26 from 576 to 9001; outside that it is dropped and the
  NIC keeps its MTU.
- **DNS**: option 6, unicast, not loopback; the first three kept.
- **Times**: a lease of at least 60 s; T1 and T2 used only when
  30 s <= T1 < T2 < lease, otherwise half and seven eighths of it; a lease over
  7 days is scheduled as 7 days.
- **Server**: option 54, unicast, present in every offer and ack.

### Its state machine

RFC 2131's INIT, SELECTING, REQUESTING, BOUND, RENEWING and REBINDING, one
per NIC, in a pure module with the clock and the random source passed in.
Retransmits back off 4, 8, 16, 32 and 64 s, each with up to a second of
jitter, and stay at 64 s. Only a reply whose xid and chaddr are this NIC's
current ones counts; in REQUESTING, RENEWING and REBINDING only from the
server chosen. A NAK goes back to INIT after 10 s, never at once. At T1 a
REQUEST goes to the server's address at the Ethernet address the ack came
from; at T2 it is broadcast; at the lease's end the address and its routes
are removed. A NAK while renewing or rebinding removes them at once. A new ack
that changes nothing puts the same lease on the NIC again, which starts the
address's kernel lifetime over and changes nothing else; without it the
kernel would take the address away at the end of the first lease.

### `/run/resolv/resolv.conf`

`nameserver` lines from the lease of the NIC whose default route wins, or
the first NIC's with a lease when none has one, and nothing else, written to a temporary file in `/run/resolv` and renamed over.
The image links `/etc/resolv.conf` to it (image.md's listed symlink).
Nothing on a machine needs DNS today: the join and the renewal helpers
connect by address, so a hostile resolver reaches only a future name
lookup, which TLS must then hold.

## Invariants

- N1. `network-parse` holds no capability, no socket but its listener and
  its one connection, and no file.
- N2. `network` opens no socket but its packet sockets, its routing netlink
  socket and its connection to the parser, and holds `CAP_NET_RAW` only
  until its last packet socket is open.
- N3. Every address and route the applier adds comes from a lease that
  passed the bounds above; it never touches loopback or an interface that
  is not a chosen NIC.
- N4. Every frame the applier sends is a DISCOVER or REQUEST it built
  itself, from its own MAC, to port 67.
- N5. No NIC sends more than one DISCOVER in 4 s, or restarts from a NAK
  sooner than 10 s, whatever the network sends.
- N6. A lease is never used past its end; at its end the address and every
  route it added are gone. The address carries the lease as its kernel
  lifetime, so this holds even with the applier stopped.

## Failure modes

| Failure | What happens | Why acceptable |
|---|---|---|
| No server answers | DISCOVER every 64 s, forever. `no lease` recorded once per NIC after 60 s and hourly after. The machine stays up on loopback; the join waits for its issuer, services retry | A reboot gets no answer either; whatever fixes the network fixes the machine |
| Parser crashes or hangs | The frame is dropped; the applier reconnects; the init restarts the parser | A lost reply is a retransmit |
| Applier crashes | The init restarts it; leases start over with DISCOVER, the old addresses stay until the new ack replaces them | Same server, same address |
| A hostile server answers first | Its lease is applied within the bounds | DHCP has no authentication; see Security |
| Netlink refuses a change | Recorded; the whole change is tried again after 4 s, doubling to 64 s, with the time the lease has left as the address's lifetime | A half-applied lease is finished or removed on the next one |
| A flood to port 68 on one NIC | At most 64 frames are read from a NIC in a turn, and one refused reply is recorded in 10 s | The other NICs and every timer still get their turn; the flood is dropped by the socket's own buffer |
| A NIC loses carrier | The lease is kept until its end; on carrier, RENEWING at once | A cable pull is not a new network |
| A NIC appears after start | Ignored until a restart; recorded | Hot-plug on a cluster machine is rare; reopening a packet socket would need `CAP_NET_RAW` all the time |

## Security

T20 and T70 are this service's. What it defends against:

- **Malformed packets.** Only the parser reads them, with no capability,
  no file and no socket to the network; its seccomp profile allows its
  Unix socket and nothing else. Every refusal is a typed reason. Parsing
  refuses a VLAN tag still in the frame, fragments, bad IPv4 or UDP checksums, lengths that
  disagree and options past the frame. Long options split across several
  instances are joined as RFC 3396 says. Option 52 (overload) is not
  followed, so the `sname` and `file` fields are never read as options.
  A UDP checksum the kernel marks as not filled in yet
  (`TP_STATUS_CSUMNOTREADY` in the packet socket's `PACKET_AUXDATA`) is
  not checked, as dhclient and dhcpcd do not check it: a reply from this
  host's own stack, or from a virtio peer with checksum offload, such as a
  DHCP server on the hypervisor or on a test host's bridge, carries its
  checksum only once it leaves the host, so on a veth or a tap it is never
  filled in. The applier reads that status from the kernel, not from the
  frame, and passes it as the frame message's one flag; the IPv4 header's
  checksum is checked either way.
- **A hostile server on the segment.** It can give any lease the bounds
  allow, and so be the default gateway or the resolver. That is what any
  host on the link can already be by ARP; T2 holds it to availability:
  every connection the machine makes is TLS to a certificate it checks.
  It cannot route past the link (gateways must be on-link), cannot touch
  loopback, cannot open a port (the packet filter does not change) and
  cannot set a hostname or a search domain.
- **Lease timing.** A 0 s lease, T1 after T2, or a flood of NAKs or offers
  cannot make the client send faster than N5 or apply a lease shorter
  than 60 s.
- **The applier, the broadest grant on the machine.** It reads no packet.
  Its seccomp profile allows `socket` for `AF_NETLINK` with
  `NETLINK_ROUTE`, `AF_UNIX`, and `AF_PACKET`, which fails without
  `CAP_NET_RAW` once that is dropped; it denies the xtables `setsockopt`
  options. What a compromised applier can still do is init.md's T70 list:
  send this machine's traffic to another on-link next hop, and send frames
  on its links through the packet sockets it holds.

## Test plan

- Unit and property tests in `network/` (no root), built: every refusal of the
  frame parser, built and mutated replies (each byte, truncations, random
  bytes) never panic and either parse to a lease that passes the bounds or
  are refused; the lease bounds one rule at a time; the state machine on a
  fake clock (each transition, backoff bounds, N5 under a flood, wrong xid,
  chaddr and server, NAK, renew, rebind, expiry, N6); the parser messages
  round trip and every wrong length is refused; the netlink requests byte
  for byte.
- As root in a network namespace (CI's `network` job, as net-bridge's),
  built: a veth pair, a small server on one end, both services on the
  other: address, default route, MTU and resolv.conf as leased, `CAP_NET_RAW`
  gone from the applier, a renewal from the leased address when carrier
  comes back, whose ack of the same lease starts the address's lifetime
  over, and the address and route removed when the server answers one with a
  NAK. A lease netlink refused is on the NIC after the next try, and a frame
  with an 802.1Q tag is never read. A
  server that answers through the host's own UDP stack, whose checksum a
  veth never fills in, still gives its lease. The parser refuses another
  uid and drops a malformed message.
- qemu, built: the test image's services boot with `--rogue-ntp` puts the
  machine on qemu's user network, whose DHCP server leases it 10.77.0.10
  (`dhcpstart`); the boot fails unless the capture shows the guest's DHCP
  request, the server's answer and then the guest on the link as
  10.77.0.10, which nothing but the lease gives it. The launchers'
  read-backs must show the applier's `CAP_NET_ADMIN` and `CAP_NET_RAW` and
  the parser's nothing, and the inspector holds both processes within
  their launchers' sets with a seccomp filter. The smoke test's three
  machines lease their addresses from `scripts/dhcp_server.py` on the
  host's bridge, so their Felix cluster forms only if the client works
  over a tap, where the host's replies carry no UDP checksum. Not checked
  yet: that `CAP_NET_RAW` is gone from the running applier (the inspector
  allows a service to hold less than its launcher, not more).

## Decided

Accepted on 2026-12-25 with the pick in each row; the other options are kept for the record.

| Choice | Options | Decided, and why |
|---|---|---|
| Which client | dhcpcd with its privilege separation; our own small client in Rust | **Our own.** dhcpcd's separation starts as root to change uid and chroot, which no service may (S24), and its privileged side carries out what the unprivileged side asks rather than a bounded lease; it is tens of thousands of lines of C. The client here is about 3,000 lines of Rust with its comments, and 2,400 of tests, with no dependency beyond rustix and libc. |
| Share guest-dhcp's parser | One wire crate for both; separate | **Separate for now.** guest-dhcp reads requests from a guest; this reads replies from the network, with other refusals. Only the checksum and framing (about 100 lines) are the same; a shared crate once both are merged. |
| Where the parser runs | Its own service and uid (above); a child of the applier that drops its capabilities and confines itself | **Its own service**, as init.md's table says: its own uid, cgroup and init-compiled profile, with no new init code but the socket directory. A child pool cannot be used: pools are for services with no ambient capability. |
| Which NICs | Every physical Ethernet NIC; only the first; ones the image or the config partition names | **Every physical Ethernet NIC**, default routes by metric. The `--nic` list lets an image name them later. |
| No lease | Keep trying; reboot after a while; mark the machine degraded | **Keep trying**, and record it. A reboot does not make a server answer. |
| IPv6 | Link-local only; SLAAC; DHCPv6 | **Link-local only** until a cluster needs it. |

## Changes elsewhere

All built:

- init.md: the network row and the capability table name the two services;
  the applier keeps its sockets; its seccomp row adds `AF_UNIX` and
  `AF_PACKET`; the kernel command line clause is dropped;
  `/run/ninelives/network` is made like `/run/ninelives/tpm`; `init check`
  holds `--caller` to the applier's uid and refuses `CAP_NET_BIND_SERVICE`,
  which nothing here needs.
- image.md: the `/etc/resolv.conf` link is in `images/symlinks.toml`;
  `nl-network` is built with the init's pins and installed in every
  variant; both services are in the base `images/init.toml`, with users
  911 and 912 and their recorded seccomp profiles.
- The test image's `network` stand-in (`init probe net`) is gone, and the
  smoke test's addresses come from a DHCP server on its bridge.
