# 0023: Per-VM firewall rules as data, not as packet filter writes

**Status:** Accepted, 2026-12-27. Not built yet ([#340](https://github.com/GetFelix/ninelives/issues/340)).

## Context

#340 asks for rules and security groups per VM NIC, changed at run time
through admission and traced with `fx why`. The guest network floor
([guest-network.md](../components/guest-network.md), accepted) rests on G1:
after boot, no process on a compute machine can open `NETLINK_NETFILTER`,
so nothing can rewrite the host's packet filter, whose `inet ninelives`
table carries S7 and S18 for every service. Per-VM rules change whenever a
tenant edits a security group, so they cannot be compiled into the boot
batch as the floor's rules are. Something has to change what is enforced
at run time without being able to change the host's filter.

## Decision

Per-VM rules are enforced by one eBPF program, compiled into the image and
loaded in phase 0 with the packet filter, attached by the net-bridge helper
to each guest port as it makes it (tcx, ingress and egress), and reading
the rules from BPF maps. The maps are the only thing that changes at run
time. A rules service with no capability holds their descriptors, passed
from phase 0, and writes each VM's compiled rules into them when admission
accepts a change; it cannot load a program, attach one, or reach netfilter.
The program only narrows: what it passes still meets the floor. Each port
has an entry, and a VM with no rules of its own has one that says so and
may do what the floor allows. A port with no entry passes nothing, so
rules that aren't written yet, or were lost, close the port and never open
it. Rules are stateful
through the kernel's conntrack (`bpf_skb_ct_lookup`), so return traffic of
an allowed connection passes as a security group's does.

## Options considered

- **A run-time nftables writer** (the helper, or a rules service, with
  `NETLINK_NETFILTER`): the natural tool, and stateful for free. Lost
  because nfnetlink is all or nothing: a holder can flush or replace the
  host's whole filter, which is the reason G1 exists (guest-network.md,
  "Security"). An owner-flagged table goes with its owner's socket.
- **Rules compiled into the image**: G1 holds, but every rule change is a
  new image, which is not what a security group is.
- **One network namespace per VM with its own filter**: the VM's namespace
  filter could be rewritten without touching the host's, but its writer
  still needs `CAP_NET_ADMIN` in that namespace, a veth pair per NIC costs a
  copy per packet, and the guest floor would have to be repeated in each.
- **Rules in the guest**: not enforcement; the tenant is root there.

## Consequences

- The compute kernel profile (#347) gains `CONFIG_BPF_SYSCALL`, BPF JIT,
  tcx and the conntrack kfuncs; phase 0 loads the program and creates the
  maps, as it loads the filter.
- The helper's job grows by one step per guest port (attach the program),
  with the descriptors phase 0 gave it; it never holds a map's.
- The program and its map layout are a compatibility surface: a new image
  with a new layout rewrites the maps at boot from the log, which is where
  the rules live.
- A rule's trace runs request → admission → the rules record → the map
  write, which the rules service records as it makes it (#340's done line).
- eBPF code joins the trusted base, and has to be reviewed and tested as
  the filter is: byte for byte against a reference, and in qemu.

## Reopen when

- netfilter gains a capability narrower than all of nfnetlink, such as a
  table its owner cannot be used to leave.
- The eBPF path costs more per packet than the floor's own rules do, by a
  measure taken on the compute profile.
