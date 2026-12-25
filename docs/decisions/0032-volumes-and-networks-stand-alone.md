# 0032: Volumes and networks are things of their own, and a VM's description says which it uses

**Status:** Accepted, 2026-12-25. Extends [0021](0021-vm-disks-are-files.md), whose volumes come
only with a VM, and changes one rule of the accepted
[guest-network](../components/guest-network.md) design. The design is
[volumes-and-networks.md](../components/volumes-and-networks.md).

## Context

Today a volume is made as part of a VM and belongs to it for good, and nothing on
main makes a network. So nobody can keep a database's disk while they replace the
VM around it, put two apps on a network of their own, or see what space there is
before they need it. People who come from Proxmox or from a cloud expect to make
these things first and combine them after.

Two pieces are being built now that would fix the shape by accident: admission's
rules for VM requests, and the controller that hands out addresses. Room for
volumes and networks by name is cheapest before they merge.

A home lab adds a second need. Its VMs should be on the network the laptops are on.
The accepted design has only VLANs, and a host with no address on any guest bridge.
A machine at home has one network port, so it can have both only if the two share it.

## Decision

**A volume and a network are made by name, by a request of their own, have an owner
and a path, and outlive the VMs that use them. What a VM uses is in the VM's
description: a disk is either new or an existing volume, and a card names a network.
Attaching is a change of that description. There is no request to attach.**

- **A disk made with a VM is a volume too.** It has a name, is listed, and can be
  detached and used again.
- **A local volume goes to a machine as late as possible**, with the first VM that
  uses it, and stays there. Its machine being down never leads to an empty one in
  its place.
- **One VM at a time** writes to a volume, and VM and volume have one owner.
- **`vm-placement` decides volumes**, because where a volume is and where a VM runs
  is one question. The address controller decides networks and addresses.
- **Two kinds of network.** A private one goes between machines through an encrypted
  tunnel, or in a VLAN when the request names one. Until the tunnel is built the
  cluster picks a VLAN. A LAN one, at most one per cluster and only where the image's
  profile allows it, puts VMs on the machines' own network.
- **On the LAN, a guest doesn't reach a cluster machine directly.** That rests on fixed
  rules loaded at boot, on every machine of the cluster. By way of the home's router
  it can reach the ports a laptop there can. The rule that no guest bridge
  has an address holds for private networks only.
- **A Wasm program gets neither.** Its state stays on the log and its reach is the
  names in its spec ([0026](0026-a-program-sees-its-names.md)).

## Options considered

- **A request to attach, as clouds have.** Two places would then say which disks a VM
  has, its description and a list of attachments, and starting the VM would need both
  to agree. With one description, one record says what the VM was at any time.
- **Disks stay part of a VM, with export and import.** Moving a database to a new VM
  would mean copying it. It also hides what is left after a VM is deleted.
- **A volume gets its machine when it is made.** Simple, and wrong half the time: the
  person would have to know where the VM will fit later. They still can say so.
- **A controller of its own for volumes.** It and `vm-placement` would each promise
  room on a machine without knowing what the other promised.
- **Only VLANs, and no LAN.** Safer, since guests and machines share no wire. A home
  lab would need a router VM before a single VM could be reached from a laptop.
- **VXLAN alone, as Proxmox has it.** Its documentation says that it isn't encrypted. In
  a [probe](../experiments/private-tunnel/README.md) a laptop on the machines' network
  wrote into a guest's private network by using a machine's address. WireGuard drops
  what isn't from a machine's key.
- **VLANs only.** They need every switch on the way to agree, and don't pass a router.
  They stay for those who use them already.
- **EVPN with a routing daemon on every host.** Built for data centres. It would run a large
  program with rights over the network on every machine, to find out what the log
  already says.
- **A second network port for guests.** The clean way where there is one, and a later
  setting. Most small machines have one.
- **The host as a router with NAT for private networks.** It would need rules that
  change while the machine runs, which 0015 and guest-network.md were built to avoid.
  A small VM with two cards does the same job from outside the host. It needs one more
  fixed rule, for a card that may send what it passes on.
- **Disks and network cards for Wasm programs.** What they did with them would not be on the log,
  so they could no longer be moved, replayed or asked why.

## Consequences

- Attaching takes effect at the VM's next start until the driver can do it while the
  VM runs.
- With one copy, a volume ties its VMs to one machine. People will meet that sooner
  now that volumes are visible, and the pages have to say it before they do.
- Requests about VMs check more than one grant: also those on each volume, network
  and image they name.
- `vm/reconfigure` names the disks it keeps by volume and no longer by place. Nothing
  sends it yet.
- A cluster that turns the LAN on needs an image with that setting on every machine,
  the issuers included.
- A guest on the LAN is to the cluster's machines at least what a laptop there is: it
  finds their open ports, by way of the router, and only certificates and tokens keep
  it out. On a private network without a gateway it can't send them anything.
- VMs on the LAN can't open pages that a cluster machine serves on its own address,
  Mission Control's included, until one way in is designed.
- The compute kernel gets VXLAN and WireGuard, which kernel.md keeps off, and the machines
  open one more port to each other. Core machines get neither.
- Frames in a private network are 1390 bytes, and what a tunnel costs in speed is not
  measured.
- A private network has no way out until the router VM exists, except through a router
  the owner already has.
- An imported VM on the LAN gets a new MAC address.

## Reopen when

- Volumes with two copies are offered, since a volume then has two machines.
- Felix or felixd can hold large files, which would give a Wasm program something
  like a volume whose content is on the log.
- Someone needs guests on the LAN to keep MAC addresses from elsewhere.
