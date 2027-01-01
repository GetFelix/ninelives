# Volumes and networks

Status: **Accepted**, 2026-12-25 ([0032](../decisions/0032-volumes-and-networks-stand-alone.md), and [0033](../decisions/0033-vm-volumes-on-xfs.md) for snapshots). Not built. The parts under it are: [storage-local.md](storage-local.md) keeps the files, [net-bridge.md](net-bridge.md) and [guest-network.md](guest-network.md) make and guard the devices, [vm-placement.md](vm-placement.md) writes desired state, and the address controller ([#331](https://github.com/GetFelix/ninelives/issues/331)) hands out addresses. This page adds what a person does with them.

## What it does

A person makes a volume or a network by name, in Mission Control or with `fx`,
and then gives it to a VM or an app. Both are things of their own: they have an
owner, a history and a path, and they stay when the VM that used them is gone.

```
fx volume create pgdata --size 100GiB
fx network create office --lan --range 192.168.1.200-192.168.1.239
fx vm create db --image debian-13 --disk new:20GiB --disk pgdata --network office
fx vm create db2 --image debian-13 --disk new:20GiB --network office
fx volume attach pgdata db2          # refused: pgdata is attached to db
```

| Path | What is there |
|---|---|
| `/vol/pgdata` | The volume: its size, where it is, what it is attached to |
| `/vol/pgdata/snapshots/before-16` | A snapshot of it |
| `/net/office` | The network: its range, VLAN, gateway and DNS servers |
| `/net/office/leases` | Which card of which VM has which address, and which decision gave it |
| `/vm/db/disks`, `/vm/db/cards` | The same things seen from the VM |

All of it is computed from records on the log, as `/proc` and `/vm` are
([names.md](names.md)). So `fx why /net/office/leases/192.168.1.201` answers with
the request that made the VM, and `fx at` shows what was attached to what last
Tuesday.

## What it does not do

- **No shared file system.** A volume is a disk, and one VM at a time writes to
  it. Two VMs that need the same files put a file server in a third, or use the one
  they have: a VM on the LAN mounts a share from a storage box itself.
- **No moving a local volume** between machines in the first version. A copy
  comes from a backup.
- **No storage pools to manage.** Each machine has one place for volumes. Storage on
  another box comes later, [by name](#storage-on-another-box).
- **No router, NAT or load balancer in the host.** A host never routes for its
  guests (guest-network.md, G4). [Ways in and out](#ways-in-and-out) says what
  takes that place.
- **No attaching to a Wasm program.** It has no files and no sockets, by design.
  [What attaching means](#what-attaching-means) says what it gets instead.
- **No IPv6 for guests**, as guest-network.md says.

## Volumes

### One kind of thing

Every disk that holds data is a volume with a name. There are two ways to get
one:

- **By itself:** `ninelives:volume/create@1`. Nothing uses it yet.
- **With a VM:** a new disk in `vm/create`. It is a volume like any other, named
  `<vm>-disk<n>` unless the request says otherwise, and it is marked as *made for*
  that VM.

The mark matters once: deleting the VM offers to delete the volumes made for it
and never offers to delete another. A volume that is detached loses the mark, and
so does one that is attached to a second VM.

The variable store of a VM's firmware is not listed. It belongs to the VM.

### Requests

One intake and one form, as for every request
([0031](../decisions/0031-one-intake.md)). The key is the volume's name.

| Type | Body | Grant on `volume:<name>` | First version |
|---|---|---|---|
| `ninelives:volume/create@1` | `size_gib`; `image`? or `from`? (a snapshot, `<volume>/<snapshot>`) or a backup; `copies`? (1); `on`? (`machine` or `labels`) | `volume.create`, and for `from` also `volume.snapshot` on that volume | Yes. One from a backup comes with backups |
| `ninelives:volume/grow@1` | `size_gib`, larger than now | `volume.grow` | Yes, seen by the VM at its next start |
| `ninelives:volume/snapshot@1` | `name` | `volume.snapshot` | Yes, while no VM has it open. While its VM runs with vm-placement's `live_snapshots`, off until measured (0033) |
| `ninelives:volume/rollback@1` | `name` | `volume.rollback` | Yes, while no VM has it open |
| `ninelives:vm/snapshot@1` (key: the VM) | `name` | `vm.snapshot` | Second. All its volumes at one moment |
| `ninelives:volume/delete-snapshot@1` | `name` | `volume.snapshot` | Yes |
| `ninelives:volume/delete@1` | nothing | `volume.delete` | Yes. Refused while attached, `attached` with the VM's name |

A volume's name is 1 to 64 of `a-z`, `0-9` and `-`, as a VM's is, since it is one
segment of the path `/vol/<name>`. A VM's disk that is given none gets `<vm>-disk<n>`,
with the end of a long VM's name left out where it doesn't fit. Inside, a volume keeps an id that is never used again, `v<hex>`, and
a file is named by that. A name can be used again after a delete, an id can't.

A volume does not shrink. A snapshot shares its blocks with the volume, so it takes a
moment and little room (0033). The volume's whole size is still set aside for it, so
that a guest never meets a full disk: a snapshot or a copy of a 100 GiB volume needs
100 GiB free. Mission Control shows both numbers.

### Where a volume is

A volume with one copy is on one machine, and only a VM on that machine can use
it. So where it goes is decided as late as possible:

1. **Made by itself, it is on no machine yet.** It has a name, a size and an
   owner, and its room is promised nowhere. Its state is `not placed`.
2. **The first VM that uses it decides.** `vm-placement` picks a machine with room
   for the VM and all its disks together, and the volume is made there.
3. **From then on it stays.** A VM that names it goes to its machine, or is
   refused with that machine's reason: `no_room: pgdata is on node-2, which has 4
   GiB of memory left and db needs 8`.
4. **A person may decide earlier**, with `on: {"machine": "node-2"}` or labels.
   The volume is then made at once.

Making a volume from an image or a snapshot follows the same rules, except that
one from a snapshot goes to the snapshot's machine.

Two volumes on different machines can't be given to one VM. The request is
refused as `apart` and names both machines.

**When its machine is down**, a volume with one copy is out of reach: state
`machine down`, and a VM that uses it waits. Nothing makes an empty one in its
place. The ways on are waiting, or a new volume `from` the last backup.

**Two copies.** `copies: 2` is part of the form now, so that a volume made later
needs no new type, and is refused as `not_offered` until replicated volumes have
been measured on real disks (0022). Such a volume then has two machines a VM can
be on.

### Attaching

There is no attach request. What a VM has is in the VM's own description, whole,
and attaching is a change of it: `ninelives:vm/reconfigure@1`. That keeps one
place that says which disks a VM has, and one lock against two people editing it
(`if`, the decision they were looking at).

A disk in `vm/create@1` and `vm/reconfigure@1` is one of two things and never both:

```json
"disks": [{"size_gib": 20, "image": "public/debian-13", "boot": true},
          {"volume": "pgdata", "serial": "pgdata"}]
```

- **`size_gib`** (with `image`?, `name`?) makes a new volume for this VM.
- **`volume`** uses one that exists. It can be the boot disk, which is how a VM is
  made again around the disk of an old one.

A `reconfigure` names every disk the VM keeps by its volume. One that is no longer
named is detached, never deleted. Today's rule, that a disk is known by its place
in the list, goes: nothing on main sends the request yet, so the type keeps its
number.

`serial` is what the guest sees, in Linux as `/dev/disk/by-id/virtio-<serial>`. It
is 1 to 20 characters. Without one it is the volume's name if that fits, else the
`disk<n>` its name ends in, else its id. It belongs to the volume and not to the
place in the list, since a guest mounts by it.

`fx volume attach pgdata db` and the button in Mission Control read the VM's
description, add the disk, and send the `reconfigure` with `if`.

- **A data disk added while the VM runs reaches it at once**, as in
  [Attaching while a VM runs](#attaching-while-a-vm-runs). Any other change takes
  effect at the VM's next start, and the answer says so. The button offers
  *Attach and restart* for those.
- **One VM at a time.** A second one is refused as `attached`, with the holder's
  name. Under that rule is a lock on the file itself (storage-local.md, L6), so
  that even a mistake in a controller never puts two writers on a disk.
- **Same owner.** A VM and the volumes it uses have one owner. Giving a volume to
  another owner is later.

### Attaching while a VM runs

A `reconfigure` that only adds disks after the ones the VM has, each a volume on
`virtio` that is not the boot disk, is given to the running guest. The guest sees a
new disk, as when one is plugged into a running PC, under its serial.

- **Where it plugs in.** q35's main bus takes no new device while it runs, so each
  start leaves a PCIe port free for every disk the VM could still have, up to 8 in
  all. They go at the end of QEMU's command line, after every other device, so the
  guest's devices and its NICs' names stay where they were.
- **The steps.** The driver sees that the newest entry is the one QEMU runs plus
  those disks. It asks storage-local for each one, under the VM's epoch, as a start
  does, and hands the file to QEMU over QMP (`add-fd`). Then `blockdev-add` makes the
  disk over that file and `device_add` plugs it into its port. The VM then counts as
  running the new entry, which the driver keeps as a start keeps it, so a driver that
  restarts knows the disks its QEMU has.
- **Tried again.** What QEMU already has is not added twice, so a step that got
  part of the way and is tried again finishes.
- **What waits for the next start.** Anything else in the same `reconfigure`: a
  disk put before another, one on `scsi` or `sata`, a CD, a new boot disk, more
  memory. So does a disk storage-local won't open now or QEMU won't take, such as a
  VM started before there were ports: the driver says so in its log and does not try
  that entry again. A newer entry is tried.

### Detaching

Also a `reconfigure`, without that disk. A running VM keeps the disk until its next
start; taking one away while it runs needs storage-local to close one volume of a
VM, where today it closes all of them. The volume is free once storage-local
reports that no QEMU has its file. Until then it reads `detaching from db`, and a
VM that asks for it is refused as `attached`. A VM has exactly one boot disk, so a
`reconfigure` that leaves it out and marks no other is refused.

## Networks

### Requests

The key is the network's name, 1 to 32 of `a-z`, `0-9` and `-`.

| Type | Body | Grants |
|---|---|---|
| `ninelives:network/create@1` | `kind` (`private` or `lan`); `subnet`; `pool`; `gateway`?; `dns`?; `vlan`? | `network.create` on `network:<name>`; with `kind: lan` also `network.lan`; with `vlan` also `network.vlan` |
| `ninelives:network/change@1` | The same, whole, without `kind` | `network.change`, and as above |
| `ninelives:network/delete@1` | nothing | `network.delete` |

The address controller of #331 is the only writer of networks and leases. It
refuses a create of a network that is there, since changing one has a grant of its
own, a range that overlaps another network's, a delete while a card has a lease, and a
change of range or VLAN that would strand one.

Every guest gets its address by DHCP from NineLives. A card may ask for a fixed
one, `{"network": "office", "address": "192.168.1.210"}`, from inside the subnet.
Because each address is a record, there is no other way to have one: a guest that
takes an address by itself sends nothing (guest-network.md, G2).

### Two kinds

**Private.** VMs on it reach each other, on every machine, and nobody else. Between the
machines its frames go through an encrypted tunnel or in a VLAN.

- **A tunnel, unless someone names a VLAN.** Each machine wraps the frames in VXLAN
  inside WireGuard and sends them to the other machines. The switch sees ordinary
  traffic, so there is nothing to set up on it, it works through a router and over
  a mesh of Wi-Fi access points, and nobody on the wire can read or join the network.
  [How](#the-tunnel).
- **A VLAN, when it is named.** For a company whose switches and routers use VLANs, and
  for speed. Naming one needs `network.vlan`.
- **It can be given a VLAN later,** while no VM is on it. The way back is to delete it and make
  it anew.
- **A VLAN often passes a plain switch.** Many unmanaged switches pass frames with a
  VLAN tag on unchanged, and none promises it. A managed switch drops them until told
  otherwise. So the machines check: `nl-guest-dhcp` already has a port on each
  network's bridge, sends a small frame there now and then, and listens for the
  other machines'. One more fixed rule lets that frame out, and no guest's port gets
  or sends it. The network's page then says `node-3 does not hear node-1 and node-2 on
  VLAN 3000: allow it on their switch ports`, in place of VMs that silently can't
  talk.
- **What it keeps apart.** VMs on one private network can't reach another's. A VLAN
  isn't encrypted: someone who can plug a computer into the switch can join it.
  The page says so.

**LAN.** VMs are on the network the machines themselves are on, and get addresses
beside the laptops and printers. This is what most home labs want, and what a
bridge does in Proxmox. A cluster has at most one.

- **Its range has to be set aside.** The home's router gives out addresses too, so
  the person reserves a part in the router and gives that part to NineLives as
  `pool`. The form says this and suggests the top of the range. The router stays
  the gateway and the DNS server.
- **A LAN card always has a MAC that NineLives made** (`02:4e:…`). The rules below
  rest on it. An imported VM that has to keep its MAC goes on a private network;
  on the LAN it gets a new one, and `fx vm import` says so.

### The tunnel

- **One number names a network inside.** `vlan` in the network's record is `0` for the
  LAN, 1 to 4094 for a VLAN, and from 4096 up for a tunnel, where it is the VXLAN's
  number too. The request to `nl-net-bridge` has two bytes for it already, so that message
  doesn't change. The bridge is `nlb<number>` as before, with `nlx<number>` as
  its way to the other machines in place of `nlu<number>`.
- **WireGuard between the machines.** Each compute machine makes a key at boot, which never
  leaves it, and says the public half on the log, under its own certificate. A workload
  makes a list of them, and a small service without capabilities hands it to
  `nl-net-bridge` ([tunnel.md](tunnel.md)). A machine that was taken out of the cluster is
  off the list within five minutes.
- **One more port**, UDP 51820, from the cluster's machines. VXLAN is accepted from the
  WireGuard device and from nowhere else. A probe showed why
  ([private-tunnel](../experiments/private-tunnel/README.md)): without it, anyone on the
  machines' network can write into every private network by using a machine's address.
- **Frames are smaller**, 1370 bytes in place of 1500. vm-qemu tells the guest's network
  card so (`host_mtu`), and the DHCP answer repeats it. 0032 says 1390, which was
  counted with IPv4 inside the tunnel. It has to be IPv6's link-local addresses, or
  Linux sends some of the frames around WireGuard, unencrypted
  ([net-bridge.md](net-bridge.md#the-tunnel)).
- **The compute kernel has `VXLAN` and `WIREGUARD`.** kernel.md keeps both off elsewhere, since who
  holds `CAP_NET_ADMIN` could send traffic elsewhere with them. On a compute machine
  `nl-net-bridge` holds that already, with bridges and VLANs. Core machines stay without.
- **What it doesn't keep out:** a compute machine that is broken into reaches every private
  network, as it does with VLANs. Its speed has to be measured.

### LAN: how

A machine with one network port has no port to spare for a bridge, so the port
joins a bridge, `nll0`, and the machine's own address moves onto that.

- **The image says the range.** `[lan] guests = ["192.168.1.192/26"]` in `init.toml` is
  what turns it on, in every image of the cluster, those without VMs too. Without it
  there is no LAN. The address controller has the same range as its setting
  `lan-guests`, and refuses a LAN whose `pool` isn't in it.
- `nl-init` makes `nll0` in early boot, with the port's MAC, on a machine that runs
  VMs and whose image has that range ([init.md](init.md#boot-as-root), step 7).
  `nl-network` then treats `nll0` as the machine's port: `--nic any` takes it, and
  never a bridge's port. *Built.*
- `nl-net-bridge` makes a guest's port on `nll0` when a card's VLAN is `0`, with
  the same steps as on any other bridge. Without `nll0` it refuses.
- **A guest doesn't reach a machine of the cluster.** Four fixed rules,
  loaded at boot like the others and never changed after:
  1. what comes in on a guest's port and would go up to the host is dropped;
  2. a guest's port on `nll0` sends only from a `02:4e:…` MAC, and from an address
     of the range;
  3. every machine drops what comes in from such a MAC;
  4. and what comes in from an address of the range.
- Pins, DHCP and the check on addresses are guest-network.md's, unchanged. One of its
  rules can't hold here: it drops what a guest sends to the network the machines
  are on, and on the LAN that is everyone. On `nll0` the four rules above stand in
  for it ([guest-network.md](guest-network.md#on-the-machines-own-network)).
- **Every address on the LAN is from the pool,** a fixed one too, so that rule 4 knows
  it. On a private network a fixed one may be outside it.
- **Another range** is a new image. Both can be there at once: first images with both,
  then the setting, then the network's pool, and at last images without the old one.

Tried on Dec 25 in network namespaces, with one port per machine and a switch
between them ([lan-bridge](../experiments/lan-bridge/README.md)): a laptop reaches
a guest and a guest the laptop, two guests on two machines reach each other, the
machines reach each other, and a guest reaches neither its own machine nor the
other. That is without `nl-network`, without the pins and without a real switch.

**The way around, by the router.** A guest can hand the home's router a packet for
a machine. The router passes it back onto the same wire with its own MAC, and
rule 3 lets it in: in the same trial, which had three rules, the guest reached the
other machine that way. Rule 4 is for that. It doesn't help where the router puts its
own address on what it passes back within the home. To the machine the guest is then
what any computer in the home is: it finds the ports that are open to the LAN and gets
no further without a certificate.

What it costs: a VM on the LAN can't open Mission Control or an app published by
the web gateway on a machine's own address. The gateway's address for guests is an
[open question](#open-questions).

The rules are built and tried with real frames, those by way of a router too
([guest-network.md](guest-network.md#test-plan)).

### Ways in and out

| | Private | LAN |
|---|---|---|
| Out to the internet | No, unless a `gateway` is given: the company's own router on that VLAN, or a router VM | Through the home's router, as a laptop does |
| In from the LAN | No, unless through that router | Yes, at its address |
| In from the internet | The web gateway for web pages ([web-gateway.md](web-gateway.md)) | The same, or a port forward in the home's router |
| To another private network | Only through a router that has a card in both | Not |

**A router VM** is an entry in the library: a small VM with one card on the LAN and
one on a private network, which gives that network its way out and forwards the
ports a person names. It is an ordinary VM, so a mistake in it is the mistake of a
VM and not of a host.

It needs one thing the floor forbids today. What it passes back to a VM comes from an
address out on the internet, and a guest's port sends only from its own (G2). So a
card can be made as a router's: its port keeps its MAC and may send from any address
but a cluster machine's, on that one network. That is a port name of its own with one
more fixed rule, and a grant of its own, `network.route`. It comes with the second
version.

### Firewall rules

Each VM's own rules are record 0023's, which is accepted and not built yet. Until it is, **the
network is the boundary**: what is on one network can talk, and what isn't can't.
A database that only one program should reach goes on a private network with it.

Once it is, a card gets `allow`, a list such as `tcp 5432 from office`,
in the same description and the same request.

### Storage on another box

Later, and named here so that nothing built now has to change. A storage box, a SAN or
a Ceph cluster is added once, by name: `ninelives:storage/add@1` with its kind, its
address and the name of its secret, under the grant `storage.add`. A volume then says
where it is, `storage: "nas"`; without that it is on a machine, as in all of the above.
Such a volume can be used from every machine that reaches the box, so `apart` never
applies, and a VM can start again elsewhere with its disk.

Nothing is mounted and no kernel driver is added. A service of ours speaks NFS and iSCSI
and gives the VM's QEMU a socket, as storage-replicated does (0022). It is
[storage-box.md](storage-box.md), which also says why it isn't a QEMU storage daemon, as
planned first. Ceph uses jailed `qemu-storage-daemon` and `nl-ceph-ctl` slots confined by
phase-0 cgroup-connect eBPF ([0040](../decisions/0040-ceph-rbd-storage.md),
[storage-ceph.md](storage-ceph.md)). How a password reaches the service is
in [credentials.md](credentials.md#the-first-user-a-storage-box).

A box can't tell an old holder from a new one as a file on our own machine can. So a VM
is started elsewhere only when its old machine is shown to be off, which vm-ha asks for
anyway.

## What attaching means

| | A volume | A network |
|---|---|---|
| **VM** | A disk | A network card |
| **Container app** (in a small VM of ours) | A directory that its description names | A card. Its containers share it |
| **Wasm program** | Neither | Neither |

**Container apps.** A library entry says which volumes a program needs
([app-runner.md](app-runner.md)). The Start form shows each one with a choice: *new*,
with the size the entry suggests, or *one I have*. The runner never formats a disk
that isn't blank (R3), so a volume from an earlier install of the app comes back
with its data. One with something else on it makes the program fail with that
reason and stays as it was. Deleting the app leaves its volumes (0025).

**Wasm programs.** Their state is their stream on the log, which is what makes them
restartable, movable and possible to ask about. A disk or a socket would end that.
What a person wants from one is there under other names:

| Wanted | In a Wasm program |
|---|---|
| Keep data | Its own state, a cache or the chunk store, by a name in its view (0026) |
| Read a VM's files | A question to a program in that VM (0027) |
| Call a web address | An `http` name in its view, which says which hosts |
| Be called from outside | A name under the web gateway |

A program's page in Mission Control has a *Names* tab where a VM's has *Hardware*.
It is the same idea: everything it can touch, listed, and nothing else.

## Who may do what

Grants are per action and per name, with patterns, as for VMs.

| Who | Holds |
|---|---|
| At home, one person | Everything, from the first sign-in |
| Operators of a small company | `network.*`, `volume.*`, `network.lan`, `network.vlan` |
| A team | `volume.*` on `volume:web-*`, `vm.*` on `vm:web-*`, and `network.attach` on the networks made for it |

An operator gives them with `fx grant <principal> <grant> <name-pattern>`, such as
`fx grant <principal> volume.attach web-.*`, and takes them back with `fx revoke`
([fx](fx.md#fx-grant-and-fx-revoke)).

A VM's description that names a network, a volume or an image needs a grant on that
too: `network.attach`, `volume.attach`, `image.read`. Without it, anyone who may
make a VM could read any volume by naming it. A new disk that is given a name of its
own needs `volume.create` on that name: a volume made under a name somebody else is
about to use would be found there and booted from. Admission checks all of them in one
request and names the first that is missing.

### Quotas

A quota limits what the things of one person take together. There is none until an
operator sets one, for a person or for everyone:

| Type (`ninelives:…@1`) | Key | Grant | Body |
|---|---|---|---|
| `quota/set` | A person's principal, or `everyone` | `quota.set` | Any of `vms`, `vcpus`, `memory_mib`, `volumes`, `volumes_gib` and `networks`, each a whole number, at least one |
| `quota/delete` | the same | `quota.set` | nothing |

- **`set` gives the quota whole.** What it doesn't name is not limited.
- **A person's own quota stands in place of everyone's**, also as a whole. So one with
  more VMs may still have as many networks as they like, unless theirs says so too.
- **It is held against what a request adds**, with the word `over_quota` and both
  numbers. A quota set below what somebody has stops nothing and takes nothing away.
  They can delete, make things smaller and start what they have, and get no more.
- **Everything there is counts**, a VM that is off too: whoever has it may start it.
  A thing counts for whoever it belongs to, whoever asks for a change of it, and until
  it is gone from its machine.
- **A snapshot counts** for the length its volume had, in `volumes_gib`, and a volume of
  two copies counts its length twice there: that is the room they are promised. A roll
  back to a longer one is held against the quota too.
- **A copy made for a try** counts its VMs, and its volumes once it is kept: until then
  no room is promised to them ([copies-and-undo.md](copies-and-undo.md)).

`vm-placement` counts VMs and volumes, and the address controller networks, not
admission: only they know what there is. Admission doesn't see that a create found no
room, or that a volume was in use and its delete refused, and would count wrong from then
on. [`plugins/quota/`](../../plugins/quota/) is what they share, and admission reads the
body with. Each writes what a person has as `used/<principal>` on its output `out`, and
`vm-placement` each quota as `quota/<key>`, which `fx quota ls` shows together.

## What comes when

| | When | Why |
|---|---|---|
| Volumes by themselves: create, attach, detach, grow, snapshot, delete | First | The point of this page |
| Private networks and the LAN | First | Without one of them a VM is alone. The LAN is what a home lab needs, the VLAN what a company needs |
| DHCP and fixed addresses | First | The controller's step and the responder are built |
| Snapshots and copies in a moment | First, before VMs hold data anyone keeps | 0033: the file system can't be changed later. While a VM runs, once measured |
| Images | First | Built ([vm-images.md](vm-images.md)); they get a page beside these |
| SSH keys | First, small | `cloud_init.ssh_keys` exists. The form remembers a person's own keys and fills them in |
| Who may do what | First | A grant that comes later is a hole until then |
| [Quotas](#quotas) | First, off | Counting later would start from a wrong number |
| Attach while a VM runs | Second | QEMU can do it, and the driver needs one more step for it. A restart does until then |
| Volumes from a snapshot | First, with 0033 | The same call as an image's copy |
| Volumes from a backup | Second | Needs the backup program that is being built |
| Private networks through the tunnel | Second | Works with any switch, and nobody on the wire can read it |
| All of a VM's disks at one moment | Second | Needs the pause in the VM driver |
| Two network ports as one | Second | A company's servers have two. The init can join them in phase 0, from the profile |
| Backups to a share (NFS) | Second | A storage box is where many people want them. The service speaks NFS itself, so nothing is mounted |
| Router VM: a way out and forwarded ports | Second | A private network at home is of little use without one |
| Firewall rules per VM | After 0023 | Its design is decided (0023) and not built |
| DNS names for VMs (`db.office.internal`) | Later | Leases have the names. It needs a small server on each network |
| [Storage on another box](#storage-on-another-box): iSCSI, NFS, Ceph | Third | For companies that have one |
| Two disks in one machine as one | Third, with bare metal (#326) | Without it a dead disk takes every volume of the machine along. Joined in phase 0, so no service gets a capability |
| Volumes with two copies | Later | Built in parts, waits for measurements (0022) |
| Moving a volume or a running VM | Later | Moving is two copies for a while, so it comes with 0022 |
| Load balancing for web | Later | The web gateway on several machines |
| Load balancing for other protocols | Not planned | A library entry in a VM can do it |
| Machines at two sites in one private network | Later | The tunnel could carry it. Reaching machines behind a home router needs a design |
| Stacked VLANs, EVPN, BGP and OSPF on the hosts | Not planned | They put a machine into a data centre's routing. A router VM can do it |
| ZFS or LVM-thin on our machines | Not planned | 0033 says why. ZFS on a storage box works over iSCSI or NFS |
| Our own Ceph | Not planned | A cluster of its own to run, for a need that two copies serve |
| Shared volumes, object storage | Not planned here | A library entry can offer both |

## What the log adds

Proxmox has most of the parts above. These four come from what is under ours: names,
and one log with every request, decision and change on it.

1. **Try it on a copy.** `fx app copy shop shop-test` makes the whole app again: its VMs, a
   clone of each of its volumes from one moment, and its private network with the same
   addresses but no way out and no card on the LAN. Nothing inside has to be changed,
   and nothing it does reaches the real one. It takes seconds. It is promised
   no room and is the first to go when the machine runs short
   ([0035](../decisions/0035-a-copy-is-promised-no-room.md)). Deleting the copy deletes
   only what was made for it.
   It needs clones (0033), all disks at one moment, and a second network number for the
   same range. The controller
   allows a range twice only when one of the two is marked a copy's, without a gateway.
   Programs in the app start their copies from a point in their history, which
   [trying-updates.md](trying-updates.md) already does for one program. The design is
   [copies-and-undo.md](copies-and-undo.md).
2. **Put it back.** `fx undo /vm/db --to 14:00` compares what `/vm/db` and its cards were at
   14:00 with what they are now, shows the difference as requests, and sends them once a
   person agrees. It changes descriptions and never what is on a disk. For that it names
   the last snapshot before 14:00 and offers a volume from it.
3. **What would stop.** Before a network, a volume or a machine goes, the same records say what
   depends on it: which VMs and apps, since when, and how old each volume's last backup is.
   Admission answers a delete with that list. For machines Mission Control's *lose a
   machine* shows it already, without volumes.
4. **Why.** `fx why` goes from an address, a disk or a machine's choice to the request behind it.
   With 0023 it also answers for a connection that was blocked, with the rule and who made it.

The first two come in the second version, the third with the first.

## In Mission Control

One group in the side bar, **Infrastructure**: Virtual machines, Volumes, Networks,
Images. Each list has *Create*, and each page has what the thing is attached to at
the top, with *Attach* or *Detach* there.

- **A volume's page:** size and use, its machine, attached to, snapshots, history.
- **A network's page:** range with how much is used, VLAN, whether each machine
  hears the others, and the leases.
- **A VM's Hardware tab:** disks and cards as rows. *Add* offers new or existing.
- **The Start form of an app:** each volume and the network as a choice.

The kinds are declared by their plugins (plugins.md), so these pages are drawn from
declarations. Two things are missing there: a field that picks **one resource of a
kind**, and an action that is **sent as another kind's request**, since attaching is
a VM's.

Mockups are with the review.

## Who decides, and where

```
request ─► admission ─► vm-placement ─► desired: volumes, VMs ─► storage-local, vm-qemu
                    └─► address controller ─► networks, leases ─► net-bridge, guest-dhcp, vm-placement
```

- **Admission** checks the form and the grants. It doesn't know what exists beyond
  names it has decided itself.
- **`vm-placement`** decides everything about volumes, since a volume's machine and
  a VM's are one question. It stays the only writer of `desired` for both.
- **The address controller** decides everything about networks and addresses.
- **storage-local** changes in one place: a volume's `owner`, set when it is made
  and never changed, becomes the VM it is attached to. `vm-placement` changes it,
  and storage-local refuses the change while a QEMU has the file. L2 then reads: a
  volume is handed only for the VM it is attached to.

## Invariants

- **V1.** A volume has at most one VM that may write to it, at every point of the log.
- **V2.** A volume is deleted only by a request that names it, or by a VM's delete
  that says so, for volumes made for that VM.
- **V3.** A VM never starts with fewer or other disks than its description names.
- **V4.** Losing a machine never makes an empty volume under an existing name.
- **V5.** An address, and an entry under `/net`, always leads to the decision that
  made it.
- **V6.** No frame from a guest's port reaches a cluster machine's own address, on
  either kind of network. On the LAN also none that a router passes on for it, unless
  the router puts its own address on it.
- **V7.** Nothing writes the packet filter after boot (G1).

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| A volume's machine is down | The volume and its VM wait, and both pages say for what | One copy means one place. Backup and later two copies are the answers |
| Its machine is full when the VM needs to go there | The VM is refused with the numbers | Moving a volume is later. Growing over the pool's size would stop every VM on it |
| A detach while the VM hangs | The volume stays `detaching` until QEMU is gone. *Stop at once* on the VM ends it | V1 |
| The router hands out an address from the pool | Two devices have it, and both lose connections now and then | The form asks for the range to be set aside. A probe before a lease is an open question |
| The switch drops the VLAN | The network's page names the machines that don't hear each other | Otherwise it looks like a broken VM |
| The address controller is down | Networks can't change and new VMs wait for an address. Running ones keep theirs | #331 |
| A program is started with someone else's data on the volume | The program fails and says what it found | R3 |

## Security

- **The LAN is the bigger step.** A guest there shares a wire with the machines. V6
  rests on four rules in the filter that is loaded at boot, and on every machine
  having them, those without VMs too. So `[lan]` is in every image
  of the cluster, issuers included. By way of a router that hides who sent a packet a
  guest still reaches the machines' open ports, as a laptop there does. So what keeps it
  out then is what keeps the laptop out: certificates and tokens.
  The check on who may join is still by certificate, not by address.
- **A guest on the LAN reaches the home's other devices**, as any computer there
  does. That is why it needs `network.lan`, and why the form names it.
- **A volume keeps what was on it** when it goes from one VM to another. Same owner
  only, in the first version. A deleted volume's blocks are given back to the file
  system and read as zeros by the next one.
- **Names in a request are checked against grants**, see above.

The [threat model](../threat-model.md) has both: a guest that claims a machine's
address on the LAN or the router's (T102), and one that reaches a machine from there
(T103).

## Test plan

| Check | Where |
|---|---|
| V1, V2, V4: random requests, crashes and machine losses, against a model | `vm-placement`'s step, property test |
| Bodies: new or existing, never both; every refusal | Unit |
| A volume's life: made alone, attached, written, detached, attached to a second VM, read | qemu, compute image |
| V6, on both kinds, from a guest that sets its own address and MAC | qemu, three machines |
| A guest on the LAN gets its lease from us and not from another DHCP server there | qemu |
| The switch check says the right thing with a switch that drops tags | network namespaces |
| `fx why` from an address to its request | Integration, with a broker |

## Order of work

1. Request types and grants in admission's rules for VMs, volumes and networks.
2. Volumes in `vm-placement`: by themselves, attach, detach, `made for`; the new
   `owner` in storage-local.
3. The address controller takes `kind`, and gives a network without a VLAN a number of the
   tunnel.
4. `/vol` and `/net` in the reader and `fx volume`, `fx network`.
5. The LAN: `nll0` in the init, `nl-network` on it, the rules, VLAN `0` in net-bridge.
   All four built.
6. The switch check for VLANs.
7. Mission Control: the pages, the picker, the Start form.
8. Volumes on XFS (0033): the partition, clones in storage-local, snapshots while a VM
   runs once measured. Before the first machine that keeps data.
9. Second version: the tunnel, all disks at one moment, detach while running, two ports
   as one, backups to a share, volumes from backups, the router VM.
10. Third: storage on another box, two disks as one.

Steps 1 to 4 need nothing that isn't on main or in review. A VM runs from an image
once [#331](https://github.com/GetFelix/ninelives/issues/331) and the workload
around `vm-placement` do, which this page doesn't change.

## Open questions

- **Which private ranges a cluster allows.** The filter's list of guest subnets is
  compiled into the image today, so a network outside it needs a new image. Either
  the profile allows a wide block (10.0.0.0/8 less the machines' own), or the list
  becomes a signed setting read at boot. Proposed: the wide block.
- **An address of the web gateway that guests on the LAN may reach.** Rules 3 and 4
  drop them today. One port let through would do.
- **A probe before a LAN address is leased**, so that one the router gave out is
  passed over.
- **The switch check's frame**: how often it is sent, and what it holds. Proposed: a
  type set aside for local use (`0x88b5`), every 30 seconds, with a random number per
  machine and boot and nothing else, so that it tells a listener nothing.
- **Attaching read-only to several VMs.** The lock allows it. Nobody has asked.
