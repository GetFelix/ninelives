# Bringing VMs over from Proxmox and ESXi (`fx vm import`)

Status: implemented ([#341](https://github.com/GetFelix/ninelives/issues/341)).
Built: `fx vm import <file>` (both `--dry-run` and live image upload + `ninelives:vm/create@1` submission with `from` provenance and custom `mac` gated by `vm.import`) for Proxmox `vzdump` / `--conf`+`--disk` and ESXi/VirtualBox `.ova`/`.ovf`, on [`plugins/vm-import/`](../../plugins/vm-import/).

## What it does

A person gives `fx` a Proxmox backup or an ESXi export and gets the same VM here,
switched off, with its disks, memory, processors, MAC addresses and network
addresses. Before anything is sent they see what comes over as it was, what will be
different, and what stays behind. The files are read on their own computer, and the
VM is made by the same recorded request as any other, which also says where it came
from.

## What it does not do

- **Change anything inside the VM.** No drivers are put in, no configuration is
  edited, and no file system in it is read.
- **Talk to Proxmox or vCenter.** It reads files. Nobody has to give NineLives the
  password of the system they are leaving.
- **Move a running VM.** There is a time when the VM is off in both places.
- **Bring over containers.** A Proxmox container (`vzdump-lxc-…`) is a file system
  with no kernel. What ran in it is better started from its own image
  ([app-runner.md](app-runner.md)).
- **Read a Proxmox Backup Server.** Its owner restores to a `vzdump` file first.
- **Bring over the cluster around the VM**: users, firewall rules, storage, HA groups
  and backup jobs. The report names those that the VM's own settings point at.

## Interfaces

### The command

```
fx vm import vzdump-qemu-104-2026_12_24.vma.zst \
    --name shop --network vmbr0=office --network vmbr0.20=guests [--dry-run]
```

| It reads | From |
|---|---|
| `.vma`, `.vma.zst`, `.vma.gz`, or `-` for one on standard input | `vzdump` on Proxmox |
| `.ova`, or an `.ovf` with its files beside it. Not on standard input, since the manifest may come last | ESXi, vCenter, Workstation, VirtualBox |
| `--conf 104.conf` and a `--disk scsi0=vm-104-disk-0.qcow2` for each disk | A copied configuration and its disks: raw, `qcow2` or `vmdk`, by the file's name. On the Proxmox machine itself the volume does, `/dev/pve/vm-104-disk-0` |

`.vma.lzo` is refused with the command that turns it into `.vma`: the LZO library is
under a licence that `fx` can't carry.

`fx` can also run on the Proxmox machine itself, where the backup needn't be copied
first: `vzdump 104 --mode stop --stdout | fx vm import - …`.

The disks of `--disk` are read as they are at that moment, so the VM has to be off. A
raw file that begins as a `qcow2` does is refused, not guessed at: a guest can write
those bytes on its own disk. The variable store is `--disk efidisk0=…`.

A `vma` file holds the blocks of all disks mixed and in any order, so `fx` first
unpacks it into sparse files beside the backup or in `--work`. It says how much room
that takes, and stops before it starts if there isn't enough.

### The report

`--dry-run` prints it and stops. Without it, `fx` prints it and asks. `--json` has
the same. For a common VM:

```
shop, from Proxmox VM 104 "shop", backed up 2026-12-24 21:04 UTC

Comes over     4 vCPUs, 8 GiB memory
               2 disks: 32 GiB, 200 GiB (61 GiB of data)
               2 network cards with their MAC addresses
               192.0.2.14 on office, as a reserved address
               BIOS firmware
Will differ    The processor is the machine's own, was kvm64
               Network cards may get other names in Linux (such as ens18
                 before). A guest that sets its address by that name starts
                 without a network. Its console works
Stays behind   The firewall rules of net0
               The cloud-init settings. What they set is in the VM already
Not possible   nothing
```

"Not possible" stops the import. Each line there has its reason and, if there is one,
the option that goes on without it: `--without scsi3` leaves a disk behind, and the same
goes for a network card and for `tpmstate0`.

Both read the whole backup first, since only that shows whether it is whole.

### What becomes of each setting

| In Proxmox | Here |
|---|---|
| `cores`, `sockets`, `vcpus` | Their product, or `vcpus` if set. Over 64 isn't possible |
| `memory` | As it is, from 128 MiB to 1 TiB, and one MiB more if it is odd. `balloon` stays behind |
| `scsi`, `virtio`, `sata`, `ide` disks | A disk each, in the order of the old names, on the bus described [below](#disks-and-firmware). Up to 8, 6 of them on SATA, of up to 2 TiB each, which is what a VM and an image here can have. A size that isn't whole GiB is rounded up |
| An empty or an ISO drive | Stays behind |
| `net…` | The MAC, and the network that `--network` gives for the bridge and VLAN tag. A bridge without one isn't possible. Up to 4. A card here is always `virtio`, and the report says so of any other: Windows needs the driver installed before the move |
| `ipconfig…`, or `--address net0=192.0.2.14` | A reserved lease. Otherwise the VM gets an address by DHCP under its old MAC |
| `bios`, `efidisk0` | The same firmware, and for UEFI the variable store with its boot entries |
| `tpmstate0` | Not possible, or `--without tpmstate0`. A Windows with BitLocker then asks for its recovery key |
| `boot` | The first disk in it is the boot disk. Without one, the first disk there is, as Proxmox does |
| `efidisk0` with `pre-enrolled-keys` | Secure Boot is off here ([#347](https://github.com/GetFelix/ninelives/issues/347)), and the report says so |
| `arch` other than `x86_64` | Not possible |
| `hostpci…`, `usb…` | Stays behind, by name |
| `cipassword`, `sshkeys`, `args`, `hookscript` | Never read past their name, and never sent |
| `description`, `tags` | Sent only with `--notes`, since people keep passwords in them |

From an OVF: the name, processors, memory, each disk with its controller, each
network card with its MAC and network name, and the firmware (`vmw:firmware`).

- Disks get names as on Proxmox, by controller and place: `scsi0`, `sata1`, `nvme0`.
  Those on a second SCSI controller begin at `scsi16`. These are the names that
  `--without` takes.
- The first disk in the file is the boot disk, since an OVF doesn't say which it is.
- An export has no variable store that can be used here, so for UEFI the report says
  that the boot entries don't come over.
- vCenter leaves the MAC out unless told otherwise. Such a card gets a new one, and the
  report says so.
- Properties for the guest, which can hold passwords, are never read past their being
  there.
- An export with several VMs isn't read. Neither is a `vmdk` in several files, a
  snapshot's, or one of the old `COWD` kind: the error gives the `qemu-img` command that makes
  one file of it.

### Disks and firmware

A NineLives VM has UEFI firmware and `virtio-blk` disks. Most VMs elsewhere have
neither: Proxmox makes a VM with legacy BIOS unless told otherwise, and its guests
mostly see a SCSI disk. An installed system may lack the driver for another kind of
disk at the moment it needs it, before it can load one from that disk. So an import
needs two things of `vm-qemu`, as fields that every VM's spec may have:

- **`firmware`: `uefi` or `bios`.** `bios` is SeaBIOS, which is in QEMU's own package.
  It runs in the guest, so it adds nothing that a guest could attack, and such a VM
  has no variable store. Its display is a VGA card, not `bochs-display`: a system
  started by BIOS writes its text to VGA's own memory, and without that its screen
  stops at the boot loader. For `uefi`, the volume of the variable store may be made
  from an image, as a disk is. Proxmox's 4 MB kind has the size of ours. For the older
  2 MB kind, a system that also lies at the standard path starts, and the report
  says that others need their entry added by hand.
- **`bus` on a disk: `virtio`, `scsi` or `sata`.** `scsi` is `virtio-scsi`, for a VM
  that had it (`scsihw` starts with `virtio`; Proxmox's default when nothing is said
  is an LSI controller). `sata` is the controller that QEMU's `q35` machine always has. Every
  system of the last fifteen years starts from it, slowly, so it stands in for the
  controllers of ESXi (`pvscsi`, LSI), for LSI on Proxmox and for `ide`.

A person may change the bus to `virtio` later by reconfiguring, once the system has
the driver. New VMs keep today's defaults, and the page that creates one doesn't offer
the others.

### Names of network cards

Linux names a card by its place on the bus, `ens18` on Proxmox. Its place is another
here, and so is its name. A guest that uses DHCP on any card, or finds its card by
the MAC, notices nothing. One whose settings say `ens18` starts with no network.

`fx` can't tell which it is without reading the guest's files, so the report always
says it. Afterwards the console works without a network
([vm-console.md](vm-console.md)), and the page for the VM shows the two lines to
change. The guest's address is held for it meanwhile.

### The request

The disks go up as images of the namespace ([vm-images.md](vm-images.md)), named
`import-<name>-<n>`, encrypted like all others. Then one request on `sys.intake`:

```json
{"format": 2, "type": "ninelives:vm/create@1", "key": "shop", "body": {
  "vcpus": 4, "memory_mib": 8192, "firmware": "bios", "start": false,
  "disks": [{"image": "sha256:9f3a…", "size_gib": 32, "bus": "scsi", "boot": true},
            {"image": "sha256:77c1…", "size_gib": 200, "bus": "scsi"}],
  "nics": [{"network": "office", "mac": "bc:24:11:0a:33:01", "address": "192.0.2.14"},
           {"network": "guests", "mac": "bc:24:11:7e:02:9c"}],
  "from": {"kind": "proxmox", "id": "104", "name": "shop",
           "taken": 1798146240, "sha256": "sha256:51d0…"}}}
```

- **`mac` and `address`** are the controller's to pick for every other VM. Naming them
  needs the grant `vm.import` beside `vm.create`. A MAC that another VM of the cluster
  has is refused as `mac_used`, and an address that is leased or outside the network as
  `address_used` or `address_outside`.
- **`start: false`**: an imported VM is never started by its import.
- **`from`** has no effect. It stays with the VM, and `fx why /vm/shop` ends with it.

When every volume is made, `fx` deletes the images again, unless `--keep-images`.

### The day of the move

The page and `fx` say it in this order, since the order is what loses data:

1. Try it first: import a backup made while the old VM runs, give it a network that
   nobody uses, start it, and look at it on the console. Then delete it.
2. Switch the old VM off, and keep it from starting by itself.
3. Back it up again, import that, and start it here.
4. Keep the old one, off, until the new one has its first backup.

`fx vm start` on an imported VM that never ran asks whether the old one is off. Two
machines with one MAC and one address on a network take each other's traffic, and
NineLives can't see the other one.

## Invariants

- **N1.** No machine of the cluster reads a `vma`, `vmdk`, `ovf` or qcow2 file.
- **N2.** Nothing is sent before the report was shown, and what is sent is what it
  says.
- **N3.** A disk here has the bytes of the disk in the backup: each block that the
  backup holds, and zeros elsewhere.
- **N4.** No password, key or note from the old configuration is in a record, unless
  the person asked for the notes.
- **N5.** Nobody without `vm.import` can choose a MAC or an address, and nobody can
  take one that is in use.
- **N6.** An import never starts a VM.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The file is cut off or damaged | The checksums in a `vma`'s headers, or the manifest of an `ova`, don't match: it stops and names the place. A damaged block inside a `vma` has no checksum of its own, only the compression's. An export without a manifest is read too, and the report says so: its compressed blocks have checksums | It is as sure as the backup itself |
| The upload stops | The same command goes on where it was ([vm-images.md](vm-images.md)) | |
| No machine has room | The request is refused with every machine's reason, and the images stay for the next try | |
| The guest doesn't start | It is on the console, and the old one is still there | Which is why the first import is a trial |
| Only some disks were in the backup (`backup=0`) | They are listed under "Stays behind", and the boot disk missing isn't possible | Easily overlooked, so it stands first |
| The bucket isn't set up | It says so before it unpacks | Images need it |

## Security

- **Hostile files.** A backup may come from somebody else's cluster. The readers are
  small, in Rust with no `unsafe`, bounded, and fuzzed. They run as the person, on
  their computer. Paths in an archive are never used as paths. An OVF is read with
  document types and outside references off. A disk that points at another file, by a
  `vmdk`'s extents or parent or a qcow2's backing file, is refused unless the file is
  one that the archive or the command itself names, or an import would send a file of
  the person's own, such as a key, to the cluster as a disk.
- **A file that unpacks to something huge.** A disk's length is checked against 64 TiB
  and the room there is before a byte is written, and zeros take none.
- **A hostile guest** is what every guest is taken for (T86, T88). `virtio-scsi` with
  the disk emulation behind it, SATA's, and the VGA card of a VM with BIOS are more code
  in QEMU that a guest can reach. Only a VM whose spec asks for them has the first and
  the last. The second is in every `q35` machine already, with nothing attached.
- **Requirements.** S26 for the VM as for any other. No new port.

## Test plan

| Test | Where |
|---|---|
| A `vma` with two disks, blocks out of order and mixed, a sparse disk, a memory state, and a header, extent or length that lies | Unit, against files made by Proxmox's own `vma` tool and made by hand |
| An `ova` with stream-optimized and plain `vmdk`, a wrong manifest, a path that leaves the archive, an extent or backing file outside it, an entity bomb | Unit |
| N3: the bytes are those that `qemu-img` and `vma extract` give | CI |
| N4: a configuration full of marked secrets, then a search of the request and the output | Unit |
| Every reader against bytes from a fuzzer | Fuzz targets, in CI |
| `firmware: bios`, and each `bus`, start a Debian and an Alma cloud image | `tools/guest-boot.sh` in CI |
| A Debian, an Alma and a Windows Server from a real Proxmox, and a Debian from ESXi, start and answer on their old address | By hand, on real hardware, before it is offered |

## Order of work

1. The `vma` reader and the Proxmox configuration, with `--dry-run`. It needs no
   cluster, and is useful by itself to see what a move would bring. Built, but for a
   test against a file that Proxmox made.
2. `firmware` and `bus` in `vm-qemu`, with the boot tests. Built, with Debian. Alma is
   still to do.
3. The new fields in the request, in admission and in `vm-placement`, and the grant.
   Built: admission and `vm-placement` accept `firmware`, a disk's `bus`, a create's
   `start`, NIC `mac` (unique across VMs, refusing duplicates as `mac_used`), `from`
   provenance, and the `vm.import` grant gating custom MACs.
4. The upload and the request from `fx`. Built: `fx vm import` unpacks non-empty disks
   to sparse temporary files, uploads them via signed links as `import-<vm>-<n>`, and
   submits `ninelives:vm/create@1` (`start: false`) with `from` provenance, surfaced by
   `fx vm describe`.
5. OVA, OVF and `vmdk`. Built, but for a test against a file that ESXi made.
6. A page in Mission Control's desktop build, on the same library.

## Open questions

- **Windows.** It keeps its clock in local time, and a VM here has it in UTC, so it is
  hours off until a setting in Windows is changed. It also licenses itself by the
  hardware it sees. Pick: import it, say both in the report, and call it untested until
  the test above has been done.
- **Going through the bucket.** A disk is sent to the bucket and fetched from it again.
  For terabytes that is slow, and it costs money where traffic does. A way straight to
  a machine would need a port or Felix to carry it. Pick: the bucket, and measure.
- **Names of network cards by themselves.** Newer Linux systems take settings for
  their cards from the machine they run on, which could give a card its old name with
  nothing changed in the guest. Pick: try it on the distributions people have before
  promising anything.
