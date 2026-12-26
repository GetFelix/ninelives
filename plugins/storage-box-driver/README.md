# storage-box-driver

`nl-storage-box`, `ninelives:storage-box`'s service on a machine ([storage-box.md](../../docs/components/storage-box.md), [#586](https://github.com/GetFelix/ninelives/issues/586)): the volumes that `vm-placement` puts on a storage box and names this machine for, through felixd-driver's reconcile loop, and their disks for the machine's VMs. It speaks to the boxes with [`storage-box`](../storage-box/) and to QEMU with [`storage-replicated`](../storage-replicated/)'s NBD server.

| Module | Does |
|---|---|
| `wire` | The entries it reads, strictly: `storage-box.host.<host>`, the volumes this machine is to see to, and `storage-box.volume.<id>`, where one is, its length, and the start of the VM that it is for |
| `plugin` | One step a round: `make` a volume never acted on, `look` for one after a start of the service, `grow`, `delete`. A volume that was there and is gone is `lost`: never an empty disk in its place. A volume off this machine's list is let go of only when no disk of it is open here |
| `host` | Its side of the host loop ([`driver-host`](../driver-host/)), as the VM driver has one. A disk that is open while another machine holds its volume's claim is dropped |
| `book` | What the loop last read and found of each volume, which a request for a disk is held against |
| `boxes` | `Boxes`: make, find, lengthen, delete and open, on NFS and iSCSI. A sign-in asks `Passwords` for the password each time |
| `stored` | `Passwords` from the core machines, for a service started with `--trust DIR`: follows which versions there are, asks for the newest with the volume's id as its work, and keeps it in memory |
| `disks` | The attach socket, in `nl-storage-replicated`'s words, for one uid only; and each open disk on an NBD socket of its own, for one start of one VM. A disk that nobody has been connected to for two minutes is closed |
| `service`, `nl-storage-box` (`src/main.rs`) | The service: `--state DIR --vm-driver UID`, and the sockets' places as flags; the machine and Felix from the environment, as the VM driver has them |

**Not yet:** its own name for the VM driver; its place in the compute image.

```
cargo test
```
