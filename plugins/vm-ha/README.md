# vm-ha

The step that restarts a VM on another machine once its own is lost ([vm-ha.md](../../docs/components/vm-ha.md), [#333](https://github.com/GetFelix/ninelives/issues/333)). A pure step over the log's inputs, run as a felixd workload in the `system` namespace.

- A VM moves only after its machine has been without its lease for the VM's grace (60 s by default), and only if every disk's provider fences the old copy. A disk that can't be fenced, such as a file on one machine, makes the VM `lost`, and a person decides.
- The target holds a current copy of every disk, has its lease and has room beside what is placed or moving there; most memory left first. With none, the VM waits and moves when one appears.
- The port moves first; the new start, one higher, follows once it has. A refused open is reported for a person.
- VMs move in the order they were placed, and count each other's room.

`workload` is what the felixd workload `vm-ha` (system/controllers/vm-ha) reads and writes: vm-placement's `ha/<vm>`, volume-copies' `volume/<volume>`, the network controller's `port/<vm>` and the VM drivers' reports on `obs.vm-qemu`, to `port/`, `moved/` (a VM's new start), `start/` (its disks') and `report/` records. A machine has its lease while its VM driver is heard from, and loses it after six minutes of the plugin's time without a report.

**Not yet:** vm-placement writing `ha/<vm>` and taking vm-ha's `moved/<vm>`, the network controller moving a port and writing `port/<vm>`, a refused open reaching the step, and the kill test on three machines.

```
cargo test
```
