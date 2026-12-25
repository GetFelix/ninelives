# vm-ha

The step that restarts a VM on another machine once its own is lost ([vm-ha.md](../../docs/components/vm-ha.md), [#333](https://github.com/GetFelix/ninelives/issues/333)). A pure step over the log's inputs, run as a felixd workload in the `system` namespace.

- A VM moves only after its machine has been without its lease for the VM's grace (60 s by default), and only if every disk's provider fences the old copy. A disk that can't be fenced, such as a file on one machine, makes the VM `lost`, and a person decides.
- The target holds a current copy of every disk, has its lease and has room beside what is placed or moving there; most memory left first. With none, the VM waits and moves when one appears.
- The port moves first; the new start, one higher, follows once it has. A refused open is reported for a person.
- VMs move in the order they were placed, and count each other's room.

**Not yet:** the workload around the step, and the kill test on three machines.

```
cargo test
```
