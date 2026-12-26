# volume-copies

storage-replicated's controller ([storage-replicated.md](../../docs/components/storage-replicated.md), [0022](../../docs/decisions/0022-vm-disks-on-two-machines.md)): where each volume's two copies live, which of them count, and who holds the volume at which epoch. A pure step, run as a felixd workload in the `system` namespace, so racing requests have one winner in log order and `fx why` can say which copy counted when.

| Module | Does |
|---|---|
| `record` | A volume's record (epoch, holder, start, newest start, generation, current copies, every copy and its machine, placed machines, clean) and the rules for a machine's requests: `open` takes only the newest start on its own machine, and names the copy it opens, so a replaced VM never gets its disk back and a machine whose disk was replaced can't open its new file as the old copy; after a holder that didn't close cleanly only the opener's copy counts; `drop`, `add` and `close` come from the holder at its epoch and the record's generation, and every accepted request moves the generation; `made` adds a machine's new file, which counts at once only before the first open, and takes the place of the machine's old copy unless that one still counts |
| `place` | The two machines for a new volume, and one for a copy made again: the plugin, the labels asked for, and room for the full length beside what is promised; most room left first, the second copy on another site, else another rack |
| `controller` | The step: machines' facts and leases, a copy made again on a third machine once its machine has been away for 15 minutes (the old copy leaves the record when the new one is added), `make`, new starts, requests, the operator's `use-copy` (refused while the holder's machine has its lease, without the operator's word that it is off, or for a copy that already counts; it raises the epoch and leaves no holder, so the old holder can't add its drifted copy back), and `delete` |

| `workload` | What the felixd workload `volume-copies` (system/controllers/volume-copies) reads and writes: vm-placement's `copies/<volume>` and `start/<volume>`, vm-ha's `start/<volume>`, admission's `volume/use-copy@1`, and each machine's service on `obs.storage-replicated`, whose events count only from that machine's principal. A machine has its lease while its service is heard from, and loses it after six minutes of the plugin's time without a report. It writes each volume's record (`desired` and `out`), each machine's list, and the answers |

**Not yet:** vm-placement writing `copies/` and `start/` for a volume of two copies, admission's `volume/use-copy@1`, draining, and the service that moves the data.

```
cargo test
```
