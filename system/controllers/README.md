# controllers

The felixd workloads around the cluster's controllers. A controller turns requests that
admission accepted into what machines should do. What it decides is in its own crate under
[`plugins/`](../../plugins/), as a function over its state. Here is what makes a workload of it.

| Crate | What it is |
|---|---|
| `shell` | felixd's workload contract 0.5 around a state: the bindings, the settings and the snapshots. Its `sys` module has the only `unsafe` but for the link section in each workload's own (0005) |
| `apps` | The updates of apps, step by step, and the end of a copy of one ([apps.md](../../docs/components/apps.md)). It is `nl_library::carry` |
| `ipam` | Networks, and an address for each VM's card ([guest-leases.md](../../docs/components/guest-leases.md)). It is `nl_ipam::controller` |
| `vm-placement` | VMs and volumes, each on a machine ([vm-placement.md](../../docs/components/vm-placement.md)). It is `nl_vm_placement::controller` |
| `images` | The disk images that VMs are made from, by name ([vm-images.md](../../docs/components/vm-images.md)). It is `nl_vm_images::library::controller` |
| `vm-backup` | Backups of VMs on a schedule, pruned by keep rules ([vm-backup.md](../../docs/components/vm-backup.md)). It is `nl_vm_backup::workload` around `nl_vm_backup::controller` |
| `volume-copies` | Where each volume of two copies lives, which copies count, and who holds it ([storage-replicated.md](../../docs/components/storage-replicated.md)). It is `nl_volume_copies::workload` |
| `vm-ha` | A VM started on another machine once its own is lost ([vm-ha.md](../../docs/components/vm-ha.md)). It is `nl_vm_ha::workload` |
| `tunnel` | Which machines private networks go to ([tunnel.md](../../docs/components/tunnel.md)). It is `nl_tunnel_list::list`, in [`tunnel/`](../tunnel/) |
| `replay` | The tests, which run the modules in felixd's runtime |

## Running it

They aren't deployed yet. Their specs, in the namespace `system`, under the ids `ipam`,
`vm-placement`, `volume-copies`, `vm-ha`, `images`, `tunnel` and `apps`:

| | `ipam` | `vm-placement` | `volume-copies` | `vm-ha` | `images` | `tunnel` | `apps` |
|---|---|---|---|---|---|---|---|
| Inputs | `wl.admission.out`, `wl.vm-placement.out`, `wl.vm-ha.out` | `wl.admission.out`, `wl.ipam.out`, `wl.images.out`, `obs.vm-qemu`, `obs.storage-local`, `obs.storage-box`, `wl.volume-copies.out`, `wl.vm-ha.out` | `wl.admission.out`, `wl.vm-placement.out`, `wl.vm-ha.out`, `obs.storage-replicated` | `wl.vm-placement.out`, `wl.volume-copies.out`, `wl.ipam.out`, `obs.vm-qemu` | `wl.admission.out` | `inputs.tunnel` | `wl.admission.out`, `wl.vm-placement.out` |
| Settings | `lease-seconds`, the responders' lease time; `lan-guests`, the ranges for VMs on the machines' own network, if there are any | `issuer`, as the issuer's assertions name it | `issuer`, too | `issuer`, too | `quota-gib`, the bucket space of each namespace's images, 1024 if it isn't given | `issuer`, as for `vm-placement` | none |
| Effects | none | none | none | none | none | none | `ninelives:app/ask@0.1.0`, `ninelives:app/look@0.1.0`, `felixd:time/alarm@0.1.0` |
| View | `out` | `desired` | `desired` | `out` | `out` | `out` | `update` |

felixd's own admission lets no workload read its decisions, so all but `tunnel` are refused
there. With
NineLives' own ([#504](https://github.com/GetFelix/ninelives/issues/504)), whose policy
shares them, they run. The brokers have to record publishers, as for admission: without
that `vm-placement` takes no driver's word. `apps` also needs a felixd with the alarm, and the
service that asks and looks for it, which isn't built.

A restore costs the most fuel of all that either does. With 5,000 VMs and 15,000 volumes it
is a little over half of what felixd gives by default. Before a cluster has 8,000, set
`limits.snapshot_fuel` higher in `vm-placement`'s spec: it takes snapshots long after it can
no longer be restored from one.

`vm-backup`, under the id `vm-backup`, reads `wl.admission.out`, `wl.vm-placement.out` and
`obs.vm-backup`, with the setting `issuer`, no effects and the view `desired`. It takes a
driver's report only from the machine's own backup driver, so the brokers have to record
publishers for it too.

A workload waits for each of its inputs, so `ipam` and `vm-placement` run only where
`volume-copies` and `vm-ha` do too, and `fx cluster init` starts them all. It leaves out
`obs.storage-box`, which `vm-placement` reads once machines run `nl-storage-box`: before
that no machine takes a volume on a storage box.

`tunnel`'s input is written by the machines and not by admission, so felixd's own admission
takes it. `fx cluster init` makes that stream before it starts the program.

## Build and test

```sh
cargo test --workspace
cargo build --release --target wasm32-unknown-unknown -p nl-ipam-workload -p nl-vm-placement-workload -p nl-images-workload \
  -p nl-apps-workload -p nl-vm-backup-workload -p nl-volume-copies-workload -p nl-vm-ha-workload
```

The tests play a small cluster's requests, and compare what comes out with the controllers' own
functions, also with a new instance from a snapshot after every record. One runs all three with
drivers that do what they are told: a network, an image and a VM from it by request, until the VM's machine is
told to start it and its card has an address, and back to nothing. Two more have 5,000 VMs,
and check how much of felixd's limits a step, a snapshot and a restore take. `apps` is run with
200 apps. `tunnel` has two hours of four machines, and 1,024 that all start at once.
`vm-backup` has 1,500 records of schedules, backups now, VMs that move and drivers that
start, end, fail and go away.
`volume-copies` and `vm-ha` have 1,500 records each of machines that go away and come back,
volumes and VMs made and deleted, and every request or move.
