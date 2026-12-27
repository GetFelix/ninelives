# ninelives-reader

Reads a NineLives cluster's log as the person asking. [`fx`](../fx/) reads
through it, and mission control's desktop app will
([#481](https://github.com/GetFelix/ninelives/issues/481)), so both show the
same thing for the same record.

| Module | What it holds |
|---|---|
| `conn` | Which brokers, as whom, and the checks on the token and key files |
| `settings` | The settings a connection takes, and what is wrong with each |
| `felix` | The connection, over TLS 1.3 with the cluster CA as the only trust root |
| `check` | Which setting to look at when a connection does not work |
| `cluster` | Every workload and node, as `felixd ps` shows them; the machines alone for fx's `/node` |
| `names` | The name service's tree, what a path names in it for one person, and reading it again cheaply |
| `resources` | Plugins' resources: what their controller wants from its view in `views`, what their driver saw from `observed`, and which of the drivers' events on `obs.<plugin>` are about one, for fx's `/vm` and mission control's tree |
| `volumes` | Volumes from `vm-placement`'s record of each on `wl.vm-placement.out`, for fx's `/vol` and mission control, folded on from the last look when followed. The same read keeps where each VM is, whose it is and what its machine refuses |
| `credentials` | Stored passwords and keys, by what each core machine says of them in the cache `credentials` of `system`: names, versions, targets, never a value |
| `networks` | Networks and each card's lease from the address controller's records on `wl.ipam.out`, for fx's `/net`, `fx network change` and mission control, folded on in the same way |
| `backups` | VMs' backup schedules, the backups taken and the steps under way, from the backup controller's records on `wl.vm-backup.out`, for `fx backup list` |
| `vms` | A VM's description as admission last granted it, and its disks by volume, for attaching, detaching and reconfiguring; the latest granted request about any typed resource, for `if`; and what `vm-placement` wants of it, from its entry in `views` |
| `follow` | A cluster looked at again and again, for a page that is live |
| `records` | The last records a workload wrote, for its page |
| `walk_back` | One walk with a time limit, for a page that shows why |
| `requests` | The latest requests, and what admission answered |
| `path` | Paths such as `/proc/stats@41`, and the streams they name |
| `formats` | felixd's records, read with felixd's own decoders |
| `walk` | The walk from a record back to the input it came from |
| `error` | A read that failed, in words |

It reads and does not write. The interface everything reads through has no
method for it, a test fails if `src/felix.rs` calls anything but `read`,
`offset_for_time`, `cache_get`, `cache_get_versioned` and
`watch_cache_retained`, and no other file may name the client. The
client itself could write what its user may, so the crate keeps it private
unless the `write` feature is on. [`ninelives-start`](../start/) turns that
on for the two writes a start makes, and `fx` for `fx bind`'s one.

Cargo builds the crate once for a whole program, with every feature any part
of it asks for. So a program that depends on `ninelives-start`, as mission
control will, has the client public here too, and the compiler no longer
stops it from using it. It must not turn the feature on or use the client
itself, and a test of its own has to hold that, by reading its source for the
client's name as fx's does.

What it returns came from the log and may be hostile. A program escapes it
before showing it.

It has no lock file of its own. It is a member of fx's workspace:

```sh
cd tools/fx
cargo test --workspace
```

The `testing` feature adds a log in memory for other programs' tests, and
(`testing::drivers`) the records vm-placement and its drivers write, in the
shapes the drivers on felixd's driver runtime write them. The
design is in [fx.md](../../docs/components/fx.md) and
[decision 0011](../../docs/decisions/0011-fx-is-a-client.md).
