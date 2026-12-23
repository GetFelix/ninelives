# vm-backup

The deciding parts of VM backups ([#336](https://github.com/GetFelix/ninelives/issues/336)). plugins.md makes backups a plugin of their own, with a backup-target interface beside `volume/provider@1`; its controller is deterministic, so what it decides is a pure function of what the log holds. This crate is those functions. Snapshots, which backups read from, are in [storage-local](../storage-local/).

So far: **retention**. `plan(policy, backups)` says which backups a policy keeps and which it prunes, newest first, with the rules that kept each.

| Rule | Keeps |
|---|---|
| `last` | The newest N |
| `daily` | The newest backup of each of the last N days that have one (UTC) |
| `weekly` | The same per ISO week, Monday to Sunday |
| `monthly` | The same per calendar month |

The rules are restic's `forget --keep-*` and Proxmox's `keep-*`, so a policy reads the same to anyone who knows either. Their results add up: a backup kept by any rule is kept. A policy that keeps nothing is refused rather than pruning everything, as are times outside 1970 to 9999 and an id listed twice. Ties in time go to the larger id, so the plan does not depend on the order backups arrive in.

```
cargo test
```
