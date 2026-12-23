# vm-backup

The deciding parts of VM backups ([#336](https://github.com/GetFelix/ninelives/issues/336)). plugins.md makes backups a plugin of their own, with a backup-target interface beside `volume/provider@1`; its controller is deterministic, so what it decides is a pure function of what the log holds. This crate is those functions. Snapshots, which backups read from, are in [storage-local](../storage-local/).

So far: **retention**. `plan(policy, backups)` says which backups a policy keeps and which it prunes, newest first, with the rules that kept each.

| Rule | Keeps |
|---|---|
| `last` | The newest N |
| `daily` | The newest backup of each of the last N days that have one (UTC) |
| `weekly` | The same per ISO week, Monday to Sunday |
| `monthly` | The same per calendar month |

The rules are restic's `forget --keep-*`: each looks at every backup, and one kept by any rule is kept. Proxmox's `keep-*` have the same names but count differently: there each option looks only at backups older than those the one before it covered, so the same numbers reach further back. A policy copied from Proxmox keeps less here: with `daily` 7 and `weekly` 4, about four weeks, not five. A policy that keeps nothing is refused rather than pruning everything, as are times outside 1970 to 9999 and an id listed twice. Ties in time go to the larger id, so the plan does not depend on the order backups arrive in.

With the `host` feature, the **repository format** `nl-backup` writes ([vm-backup.md](../../docs/components/vm-backup.md)):

| Item | What |
|---|---|
| `RepoKey::new(key)` | HKDF-SHA256 from the 32-byte repository key to three keys: chunk ids, sealing, and the fingerprint `config` shows |
| `chunk_id`, `seal_chunk`, `open_chunk` | HMAC-SHA256 ids; ChaCha20-Poly1305 with the id as associated data and its first 12 bytes as nonce, so a chunk always seals to the same object; opening checks the bytes give the id |
| `seal_manifest`, `open_manifest` | The same cipher, a random nonce in front, the manifest's object key as associated data |
| `Manifest` | VM, backup, time, the VM's spec as one line, and per disk its serial, length and (offset, chunk id) pairs, as strict text |
| `stored_chunks(fd, length, each)` | The 4 MiB chunks of a snapshot that hold data, found with `SEEK_DATA`; all-zero chunks skipped |
| `write_chunk(fd, offset, bytes)` | Writes one chunk into a restore's volume |

The cryptography is ring's, the library the join and the issuer already carry. Retention needs none of it, so the controller's build has no dependencies.

```
cargo test --features host
```
