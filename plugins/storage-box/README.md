# storage-box

Volumes on a storage box ([storage-box.md](../../docs/components/storage-box.md), [#586](https://github.com/GetFelix/ninelives/issues/586)): NFS version 3 and iSCSI as clients that reach the one address they are given, and a VM's disk on either. No unsafe code, no C library, nothing mounted.

| Module | Does |
|---|---|
| `nfs` | `Share`: opens a share through the box's port mapper and mount service; finds, makes, lengthens, renames and deletes files; the room left. `File`: a volume on it, up to 8 reads or writes under way at once, answers in any order, short ones asked again; tells a box that restarted by the number it sends with each write |
| `rpc` | ONC RPC over TCP: calls, record marks, a limit on every answer |
| `iscsi` | `Disk`: one session of one connection to one LUN. The sign-in with CHAP or none, reads, writes and flushes in whole blocks, parts of a block read first; a restart told by the box's attention |
| `md5` | For CHAP alone, held against RFC 1321's examples |
| `held` | `Held`: the disk as the NBD server sees it. It asks a box that is away again until it answers, keeps every write that isn't flushed and writes it again to a box that may have lost it, and says what it waits for |
| `wire` | Numbers in network order, with every length checked |

```
cargo test
sudo apt-get install tgt nfs-ganesha nfs-ganesha-vfs rpcbind
sudo -E NL_STORAGE_BOX_SERVERS=1 "$(which cargo)" test --test boxes    # against real servers, killed under the test
```

`tests/boxes.rs` starts its own servers on 127.0.0.1, on free ports; only the port mapper has the port that it has everywhere.
