# vm-runner

`nl-runner`, the app runner's process 1 in its guest ([app-runner.md](../../docs/components/app-runner.md), [#508](https://github.com/GetFelix/ninelives/issues/508)). What is here so far decides and touches nothing of the guest's own:

| Module | Does |
|---|---|
| `description` | The description from the `app` disk, up to its first NUL: format 1, 1 to 4 containers on disks `c0` to `c3`, args, environment, user, directory, volumes and checks; the program's volumes; values to generate; the questions it answers. Every field bounded, any key it does not know refused, at most 8 disks in all. `serials()` is the disks the runner looks for |
| `restart` | A container that ended starts again after 1 s, twice as long for each end in the last 10 minutes; the fifth end in 10 minutes makes it `failed` for good |
| `plan` | What process 1 does with a description before it touches anything: each image's EROFS mount and each volume's (ext4 only when blank), under `/run/nl`; the values to generate, kept beside the first volume's `data`; and each container's launch: an overlay root on its image, its volumes' `data` and the values it is for bound in, args, environment, user, directory, `no_new_privs` for anyone but root. The capabilities it keeps (Docker's less `MKNOD`, `NET_RAW`, `AUDIT_WRITE`), the paths it masks and makes read-only, and the devices in its `/dev` |
| `passwd` | A container's `user` against its image's `/etc/passwd` and `/etc/group`, as Docker reads it: a name it does not list is refused, an unlisted number is that uid with gid 0 |
| `blank` | R3: whether a volume's first and last MiB are all zeros, the only volume the runner gives a file system |

**Not yet:** the process 1 that carries the plan out (the mounts, the network, the containers' namespaces, checks, stop), the channel's frames, and the runner image.

```
cargo test
```
