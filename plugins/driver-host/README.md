# driver-host

The host loop of a NineLives plugin's driver ([#264](https://github.com/GetFelix/ninelives/issues/264)): what runs a plugin's resources on one machine, through felixd-driver, for every plugin that keeps its resources on a machine. vm-qemu's driver ([`vm-driver`](../vm-driver/)) and storage-local's ([`storage-local-driver`](../storage-local-driver/)) both run on it; each says what is its own through `HostPlugin`.

| Item | Does |
|---|---|
| `HostPlugin` | What the loop needs of a plugin beyond felixd-driver's `Plugin`: its name, the resource keys its list names, what of a resource is on this machine (here, fenced), what is here, and a drain without the claim |
| `run` | Claims the host (`<host>.<plugin>`), opens its action log, follows `<plugin>.host.<host>` from the newest version acted on (kept in `Config::state`, never followed back), and runs a task per resource listed, or still here and not listed. A resource off the list is acted on only once the list was read again at no lower version and still leaves it off (`Stops`, #478) |
| `resource_task` | One resource: claims it, holds the claim and runs felixd-driver's `Resource::run`; tried again when its loop fails; drained without the claim when another host holds it at an epoch or its target fenced this host; waits out a claim an earlier run on this host left |
| `Roster`, `Stops`, `read_floor`, `raise_floor` | The loop's bookkeeping, tested without Felix |

```
cargo test
```

The loop's rules with a VM are tested in vm-driver, through its plugin.
