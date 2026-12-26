# storage-replicated-driver

`ninelives:storage-replicated`'s service on a machine, `nl-storage-replicated` ([storage-replicated.md](../../docs/components/storage-replicated.md), [#333](https://github.com/GetFelix/ninelives/issues/333)): it keeps this machine's copies of the volumes of two copies that [`volume-copies`](../volume-copies/) places here, through felixd-driver's reconcile loop and the host loop of [`driver-host`](../driver-host/), on the store of [`storage-replicated`](../storage-replicated/).

| Module | Does |
|---|---|
| `wire` | What it reads of volume-copies' `desired` view: `storage-replicated.host.<host>` (`{"format": 1, "volumes": [...]}`) and `storage-replicated.volume.<volume>` (`{"format": 1, "hosts", "record"}`); and the requests it publishes on the plugin's event stream, `storage-replicated.ask.<volume>`, in the form volume-copies reads |
| `plugin` | One loop per listed volume. A copy placed here is made under a new id and told to the record (`made`), again once for each version of the entry until the record names it; a copy the record names is kept (opened at the record's length, since at start the store knows none); one the record neither places here nor names, or one whose write failed and that no longer counts (V11), is deleted; a deleted volume's copy goes. A copy the record counts is never deleted. Answers are read from the record itself |
| `host` | Its side of the host loop: what the machine has for copies (`room_bytes`, its `labels`, the plugin), which volume-copies places by; nothing counts as here, so a copy is never deleted without its claim and its record |
| `book` | What each volume's loop last read of its entry: the record and its keepers' addresses. The keeper authorizes by it; an open or a drop waits on it for the record's answer |
| `disks` | A VM's disk of two copies on its machine: the VM driver asks on a Unix socket only its uid is answered on, with a line of JSON `{"volume", "start", "uid"}`; the service asks the record to `open` the volume for that start, waits up to 30 s for the record to name this machine holder at that start, takes its copy at the new epoch, opens a session to the other copy's keeper if that copy is current (or asks `drop` first if it doesn't answer), and answers `{"opened": {"socket", "export", "length"}}` or `{"refused": {"reason"}}`. The NBD socket offers that start alone to the slot's uid, one QEMU connection at a time, until the volume is over here |
| `keeper` | The other copies' holders' sessions (0029): one TCP port, TLS 1.3 with the storage peer certificate and roots under the data directory, read again for each session; a session only from the machine the volume's record names as holder, at the epoch it names, as the volume's loop last read it; at most 1,024 at once, each on its own thread |
| `service`, `nl-storage-replicated` (`src/main.rs`) | `--state DIR --room-bytes N`, and `--root DIR` (`/var/lib/ninelives-volumes/storage-replicated`), `--label KEY=VALUE` as often as needed (`site=` and `rack=` place two copies apart), `--namespace NS`, `--listen ADDR:PORT` (every address, port 7439), `--advertise ADDR:PORT` (where the other machines reach the keeper, reported as `peer`; with none, no holder can open a session here) `--data DIR` (`/var/lib/ninelives`), and on a machine that runs VMs `--vm-driver UID` with `--attach SOCKET` (`/run/ninelives/storage-replicated/attach`) and `--disks DIR` (`/run/ninelives/storage-replicated/disks`); the machine and Felix from the environment, as the other drivers have them. Its requests go out as its own principal, which volume-copies checks (0009) |

**Not yet:** catching up, `add` and `close`; a copy left on disk for a volume no longer listed here; its place in the compute image.

```
cargo test
```
