# storage-replicated

`ninelives:storage-replicated`'s service, one per machine ([storage-replicated.md](../../docs/components/storage-replicated.md), [0022](../../docs/decisions/0022-vm-disks-on-two-machines.md)): a VM's disk as a raw file on two machines, both written before the guest is answered. The controller that decides which copies count is [`volume-copies`](../volume-copies/).

| Module | Does |
|---|---|
| `frame` | The frames between the holder and the keeper of the other copy: hello (volume, the keeper's copy by id, epoch, session), write, zero, flush, hash a range of 64 KiB regions and read, and their answers. Each kind's body limit is checked from the header before the body is read; a frame past the volume's length, or before the hello, ends the session |
| `gate` | The one gate every write to a copy passes (V3, V4, V11): it lets writes in only at its ticket (epoch, then session). A higher ticket refuses later writes at the old one at once, waits for those in hand, and has a new epoch durable before anything enters at it. A failed write, flush or persist closes it for good |
| `copy` | `volumes/<id>.raw`, its length fixed when made: writes, reads and zeros within it, a flush, and the SHA-256 of each 64 KiB region |
| `region` | What the peer lacks, in memory only: regions written here and not answered there, and regions answered there and not yet flushed, which a peer failure makes owed again. Trusted only after an unbroken run since the copies were equal (V7); a flush alone never makes it trusted |
| `holder` | The holder's states for a volume (both, hold, one, catching up, adding, over): where a write goes, when it is answered, and which event moves it on |
| `disk` | The volume as the NBD server sees it: a guest request goes to the holder's write path and, when it can't be answered yet, waits while the service asks the record to drop a lost peer or moves catching up on; the guest gets an error only once the volume is over here |
| `nbd` | The NBD server QEMU attaches through, bounded because what QEMU sends is the guest's to shape (T95): fixed newstyle negotiation with `NBD_OPT_GO` (and `NBD_OPT_EXPORT_NAME`) for the one export, the block size offered with a 4 MiB maximum, simple replies, and read, write, write zeroes, flush and disconnect. Lengths are checked before anything is read; a request past the end gets an error and the stream stays in step |
| `peer` | The holder's side of a session: the hello, accepted once the keeper has the epoch durable, then one frame at a time, waited for; a fence, a failed copy and silence (the stream's timeout) are told apart, and after any error the session is over |
| `store` | This machine's copies under the service's own directory: made with a new random id (state file first), found again at start, deleted when the record drops them; a session is given only to the record's holder at that epoch, and each start of the service has a new random process id |
| `volume` | The holder's write path: its own copy through its gate and the peer's through a session, one write at a time (V6), answered only when every copy that may count has it (V1). A lost peer holds writes until the record drops it; a peer back gets the noted regions, or after a restart every region that hashes differently, then writes hold, both flush and `add` is asked. A broken connection is tried once more on a new session: the same keeper process means only the connection was lost, and the write in flight goes again; another process counts as a failed peer. A read this disk fails comes from the peer while both copies count, and is counted for the report. A fence on either copy ends it here |
| `keeper` | The keeper's side of a session: the hello opens a session above the copy's gate (never at its own ticket, V4), checks the copy's id, and is answered once a new epoch is durable here (V8); each frame then enters the gate, is applied, and is answered in order, the pass dropped before the answer is written; a failure here closes the copy (V11) |
| `link` | The TLS around a session ([0029](../../docs/decisions/0029-storage-peer-certificates.md)): TLS 1.3 only, each machine presenting `credentials/storage-replicated/peer.pem` and checking the other's against the storage root alone (`trust/storage.pem`, or the installed generation's). The holder connects to the keeper by node id, which the keeper's certificate must carry; the keeper hands the session the caller, and a hello is accepted only if the caller's certificate names the record's holder at that epoch. Loaded again for each session, since the certificates renew every 12 hours |
| `socket` | A volume's NBD socket, named for the volume and the start, so a replaced QEMU never finds a later start's disk; bound again for the same start after a restart; each connection kept only if `SO_PEERCRED` says it is the slot's uid |
| `state` | `state/<volume>`: the copy's random id and the highest epoch it has seen, and whether a write or flush ever failed on it (V11: refused after a restart too), parsed strictly and replaced whole with the file and directory synced |

`store` also lists the copies on disk and adopts each at its record's length, since the service opens the store before it has read any record.

**Not yet:** cargo-fuzz targets for the two parsers (each has a fixed-seed garbage test for now), and the TCP listener and the record's holder behind `Authorize`. The service around this, which makes, keeps and deletes copies and asks the record, is [`storage-replicated-driver`](../storage-replicated-driver/).

```
cargo test
```
