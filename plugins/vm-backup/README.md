# vm-backup

The deciding parts of VM backups ([#336](https://github.com/GetFelix/ninelives/issues/336)). plugins.md makes backups a plugin of their own, with a backup-target interface beside `volume/provider@1`; its controller is deterministic, so what it decides is a pure function of what the log holds. This crate is those functions. Snapshots, which backups read from, are in [storage-local](../storage-local/).

So far: **retention**, and the **controller**'s step (`controller::Controller`): from schedules, backups asked for, where each VM is, `nl-backup`'s start reports and each step's outcome, all at the log's time, which backups, prunes and collections to ask for. A collection never runs beside a backup: a due one goes first, and waits for the live backups. A start report for a step given up is refused, a step not started within its deadline is given up, and one whose outcome is unknown counts as live until its deadline and 10 minutes have passed since it started. A collection that fails is tried again a day later on the next machine, with backups in between.

The **workload** (`workload::Workload`) is what the controller reads and writes as the felixd workload `vm-backup` (in `system/controllers`): admission's decisions, where vm-placement put each VM, and the backup drivers' events, to each machine's list of steps and the records of backups. `body` reads the requests `ninelives:backup/schedule@1` and `ninelives:backup/now@1`, for admission and the workload alike.

Retention: `plan(policy, backups)` says which backups a policy keeps and which it prunes, newest first, with the rules that kept each.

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

The cryptography is ring's, the library the join and the issuer already carry. Retention needs none of it, so the controller's build has only serde, serde_json and sha2 (a driver's principal).

### `nl-backup`

The binary that runs one backup step per run, as its own user, for the VM driver's host side. It takes the snapshots or new volumes as inherited descriptors and opens no volume by path (B6). Its output is `name=value` lines; exit 0 is done, 1 the step failed (the bucket, a disk, a chunk, the deadline), 2 the command line, the config or a secret was refused and nothing was sent.

```
nl-backup --config PATH [--timeout SECS] STEP
  check                                   open the repository, print the key's fingerprint
  back-up --vm VM --backup ID --time SECS --spec-fd FD --disk SERIAL=FD...
  restore --vm VM --backup ID --disk SERIAL=FD...
  has --vm VM --backup ID                 present=yes|no: the probe for a backup whose outcome is unknown
  list
  delete --vm VM --backup ID
  collect
  image-fetch --record-fd FD --link-fd FD --out-fd FD   a VM image by a signed link
```

`nl-backup serve [--config PATH] --socket PATH --peer UID` does the same steps for a service on the machine, each a message to its socket ([vm-backup.md](../../docs/components/vm-backup.md#nl-backups-socket)). Without a config it has the bucket by signed links alone, which is how the compute image runs it (`backup`): `image-fetch` by the one it is given, and the other steps by those they ask for over `--links-fd` (`linked`, `links::ask` and `links::steps`; `asks` is what the service that passes them on needs). `call`, with the feature of that name and nothing else, is the caller's side.

With `standin`, for tests, there is a bucket on this machine: HTTPS on a port of its own, with certificates that `openssl` makes, and only signed links are let in.

The config is `name value` lines: `endpoint`, `port` (optional), `region`, `bucket`, `prefix`, `ca`, and the paths of three secret files, `access-key-file`, `secret-key-file` and `repository-key-file` (64 hex digits). The config holds no secret itself, so the files can come from whichever secret source the cluster settles on (vm-backup.md, "Keys and credentials").

Not yet: the config of a repository on a machine, and the backup and restore steps' side in storage-local's driver.

```
cargo test --features standin
```

### Images

With the feature `share`, the repository can be on an NFS share in place of
a bucket (`share::ShareStore`, over storage-box's NFS client): the config
names `nfs-address` and `nfs-path`, objects are written under a first name
and then linked or renamed to their key, and a listing's clock is the box's
([vm-backup.md](../../docs/components/vm-backup.md), "As built: a repository
on an NFS share").

`image-fetch` puts a VM image into a descriptor storage-local made
([vm-images.md](../../docs/components/vm-images.md), "Fetching onto a
machine"). The image's record (`nl_vm_images::record::Record`, as text)
comes on one descriptor, and `nl-links`'s opened answer to the read (one
`link GET <url>` line and a `key <base64>` line) on another; the link must name this machine's
endpoint and bucket, or nothing is sent. It reads the encrypted object 8
blocks at a time, opens each block with the key, which checks it, writes it
at its place so absent blocks stay holes, and reads a range once more when
a block does not open. It checks the object's parts as they end and the
image's SHA-256 last. It reads no key from the machine. `Request::presign`
in the S3 module gives the links `nl-links` hands out.

`links::Signer::answer` is `nl-links`'s decision: given a request, who sent
it (its principal and grants on the namespace) and the image's record and
state, it signs the links that request may have, valid for 15 minutes, or
refuses with one word (`grant`, `state`, `record`, `failed`). A compute
machine reads an image that is uploaded or ready and gets its key; a
principal with `image.upload` creates an upload, which makes the image's
key and its wrapped form for the record, then gets the part links of an
upload it wrote, 1000 at a time, each signing that part's
`x-amz-checksum-sha256` from the record, with the list and complete links;
the same principal may abort it; `image.delete` deletes an object whose
record is gone. An image's object is `<prefix>/images/<namespace>/<id>`.
The service around it (Felix's request and reply streams, sealing) comes
next.

`upload` is the part of `fx image upload` that reads the raw image and
talks to the store. `object_parts` reads the image a second time, encrypts
it block by block and gives the object's part checksums for the record,
refusing an image that changed since the first read. `send_batch` takes one
of `nl-links`'s `upload` answers (up to 1000 part links, the list link and
the complete link), lists what the store already holds, refuses a part held
with another checksum, and sends the rest four at a time, each part
encrypted again on the fly from the image file; `complete_body` is the
completion's XML. `upload::Linked` is the same over HTTPS, for links that
name the configured endpoint.
