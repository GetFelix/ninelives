# nl-links

Signs links to the cluster's bucket, for images
([vm-images.md](../../docs/components/vm-images.md#signed-links-nl-links),
[#328](https://github.com/GetFelix/ninelives/issues/328)) and for the steps of backups
([vm-backup.md](../../docs/components/vm-backup.md#keys-and-credentials),
[#336](https://github.com/GetFelix/ninelives/issues/336)). It runs on the storage machines
and is the only program with the bucket's key. It opens no connection to the bucket, opens no
port, keeps nothing and decides nothing about who may do what: admission and the controllers did, and it goes by
what they wrote. No `unsafe`.

| Module | What it is |
|---|---|
| `ask` | Who asks for what: a person by a decision of admission's, a machine by a record on `plg.vm.images.links.read`, for reads alone |
| `records` | The image's two records, by the workload `images` |
| `answer` | The answer, sealed to the key in the request. A person's request waits up to 5 seconds for the records to show what they asked just before |
| `steps` | The same for a backup's step or a volume made from a backup, by the controllers' entries for it and the principal that published the ask |
| `felix` | Admission's decisions of the last two minutes and from then on, the machines' asks, the views, and the answers' streams |
| `keys` | The bucket's key, the images key and the backups' key, if there is one, asked of the core machines, and followed as they change |
| `config` | What it is started with: `--trust` for the keys from the cluster, or `--bucket` for a file that names the bucket and the files of the keys, for a cluster that stores none |

Which links there are for what, and S3's signatures, are
[`plugins/vm-backup`](../../plugins/vm-backup/)'s (`links`, `s3`); what is asked and the
sealing are [`plugins/vm-images`](../../plugins/vm-images/)'s.

## What it needs

In the namespace `system`: to read `wl.admission.out` and `wl.images.out`, the cache entries
`views/images/out/*`, and `plg.vm.images.links.read`; to append to
`plg.vm.images.links.reply`. For backups: to read `plg.vm-backup.links.ask`, the entries
`views/vm-backup/desired/vm-backup.step.*` and `views/vm-placement/desired/storage-local.volume.*`,
and those programs' outputs; to append to `plg.vm-backup.links.reply`. The brokers have to
record publishers. For its keys, `state/*` in the cache `credentials`,
`plg.credentials.ask` and `plg.credentials.answer`, and the certificate that it reaches Felix
with. Storage-local's service, on each compute machine, appends to the
two streams of asks, reads the two of answers, and reads the entries of the images. The
answers are in memory and kept for a minute.

Each storage machine's answers every request. Who asked takes the first answer.

## Build and test

```sh
cargo test
```

The tests play an upload, a read and a delete with the workload's own functions, up to the
links that come out. On a real broker, with three `nl-credentials` and tokens and a certificate
from a real issuer, it had a new key in use within a second, gave links in 5 to 15 ms, and got
its keys again from the one core machine that was left. It has not been run against a store.

It is in the production image, as the service `links` of storage machines.

**Not yet:** `nl-links check`.
