# nl-links

Signs links to the cluster's bucket, for images
([vm-images.md](../../docs/components/vm-images.md#signed-links-nl-links),
[#328](https://github.com/GetFelix/ninelives/issues/328)). It runs on the storage machines
and is the only program with the bucket's key. It opens no connection to the bucket, opens no
port, keeps nothing and decides nothing about who may do what: admission did, and it goes by
the decision. No `unsafe`.

| Module | What it is |
|---|---|
| `ask` | Who asks for what: a person by a decision of admission's, a machine by a record on `plg.vm.images.links.read`, for reads alone |
| `records` | The image's two records, by the workload `images` |
| `answer` | The answer, sealed to the key in the request. A person's request waits up to 5 seconds for the records to show what they asked just before |
| `felix` | Admission's decisions of the last two minutes and from then on, the view of the images, and the answers' stream |
| `config` | Where the bucket is, and the files that the keys are in |

Which links there are for what, and S3's signatures, are
[`plugins/vm-backup`](../../plugins/vm-backup/)'s (`links`, `s3`); what is asked and the
sealing are [`plugins/vm-images`](../../plugins/vm-images/)'s.

## What it needs

In the namespace `system`: to read `wl.admission.out` and `wl.images.out`, the cache entries
`views/images/out/*`, and `plg.vm.images.links.read`; to append to
`plg.vm.images.links.reply`. Storage-local's service, on each compute machine, appends to the
former of the last two and reads the other, and reads the entries of the images. The
second stream is in memory and keeps a minute.

Each storage machine's answers every request. Who asked takes the first answer.

## Build and test

```sh
cargo test
```

The tests play an upload, a read and a delete with the workload's own functions, up to the
links that come out. `scripts/fx_e2e.py --services` runs the program on a broker, with a
bucket that stands in for a store. It has not been run against a real store.

**Not yet:** its keys from [`nl-credentials`](../../docs/components/credentials.md) in place
of files; a certificate and a token of its own; its place in the image; and `nl-links check`.
