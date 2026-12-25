# nl-vm-images

The parts of the VM image library ([vm-images.md](../../docs/components/vm-images.md), #328)
that fx, `nl-images` and storage-local share. A library with no I/O of its
own and no `unsafe`.

| Module | What it is |
|---|---|
| `lib` | `ImageId` (the SHA-256 of an image's bytes, as 64 lower-case hex), `Kind` (`disk` or `iso`), and `Entry`, the image's desired entry with its check: a label of 1 to 64 of `a-z`, `0-9`, `-`, `.`, and a length of whole blocks (512 bytes for a disk, 2048 for an ISO) up to 2 TiB |
| `stream` | The upload stream's messages (a chunk: offset and up to 1 MiB; the seal: `u64::MAX` and the length), `Check`, which every reader of a stream applies (in order, aligned, whole but the last, inside the length, gaps as zeros, then the length and the SHA-256 at the seal; refused as `layout`, `length`, `checksum` or `incomplete`), and `Sender`, fx's side: the id over the raw bytes, then the messages with all-zero chunks left out |
| `qcow2` | A reader for versions 2 and 3 with zlib-compressed clusters, for fx to convert on the uploading computer. No backing file, encryption, external data file, zstd or extended L2 entries. Bounded by the file and the declared size: the L1 table read once, each L2 table and cluster at most one cluster, a compressed cluster at most its declared length and inflated to exactly one cluster, every offset inside the file and past the header's cluster |

**Not yet:** `nl-images`, the controller that checks a stream and marks an
image ready; fx's `image` commands; storage-local's fetch and the
`open-image` message.

## Build and test

```sh
cargo test
```

The qcow2 tests read the files in [`testdata/`](testdata/), which qemu-img
made from bytes the tests build, and files written to the wrong layout by
the tests themselves. Where `qemu-img` is installed they also convert the
same bytes with it at more cluster sizes.
