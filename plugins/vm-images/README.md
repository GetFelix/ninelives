# nl-vm-images

The parts of the VM image library ([vm-images.md](../../docs/components/vm-images.md), #328)
that fx, `nl-links`, `nl-backup` and storage-local share. A library with no I/O of its
own and no `unsafe`; its cryptography is ring's, as vm-backup's.

| Module | What it is |
|---|---|
| `lib` | `ImageId` (the SHA-256 of an image's bytes, as 64 lower-case hex), `Kind` (`disk` or `iso`), and `Entry`, the image's desired entry with its check: a label of 1 to 64 of `a-z`, `0-9`, `-`, `.`, and a length of whole blocks (512 bytes for a disk, 2048 for an ISO) up to 2 TiB |
| `parts` | The 256 MiB parts and their SHA-256s: `Parts::of` reads raw bytes once for the id and each part, and `Fetch` checks an object read back in order, refusing a part as soon as it ends wrong (so it can be read again after `rewind`), a range past the image, a short object, or a whole that is not the id |
| `links` | Asking `nl-links` for signed links: the request (read, create, upload, abort, delete; the image, its namespace and a one-time X25519 key) and the answer (`link <method> <url>` lines, or a refusal), sealed with X25519, HKDF-SHA256 and ChaCha20-Poly1305 to the request's key, the request id as associated data |
| `qcow2` | A reader for versions 2 and 3 with zlib-compressed clusters, for fx to convert on the uploading computer. No backing file, encryption, external data file, zstd or extended L2 entries. Bounded by the file and the declared size: the L1 table read once, each L2 table and cluster at most one cluster, a compressed cluster at most its declared length and inflated to exactly one cluster, every offset inside the file and past the header's cluster |

**Not yet:** `nl-links`; fx's `image` commands; `nl-backup`'s `image-fetch`;
storage-local's cache and the `open-image` message.

## Build and test

```sh
cargo test
cargo test --release -- --ignored   # a 4 GiB image's parts and fetch
```

The qcow2 tests read the files in [`testdata/`](testdata/), which qemu-img
made from bytes the tests build, and files written to the wrong layout by
the tests themselves. Where `qemu-img` is installed they also convert the
same bytes with it at more cluster sizes.
