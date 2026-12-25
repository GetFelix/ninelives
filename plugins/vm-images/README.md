# nl-vm-images

The parts of the VM image library ([vm-images.md](../../docs/components/vm-images.md), #328)
that fx, `nl-links`, `nl-backup` and storage-local share. A library with no I/O of its
own and no `unsafe`; its cryptography is ring's, as vm-backup's.

| Module | What it is |
|---|---|
| `lib` | `ImageId` (the SHA-256 of an image's bytes, as 64 lower-case hex), `Kind` (`disk` or `iso`), and `Entry`, the image's desired entry with its check: a label of 1 to 64 of `a-z`, `0-9`, `-`, `.`, and a length of whole blocks (512 bytes for a disk, 2048 for an ISO) up to 2 TiB |
| `blocks` | The image's encrypted blocks: 1 MiB each, all-zero ones absent in `Present` (a bit each, with ranks so a block's place in the object is found at once), each other one ChaCha20-Poly1305 under the image's key with its index as nonce and the id and index as associated data; `scan` and `encrypt`, fx's two reads; `ImageKey`, and `NamespaceKey`, which wraps it for the record (HKDF of the cluster's images key per namespace); `ImageCheck`, the image's SHA-256 with absent blocks as zeros |
| `parts` | The encrypted object's 256 MiB parts and their SHA-256s, which the store checks on upload: `Parts::of` reads the object once, and `Fetch` checks it read back in order, refusing a part as soon as it ends wrong, a range past the object, or a short object |
| `record` | What a fetch needs of the record (id, length, present blocks, the object's parts) as text, with the base64 it uses |
| `links` | Asking `nl-links` for signed links: the request (read, create, upload, abort, delete; the image, its namespace and a one-time X25519 key) and the answer (`link <method> <url>` lines, or a refusal), sealed with X25519, HKDF-SHA256 and ChaCha20-Poly1305 to the request's key, the request id as associated data |
| `qcow2` | A reader for versions 2 and 3 with zlib-compressed clusters, for fx to convert on the uploading computer. No backing file, encryption, external data file, zstd or extended L2 entries. Bounded by the file and the declared size: the L1 table read once, each L2 table and cluster at most one cluster, a compressed cluster at most its declared length and inflated to exactly one cluster, every offset inside the file and past the header's cluster |

| `flat` (feature `flat`) | A container image flattened into one read-only disk ([app-runner.md](../../docs/components/app-runner.md), #508): the manifest (under an index, the machine type's), its config and its layers read by digest through `Blobs` (`OciDir` reads an OCI layout), each blob checked whole against its descriptor before any of it is read, each layer's contents against the config's diff id. Layers are tar, gzip or zstd (several frames, skippable ones skipped), applied in order with their whiteouts and opaque directories, which take only what lower layers made; files' bytes go to a spill file the caller gives. Refused: a `..`, a name under a symlink or a file, a device node, a hard link to a directory or to nothing, a layer type not listed, more than 128 layers or 64 GiB unpacked. The disk is EROFS, uncompressed: 4 KiB blocks, one extended inode per file, every file's data in whole blocks of its own, entries in name order, no extended attributes, no volume id, no build time, no checksum, so its SHA-256 depends on the image and `FORMAT` (1) alone. Capabilities are dropped and listed; the entry point, command, environment, user and directory are returned for the description |

The flattener is a feature, off by default, so storage-local and `nl-backup`, which
run on cluster machines, build none of it (app-runner.md, R1). `examples/flatten.rs`
flattens an OCI layout from the command line.

**Not yet:** `nl-links`'s service; fx's `image` commands; fetching onto a machine,
which needs the link over Felix.

## Build and test

```sh
cargo test --features flat
cargo test --release -- --ignored   # a 4 GiB object's parts and fetch
```

The flattener's tests read the disks back with `fsck.erofs --extract` where
erofs-utils is installed, and check set-id bits and the layout by reading the
disk itself.

The qcow2 tests read the files in [`testdata/`](testdata/), which qemu-img
made from bytes the tests build, and files written to the wrong layout by
the tests themselves. Where `qemu-img` is installed they also convert the
same bytes with it at more cluster sizes.
