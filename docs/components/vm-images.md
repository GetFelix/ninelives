# VM image library

Status: design, in review ([#328](https://github.com/GetFelix/ninelives/issues/328)). The parts fx, `nl-images` and storage-local share (the entry, the stream's chunks and checks, the qcow2 reader) are built in [`plugins/vm-images/`](../../plugins/vm-images/); the service, fx's commands and the fetch are not.

## What it does

A VM boots from an image: an installer ISO, or a cloud image whose bytes
become its root disk. The image library keeps those images in the cluster,
named by the SHA-256 of their bytes, and gets an image onto the machine that
starts a VM that names it.

- A person uploads an image with `fx image upload`. fx turns a qcow2 into
  raw on the person's computer, then sends the bytes over Felix to a stream
  of the image's own, `images.<id>`, kept on the storage machines.
- `nl-images`, a controller with no capabilities, reads each new stream end
  to end, checks its SHA-256 and length against the image's entry, and only
  then marks the image ready. An image that does not check is refused and
  its stream deleted.
- A VM's disk names an image by its id. Before a VM starts, storage-local on
  its machine fetches the image from its stream into a cached file, checks
  the SHA-256 again, and either makes the VM's root volume as a copy of it
  (a cloud image) or hands it to QEMU read-only (an ISO).

## What it does not do

- Parse an image format on a cluster machine. Only raw bytes and ISO 9660
  bytes reach QEMU, which presents them as a disk or a CD-ROM without
  reading them; the guest parses its own ISO. A qcow2 is converted on the
  uploading computer, where a bad file can only hurt the person who chose
  it ([0021](../decisions/0021-vm-disks-are-files.md): "A qcow2 or other
  format is parsed on the host by the QEMU that serves the guest, so it is
  surface an imported image can reach").
- Fetch from a URL. An image comes from a person's computer; a cluster
  machine opens no connection to an image's publisher (S18).
- Listen anywhere (S7). Bytes travel as Felix messages, both ways.
- Keep images in the backups' bucket. A cluster can boot its first VM with
  no object storage configured.
- Share an image's chunks with another image, or with a backup. Each image
  is a stream of its own.

## Interfaces

### An image

An image's **id** is the SHA-256 of its bytes, as the VM gets them, in
lower-case hex (64 characters). Its desired entry, `images/<id>`, in the
namespace of the tenant that uploaded it (or `system` for an image every
tenant may use):

```json
{"name": "debian-13-genericcloud-amd64", "kind": "disk",
 "length": 3221225472,
 "source": {"format": "qcow2", "sha256": "7c1b…", "length": 431816704}}
```

- `kind` is `disk` (raw bytes that become a VM's disk) or `iso` (attached as
  a read-only CD-ROM). Nothing else.
- `length` is the raw length in bytes: a multiple of 512 for `disk`, of 2048
  for `iso`; at most 2 TiB.
- `name` is a label, 1 to 64 of `a-z`, `0-9`, `-`, `.`, unique in the
  namespace. A VM never names an image by it, so renaming or reusing a
  label never changes what a VM boots.
- `source` is what was uploaded, when it was not the raw bytes themselves:
  its format and its own SHA-256, which is what a publisher lists. fx checks
  that one before it converts anything, when the person gives it
  (`--sha256`).

The observed entry carries `state`: `uploading`, `ready` or `refused`, with
a reason for the last (`length`, `checksum`, `layout`, `incomplete`).

### The upload stream

`images.<id>` is a Quorum stream (replicated on the storage machines, kept
until the image is deleted). Each message is one **chunk**:

| Field | Bytes |
|---|---|
| offset | `u64`, little-endian, a multiple of the chunk size |
| data | 1 MiB (1048576 bytes), the last one shorter |

Chunks go in offset order. A chunk that is all zeros is not sent: a gap in
the offsets reads as zeros, so a sparse cloud image costs what it holds. The
last message is a **seal**: offset `u64::MAX` and the image's length as
eight bytes, so a reader tells a finished upload from one that stopped.

`nl-images` reads each stream once, in order, and refuses it (`layout`)
when an offset goes backwards, is not aligned, or a chunk other than the
last is short or reaches past `length`; `incomplete` when no seal comes
within a day of the entry. It hashes the bytes with the gaps as zeros, and
marks the image ready only if the seal's length and the SHA-256 match the
entry. A refused image's stream is deleted. An upload names the id before
any byte is sent, so a second upload of the same bytes finds the image
already there and sends nothing.

### A VM names an image

A disk gains one of two sources beside `volume` (storage-local.md):

```json
"disks": [{"serial": "root", "volume": "web-1-root", "boot": true},
          {"serial": "install", "image": "9f3a…", "read_only": true}]
```

- **A cloud image** is named when the volume is made: storage-local's
  `create` step takes `from_image: <id>`. The new volume is a copy of the
  image, grown to the volume's size, and belongs to its VM like any other
  volume. The VM then names only the volume; a later change to the image
  library changes nothing about it.
- **An ISO** is named on the disk itself (`image`), read-only, and the VM
  sees it as a CD-ROM (`media=cdrom`). It is shared by every VM on the
  machine that names it, so it is never written.

A VM may name only an image that is `ready`, in its own tenant's namespace
or in `system`. That is the VM controller's check when the entry is
written; storage-local checks the namespace again when it opens the file.

### Fetching onto a machine

storage-local keeps a cache of images under its state directory,
`images/<id>`, a sparse file each. On a `create` with `from_image`, or an
`open` of an ISO, it fetches the image if it is not cached: it reads
`images.<id>` from the start, writes each chunk at its offset into a file
under a temporary name, applies the same checks as `nl-images` and the
SHA-256 at the seal, syncs, and renames it into place. A file is in the
cache only once its bytes have checked; a fetch that fails or stops leaves
nothing behind.

The attach socket gains one message:

| Type | From | Body |
|---|---|---|
| `open-image` (8) | driver | VM id, image id, the VM's namespace (each a `u8` length and bytes), epoch (`u64`) |

answered `opened` with the cached file opened `O_RDONLY` and a shared
`flock`, or `refused` (no such image, another namespace's, not ready,
failed). The epoch fences it as `open` does.

The cache has a limit per machine (64 GiB to start, in storage-local's
config). Past it, the least recently opened image that no VM here has open
is removed. A copy made from an image does not count against the cache and
does not keep it.

### Deleting an image

`fx image delete <name or id>` removes the entry. `nl-images` refuses it
while any VM entry names the image as an ISO; a cloud image's copies are
the VMs' own and do not hold it. Once the entry is gone the stream is
deleted, and each machine drops its cached file when no VM has it open.

### fx

| Command | What it does |
|---|---|
| `fx image upload <file> --name <name> [--kind disk\|iso] [--sha256 <hex>] [--system]` | Checks `--sha256` against the file, converts a qcow2 to raw, computes the id, writes the entry, sends the chunks and the seal, and waits for `ready` |
| `fx image list` | Name, kind, length, id, state, and the VMs that name each |
| `fx image delete <name or id>` | As above |

The qcow2 reader lives in `nl-vm-images` (`plugins/vm-images/`), a library
with no I/O of its own: version 2 and 3, zlib-compressed clusters, no
backing file, no encryption, no external data file. It bounds what a file
can make it do: the L1 table, each L2 table and each compressed cluster are
read once, at most their declared sizes, and an image larger than 2 TiB, a
cluster offset past the file, or an L2 entry that points into the header is
refused. The same crate holds the chunk messages, the checks both readers
of a stream apply, and the image entry's check, so fx, `nl-images` and
storage-local read one definition.

## Invariants

- **G1.** No cluster machine parses qcow2 or any other image format.
- **G2.** An image's bytes are checked against its id before the image is
  ready, and again on each machine before its file is used.
- **G3.** A VM names an image only by id. A label changes nothing a VM
  boots.
- **G4.** A VM attaches only images of its own namespace or `system`.
- **G5.** An ISO a VM entry names is never deleted.
- **G6.** No listener and no outbound connection is added for images.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| fx stops part way through an upload | The stream has no seal; after a day the image is refused `incomplete` and its stream deleted | Nothing used a byte of it; uploading again starts over |
| The file was altered on the way, or fx is wrong about its bytes | `nl-images` refuses it (`checksum`) | The id is the check; no VM can name bytes that do not match it |
| A storage machine is lost during an upload or a fetch | The Quorum stream is still readable from the others; the reader carries on from its position | A stream on one machine would be a single point of loss for every VM's boot |
| A worker's fetch stops (crash, power cut) | The temporary file is dropped at the next start; the next `create` or `open-image` fetches again | The cache holds only checked files |
| The data partition fills during a fetch | The fetch fails, the temporary file is removed, the step is refused and tried again | The cache's limit is below the partition's free space; a full disk is the machine's alert, not the image's |
| An image is deleted while a VM is being made from it | The create's fetch finds no stream and fails; the VM's create is refused | A cloud image's copies are independent once made; only one being made can lose its source |
| A qcow2 that would make the reader allocate or loop | Refused by its bounds before any read past them | It runs on the person's computer, but fx should not hang on a bad download |

## Security

- **Runs as.** `nl-images` is a felixd workload with no capabilities and no
  file access. The fetch is storage-local's own code, as storage-local's
  user (storage-local.md "Security"), writing only under its state
  directory.
- **Reaches.** Felix only. No listener and no outbound connection is added
  (S7, S18).
- **Trusts.** Nothing about an image's bytes: they are checked against the
  id twice, and only raw or ISO bytes reach QEMU (G1). The id in a VM's
  entry is trusted as the VM controller admitted it. Who may upload is
  Felix's grant on `images.*` and on the `images` entries of a namespace,
  given to a tenant's admins; `system` images are the cluster admins'.
- **Threats.** A malicious image is a step toward T86 in the [threat model](../threat-model.md): it
  reaches only the guest that boots it, since QEMU gives its bytes to the guest
  as a disk without reading them, and no host process parses a format. A
  tenant naming another tenant's image to read its contents is G4.

## Test plan

| Test | Where |
|---|---|
| A qcow2 v2 and v3, with and without compressed clusters, reads to the bytes qemu-img made it from | Unit, against files qemu-img made (`plugins/vm-images/testdata/`) |
| A qcow2 with a cluster past the file, an L2 entry into the header, a backing file, encryption, or a declared size over 2 TiB is refused | Unit |
| A stream with an offset backwards, unaligned, a short middle chunk, a chunk past the length, no seal, or the wrong SHA-256 is refused with its reason | Unit |
| Gaps read as zeros and the SHA-256 matches the raw file's | Unit |
| A VM boots from an uploaded ISO and from a cloud image, each named by id | The test image, with the driver and storage-local |
| A fetch that stops part way leaves no cached file; the next fetch completes | Integration |
| A VM of one tenant naming another tenant's image is refused | Integration |
| Fetching a 2 GiB image onto a worker, timed | The test cluster |

## Open questions

- **Where images live (Gabriel; reopened 2026-12-25).** This page proposes Felix
  streams on the storage machines, so a cluster boots its first VM with nothing outside it,
  workers keep no object storage keys, and no machine listens for image
  bytes. The other two ways considered:
  - *The backups' bucket*, in vm-backup.md's repository format: chunks
    shared with backups and no image bytes on the storage machines, but an
    S3 endpoint and its keys on every worker, outbound to it from every
    worker (S18), and an upload path that holds the bucket's keys on the
    person's computer or a service that receives bytes. It can come later
    as a second place for images, behind the same entry.
  - *Volumes copied from machine to machine*: every worker would listen for
    its peers (S7).
  - *One object per image in the S3-compatible store, fetched by a signed
    link*: whatever holds the bucket's key signs a short-lived link to one
    image's object for the one machine that needs it, and the machine reads
    the object in ranges, checking each against the entry, with no key of
    its own and no port opened. fx uploads the same way, with a signed
    link per part. No image bytes pass through Felix, which has not carried
    multi-GB objects before; the cost is the bucket as a dependency of a
    VM's first boot, outbound to it from every worker (S18, as nl-backup
    already has), and a link that works for whoever holds it until it
    expires.

  Needed before the fetch is built; the reader, the chunk checks and the
  entry do not depend on it.
- Whether storage machines need a quota for images, apart from Felix's
  stream limits.
- Whether a browser upload in mission control comes before or after the
  WebAssembly build of the reader. A converter on the cluster
  (`qemu-img convert` in a sandbox with no capabilities) would take a
  browser's qcow2 too, but breaks G1.
