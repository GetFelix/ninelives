# VM image library

Status: design, in review ([#328](https://github.com/GetFelix/ninelives/issues/328)). **Decided 2026-12-25:** an image's bytes live in the cluster's S3-compatible object storage, one object per image; Felix keeps only the image's record (name, length, SHA-256 and its parts'); a machine fetches the bytes by a short-lived signed link issued when it asks and never kept in Felix, holds no key for the bucket, opens no port, and checks the SHA-256 before the image is used. **Also decided 2026-12-25:** `nl-links`, on the storage machines, alone holds the bucket's key and signs links for images and backups alike, so no machine that runs VMs holds one; a link reaches the machine that asked over Felix, sealed so only it can read it, on a stream kept in memory for a minute; and images are encrypted in the bucket, as backups are. Everything else on this page is proposed, the encryption scheme below included. The shared library is built in [`plugins/vm-images/`](../../plugins/vm-images/); the signing service in [`system/links/`](../../system/links/). and the fetch onto a machine in [`storage-local-driver`](../../plugins/storage-local-driver/) and [`vm-backup`](../../plugins/vm-backup/). `fx image upload`, `list` and `delete` are built in [`fx`](../../tools/fx/). Not yet: `fx image sweep`, and an ISO that a VM names and its machine hasn't got.

## What it does

A VM boots from an image: an installer ISO, or a cloud image whose bytes
become its root disk. The image library keeps those images in the cluster's
object storage, named by the SHA-256 of their bytes, and gets an image onto
the machine that starts a VM that names it.

- A person uploads an image with `fx image upload`. fx turns a qcow2 into
  raw on the person's computer, writes the image's record, and sends the
  bytes to the bucket in parts, each by a link `nl-links` signed for it.
  The store checks each part against the SHA-256 fx declared for it.
- A VM's disk names an image, and keeps the id it had. Before a VM starts, its machine
  asks `nl-links` for a link to read the image, fetches it into a cache
  file, and checks each part and the whole against the record.
- `nl-links` is the one service that holds the bucket's key. It signs
  links and talks to nothing but Felix: signing is a local computation.

## What it does not do

- Parse an image format on a cluster machine. Only raw bytes and ISO 9660
  bytes reach QEMU, which presents them as a disk or a CD-ROM without
  reading them; the guest parses its own ISO. A qcow2 is converted on the
  uploading computer, where a bad file can only hurt the person who chose
  it ([0021](../decisions/0021-vm-disks-are-files.md)).
- Fetch from a publisher's URL. An image comes from a person's computer.
- Put image bytes, or a readable link to them, in Felix. Felix holds the
  record; the bytes are the bucket's, and a link goes only to the one that
  asked, sealed to it.
- Listen anywhere (S7). Machines reach the bucket outbound (S18, as
  `nl-backup` does) and Felix as they already do.

## Interfaces

### An image's record

An image has a **name** in a namespace, `public/debian-13`, and an **id**, the SHA-256 of
its bytes as the VM gets them, in lower-case hex. The name is 1 to 64 of `a-z`, `0-9`, `-`
and `.`, and never one that reads as an id; a namespace has each name once, and the same bytes once. The
workload `images`, in `system`, keeps two records of each on `wl.images.out`, which is its
view `out` too. The first says how it stands, under `image/<namespace>/<name>`:

```json
{"format": 1, "id": "9f3a…", "kind": "disk", "length": 3221225472, "bytes": 431826704,
 "owner": "p:ann", "made": 41, "state": "uploaded"}
```

`bytes` is what it takes in the bucket, `owner` who uploaded it and `made` the offset of the
decision. `state` is `uploading`, with `upload`, the store's id of the upload, which opens
nothing without a link; `uploaded`; or `refused`, with why: `incomplete`, after a day.

The second is its **entry**, under `entry/<namespace>/<id>`: all that a machine needs to
fetch and check it.

```json
{"format": 1, "id": "9f3a…", "name": "debian-13", "kind": "disk",
 "length": 3221225472, "present": "/////wAA…", "key": "q83k…",
 "part": 268435456, "parts": ["5d1f…", "0b77…", "…"],
 "source": {"format": "qcow2", "sha256": "7c1b…", "length": 431816704}}
```

- `kind` is `disk` (raw bytes that become a VM's disk) or `iso` (attached as
  a read-only CD-ROM). `length` is the raw length: whole 512-byte sectors
  for a disk, whole 2048-byte blocks for an ISO, at most 2 TiB.
- `present` says which 1 MiB blocks of the image hold data, one bit each
  in base64; `key` is the image's key, wrapped (see "Encryption").
- `part` is the part size of the **object**, 256 MiB, and `parts` the
  SHA-256 of each of its parts as the store holds them, encrypted, in
  order, the last one shorter: at most 8320 for a 2 TiB image, under
  S3's 10,000.
- `source` is what was uploaded, when it was not the raw bytes: its format
  and its own SHA-256, which is what a publisher lists. fx checks that one
  before converting, when the person gives it (`--sha256`).

An entry goes through admission in one request of at most 48 KiB, and grows by about 110
bytes for each 256 MiB. So an image is at most some **100 GiB** for now, a sparse one
somewhat more.

The object is `<prefix>/images/<namespace>/<id>` in the bucket: the
image's present blocks, each encrypted, in order. The namespace is in the
key because the same image uploaded by two namespaces is two objects under
two keys.

### Requests

What people ask for goes through admission in `system`, as for VMs and volumes
([0036](../decisions/0036-one-admission-for-every-namespace.md)). The key is
`<namespace>_<name>`, and the grant is held on it: `image.upload=public_.*` lets somebody
upload any image to `public`. A grant is a pattern in which a `.` is any character, so a dot
between the two would let that one reach `public-2` as well.

| Type | Body | Grant | Who acts |
|---|---|---|---|
| `ninelives:image/create@1` | The entry's fields but `format` and `name`, and `upload` | `image.upload` | `images`: the records, or `refused` |
| `ninelives:image/finish@1` | `id` | `image.upload` | `images`: `uploaded`, if it is who began it |
| `ninelives:image/delete@1` | `{}` | `image.delete` | `images`: both records go |
| `ninelives:image/upload-links@1` | `what`: `create`, `upload` (with `upload` and `first`) or `abort` (with `upload`); `id`; `request` and `key`, in base64 | `image.upload` | `nl-links` |
| `ninelives:image/delete-link@1` | `id`, `request`, `key` | `image.delete` | `nl-links` |

`images` answers each on its output `answers`, under the decision's offset, with `written`,
`uploaded`, `deleted`, or `refused` and a word: `body`, `exists`, `has_name` (the namespace
has the same bytes under another name), `quota`, `too_many_images`, `no_image`, `not_theirs`,
`state` or `changed`. It reads nothing but admission's decisions, and has no clock but
theirs.

### Encryption

An image's bytes are readable in the bucket by no one but the cluster, as
a backup's are ([vm-backup.md](vm-backup.md), "The repository in the
bucket"), with the same cipher and a layout a range read can follow:

- **Blocks.** The image is cut into 1 MiB blocks. A block of all zeros is
  not stored, and `present` says so; each other block is stored as
  ChaCha20-Poly1305 of its bytes, 16 bytes longer, under the image's key,
  with its index (a `u64`, little-endian, in the first 8 bytes of a zero
  nonce) as nonce and the image's id and its index as associated data. A
  block cannot be moved, swapped with another image's, or changed without
  its open failing. The object is the stored blocks back to back, so where
  a block starts follows from `present` alone.
- **Keys.** Each image has a key of its own, 32 random bytes `nl-links`
  makes when the upload is created. The record keeps it wrapped:
  ChaCha20-Poly1305 under the namespace's images key, with the image's id
  as associated data and a random nonce in front. A namespace's images key
  is HKDF-SHA256 of the cluster's images key, which `nl-links` holds beside
  the bucket's key, with the namespace's name as info. So a record is
  useless without `nl-links`, and one namespace's images key opens no
  other's records.
- **Who sees a key.** `nl-links` unwraps it and puts it in its sealed
  answer: to fx on `create`, with the wrapped form for the record, and on
  each `upload`, which only the record's writer gets; and to a machine with
  each `read` link. fx and `nl-backup` hold it in memory for
  the upload or the fetch, and write it nowhere.
- **Checksums on both sides.** `parts` are of the encrypted object, so the
  store checks what it holds; the id is of the image as the VM gets it, so
  the machine checks what it boots (G2). Each block's tag is a check of its
  own between the two.

### Signed links (`nl-links`)

*Built, [`system/links`](../../system/links/).*

`nl-links` runs on the storage machines, its own user, no capabilities,
with the bucket's key and the cluster's images key. It is backups' link service too
([vm-backup.md](vm-backup.md), "Keys and credentials"). It signs S3 requests with Signature Version 4's
query form, valid for 15 minutes, and opens no connection to the bucket.

**Its keys** are two of the cluster's stored credentials ([credentials.md](credentials.md)),
in the namespace `system`. It asks the core machines for them when it starts, and has them
in memory only:

| Name | Target | Value |
|---|---|---|
| `bucket` | `{"bucket": "https://<host>[:<port>]/<bucket>[/<prefix>]"}`, and no other bucket. Without a prefix it is `ninelives` | `<region>:<access key>:<secret key>` |
| `images-key` | `{"cluster": "images-key"}` | 32 bytes, drawn on a core machine by `credential/make` |

The address is the credential's target, so whoever may change where images go has to give the
key again, and no key is ever used for another store. `nl-links` follows what the core
machines say of the two. A new version of `bucket` is signed with within a second. Once every
version is ended, it signs nothing. If a value can't be read, it says so in the init's log and
goes on with the one before. A third, `backup-key`, is for backups alone, and images don't
need it.

Of `images-key` it takes the **oldest** version that isn't ended. Each image's key is wrapped
with it, and no record says with which version, so a second version would open none of the
images there are. `credential/end` refuses the first ([credentials.md](credentials.md)).

A machine asks on `plg.vm.images.links.read`, on which only compute machines' storage-local
may publish, and which is kept for an hour. A person asks through admission ([Requests](#requests)), whose decision says who
it was and that they hold the grant: so `nl-links` needs no list of anybody's grants, and one
stream for every namespace. It takes no decision that is older than two minutes, and a
machine's request only as it comes. A person's waits up to 5 seconds for `images` to have
acted on what they asked just before, four of one person's at a time. Each storage machine's `nl-links` answers every request,
and who asked takes the first answer, so no request waits for a machine that is away. A
request has:

| Field | Value |
|---|---|
| request | 16 random bytes |
| what | `read` (an image), `create` (a multipart upload), `upload` (from a given part, up to 1000 part links, then the list and complete links), `abort`, `delete` |
| image | its id and namespace |
| upload id | for `upload` after the create, and `abort` |
| key | an X25519 public key the requester made for this request only |

`nl-links` checks the requester against the record:

- `read`: a compute machine, for an image whose state is `uploaded`. Machines
  run any tenant's VMs; which VM may name which image is checked when the VM
  is made (below).
- `upload` and `abort`: who made the image's record, while its state is
  `uploading`. Each part's link signs that part's `x-amz-checksum-sha256`
  header from the record, so the store refuses other bytes.
- `create`: for an image with no entry, or one whose upload was given up.
- `delete`: for an image whose entry is gone.

The answer goes on `plg.vm.images.links.reply`, an in-memory stream kept
for a minute: the request's id in the clear, so that each requester passes
over the others' answers, then the answer sealed to the request's key: X25519 with an ephemeral key of
`nl-links`'s own, HKDF-SHA256 to a ChaCha20-Poly1305 key, the request id as
associated data. A requester follows the stream before it asks, since Felix has
no way to read what came earlier on one that is in memory. Only the requester can
open the answer, and nothing keeps it once read. A refusal goes back the same way, with its reason. The answer to
`create` carries the image's new key and its wrapped form; the answers to
`upload` and `read` carry the key.

### fx

| Command | What it does |
|---|---|
| `fx image upload <file> --name <name> [--kind disk\|iso] [--sha256 <hex>] [--store-ca <file>]` | Checks `--sha256` against the file, converts a qcow2 to raw, reads it once for the id and which blocks hold data, gets the image's key with the `create` link, reads it again to encrypt and hash the object's parts, writes the record (`uploading`), gets the part links, sends the parts (four at a time) and completes the upload, then marks it `uploaded` |
| `fx image list` | Name, kind, length, id and state |
| `fx image delete <name>` | Gives up an upload that never ended, removes the record, then deletes the object by a link |
| `fx image sweep` | Lists `images/` in the bucket by a link and deletes objects no record names |

`images` and `vm-placement` hear of things in their own time, so a disk asked for right after
its image's upload can be refused as `no_image` for a moment. `fx volume create` and
`fx vm create` ask again for up to ten seconds while the library has the image and
`vm-placement` says it hasn't.

A name is `<namespace>/<name>`, or `<name>` for `default/<name>`. fx takes an image as an ISO
if it has a CD's volume descriptor, and as a disk otherwise. It reaches the bucket at the host in
the link it is given, and trusts the CAs that the computer trusts, since the bucket may well be a
cloud's, or those in `--store-ca` (`FX_STORE_CA`), for one with the cluster's own. Whoever stands
between the two sees what whoever runs the bucket sees: names, sizes and encrypted bytes.

An upload that stops can start again from its record, on any computer that
has the file: the observed entry's `uploading` state names the writer and
the store's upload id, which opens nothing without a link, and the `upload`
answer has the image's key. fx asks the store which parts it holds and sends
the rest. fx checks each part against the record before sending it, so a file
that changed in between sends nothing under a nonce already used. Links that got too old while
parts were sent are asked for again. An upload that the store ended and the library never heard of
can't be told from one that was given up, so fx asks for the image to be deleted and uploaded again.

### A VM names an image

A disk gains one of two sources beside `volume` (storage-local.md):

```json
"disks": [{"serial": "root", "volume": "web-1-root", "boot": true},
          {"serial": "install", "image": "9f3a…", "namespace": "acme", "read_only": true}]
```

- **A cloud image** is named when the volume is made: storage-local's
  `create` step takes `from_image: <id>`. The new volume is a copy of the
  image, grown to the volume's size, and belongs to its VM.
- **An ISO** is named on the disk itself, read-only, and the VM sees it as
  a CD-ROM. It is shared by every VM on the machine that names it.
  A request names it in `cds`, beside `disks`: `[{"image": "acme/netinst",
  "boot": true}]`, two at most. vm-placement finds it by name or id as for a
  disk's image, refuses `image_not_an_iso` for a disk's image, and keeps the id. The
  entry's disk has `"bus": "cd"`, after the volumes, with the serial `cd0` or `cd1`.
  vm-qemu puts it in a CD drive (`ide-cd`) on the SATA controller's ports,
  which SATA disks and CDs share, six at most, so an installer without
  virtio's driver finds it with UEFI or BIOS. Exactly one disk or CD is the
  boot one: an installer's CD, then, once the system is installed, its disk,
  by a reconfigure that takes the CD out (at the next start, or with
  `vm/restart@1`). Admission asks for `image.read` on it.

A person names an image as `namespace/name`, or by its id as `namespace/id`, and needs
`image.read` on it, `image.read=public_.*` for all of `public`. `vm-placement` looks the name up
when it acts on the request, and the volume keeps the **id** it found: a name that another
image has later changes nothing for a VM that is there. It refuses `no_image`,
`image_not_ready` while the image isn't uploaded, `image_not_a_disk` for an ISO, and
`image_larger` when the disk is smaller than the image.

The disk carries the namespace the controller found the image
in, so the VM driver passes it to `open-image` without deciding anything;
storage-local checks it again when it opens the file. The VM driver opens an
image disk from the cache only; a start whose image is not cached fails, and
is tried again once storage-local has fetched it.

### Fetching onto a machine

storage-local keeps a cache under its state directory, `images/<id>`, a
sparse file each, at most 64 GiB per machine (its config), least recently
opened first out, never one a VM has open. A copy made from an image does
not count against it and does not keep it.

On a `create` with `from_image`, or an `open-image` on the attach socket,
for an image it does not hold:

1. storage-local makes a temporary file of the image's length and hands
   its descriptor, with the record, to `nl-backup`'s `image-fetch` step,
   the machine's one process that reaches the bucket
   ([vm-backup.md](vm-backup.md#nl-backups-socket)). For a
   volume from an image, storage-local's driver does this when the store
   refuses `create-from-image` because the cache lacks the image for the
   namespace, then takes the step again. The driver reads the record from
   the library's view, and asks `nl-links` for the read link and the image's
   key, for 30 seconds: with no answer it tries again later.
2. `nl-backup` reads the object 8 blocks at a time, in one GET, so a large
   image may take longer than its link is good for. If the connection breaks
   it goes on over another, while the link still is. Each block is opened, which checks
   it, and written at its place in the image; a range with a block that
   does not open is read once more, then the fetch fails. Absent blocks
   are left as holes, so a sparse image stays sparse. Each object part's
   SHA-256 is checked as it ends, and the image's SHA-256 over every
   block, holes as zeros, last. The link and the key come in on a pipe,
   never on the command line.
3. storage-local reads the file back, checks the whole SHA-256 against the
   id, syncs it and renames it into place. If the parts add up to other bytes
   than the id, the file goes and the volume waits, with that as the reason in
   its record ([vm-placement.md](vm-placement.md#what-a-machine-refuses)).

The cache keeps, beside each image, the namespaces it was fetched for, and
opens an image only for one of them: a fetch is the proof, since `nl-links`
signs a read link only for an image the namespace holds. The same image
fetched for a second namespace is fetched again and adds the namespace; the
file stays one. An image has one fetch at a time. storage-local reads each
fetched file back and keeps it
only if its SHA-256 is the id, whatever `nl-backup` reported.

The attach socket gains `open-image` (8): VM id, image id, the image's
namespace (the VM's own or `system`, which the controller checked); answered
`opened` with the cached file `O_RDONLY` under a shared `flock`, or
`refused` (no such image here, not fetched for that namespace, failed).
There is no epoch: an image is read-only and shared, so a stale holder can
read it and never write it.

The cache shares the state directory's project quota with the volumes, so
the volume capacity storage-local promises is the quota less a margin and
less the cache's limit.

### Limits and clean-up

- **Size.** About 100 GiB an image for now, by its entry's size; the format goes to
  2 TiB. Each namespace has an image quota (1 TiB of the bucket to start, `images`'
  setting `quota-gib`); it refuses a record past it (`quota`). A cluster has 4,096 images
  at most.
- **Unfinished uploads.** The bucket gets a lifecycle rule that aborts a
  multipart upload a day after it started (`nl-links check` reports a
  bucket without one). `images` refuses a record still `uploading` after a day
  (`incomplete`), and the next upload under that name or of the same bytes takes its place.
- **Deleted images.** `fx image delete` refuses while a VM entry names the
  image as an ISO; a cloud image's copies are the VMs' own and do not hold
  it. Once the record is gone, fx deletes the object by a `delete` link,
  and each machine drops its cached file when no VM has it open. An object
  whose delete never came is found by `fx image sweep`.

The qcow2 reader, the record's check, the part plan, the fetch's checks and
the sealed link messages live in `nl-vm-images` (`plugins/vm-images/`), so
fx, `nl-links`, `nl-backup` and storage-local read one definition. Signing
is vm-backup's S3 module, which `nl-backup` already uses.

## Invariants

- **G1.** No cluster machine parses qcow2 or any other image format.
- **G2.** An image's bytes are checked against each part's SHA-256 by the
  store when uploaded, and against the parts and the id on each machine
  before its file is used.
- **G3.** A volume is filled from an id. The name it was asked for by may
  become another image's, and that changes nothing a VM boots.
- **G4.** A VM is made only from images that whoever asks may read.
- **G5.** An ISO a VM entry names is never deleted.
- **G6.** No image byte, and no readable link, is kept in Felix.
- **G7.** Only `nl-links` holds the bucket's key and the images key;
  compute machines hold neither, and an image's own key only in memory
  while it is fetched.
- **G8.** No image byte is in the bucket unencrypted, and no record opens
  without `nl-links`.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| fx stops part way through an upload | The record stays `uploading`; the next `fx image upload` of the same file goes on from the parts the store holds; after a day the record is refused and the bucket aborts the upload | Nothing used a byte of it |
| A part's bytes are not what fx declared | The store refuses the part, since its checksum header is signed | G2 |
| The parts add up to bytes whose SHA-256 is not the id | The first machine to fetch refuses it (`checksum`) and the VM's create fails | Only a broken fx can cause it, and no VM boots it |
| The bucket is unreachable | Fetches fail and VM creates that need a new image wait; VMs with their image cached or copied are unaffected | A running VM never reads the bucket |
| `nl-links` is down | No new links: uploads and fetches wait | As for the bucket |
| Someone else reads the links stream | They read sealed answers they cannot open | G6 |
| A block in the bucket is changed, moved or swapped | It does not open, or its part does not match | G8, G2 |
| A fetch stops (crash, power cut) | The temporary file is dropped at storage-local's next start; the next step fetches again | The cache holds only checked files |
| The data partition fills during a fetch | The fetch fails and its file goes | The cache's limit sits under the partition's free space |

## Security

- **Runs as.** `nl-links`: its own user on storage machines, no
  capabilities, Felix only. `nl-backup`'s `image-fetch`: as for backups,
  its own user, outbound only to port 443 and DNS, writing only the
  descriptor it was given, with no key and no config: the link says which
  bucket ([vm-backup.md](vm-backup.md#nl-backups-socket)). storage-local as before.
- **Trusts.** Nothing about an image's bytes: the store checks each part
  against the record on upload, and each machine checks the parts and the
  whole on fetch (G2). The id in a VM's entry is trusted as the VM
  controller admitted it.
- **Requirements.** S7 (no port), S18 (outbound to the bucket only, as for
  backups), and the bucket's key on as few machines as possible (G7).
- **Threats.** A malicious image reaches only the guest that boots it
  (T86): no host process parses a format. A tenant naming another tenant's
  image is G4. A link read off a machine reads one encrypted image for at
  most 15 minutes. Whoever runs the bucket sees how big each image is and
  which of its blocks hold data, and nothing of their bytes.
- **Who can read an image.** The cluster can: `nl-links` holds the images
  key, so whoever runs the storage machines can read any tenant's images,
  as they can its backups. A key a tenant held outside the cluster would
  protect less than it sounds: the machine that runs the VM opens the image
  to boot it, so whoever runs the compute machines reads it there anyway.
  Encryption here keeps images from whoever runs the bucket, not from the
  cluster's operators.

## Test plan

| Test | Where |
|---|---|
| A qcow2 v2 and v3, with and without compressed clusters, reads to the bytes qemu-img made it from | Unit, against files qemu-img made (`plugins/vm-images/testdata/`) |
| A qcow2 with a cluster past the file, an L2 entry into the header, a backing file, encryption, or a declared size over 2 TiB is refused | Unit |
| The part plan and each part's SHA-256; a record that does not check | Unit |
| The fetch's checks: a part that does not match, the whole that does not, a short object | Unit |
| A signed link matches AWS's published example | Unit, in vm-backup's S3 module |
| A sealed answer opens only with its request's key and id | Unit |
| A block opens only under its image's key, id and index; absent blocks read as zeros; a wrapped key opens only under its namespace | Unit |
| A VM boots from an uploaded ISO and from a cloud image, each named by id | The test image, with the driver, storage-local and an S3-compatible store |
| A fetch that stops part way leaves no cached file; the next fetch completes | Integration |
| An image goes up through fx, `images` and `nl-links` into a bucket and comes back with the same bytes; an upload that stopped goes on; a delete leaves nothing; `nl-backup serve` brings one into the cache | Integration, against a bucket on the same machine (`nl_vm_backup::standin`) |
| A 4 GiB image uploaded and fetched onto two machines at once, timed | The test cluster |

## Open questions

- **A tenant's own key (Gabriel).** This page keeps the cluster's images
  key for every tenant, and leaves a key a tenant holds outside the
  cluster as a later option (see "Who can read an image" for how little
  it would add).
- Whether storage machines are the right home for `nl-links`, or the
  issuer machines, which already hold the cluster's other keys.
- Where the cluster's secret source keeps the bucket's key and the images
  key; plugins.md had left the secret source open for every plugin. Decided in
  [0034](../decisions/0034-credentials-are-sealed-to-the-core-machines.md).
