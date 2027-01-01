# App runner (`nl-runner`, `nl-guest` and the door)

Status: design, in review ([#508](https://github.com/GetFelix/ninelives/issues/508)), on
[0024](../decisions/0024-workload-library.md),
[0027](../decisions/0027-questions-are-records-first.md) and
[0028](../decisions/0028-small-vms-before-the-native-tier.md). Nothing in it is
built.

## What it does

It runs software that comes as a container image in a small VM, and lets
programs on the log ask it things. Four parts:

| Part | Is | Runs |
|---|---|---|
| The flattener | A function in `nl-vm-images` that turns a container image into one read-only disk image | On a person's computer, in fx and Mission control, and in the library's CI |
| `nl-runner` | The first and only program of ours in the guest: it mounts the disks, starts the containers and watches them | In the VM, from the runner image we build and sign |
| `nl-guest` | The host's end of the channel into the guest | On each compute machine, one process |
| The door | A small felixd workload per VM that answers questions. It keeps the questions, the answers and the ids | Wherever felixd puts it, which is the VM's machine |

A PostgreSQL started this way is a VM like any other to `vm-placement`, the
driver, backups and `vm-ha`. What is new is what is inside it, and that
`/app/receipts/reader` can be asked something like any workload.

## What it does not do

- **Give a guest a way to Felix.** It holds no token and no address of the
  host. What it sends comes out of one serial port and is data.
- **Fetch from the internet.** Neither the machine nor the guest pulls an
  image. The bytes are in the image library before the VM starts.
- **Run a container engine.** There is no Docker API, no compose file and no
  registry login in the guest. An image that wants the Docker socket is not
  runnable.
- **Isolate containers from each other as strongly as from the rest.** The wall
  is the VM's. Containers in one VM belong to one program of one app.
- **Record what a guest does.** The log has what it was asked, what it answered,
  its health and its figures. What its containers tell each other, or a browser,
  is not on it.
- **Replace the console.** `fx vm console` still opens the VM's serial console.

## Interfaces

### In a library entry

A program of kind `container` (0024's *app* kind, renamed by
[0025](../decisions/0025-apps-are-directories.md)):

```toml
[[program]]
name = "reader"
kind = "container"
vcpus = 2
memory = "2GiB"

[[program.container]]
name = "ocr"
image = "docker.io/example/ocr@sha256:4b07…"     # what the publisher lists
disk.x86_64 = "sha256:9f3a…"                     # what flattening it gives
disk.aarch64 = "sha256:77c1…"
env = { OCR_LANGS = "eng" }
volumes = { data = "/var/lib/ocr" }
check = { http = 8080, path = "/healthz" }

[program.volume.data]
size = "20GiB"

[program.generate]                                # made in the guest, kept there
db-password = { bytes = 32, file = "/run/secrets/db-password", for = ["ocr"] }

[[program.answers]]                               # only for a program that is asked
what = "reader/text@1"
container = "ocr"
request = "POST 8080 /v1/ocr"
repeat = true                                     # asking twice does no harm
within = "30s"
```

A program has 1 to 4 containers. They share the VM's network, so one reaches
another on `127.0.0.1`, which is how a web application gets its own database in
one VM.

### Flattening an image

The guest never sees layers. The person's client, or the library's CI, turns the
image into one read-only file system first:

1. Get the manifest, its config and its layers by digest, and check each one.
2. Apply the layers in order, with their whiteouts, in memory and temporary
   files. Refuse a path that leaves the root, a device node, and a layer in a
   media type it doesn't know.
3. Write an EROFS file system, uncompressed, with entries in name order, times
   from the layers, no volume id and no creation time.

The result depends on the bytes of the image and the number of the format
(`flat = 1`) alone, so two computers get the same SHA-256. The entry lists it as
`disk`, and a client that gets another one stops. The file then goes into the
image library as a system or tenant image of kind `disk`
([vm-images.md](vm-images.md)): one object, encrypted, checked on each machine,
one file for every VM on the machine that names it.

So no cluster machine parses a container image, which is what vm-images.md says
of qcow2 (G1), and the code that does runs where a bad image can only hurt the
person who chose it.

From the image's config the client takes the entry point, command, environment,
user and working directory. The rest of the config (exposed ports, volumes,
health check) is ignored, since the entry says those itself. File capabilities
are not carried over, and the flattener lists the files that had some.

### The VM

| Disk | Serial | Holds |
|---|---|---|
| Runner | `runner` | The boot disk, read-only, shared: an EFI partition with one signed kernel image that has `nl-runner` in its initial file system. Named by image id |
| Description | `app` | At most 64 KiB, read-only: a sealed memory file the VM driver writes from the VM's entry, as it does the cloud-init seed |
| Images | `c0` to `c3` | One flattened image per container, read-only, shared |
| Volumes | `v-<name>` | The program's volumes, as many as the 8 disks of a VM leave room for. A volume's name is 1 to 18 characters, so its serial fits vm-qemu's 20 |

`ninelives:vm/create@1` gains `app`, the description, in place of `cloud_init`,
and a disk may name an image of kind `disk` read-only instead of copying it into
a volume. The spec has either `app` or `cloud_init`.

vm-qemu adds one device for a VM with `app`: a virtio serial bus with one port,
`ninelives.app.0`, whose other end is a listening Unix socket the driver binds
under its run directory, as it binds the serial console's.

The runner's kernel is a second profile of ours, `guest`: virtio's block,
network, serial and random devices, EROFS, overlayfs and ext4, namespaces, no
modules, and the same hardening policy where it applies.

### The description

Canonical JSON. The client writes it from the entry, admission checks its form,
and the VM's entry holds it, so what runs is on the log:

```json
{"format": 1, "containers": [
   {"name": "ocr", "disk": "c0", "args": ["/usr/bin/ocr", "serve"],
    "env": {"OCR_LANGS": "eng"}, "user": "1000:1000", "dir": "/",
    "volumes": {"data": "/var/lib/ocr"},
    "check": {"http": 8080, "path": "/healthz", "every_s": 10}}],
 "volumes": ["data"],
 "generate": [{"name": "db-password", "bytes": 32,
               "file": "/run/secrets/db-password", "for": ["ocr"]}],
 "answers": [{"what": "reader/text@1", "container": "ocr",
              "method": "POST", "port": 8080, "path": "/v1/ocr",
              "within_ms": 30000}]}
```

It holds no secret, since everyone who may read the spec reads it. A value under
`generate` is made by the runner on the first start, from the guest's own random
numbers, and kept on the program's first volume, beside the directory that
containers get and never in it, since a container that mounts the volume isn't
always one that `for` lists. A program that generates a value has a volume. A
secret that has to be the same in two programs waits for the cluster's secret source
([plugins.md](../plugins.md), open).

### In the guest

`nl-runner` is process 1. It:

1. reads the description, and stops with a reason on the channel and the console
   if it doesn't read;
2. mounts each volume at a place of its own. A container gets the directory
   `data` on it, not its root. **It makes a file system only on a volume whose first and last MiB are all zeros.** Anything else it can't mount
   is an error that a person looks at;
3. brings up the network by DHCP;
4. starts each container in namespaces of its own for mounts, processes, IPC and
   host name, on its read-only image with an overlay in memory, as the image's
   user, with the capabilities Docker gives by default less `MKNOD`,
   `NET_RAW` and `AUDIT_WRITE`, and `no_new_privs` where the user isn't root. The
   container's `/dev` has no serial port and no block device. `/sys` and
   `/proc/sys` are read-only, and what Docker masks in `/proc` is masked here:
   root in a container is the guest's root to them, and a write to
   `core_pattern` or a driver's `unbind` would leave the container or take the
   channel away from the runner;
5. runs each check, and starts a container again when it ends: after 1 s, then
   twice as long each time up to a minute. After 5 ends in 10 minutes it is
   `failed` and stays down;
6. on `stop`, or on the power button, sends each container its stop signal, waits
   up to the stop's `within_s` or 30 s, unmounts and powers off.

It runs no shell, no SSH and no agent of anyone else's. What a container writes
to its output goes to the channel as log lines.

### The channel

Frames on the serial port, each way: length (`u32`), type (`u8`), body. Integers
are big endian. A frame is at most 64 KiB, so no question holds up the others
for long. A connection starts with `hello`, and either end drops what it had
from the connection before.

| To the guest | Body |
|---|---|
| `hello` | Version, a number for this connection |
| `ask` | Question (`u64`), which of the description's `answers` (`u8`), milliseconds left, then the head as JSON: the request's key, its content type, the path's variable part |
| `bytes` | Question, a piece of the body, whether it is the last |
| `drop` | Question: nobody waits for it any more |
| `stop` | Milliseconds to stop in |

| From the guest | Body |
|---|---|
| `hello` | Version, the runner's own version, the SHA-256 of the description it read |
| `state` | Per container: `starting`, `up`, `well`, `ill`, `ended` with its code, or `failed` |
| `figures` | Every 10 s: memory used, processor time, each volume's bytes used and free |
| `log` | Container, stream, up to 8 KiB of text, how many bytes were dropped before it |
| `answer` | Question, status, content type |
| `bytes` | As above |
| `not` | Question, and why: no connection to the container, too large, out of time |

A question is an HTTP request the runner makes to the container's port, with the
method and path the description names. The caller chooses the body, and the path's
one variable part if the path has `{key}`, percent-encoded. A part that is
empty, `.` or `..`, or that holds a `/`, `\` or `%` in any form, is refused,
since many servers decode a path before they look at it. So the caller can't
choose another path. `Idempotency-Key` carries the question's key. A question
and an answer are each one record of at most 4 MiB, envelope included, so a
body is a little less. 8 questions are in a guest at a time, and `nl-guest`
holds at most 16 MiB for each guest: a question waits on the log until there
is room for it.

### `nl-guest`

A host part of the `ninelives:vm` plugin, on each compute machine.

- It asks the VM driver for a VM's channel over a socket of its own,
  `/run/ninelives/vm-driver/app`, with the messages the console's socket has
  ([vm-console.md](vm-console.md)): `opened` with the connection, or `refused`,
  and the list of VMs that run here under their current claims.
- It is an executor service of felixd ([felixd
  #382](https://github.com/GetFelix/felixd/issues/382)) for one kind per VM,
  **`ninelives:app/vm-<name>@0.1.0`**, and only for the VMs on that list. That is
  what puts the door on the VM's machine: felixd runs a workload that binds a
  kind only on a node that performs it, and moves it when the node stops. A VM
  that `vm-ha` starts elsewhere takes its door with it, and nobody has to say so.
  felixd's side is [a node whose kinds change while it
  runs](https://github.com/GetFelix/felixd/blob/main/docs/proposals/382-kinds-that-change.md).
  Admission lets a workload bind a VM's kind only if both have the same owner.
- It writes each VM's states, figures and log to `plg.vm.app.<vm>.state` and
  `plg.vm.app.<vm>.log`. Log lines are cut to 1 MiB a minute per VM, with a
  count of what was dropped, and kept for a day.

It keeps per VM the highest epoch of the door's holder it has seen, and refuses a
lower one, as every executor service does. It remembers the questions it sent and
what became of them for as long as their deadlines, so that a new holder on the
same machine can settle them. About any other question, such as one from before it
restarted or one that another machine's `nl-guest` sent, it says that it can't
tell, and never that it wasn't sent.

### The door

A program with `answers` gets a workload beside its VM, with the VM's name, in
the same request ([0025](../decisions/0025-apps-are-directories.md)). Its module
is ours, the same for every VM, with the list of `answers` as its settings. It
follows [felixd's rules for requests with
answers](https://github.com/GetFelix/felixd/blob/main/docs/proposals/457-requests-with-answers.md):

1. A call arrives on `wl.<name>.in` from outside, or on `wl.<name>.calls` from
   another workload. It is refused if `what` isn't one of the answers, expired if
   `by` has passed, and passed over if its id was seen.
2. The door asks its one name, `guest`, bound to the VM's kind. That is a record
   on its output before `nl-guest` sees it.
3. The outcome comes back on its response stream, and the door writes the answer.

So a program binds `reader = { ask = "/app/receipts/reader" }` and can't tell
whether a workload or a VM is behind it. Who asked what, and what was said, is on
the door's streams, and a replay of any of them needs no VM.

| What `nl-guest` says | What the caller reads |
|---|---|
| An HTTP status below 500 | `answered`, with the status and the body |
| 500 and up, `not` | `refused`, with the reason |
| Never started | `refused`, `not_running` |
| Lost after it was sent, `repeat` set | Asked again while `by` allows, then `unknown` |
| Lost after it was sent, `repeat` not set | `unknown` |

`unknown` is felixd's outcome for a workload that itself asked something that may
have happened.

## Invariants

- **R1.** No machine of the cluster parses a container image or a layer.
- **R2.** What a container runs is the image whose digest the entry lists: the
  disk's SHA-256 is the entry's, and it is checked on the machine before use.
- **R3.** A volume that isn't blank is never formatted.
- **R4.** No byte of a question goes into a guest before the request for it is on
  the door's output stream, and no caller sees an answer that isn't on the log.
- **R5.** A question is sent into a guest at most once, unless the entry says it
  may be repeated.
- **R6.** A guest can only write what is listed under "The channel". Nothing it
  writes becomes a request to admission, a stream name, a key or a path.
- **R7.** One guest's flood or broken frames delay no other guest's channel by
  more than a second, and cost the host a fixed amount of memory.
- **R8.** A container has no device that reaches the channel.

## Failure modes

| Failure | What happens | Why that is acceptable |
|---|---|---|
| The VM is killed with a question in it | The door reads `unknown`, or asks again if the entry allows it | 0013's rule for every effect |
| The VM's machine dies | The VM comes back by `vm-ha` or by hand. The door waits, since no node performs its kind, and calls expire at `by` | A caller always learns by its own deadline |
| `nl-guest` crashes | It starts again, connects again and says `hello`. Questions that were in guests are `unknown` | The guests keep running |
| A broken frame | `nl-guest` closes that connection, counts it and connects again, at most once a minute. The VM keeps running, marked `channel: broken` | The program may still serve its users over the network |
| A container floods its log | Lines are dropped and counted | A log is for people |
| A volume can't be mounted | The program is `failed` with that reason, and nothing is written to the volume | R3 |
| The runner itself crashes | The guest's kernel panics and reboots after 5 s. The driver sees the restart and counts it | As for any guest |
| The image isn't on the machine yet | The start waits for the fetch, as any VM's | vm-images.md |
| A container needs what the runner doesn't give | It ends, and the reason is in its log | The entry's CI starts it on both machine types before it is offered |

## Security

- **Runs as.** `nl-guest`: a user of its own, no capability, the driver's `app`
  socket and Felix. The door: Wasm, with one name to ask. `nl-runner`: root in a
  guest, which is to say nobody on the host.
- **Trusts.** Nothing from the guest. The frame reader is small, bounded, has no
  `unsafe` and is fuzzed. Text for people is shown as text.
- **What a break-in gets.** From a container: its VM, if it also breaks the
  guest's kernel, and then false answers, health and figures for that program.
  From the VM: what T86 and T88 say. From `nl-guest`: the channels of one
  machine's guests, and no way to answer for another machine's, since the door
  takes answers only from its own node's executor.
- **Requirements.** S7 (no port on a machine), S26 (fenced, with a key and a
  deadline), and the pinned inputs of S21 for the runner image.
- **Threats.** T79 (no secret in the description), T80 (the key goes in with the
  question), T86, T88 and T91, and two new rows, T96 and T97.
- **The runner's own age.** An old guest kernel is every program's problem. The
  runner is part of a NineLives release, its image id is in each VM's entry, and
  a program on an older runner says so. Moving to the new one is a restart of the
  VM that a person or a schedule asks for.

## Test plan

| Test | Where |
|---|---|
| Two flattenings of one image, on x86_64 and aarch64 hosts, give the same bytes; whiteouts, hard links, a path out of the root, an unknown media type | Unit, against images made in the test and three from the candidates list |
| A flattened image mounts and its files match what `umoci` unpacks | CI |
| R3: a volume with one byte set in its first MiB is not formatted | qemu, runner image |
| PostgreSQL starts from its description, keeps its data over a restart and passes its check | qemu |
| A web application with its database in one VM passes its check | qemu |
| R4, R5: the VM is killed before it answers; with and without `repeat` | felixd's test cluster and the VM driver |
| R6, R7: frames of every wrong kind, a guest that writes at full speed, one that never reads | Fuzz target for the reader; unit tests with a fake guest |
| R8: a container that looks for the port finds none, as root too, and can't write to `/sys` or `/proc/sys` | qemu |
| A value generated for one container isn't on the volume another one mounts | qemu |
| A `{key}` of `..`, `%2e%2e` or `a/b` is refused | Unit |
| The door's replay runs with no VM | felixd's `replay` |
| Memory of an idle runner and time from start to `well`, for PostgreSQL and one web application | Real hardware, before 0028's "Reopen when" is judged. Aim: under 64 MiB beyond the program's own, and under 5 s |

## Order of work

1. The flattener, with the entry's `disk` checked in the library's CI.
2. The `guest` kernel profile and the runner image, started by hand from a
   description on a disk: PostgreSQL runs. This is the first thing to measure.
3. `app` in the VM's spec, vm-qemu's port, the driver's `app` socket.
4. `nl-guest` with states, figures and logs. Library entries of kind `container`
   can start here.
5. In felixd: an executor service that says which kinds it performs now, and the
   outcome `unknown` in an answer.
6. The door.

Steps 1 and 2 need nothing that isn't on main. Step 6 needs requests with
answers.

*Built:* step 1's flattener, in `nl-vm-images` (feature `flat`): the same disk
from one image on every run, mounted by Linux 6.18 and read by erofs-utils; the
library CI's check of the entry's `disk` comes with the library's container
entries. Step 2's `guest` kernel profile (`kernel/profiles/guest.toml`) and
deterministic `nl-runner` boot image (`scripts/runner_image.py`, built and
checksum-verified for x86_64 and aarch64 in CI). Step 3, with image disks opened
read-only from storage-local's cache and per-VM directories kept mode `0700`
while `/run/ninelives/vm-qemu/app` is exposed to `vm-guest`'s group alone.
Step 4's `nl-guest` packaged in the compute profile (`vm-guest` uid 1321,
`renew-vm-guest`, minimal seccomp profile `images/seccomp/vm-guest.toml` with
`AF_UNIX` + UDP QUIC only, and least-privilege `plg.vm.app.*.{state,log}`
publish rights). Step 6's `nl-door` workload and end-to-end channel resilience,
mid-flight kill (`unknown`), and multi-container description tests in
`plugins/vm-guest`, `plugins/vm-door`, and `plugins/vm-runner`.

## Open questions

- **A quiet moment for backups.** A snapshot of a running VM's disk is what a
  power cut would leave, which PostgreSQL recovers from. A `freeze` frame could
  do better. Left out until a program needs it.
- **Compressed images.** EROFS can compress. It makes disks smaller and the bytes
  depend on the compressor's version. Left out of `flat = 1`.
- **Graphics cards and USB sticks**, which some home programs want, need device
  passing first.
