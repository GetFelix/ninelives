# fx

The `fx` command: asks a NineLives cluster's log why a record exists, what a
workload's state was after an input, and what a changed module would have
decided over its history, and what a name in the name service's tree names
and holds; asks the cluster's admission to run a module or start an
entry of the workload library, and its name service to bind a name. It is a
client a person runs on their own computer, with their own Felix credentials
([decision 0011](../../docs/decisions/0011-fx-is-a-client.md)); it is never
in the image. The design is [docs/components/fx.md](../../docs/components/fx.md)
([#12](https://github.com/GetFelix/ninelives/issues/12)).

`fx why`, `fx at`, `fx what-if` and `fx run` are built, and `fx issuer`'s
commands but Log. So are `fx library list`, `show` and `start`, `fx ls`, `fx cat`, `fx bind` and `fx unbind`, and the
computed paths `/vm` and `/node`.

## What it does

```sh
fx why /proc/alerts@41
```

walks back from record 41 on workload `alerts`'s output stream: the step that
wrote it, the claim of the epoch that ran the step, the spec that claim names
(with the module that ran that step and the admission decision), the merge
log entry if the workload has several inputs or binds effects, then the input
record the step consumed, and on upstream through each workload until a record
no workload wrote, or the answer to an effect request. Each record is shown
with its append time and the publisher Felix recorded. `--json` prints the same as one JSON object.

```sh
fx at 41 /proc/stats inspect
fx at 2026-10-24T14:02:00Z /proc/stats inspect
```

rebuilds workload `stats`'s state after input 41, or after every input
appended before that time, the way `felixd replay --to` does: from the
nearest snapshot Felix holds (or the initial state with `--from-start`), it
runs the workload's module, with any upgrades, over the recorded inputs on
this computer and prints what the workload's `inspect` returns. The replay
is felixd's own code: fx links felixd-core and felixd-runtime. `--max-inputs`
caps the inputs it will run (1,000,000 unless set).

It prints a note when the replay went past a provisional upgrade, so no node
has held the state, or when some inputs ran under another determinism ABI
than this build's. It stops with exit 1 when it cannot be sure: Felix does
not serve every record it needs, or a time is before the inputs Felix still
holds.

```sh
fx what-if policy.wasm /proc/scheduler
fx what-if policy.wasm /proc/scheduler --from 2026-12-01T00:00:00Z --json
fx what-if desk.wasm /proc/receipts-desk --calls
```

runs `policy.wasm`, a component file on this computer (or the sha256 of a
module in the `modules` cache), over workload `scheduler`'s recorded inputs
the way `felixd replay --what-if` does, and lists every decision it makes
otherwise: outputs, rejections and effect requests, both ways, counted by
output name. It starts from the nearest snapshot the module declares it can
read, runs each input under the limits its spec set, and is record-only for
effects: a recorded response reaches the module only when it asked the same
request, and nothing is ever performed. `--from` and `--to` take offsets or
RFC 3339 times; by default it compares every input with a recorded decision.
A `--to` past the last recorded decision stops there and says so, and a range
with no recorded decision to compare exits 1.

```sh
fx run stats.wasm --in /stream/orders --in /proc/prices --as /proc/stats
```

asks the cluster to run `stats.wasm`, a component file on this computer, as
workload `stats` reading `orders` and `prices`'s output, the way `felixd run`
asks through intake: it compiles the file first, uploads it to the `modules`
cache under its sha256, publishes one request on `sys.intake`, and waits up
to 60 seconds (`--wait-secs`) for admission's decision and the spec record
for it. Admission decides under the cluster's policy, and the requester is
you as the broker authenticated you, so only a workload's owner (or an
operator) can change it. `--set above=80` gives the module a setting, and can be
repeated. fx runs the module on its settings here first, so one that refuses
them is refused before anything is written. Anyone who may read the cluster's
specs can read a setting, so never put a secret in one. The rest of the spec is
felixd's default; changing it stays with `felixd run`. Each `--in` has to
name a stream that exists, or nothing is written. On a workload that
exists, it refuses before writing anything if the workload has output and the
module, inputs or settings differ (admission would accept it and the node would park it
as a spec conflict), or if its spec sets anything fx run would send as the
default.

```sh
fx library list
fx library show getfelix/threshold-alert
fx library start getfelix/threshold-alert --as boiler --set above=80 --set for=3m
```

list the [workload library](../../docs/workload-library.md), ready-made
workloads that need settings and no code, as the cluster keeps it, or as fx was
built with it when no cluster is given or it keeps none; show what one reads and
the settings it takes; and start one as the new app `boiler`. `--in in=readings`
would read stream `readings`; without it the app gets a new stream, which
`start` prints, since records go there. An operator has to grant whoever sends
them publish on it. `start` first checks that the cluster can run the entry,
says everything that is missing at once, and writes nothing if anything is.
Four entries have a published module: threshold alert, rolling summary, latest
value, and filter and route. `start` refuses the other four for now.
`--entry` reads an entry from a file, and `--module` uploads its module from
one.

```sh
fx app start boiler getfelix/threshold-alert --set above=80 --in in=readings
fx app update boiler 1.1.0
fx app stop boiler
fx app describe boiler
```

start, update, stop and describe apps ([apps.md](../../docs/components/apps.md)):
an entry's programs under one name, sent to admission in `system` as one
`ninelives:app/*@1` request. An entry of several programs takes `--set
<program>.<id>=<value>`. `update` carries the app's settings and streams over
to the new version and prints how far the program `apps` is until the update
is done or went back. `stop` keeps streams and volumes, so there is no `app
delete`.

```sh
fx bind /svc/orders stream:orders
fx bind /svc/eur cache:prices/eur --root
fx unbind /svc/orders
fx ls /svc/
fx cat /svc/orders
```

ask the name service ([names.md](../../docs/components/names.md)) to bind
`/svc/orders` to stream `orders` in your own view, or with `--root` in the
root view, which only its operators change; unbind it; list a directory of
the tree; and show what a name holds: a stream's last 10 records (`--last`),
a workload's last 10 outputs, or a cache entry's value. A target is
`stream:<name>`, `workload:<id>` or `cache:<cache>/<key>`. `bind` and
`unbind` publish one request on `sys.names.in` and wait up to 60 seconds
(`--wait-secs`) for the name service's decision, accepted or rejected with
its reason; what it rejects from anyone, such as a path under `/proc`,
`/stream` or `/sys` (`built_in`), is refused before anything is written, by
the program's own checks. `ls` and `cat` read only.

```sh
fx ls /vm
fx cat /vm/web-1/state
fx at 2026-12-24T09:00:00Z /vm/web-1
fx why /vm/web-1
fx ls /node
fx cat /node/node-a/log
```

list the VMs in vm-placement's view of what is wanted and the machines in felixd's `nodes`
cache, and show one's `state`, `spec` or `log`; show a VM's spec as it was at
a time, from `vm-placement`'s outputs, also for a VM deleted since; and walk
back from the output that set it to the request (fx.md, [Computed
paths](../../docs/components/fx.md#computed-paths)).

```sh
fx issuer list nodes
fx issuer alerts --after <hash>
fx issuer keys --jwks
```

asks the cluster's issuer, as an operator, through Admin: `list` reads the
tokens, nodes, intermediates or images table page by page to its end, `alerts` the
alerts after the hash the last run printed, and `keys` the assertion keys,
or with `--jwks` the JWK set for Felix's inline `jwks`. Each is one TLS 1.3
connection through the join's own client, checked against the issuer root's
pin, with your operator certificate. They read only, and the issuer logs each
with your name. These take their own settings (`--issuer`, `--issuer-name`,
`--issuer-root`, `--operator-cert`, `--operator-key`), not Felix's.

```sh
fx issuer revoke-node node-7 --yes
fx issuer make-token storage node-8 --address 10.0.0.21 --out node-8.cfg --yes
fx issuer make-token core core-1 --address 10.0.0.11 --out core-1.cfg --yes
fx issuer form core-1 core-2 core-3 --yes
```

change the registry: revoke a node or a token, make a join token, or form
the cluster. A core or storage token needs the machine's fixed address,
which its Raft peers, its broker's peers and a storage broker's clients
dial, and which no other machine may have; a worker's takes none; `form` names the founding core nodes, member 1 first, once per
cluster (the formation design, docs/components/formation.md). Without
`--yes` each prints what it would send, to which issuer and as whom, and
sends nothing. With it the command is sent once. `make-token` writes the
token's config, padded to a config partition, to a new file only you can
read; the file holds the token's secret, so fx prints only the token's id.

```sh
fx cluster token --audience controlplane
fx cluster init --felixd ./felixd --admission ./admission.wasm \
  --brokers 10.0.0.21:5000 --server-name broker.issuer.example --yes
fx issuer remove-operator bo --yes
```

are an operator's own Felix access (the formation design, "Operators' Felix
access"). `token` asks the issuer for an assertion for your operator
certificate, exchanges it at the control plane with your client
certificate, keeps the refresh token, and prints the access token's file for
`--token-file`; later runs use or refresh it. `init` gets a control plane and
a broker token and runs `felixd init` with them once, after formation;
without `--yes` it prints what it would run and both files' SHA-256.
`remove-operator` removes an operator at the issuer, then revokes them in
Felix. They take the issuer settings and the control plane settings, with
`--cert-file` and `--key-file` required and `--token-dir` in place of
`--token-file`. The client certificate has to be under the cluster CA, and
nothing issues an operator one yet.

```sh
fx login --idp https://idp.example --client-id ninelives --tenant cluster \
  --issuer 10.0.0.2:7443 --issuer-name issuer.lab.example --issuer-root <hex> \
  --control-plane cp.lab.example:8443 --ca-file cluster.pem
fx ls /svc --brokers 10.0.0.21:5000 --server-name broker.issuer.example \
  --tenant cluster --ca-file cluster.pem --control-plane cp.lab.example:8443
```

sign a person in through their identity provider
([sign-in](../../docs/components/sign-in.md)): `fx login` prints an address
to open in the browser, gets a People certificate for a key it keeps in the
kernel keyring, and exchanges the ID token at the control plane for a Felix
session at the brokers, whose tokens it keeps in the keyring too, never in a
file. Any command that reaches the brokers without `--token-file` then
presents that certificate and token, refreshing the token at
`--control-plane` when it has less than 10 minutes left. Linux only, for
now.

```sh
fx vm import vzdump-qemu-104-2026_12_24-21_04_00.vma.zst --dry-run --network vmbr0=office
```

says what of a Proxmox backup, or of an `.ova` or `.ovf` from ESXi or
VirtualBox, would come over to a cluster, what would differ and what stays behind
([vm-import.md](../../docs/components/vm-import.md)). Without a backup,
`--conf 104.conf --disk scsi0=/dev/pve/vm-104-disk-0` reads the configuration and
the disks where they are, with the VM off. It needs no cluster and no settings, and
sends nothing: moving the VM isn't built yet.

Paths are `/proc/<id>`, `/stream/<name>` and `/sys/<name>` (see the design).
Settings are flags or `FX_*` variables; `fx help` lists them. There are no
defaults that reach a network: the brokers, server name, tenant, token file
(or a signed-in person's session and the control plane) and CA file are
required.

## What it promises

- `fx why`, `fx at` and `fx what-if` never write to Felix (I1):
  `src/felix.rs` in [`tools/reader`](../reader/) calls only what reads, and a
  test fails if it names anything else. A stream's tail is read by asking for
  a record past its end.
- `fx run` and `fx library start` write only the module's hash-named values in
  `modules` and one request on `sys.intake`, through
  [`ninelives-start`](../start/), and `fx bind` and `fx unbind` only one
  request on `sys.names.in`, through `src/intake.rs` (I13). Tests hold both to
  those calls, and no other command's code names either.
- Everything printed from the log is escaped to printable ASCII (I2).
- A walk is bounded: 64 hops, 65,536 records searched for a claim, no
  record visited twice (I3).
- It says where each spec came from: the record the claim names, or the
  `workloads` cache, labelled as the current spec (I4).
- It refuses token and key files others can read, and starts only with a CA
  file (I7).
- It reads the records of felixd 0.1.0, 0.1.1 and 0.2.0-preview.1 to
  preview.6 with felixd's own decoders, tested against bytes each release
  wrote ([tools/reader](../reader/)), and a
  test fails if `images/components.toml` pins a felixd it does not list (I9).
  `fx version` names them.

- `fx at` gives the state `felixd replay --to` gives (I10), tested on
  components built from felixd's example workloads
  ([tests/fixtures/components](tests/fixtures/components/)).
- `fx at` and `fx what-if` run a module only after checking it against its
  hash (or the user's own file), under the limits in its spec, with no
  imports, and run no more inputs than `--max-inputs` (I11).
- `fx what-if` finds the changes `felixd replay --what-if` finds, with
  felixd-core's own comparison, and performs no effect (I12).
- `fx run` sends the request `felixd run` sends for the same module, inputs
  and settings, tested against felixd-core's own admission decision.

Exit status: 0 when the walk reached a source record, a record felixd wrote
itself or the answer to an effect request, the state was rebuilt, the
comparison ran, whatever it found, the workload was accepted and recorded,
the name service accepted the request, `fx ls` or `fx cat` showed the
path, or `fx library` showed its entries; 1 when any stopped early (the reason
is printed), or the cluster is not ready for the entry `fx library start` was
given, or `fx run`'s, `fx library start`'s, `fx bind`'s or `fx unbind`'s
request was rejected, not settled in time, or may have been published with its
answer lost (the offset it asked at is
printed), or admission or the name service does not run, or `fx ls` or
`fx cat` found nothing bound or nothing there; 2 for a usage, settings or
connection error, a module file that cannot be read or that felixd would
refuse, an entry that cannot be started or a wrong setting for it, a name
request the name service rejects from anyone, or a write
Felix refused.

## Building and testing

```sh
cargo build --locked --release    # target/release/fx
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo deny --locked check
```

The toolchain is the one `rust-toolchain.toml` pins, as for the init. The
tests run on an in-memory log; a walk against a real cluster comes with the
M2 cluster in CI.
