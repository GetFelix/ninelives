# nl-credentials, the service

Keeps passwords and keys for the cluster ([credentials.md](../../docs/components/credentials.md),
[0034](../../docs/decisions/0034-credentials-are-sealed-to-the-core-machines.md)). One runs on
each core machine. It takes in what a person signed, tells the others, signed, and gives a
value to the one service that needs it, sealed to that service's key. The rules are in the
library, [`credentials/`](../credentials/). No `unsafe`.

| Module | What it is |
|---|---|
| `desk` | What is done with each record that comes in. No I/O and no clock |
| `rules` | Who may do what, and which machines are core |
| `control` | Reads them from the control plane on this machine |
| `files` | The certificates and roots, and its own book and sealing key |
| `felix` | The streams and the cache |
| `work` | Which box a volume is on and which machine sees to it, from `vm-placement`'s view |
| `keeper` | All of these, one thing after the other. The book is on the disk before anything that rests on it is said |
| `secret_file` | Memory-file secret helper (`nl-credential-file`) for services such as `felixd-http` that read a credential from a `tmpfs`/`ramfs` file (`0600`, atomic rotation, zeroized buffers, cleanup on end or stop) |

What it is started with is in `config::usage` (including optional `--initial-book` for
replacing a sole core machine with an operator-signed book) and `secret_file::usage`.

## Build and test

```sh
cargo test
```

The tests run core machines over a log and a cache in memory, including no-plaintext-leak
checks across streams, cache, wire envelopes, state files, and debug output, malicious
broker forgery/replay/tampering rejection, zero-touch core join and removal rotation,
sole-core replacement with an operator-signed initial book and recovery key, and
`tmpfs`-only atomic secret-file materialization. With three processes it was run by hand
on a Felix 0.8.1 broker and control plane, with certificates and tokens from `nl-issuer`,
one of the three killed and started again without its disk.

In the production image it is the service `credentials` of a core machine
(`images/production/init.toml`).

`nl-links`, `nl-storage-box`, and `nl-credential-file` get answers.

**Not yet:** its streams on a new cluster, and which credential a workload binds.
