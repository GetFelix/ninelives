# ninelives-reader

Reads a NineLives cluster's log as the person asking. [`fx`](../fx/) reads
through it, and mission control's desktop app will
([#481](https://github.com/GetFelix/ninelives/issues/481)), so both show the
same thing for the same record.

| Module | What it holds |
|---|---|
| `conn` | Which brokers, as whom, and the checks on the token and key files |
| `felix` | The connection, over TLS 1.3 with the cluster CA as the only trust root |
| `path` | Paths such as `/proc/stats@41`, and the streams they name |
| `formats` | felixd's records, read with felixd's own decoders |
| `walk` | The walk from a record back to the input it came from |

It cannot write: the interface everything reads through has no method for it,
and a test fails if `src/felix.rs` calls anything but `read`, `cache_get` and
`offset_for_time`.

What it returns came from the log and may be hostile. A program escapes it
before showing it.

It has no lock file of its own. It is a member of fx's workspace:

```sh
cd tools/fx
cargo test --workspace
```

The `testing` feature adds a log in memory for other programs' tests. The
design is in [fx.md](../../docs/components/fx.md) and
[decision 0011](../../docs/decisions/0011-fx-is-a-client.md).
