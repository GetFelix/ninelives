# nl-credentials

Stored passwords and keys ([credentials.md](../../docs/components/credentials.md),
[0034](../../docs/decisions/0034-credentials-are-sealed-to-the-core-machines.md)): what
`fx`, Mission Control, the service on the core machines and the services that ask share.
A library that opens nothing and reads no clock. No `unsafe`.

| Module | What it is |
|---|---|
| `sealed` | A value, encrypted on the device of the person who sets it, bound to its name, version and targets. Its data key, sealed with HPKE to each core machine and to the recovery key |
| `request` | `credential/set`, `make`, `end` and `delete`: the body on the log, what the person signs, and the check of who signed |
| `book` | `Book`: the rules by which a core machine takes a version in or ends it. `Books`: what all of them say, and so which version is in use. `SignedBook`: an operator-signed initial book for replacing a sole core machine |
| `machine` | One core machine: its book, what it heard, and what it says to the others, from a new cluster's first book or an operator-signed replacement book on |
| `says` | What a core machine states under the credentials root: its sealing key, what it wrote, a value it drew, and its whole book for one that begins a new one |
| `ask` | A service's question, each rule for giving a value, and the answer |
| `cert`, `name`, `target` | Signatures and the certificates behind them, full names, and where a value may go |

What is signed, kept and sealed is written as fields with their lengths, in one way only: a
record that isn't written back to the same bytes is refused.

## Build and test

```sh
cargo test
cargo build --no-default-features --target wasm32-unknown-unknown
```

The second is what admission has of it, `request`, `name` and `target`: what a request
looks like, and nothing that signs, checks or opens. The crypto library doesn't build for
WebAssembly.

Two tests are models. One has two core machines draw a value for one `make`, in every
order of arrival, with a machine lost at any point. The other puts a storage machine
between the core machines that shows them whatever it likes, late, twice or never, while
they lose their books and start again. In neither does a version ever have two values.

The service that runs this on the core machines is
[`credentials-service/`](../credentials-service/).

**Not yet:** the requests in admission.
