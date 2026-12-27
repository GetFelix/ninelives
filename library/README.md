# library

NineLives' workload library ([library.md](../docs/components/library.md), decision [0024](../docs/decisions/0024-workload-library.md)). What is here reads a manifest and checks it. The program that does so on the log comes later and uses this crate.

| Call | Does |
|---|---|
| `read(bytes)` | A manifest to an `Entry`, or everything that is wrong with it, each with its place |
| `settings::problems(program, given)` | What a person gave a program, checked against its entry before anything is sent. The module has the last word |
| `rule::{limit, Healthy, When}` | The only comparisons an entry may write, read and evaluated |
| `app::Apps` | What each app is, folded from the requests that were accepted, and what a request does to it. `keep` and `for_request` are how [admission](../system/admission/) holds them between requests |
| `drive::Drive`, `carry::Carry` | The program `apps`: an update's next step from what was decided and how the programs do, and the same over the records it reads and writes. [`system/controllers/apps`](../system/controllers/) runs it |
| `view::json(entry, state, since)` | The entry as clients read it |

```
cargo test
cargo run -- check entries/*/*.toml
cargo run -- show entries/getfelix/threshold-alert.toml
```

## Entries

`entries/<publisher>/<name>.toml`, ten so far. Nine run a program from [felixd](https://github.com/GetFelix/felixd/tree/main/workloads), and have the module's hash from the signed `SHA256SUMS` of the felixd release that ships it. They move to a repository of their own later.

## Programs

`programs/` holds the programs that are NineLives' own, for now [`order-check`](programs/order-check/), and `modules/` the component each one builds. The component is kept because an entry names it by hash and the bytes depend on the computer that builds it. [`scripts/library_modules.sh`](../scripts/library_modules.sh) builds them, and CI holds the ones kept to it. fx carries them (`shipped::module`), so starting one needs no download.
