# library

NineLives' workload library ([library.md](../docs/components/library.md), decision [0024](../docs/decisions/0024-workload-library.md)). What is here reads a manifest and checks it. The program that does so on the log comes later and uses this crate.

| Call | Does |
|---|---|
| `read(bytes)` | A manifest to an `Entry`, or everything that is wrong with it, each with its place |
| `settings::problems(program, given)` | What a person gave a program, checked against its entry before anything is sent. The module has the last word |
| `rule::{limit, Healthy, When}` | The only comparisons an entry may write, read and evaluated |
| `view::json(entry, state, since)` | The entry as clients read it |

```
cargo test
cargo run -- check entries/*/*.toml
cargo run -- show entries/getfelix/threshold-alert.toml
```

## Entries

`entries/<publisher>/<name>.toml`, four so far: threshold alert, rolling summary, latest value, and filter and route. Their programs are in [felixd](https://github.com/GetFelix/felixd/tree/main/workloads). None is offered yet, and each has zeros for its module's hash until a felixd release ships the modules. They move to a repository of their own later.
