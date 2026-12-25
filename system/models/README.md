# nl-models

`models` ([models-and-people.md](../../docs/components/models-and-people.md),
[#552](https://github.com/GetFelix/ninelives/issues/552)): it asks a language model for an
app's other programs, and keeps to a budget. So far the budget alone, as a library that
opens nothing and reads no clock. No `unsafe`.

| Module | What it is |
|---|---|
| `limits` | The setting, such as `2000000 tokens a day; desk 500000 tokens a day`, read, or explained if it is wrong |
| `calendar` | When a day, a week and a month begin, some way from UTC |
| `ledger` | What is set aside and spent, by day and program. `take` sets aside the most a call can cost or says why not, `settle` counts what the provider reported, `lost` counts it in full. `state` and `restore` are for a snapshot |

## Build and test

```sh
cargo test
cargo clippy --target wasm32-unknown-unknown --lib
```

One test runs calls, answers, losses and midnights in 20 random orders, restarts from the
state after every step, and compares each limit with a budget that adds up all calls anew
(M1, M2).

**Not yet:** the check of a request for a provider, the line, asking again, and the
program around them, which need web calls and requests with answers.
