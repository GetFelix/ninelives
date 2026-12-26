# quota

What a quota is ([volumes-and-networks.md](../../docs/components/volumes-and-networks.md#quotas), [#582](https://github.com/GetFelix/ninelives/issues/582)): how much of the cluster one person's VMs, volumes and networks may take together. Pure Rust over `serde_json`, for the two controllers that keep to one ([`vm-placement`](../vm-placement/) and [`ipam`](../ipam/)), for [admission](../../system/admission/), which decides who may set one, and for `fx quota`.

| Call | Does |
|---|---|
| `Quota::read(body)`, `body()`, `record()` | The body of `ninelives:quota/set@1`, read strictly; the same again; and the record that a controller writes |
| `Quotas::take(kind, key, body)`, `of(person)` | An accepted request, taken; what a person may have: their own quota, else everyone's |
| `Quota::allows(used, was, now)` | Whether somebody who has `used` may turn `was`, a part of it, into `now`. Only what becomes more is held against the quota |
| `key_ok(key)` | Whether it is `everyone` or a principal, 64 hex digits |

```
cargo test
```
