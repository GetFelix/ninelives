# order-check

The program of the library entry [Order fraud check](../../entries/getfelix/order-check.toml): it reads a shop's orders and approves each one or holds it for a person, with the rule it met in plain words.

[`examples/order-shop`](../../../examples/order-shop/) sends it orders, for trying it out. An order is a JSON object:

```json
{"order":"A-1002","customer":"Theo Vance","items":"2 espresso machines","total":1450,
 "card":"card-theo","card-country":"US","ship-to":"US"}
```

`card` is the name a payment service gives a card, never its number: an order that holds one (12 digits or more in a row, spaces and dashes aside) is rejected, and the rejection doesn't repeat it.

| Rule | Holds an order when | Settings |
|---|---|---|
| Many orders on one card | The card already had `most-orders` orders `within` this time | 3, 10m |
| Large first order | No order on the card was approved yet, and the total is over `first-order-over` | 500 |
| Ships to another country | The card's country isn't the one it ships to, and the total is over `abroad-over` | 100 |

An order that meets several names each of them. The time is the one the broker appended the order at, so a replay decides the same.

| Output | Key | Holds |
|---|---|---|
| `decision` | The order | One record an order: `decision` (`approved` or `held`), `rule`, `why`, and the order's own fields. This is what the next program reads |
| `page` | `order/<id>`, `minute/<n>`, `totals` | What the program's page shows: the newest 20 held orders and the newest 20 others, the last 60 minutes, and the totals. The entry's `view` |

An order it has decided is rejected when it comes again (`already decided`), so an order gets one decision however often a shop sends it. It remembers the newest 10,000 orders and 10,000 cards.

```
cargo test                          # the rules, and the module in felixd's runtime
../../../scripts/library_modules.sh # is library/modules/order-check.wasm what this builds?
```

After a change, `scripts/library_modules.sh --keep` puts the new module in `library/modules/` and prints the hash for the entry, whose version then goes up.
