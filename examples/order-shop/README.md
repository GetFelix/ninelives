# order-shop

An example: a program outside the cluster that gives one inside its records. It is a small shop whose orders go to the library's [order fraud check](../../library/programs/order-check/), so that the check has something to decide. The people, orders and cards are made up.

```sh
fx library start getfelix/order-check --as order   # the check, as order-check
order-shop                                         # sixty orders, one a second
order-shop --order 1450                            # one large first order, which is held
```

It uses the same settings as `fx` (`FX_BROKERS`, `FX_TENANT`, `FX_TOKEN_FILE` and so on), and needs the right to publish on `wl.order-check.in` and to read the cache `views`. `--orders <n>` sends another number of them, and `--to <id>` sends them to a check of another name.

What there is to learn from it is in [`src/main.rs`](src/main.rs):

- **Sending a record** is one `publish` on the program's own stream, `wl.<id>.in`. `AckMode::PerMessage` waits until Felix has it.
- **Sending again** when no answer came is safe, because the check decides an order by its id once, however often it arrives.
- **Reading the answer** is one `cache_get` in `views`, where felixd keeps the newest of what a program writes under each key.
