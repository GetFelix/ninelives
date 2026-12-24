# nl-security-relay

Copies the issuer's signed registry mirror to `security.registry` and its signed head to `security.head` ([security-log.md](../docs/components/security-log.md), slice 3, [#269](https://github.com/GetFelix/ninelives/issues/269)). It holds no issuer key and cannot sign, so it can only withhold or delay, which a reader sees from the head.

What is here is the relay's rounds, over an `Issuer` (Admin Log as the relay's operator) and a `Streams` (conditional publishes, no read grant). The service that holds the operator certificate and the Felix connection, and runs a round every few seconds on core machines, comes with the image's core-machine services; nothing in an image runs this yet.

Each round:

1. Finds `security.registry`'s next offset once, from a conditional publish no offset satisfies.
2. Asks Log for the records after it. Without the chain hash before that offset (at start, or after another writer got ahead), it asks for one record more, the one already at the offset before, only to link to.
3. Publishes the signed head to `security.head` if a minute has passed since the last, after checking it against the log key and the issuer's name.
4. Checks each record against the log key and the one before it, then publishes it at the offset equal to its registry index. A taken offset is refused by Felix, so a second relay, a retry after a lost answer or a restart never writes a record twice. A record that does not verify or follow stops the round with nothing after it published.

```
cargo test
```
