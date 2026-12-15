# join

`nl-join`, a NineLives machine's first-boot join, in Rust
([#5](https://github.com/GetFelix/ninelives/issues/5)). The design is
[docs/components/join.md](../docs/components/join.md).

So far it has the config partition's reader and its encoder. There is no
binary yet; the exchange with the issuer, the key generation, the writes and
the zeroing come in later slices.

## What it does

`config::parse` takes the partition's whole 1 MiB, as the init will hand it
to the join on fd 3, and returns either `Empty` (every byte zero) or a
`JoinConfig` that passed every check in join.md's "The config partition":

- the magic, version 1, flags 0 and a body length of 1 to 4096;
- the SHA-256 digest of the header and body, then zero padding to the end,
  so an older, longer config underneath cannot leave a second token behind;
- records with strictly increasing tags, only the issuer address repeating
  (1 to 4 times, no two alike), every tag present, every length exact, and
  no byte left over;
- issuer addresses as literal `a.b.c.d:port` or `[v6]:port`, written one
  way, and an issuer name of lowercase LDH labels.

Anything else is an error, and every error is permanent: the join never
falls back to another source. Errors carry no config bytes, so they can be
logged as they are.

`config::encode` writes the one encoding `parse` accepts for a config, as
the operator's provisioning tool will, and `JoinConfig::new` holds a config
built from its fields to the same rules by encoding it and reading it back.
Encoded bytes hold the secret and are zeroed when dropped.

The token secret is held in a type that is not `Clone`, prints as
`TokenSecret(..)` and is zeroed when dropped. The caller zeroes its own copy
of the partition's bytes once `parse` returns.

## Checks

As in CI, from this directory:

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo deny --locked check
```

and from the repository root, `python3 scripts/check_unsafe.py join`. The
tests include random damage to a good config, which must be refused, never
misread; every single-byte change to a config, which must be refused; and
random configs, which must read back as written and encode the same again.
