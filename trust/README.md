# trust (`nl-trust`)

Signed, single-purpose trust root updater for NineLives
([#107](https://github.com/GetFelix/ninelives/issues/107),
[docs/components/trust-updater.md](../docs/components/trust-updater.md)).

## What it does

- **Zero network listeners:** `nl-trust` never opens sockets; its seccomp-BPF
  filter explicitly denies `socket`, `connect`, `bind`, `listen`, `accept`,
  `execve`, `ptrace`, and `mount` with `EPERM`, and its Landlock ruleset
  restricts writes strictly to the trust directory.
- **Signed trust-set updates:**
  - **Quorum bundle mode (`gen-<N>` + `current`):** M-of-N Ed25519 signatures
    over domain-separated canonical payload bytes (`ninelives trust-bundle v1\0`),
    strict monotonic generation (`new > current`), `[not_before, expires_at]`
    validity window checks, duplicate/unknown signer rejection, signer key
    rotation, strict CA PEM/DER (`BasicConstraints CA:TRUE`) and CRL/revocation
    validation, and atomic `gen-<N>` staging + `current` symlink swap.
  - **NineLives binary trust-set & inbox mode (`$DATA/trust/g<N>` + `trust-inbox/`):**
    reuses `ninelives-join`'s `trustset` and `trustdir` directly to verify P-256
    offline issuer-root signatures, enforce overlap and `generation == current + 1`,
    and drain `$DATA/trust-inbox/<service>/`.
- **`nl-join` generation-0 compatibility:** `staging::bootstrap_from_join` seeds
  generation 0 from `nl-join`'s installed CA PEMs so a joined machine rotates
  seamlessly from generation 0 → generation 1 → generation 2 (including signer
  key rotation).

## CLI

```text
nl-trust init   --trust-dir <dir> --bundle <path> [--now <unix>]
nl-trust apply  --trust-dir <dir> --bundle <path> [--now <unix>] [--sandbox]
nl-trust verify --trust-dir <dir> --bundle <path> [--now <unix>]
nl-trust status --trust-dir <dir>
nl-trust sign   --bundle <path> --key <key> [--key <key>...] [--signer-id <id>] [--out <path>]
nl-trust keygen --signer-id <id> --out <key>
nl-trust watch  --data <dir> [--once] [--poll-ms <ms>] [--now <unix>] [--sandbox]
```
