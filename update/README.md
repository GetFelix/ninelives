# update (`nl-update`)

A/B root partition updates with automatic boot-health rollback
([#8](https://github.com/GetFelix/ninelives/issues/8)) and S22 authenticated,
fresh, anti-rollback, quorum-safe updates
([#66](https://github.com/GetFelix/ninelives/issues/66)).

## What it does

- **S22 authenticated, fresh, anti-rollback verification (`manifest`):**
  - M-of-N Ed25519 quorum verification over domain-separated canonical bytes
    (`ninelives update-manifest v1\0`), rejecting unknown, duplicate, or invalid
    signers.
  - Strict freshness checks (`issued_at <= now <= expires_at` and bounded
    manifest age against S15 authenticated time).
  - Strict S13 anti-rollback enforcement against the locally persisted
    `min_security_epoch` floor.
  - T49 enforcement: production trust policies refuse development images.
  - T51 enforcement: refuses updates or rollbacks whose Felix data-format
    compatibility range cannot read the machine's data partition.
  - Exact streaming SHA-256 and byte-size bounds verification of rootfs
    (erofs/squashfs), kernel/UKI, optional initrd, and `dm-verity` hash tree +
    root hash, plus target architecture (`x86_64`, `aarch64`) and role profile
    (`core`, `storage`, `compute`, `issuer`) checks.
  - S9 patch-deadline reporting for images running past their patch SLA.
- **A/B root partition state machine & rollback (`slots`):**
  - Stages verified images strictly into the **inactive** slot (`A` or `B`),
    `fsync`s all target files, verifies written bytes match manifest SHA-256
    before setting `next_boot_slot = inactive` with `PendingTrial(attempts = 3)`.
  - Persists boot state atomically (`O_NOFOLLOW`, write temp -> `fsync` ->
    atomic `rename` -> directory `fsync` + checksummed backup).
  - Decrements remaining boot trials on boot (`boot-begin`); if trial boots fail
    before health confirmation and exhaust remaining attempts, marks the trial
    slot `Bad` and automatically falls back to the previous `Good` slot.
  - Confirms healthy trial boots (`confirm`), marking the booted slot `Good`
    and advancing the persisted S13 `min_security_epoch` floor so older images
    can never be re-installed.
- **Quorum-safe staged rollout planner (`rollout`):**
  - Enforces cluster fault tolerance: never updates more than one core or
    storage node at a time, refuses to advance while quorum is degraded or when
    any canary/wave node rolled back or became unhealthy, and plans canary ->
    wave -> remainder progression for compute nodes.
- **UEFI Secure Boot UKI & `dbx` verification (`secure_boot`, #9):**
  - Validates PE32/PE32+ headers, Authenticode `WIN_CERTIFICATE` bounds, and
    Microsoft PE/COFF Authenticode SHA-256 digests.
  - Enforces `dbx` SHA-256 revocations (loading JSON, UEFI `.esl`, or `.auth`)
    and `dm-verity` root-hash binding inside the UKI's `.cmdline` section.
- **Zero `unsafe` code:** built with `#![deny(unsafe_code)]` across the entire
  crate.

## CLI

```text
nl-update keygen     --signer-id <id> --out <key>
nl-update sign       --manifest <path> --key <key> [--key <key>...] [--out <path>]
nl-update verify     --bundle <path> --policy <path> [--artifacts-dir <dir>] [--state-dir <dir>] [--now <unix>] [--secure-boot] [--dbx <path>] [--require-cmdline-hardening]
nl-update stage      --bundle <path> --policy <path> --artifacts-dir <dir> --state-dir <dir> --slots-dir <dir> [--now <unix>]
nl-update boot-begin --state-dir <dir>
nl-update confirm    --state-dir <dir> [--init-state <path>] [--now <unix>] [--raise-floor <epoch>]
nl-update rollback   --state-dir <dir> [--reason <text>]
nl-update status     --state-dir <dir> [--now <unix>]
nl-update plan       --cluster <path> --target-epoch <epoch> [--target-version <ver>] [--now <unix>]
```
