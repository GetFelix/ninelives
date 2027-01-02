# Signed Images, UEFI Secure Boot, and Key-Handling Process

> Requirement **S13** (verified boot and no rollback), **S5** (reproducible images),
> **S12** (published image verification artifacts), **S16** (encryption at rest),
> and **S22** (authenticated, fresh, safe updates). Tracks
> [#9](https://github.com/GetFelix/ninelives/issues/9).

This document defines NineLives' UEFI Secure Boot architecture, three-tier key
hierarchy, offline key-generation ceremony, split-custody storage, key rotation
and emergency `dbx` revocation runbooks, TPM 2.0 PCR binding for LUKS2
encryption at rest, and hardware / OVMF enrollment procedures.

---

## 1. Architecture & Chain of Trust

NineLives boots a single **Unified Kernel Image (UKI)** (`EFI/BOOT/BOOTX64.EFI`
or `BOOTAA64.EFI`) directly from UEFI firmware with **no shim and no third-party
bootloader**. Every security-critical input is cryptographically bound into the
boot chain:

```mermaid
flowchart TD
    FW["UEFI Firmware (User Mode, SecureBoot=1)<br/>NineLives-only PK / KEK / db / dbx"]
    UKI["Signed UKI (.efi)<br/>Authenticode PKCS#7 verified against db & !dbx"]
    CMD[".cmdline + .linux + .osrel + .sbat + .splash<br/>ro, dm-verity root hash, kernel lockdown"]
    ROOT["Read-Only EROFS Root Partition<br/>dm-verity SHA-256 Merkle tree (panic_on_corruption)"]
    TPM["TPM 2.0 Measured Boot<br/>PCR 7 (Secure Boot policy & db cert)<br/>PCR 11 (UKI sections & phases)<br/>PCR 12 & 13 (pinned at zero)"]
    DATA["LUKS2 Encrypted Data Partition (S16)<br/>init/src/data/tpm_seal.rs unseals volume key"]

    FW -->|"verifies Authenticode SHA-256"| UKI
    UKI --> CMD
    CMD -->|"verifies every rootfs block"| ROOT
    FW -->|"extends PCR 7"| TPM
    UKI -->|"extends PCR 11"| TPM
    TPM -->|"TPM2_Unseal (PolicyPCR)"| DATA
    ROOT -->|"PID 1 (init) boots"| DATA
```

### Two Separate Trust Paths

Consistent with [image.md](image.md#signing), NineLives intentionally separates
**what firmware will execute** from **what a machine will install or unseal**:

1. **UEFI Secure Boot (`db` image key):** gates whether UEFI firmware executes a
   UKI (`*.efi`). The firmware database holds **only NineLives keys** — never
   the Microsoft UEFI CA or any distribution shim (S13), preventing a stock
   third-party signed binary from booting on a NineLives node.
2. **Offline Update & PCR Policy Authority (`nl-update` + TPM 2.0):**
   - `nl-update` (`update/`) requires M-of-N Ed25519 release signatures over a
     fresh, anti-rollback `UpdateManifest`, verifies artifact SHA-256 digests,
     and enforces `SecureBootPolicy` (PE/COFF Authenticode structure, `dbx`
     revocation checks, and `dm-verity` root-hash binding inside `.cmdline`).
   - `init` (`init/src/data/tpm_seal.rs`) seals the S16 LUKS2 data-partition
     volume key to TPM 2.0 SHA-256 PCRs `[7, 11, 12, 13]`, ensuring a tampered
     image, disabled Secure Boot, or unauthorized key enrollment fails unsealing
     with `TPM_RC_POLICY_FAIL` (`CryptError::PcrMismatch`).

### Reproducibility with Embedded Signatures (S5)

UEFI Secure Boot requires the Authenticode PKCS#7 signature to be embedded in
the UKI's PE/COFF Certificate Table (`IMAGE_DIRECTORY_ENTRY_SECURITY`). Under
requirement **S5**:

- CI builds and compares **unsigned** images byte-for-byte before signing
  (`scripts/image_compare.py`).
- A **signed** UKI is compared against its unsigned reproducible build by its
  **Microsoft PE/COFF Authenticode SHA-256 digest** (which excludes the 4-byte
  `CheckSum`, the 8-byte Certificate Table data directory entry, and the
  appended `WIN_CERTIFICATE` table). Both `scripts/secure_boot.py` and
  `update/src/secure_boot.rs` compute this exact digest identically.

---

## 2. Three-Tier UEFI Key Hierarchy

| Tier | UEFI Variable | Vendor GUID | Algorithm & Lifetime | Custody & Storage | Authorized Actions |
|---|---|---|---|---|---|
| **PK** | `PK` | `EFI_GLOBAL_VARIABLE` (`8be4df61-93ca-11d2-aa0d-00e098032b8c`) | RSA-4096 (default) or ECDSA P-256; 10-year validity | **Air-gapped offline HSM / YubiKey PIV** (never touches a networked host) | Signs `KEK` updates and self-signed `PK` rotation/clear |
| **KEK** | `KEK` | `EFI_GLOBAL_VARIABLE` (`8be4df61-93ca-11d2-aa0d-00e098032b8c`) | RSA-4096 or ECDSA P-256; 5-year validity | **Quorum-held offline** (2-of-3 hardware tokens / offline HSM quorum) | Signs `db` additions/rotations and `dbx` revocations |
| **db** | `db` | `EFI_IMAGE_SECURITY_DATABASE` (`d719b2cb-3d3a-4596-a3bc-dad00e67656f`) | RSA-4096 or ECDSA P-256; **short 1-year validity** (rotated every 6–12 months) | **Isolated release signing HSM** outside CI's direct reach; gated by protected `v*` tag + OIDC workflow SHA allowlist + Rekor transparency log | Signs NineLives UKI PE/COFF Authenticode digests (`*.efi`) |
| **dbx** | `dbx` | `EFI_IMAGE_SECURITY_DATABASE` (`d719b2cb-3d3a-4596-a3bc-dad00e67656f`) | `EFI_CERT_SHA256_GUID` list (signed by `KEK`) | Published publicly as `dbx.esl`, `dbx.auth`, and `dbx.json` | Permanently blocks vulnerable UKI Authenticode digests (and compromised `db` certs) in firmware and `nl-update` |

### Hard Rules

- **No private key material in Git, CI runner secrets, or built images.**
  `scripts/check_image.py` (`check_secrets`) fails any build containing a
  private key header, and `scripts/secure_boot.py` writes all generated `.key`
  files with strict `0600` permissions.
- **No Microsoft UEFI CA in `db` or `KEK`.** `enrollment-manifest.json` records
  `"microsoft_uefi_ca_enrolled": false` and `virt-fw-vars` is invoked strictly
  with NineLives certificates (`--set-pk`, `--add-kek`, `--add-db`).
- **Deterministic NineLives `SignatureOwner` GUID:** UUIDv5 over
  `secure-boot.ninelives.getfelix.dev` (`DEFAULT_OWNER_GUID`), allowing tooling
  to audit every `EFI_SIGNATURE_DATA` owner entry.

---

## 3. Key Generation Ceremony & Split-Custody Backup

### Preparation

1. Boot a **clean, read-only live Linux image** on an air-gapped workstation
   with all wireless/wired NICs physically disconnected and verified via
   `ip link`.
2. Require at least **two witnesses** (ceremony operator + auditor) who sign a
   physical ceremony log recording hardware serial numbers, SHA-256 digests of
   the live image and `scripts/secure_boot.py`, UTC timestamp, and resulting
   public certificate SHA-256 fingerprints.
3. Verify kernel CSPRNG readiness (`/proc/sys/kernel/random/entropy_avail`) and
   attach hardware HSMs / YubiKeys for `PK` and `KEK`.

### Ceremony Execution

For hardware-backed production roots, generate `PK` and `KEK` directly inside
FIPS 140-3 HSMs/smartcards with non-exportable private keys, exporting only the
X.509 `.crt`/`.der` certificates, and sign `.auth` updates via PKCS#11. For
reproducible staging/OVMF testing or software-wrapped ceremony staging prior to
HSM import:

```bash
python3 scripts/secure_boot.py keygen \
  --out-dir /mnt/ramfs/sb-ceremony \
  --algorithm rsa4096 \
  --pk-days 3650 \
  --kek-days 1825 \
  --db-days 365 \
  --timestamp 2027-01-02T00:00:00Z
```

Verify the generated hierarchy immediately on the air-gapped host:
- Confirm `PK.key`, `KEK.key`, and `db.key` have mode `0600`.
- Verify `PK.auth` against `PK.crt`, `KEK.auth` against `PK.crt`, and `db.auth`
  against `KEK.crt`.
- Copy **only public artifacts** (`PK.crt`, `KEK.crt`, `db.crt`, `*.esl`,
  `*.auth`, `hierarchy.json`) onto a dedicated transfer medium; never export
  `PK.key` or `KEK.key` onto any networked host.

### Backup & Split Custody

- **Hardware backup:** Wrapped key backups (HSM security world / quorum M-of-N
  smartcard sets) or Shamir's Secret Sharing (**3-of-5** threshold over the
  encrypted key-wrapping key) are placed into serialized, tamper-evident bags.
- **Geographic separation:** Store shares in at least **three physically
  distinct, fireproof safes / bank deposit boxes** held by separate custodians;
  no single custodian holds a quorum.
- **Annual recovery drill:** Once per year, verify tamper-evident seals and test
  signing a non-production test `db.auth` payload using the offline quorum to
  prove operational readiness without exposing key material.

---

## 4. Key Rotation & Emergency `dbx` Revocation Runbooks

### 4.1 Routine `db` Rotation (Zero-Downtime)

Rotate `db` every 6–12 months (well before its 1-year expiry):

1. **Generate `db-next`** inside the signing HSM / ceremony and record its
   SHA-256 fingerprint.
2. **Append `db-next` to fleet `db`** using `KEK` with
   `EFI_VARIABLE_APPEND_WRITE`:
   ```bash
   python3 scripts/secure_boot.py make-esl \
     --cert db-next.crt \
     --out db-next.esl \
     --auth-out db-next-append.auth \
     --var-name db \
     --signer-key KEK.key \
     --signer-cert KEK.crt \
     --append
   ```
3. **Roll out `db-next-append.auth`** across the fleet and verify every active
   node has both `db-old` and `db-next` enrolled in UEFI `db` (note: updating
   `db` changes PCR 7 on the next boot, so TPM resealing of the S16 LUKS2 key
   must be coordinated during the authorized update window).
4. **Switch release signing to `db-next`**, ship a new release epoch, and confirm
   all nodes have booted and confirmed (`nl-update confirm`) on `db-next`-signed
   UKIs in both active and fallback slots.
5. **Retire `db-old`** by issuing a replacement `db.auth` (without `--append`)
   containing only `db-next.esl`, signed by `KEK`.

### 4.2 Routine `KEK` Rotation

1. Generate `KEK-next` in offline quorum hardware.
2. Sign an append update (`make-esl --var-name KEK --append --signer-key PK.key`)
   using the air-gapped `PK`.
3. Roll out `KEK-next` across all nodes, verify enrollment, then sign a
   replacement `KEK.auth` (without `--append`) with `PK` to drop `KEK-old`.

### 4.3 Emergency `dbx` Revocation (Without Bricking Running Nodes)

> [!CAUTION]
> Enrolling a `dbx` entry that matches the **currently running UKI** will
> prevent the machine from rebooting! Always upgrade and confirm a patched UKI
> **before** writing `dbx.auth` to firmware NVRAM.

1. **Publish a patched UKI first** with a strictly higher `security_epoch` and
   signed by `db`. Roll it out via `nl-update` (canary -> waves -> remainder)
   and confirm healthy boots (`nl-update confirm`), ensuring the machine's
   active slot runs the patched UKI.
2. **Generate `dbx` revocation artifacts** from the vulnerable UKI's
   Authenticode SHA-256 digest:
   ```bash
   python3 scripts/secure_boot.py dbx-revoke \
     --uki vulnerable-ninelives.efi \
     --existing-dbx current-dbx.esl \
     --out-esl dbx.esl \
     --out-json dbx.json \
     --out-auth dbx.auth \
     --kek-key KEK.key \
     --kek-cert KEK.crt
   ```
3. **Deploy `dbx.json` / `dbx.esl` to `nl-update` immediately:** `nl-update
   verify --dbx dbx.esl` refuses to verify or stage any revoked UKI by either
   Authenticode SHA-256 or raw file SHA-256, blocking downgrade staging even
   before firmware NVRAM is updated.
4. **Pre-flight check before firmware `dbx` write:** On each node, compute the
   Authenticode SHA-256 of the **currently active slot's UKI** and verify it is
   **not** present in `dbx.esl`. Only then apply `dbx.auth` with
   `EFI_VARIABLE_APPEND_WRITE`.
5. **Preserve UEFI NVRAM budget:** `dbx` NVRAM space is limited; revoke specific
   UKI Authenticode SHA-256 hashes only for high-severity boot/kernel flaws, or
   revoke a compromised `db` certificate once `db-next` is active fleet-wide.

### 4.4 `PK` Compromise Recovery

If `PK` is ever compromised, remote authenticated updates cannot revoke `PK`
against an adversary holding `PK`. Recovery requires out-of-band physical or
BMC access: clear `PK` in firmware setup (returning the host to Setup Mode),
generate a fresh `PK`/`KEK`/`db` hierarchy in a new ceremony, re-enroll via
Section 6, and re-seal TPM 2.0 LUKS2 credentials.

---

## 5. UKI Anatomy & TPM 2.0 PCR Binding (S13 + S16)

Every NineLives UKI contains exact, checked PE sections (`scripts/check_image.py`):
- `.linux`: pinned upstream kernel built with `CONFIG_MODULES=n`,
  `CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY=y`, `CONFIG_DM_VERITY=y`, and
  `CONFIG_EROFS_FS=y`.
- `.cmdline`: immutable kernel command line carrying `ro`, `dm-mod.create=...`
  (binding the exact 32-byte `dm-verity` root hash and commit-derived salt with
  `panic_on_corruption`), and required hardening sysctls. Standalone Secure Boot
  verification (`scripts/secure_boot.py check-cmdline` and
  `nl-update verify --require-cmdline-hardening`) additionally checks
  `lockdown=confidentiality` and `module.sig_enforce=1` and rejects weakening
  flags (`rw`, `mitigations=off`, `lockdown=none`, `nokaslr`,
  `module.sig_enforce=0`, `init=/bin/*`).
- `.osrel`, `.sbat`, `.splash`, `.uname`: release identity, SBAT generation, and
  boot splash.

### Binding to `init/src/data/tpm_seal.rs`

`init/src/data/tpm_seal.rs` seals the 64-byte S16 LUKS2 data-partition volume
key into a `TPM_ALG_KEYEDHASH` object under the ECC P-256 SRK with
`FIXED_TPM | FIXED_PARENT | ADMIN_WITH_POLICY` (and without `USER_WITH_AUTH`)
bound to SHA-256 `DEFAULT_PCRS = &[7, 11, 12, 13]`:

| PCR | Measured By | What It Binds | Tampering Effect |
|---|---|---|---|
| **PCR 7** | UEFI Firmware | `SecureBoot` enablement state, `PK`, `KEK`, `db`, `dbx`, and the verifying `db` certificate | Disabling Secure Boot, enrolling a third-party CA, or booting under an unauthorized key changes PCR 7 -> `TPM2_Unseal` fails (`CryptError::PcrMismatch`) |
| **PCR 11** | `systemd-stub` (UKI) | UKI PE sections (`.linux`, `.cmdline`, `.osrel`, `.sbat`, `.splash`) and boot phase measurements | Modifying any UKI section or swapping to an unapproved UKI changes PCR 11 -> `TPM2_Unseal` fails |
| **PCR 12** | `systemd-stub` | External kernel command line / credentials | Pinned to zero (no external ESP overrides accepted) |
| **PCR 13** | `systemd-stub` | System extensions / addons | Pinned to zero (no unsigned extensions accepted) |

---

## 6. First-Boot Hardware & OVMF Enrollment Procedure

### 6.1 Generating a Deterministic Enrollment Bundle

```bash
python3 scripts/secure_boot.py enroll-bundle \
  --keys-dir ./sb-public-keys \
  --out-dir ./enroll-bundle \
  --dbx ./dbx.esl
```

This writes `PK.{esl,auth}`, `KEK.{esl,auth}`, `db.{esl,auth}`, optional
`dbx.{esl,auth}`, `enroll.nsh`, and `enrollment-manifest.json`.

### 6.2 OVMF / QEMU Secure Boot Enrollment

When `virt-fw-vars` is installed, `enroll-bundle` directly populates an OVMF
NVRAM template (`OVMF_VARS_4M.fd`) with **only NineLives keys**:

```bash
python3 scripts/secure_boot.py enroll-bundle \
  --keys-dir ./sb-public-keys \
  --out-dir ./enroll-bundle \
  --ovmf-vars-template /usr/share/OVMF/OVMF_VARS_4M.fd \
  --ovmf-vars-out ./OVMF_VARS.ninelives.fd
```

Boot QEMU with `OVMF_CODE_4M.secboot.fd` (read-only `pflash` unit 0) and
`OVMF_VARS.ninelives.fd` (`pflash` unit 1) plus `smm=on` on `q35`:
- A UKI signed by `db` boots cleanly into `init`.
- An unsigned UKI, a modified UKI (1-bit flip), a stock Microsoft-signed shim,
  or a UKI whose Authenticode SHA-256 is in `dbx` is rejected by OVMF before
  the kernel executes.

### 6.3 Bare-Metal / BMC First-Boot Enrollment

1. Enter UEFI Setup / BMC Redfish Secure Boot configuration and reset Secure
   Boot keys to **Setup Mode** (`SetupMode=1`, clearing all vendor/Microsoft
   default keys in `PK`, `KEK`, `db`, `dbx`).
2. Enroll authenticated variables in **strict reverse-hierarchy order** (matching
   `enroll.nsh`), so the platform remains in Setup Mode until `PK` is written
   last:
   1. `db.auth` -> `db`
   2. `KEK.auth` -> `KEK`
   3. `dbx.auth` -> `dbx` (if non-empty)
   4. `PK.auth` -> `PK` (transitions firmware to **User Mode** and enforces
      `SecureBoot=1`)
3. Reboot and verify `SecureBoot=1`, `SetupMode=0`, and that `db` contains only
   the expected NineLives `db` certificate SHA-256 fingerprint.

---

## 7. Tooling Reference & CI Verification Matrix

### CLI Summary

- **Python Secure Boot toolchain (`scripts/secure_boot.py`):**
  - `keygen` — Generate `PK`/`KEK`/`db` keys, X.509 certs, `.esl`, `.auth`, and `hierarchy.json`
  - `make-esl` — Build X.509 or SHA-256 `EFI_SIGNATURE_LIST` (`.esl`) and optional `.auth`
  - `sign-uki` — Sign a UKI (`*.efi`) via `sbsign` or built-in PE/COFF Authenticode + OpenSSL CMS
  - `verify-uki` — Verify Authenticode signature, recomputed digest, `dbx` revocation, and `.cmdline`
  - `check-cmdline` — Validate `ro`, `dm-verity`, `lockdown=confidentiality`, `module.sig_enforce=1`, and forbidden flags
  - `enroll-bundle` — Emit deterministic UEFI enrollment bundle and enroll `OVMF_VARS.fd` via `virt-fw-vars`
  - `dbx-revoke` — Add UKI Authenticode SHA-256 digest(s) to `dbx.esl`, `dbx.auth`, and `dbx.json`
- **Rust Updater Secure Boot verification (`update/src/secure_boot.rs`, `nl-update verify`):**
  - `nl-update verify --bundle <bundle.json> --policy <policy.json> --artifacts-dir <dir> --secure-boot [--dbx <dbx.esl|dbx.json|dbx.auth>] [--require-cmdline-hardening]`

### Verification Matrix

| Security Property | Automated Check | Where |
|---|---|---|
| Authenticode SHA-256 ignores `CheckSum` & cert table; detects 1-byte code/cmdline tamper | `TestPeAuthenticode` + `authenticode_digest_ignores_checksum_and_cert_table_but_detects_code_tampering` | `scripts/tests/test_secure_boot.py`, `update/src/secure_boot.rs` |
| Valid UEFI `EFI_SIGNATURE_LIST` (`.esl`) and `EFI_VARIABLE_AUTHENTICATION_2` (`.auth`) signing & wrong-signer rejection | `TestEslAndAuthVars` | `scripts/tests/test_secure_boot.py` |
| Truncated / corrupt PE headers, duplicate PE sections, unsigned UKIs rejected | `TestPeAuthenticode`, `rejects_truncated_and_corrupt_pe_images`, `rejects_unsigned_uki_and_revoked_dbx_entries` | `scripts/tests/test_secure_boot.py`, `update/src/secure_boot.rs` |
| `dbx` revocation rejects UKI by Authenticode SHA-256 or file SHA-256 (`.esl`, `.auth`, `.json`) | `TestEndToEndCli`, `cli_secure_boot_uki_and_dbx_verification` | `scripts/tests/test_secure_boot.py`, `update/tests/ab_update_e2e.rs` |
| `dm-verity` root-hash binding in UKI `.cmdline` matches manifest & rejects mismatch | `TestCmdlineHardening`, `rejects_verity_roothash_mismatch_and_cmdline_weakening` | `scripts/tests/test_secure_boot.py`, `update/src/secure_boot.rs` |
| UKI cmdline hardening enforces `ro`, `lockdown=confidentiality`, `module.sig_enforce=1` and forbids `rw`/`mitigations=off`/`nokaslr` | `TestCmdlineHardening`, `rejects_verity_roothash_mismatch_and_cmdline_weakening` | `scripts/tests/test_secure_boot.py`, `update/src/secure_boot.rs` |
| NineLives-only key enrollment (no Microsoft UEFI CA) & `0600` private keys | `TestEslAndAuthVars`, `TestEndToEndCli` | `scripts/tests/test_secure_boot.py` |
| Zero `unsafe` code and strict lints in `nl-update` | `cargo clippy --locked --all-targets -- -D warnings` + `scripts/check_unsafe.py update` | CI `update` job |
