# Attested join

A core machine's join, checked by the issuer against the machine's TPM: that
the machine is the one the operator meant, that it booted a NineLives image
the cluster allows, and that its cluster key cannot leave it. Tracked in
[#268](https://github.com/GetFelix/ninelives/issues/268).

Status: designed here, not built. It pulls part of M3's measured boot
([image.md](image.md#rollback), [#9](https://github.com/GetFelix/ninelives/issues/9))
forward for the core role, and adds the steps below to the
[join](join.md#the-exchange-with-the-issuer) and the
[issuer](issuer.md). Storage and worker roles join as today until M3.

## Why

A join token is a bearer secret, not bound to hardware
([join.md, The token](join.md#the-token)). Whoever redeems it first, from
anywhere that reaches the issuer, gets the node id and role it names, and the
theft shows only when the real machine is refused. For a core machine that
is the control plane: its Raft token, every tenant's signing-key seeds (T24)
and the cluster-admin token (T25). The machine's keys are software keys in
files until M3, so a copied disk or a reused key is a working identity until
the next renewal.

## What it does

- **Binds a core token to one TPM.** The operator gives the expected
  endorsement key (EK) when making a core token, as its SHA-256. The issuer
  redeems the token only for a machine that proves it holds that EK's TPM.
  A stolen token is useless without the machine.
- **Checks what booted.** The machine quotes PCR 11, 12 and 13 under a fresh
  nonce. PCR 11 is the UKI as the systemd stub measures it: the kernel, its
  command line with the root hash, and so the whole image. PCR 12 and 13
  must be at their initial value: no override or extension was loaded
  ([image.md, The ESP](image.md#the-esp-is-input-to-the-stub)). The issuer
  accepts only PCR 11 values on its list of allowed images.
- **Makes the cluster key TPM-resident.** The join creates the machine's
  cluster key in the TPM under the endorsement hierarchy, non-duplicable, and
  the TPM certifies it with the attestation key (AK). The issuer records it
  with the node. From then on every renewal needs a signature from that key
  (join.md, "From M3"), so a service key copied off the machine cannot renew
  past its 24 hours.

## What it does not do

- **It does not authenticate the issuer to the machine.** The machine still
  trusts the issuer root fingerprint in its config partition. A rewritten
  config makes the machine join someone else's cluster; attestation tells
  our issuer nothing about it, and that machine holds none of ours. Verified
  boot (S13) is what keeps the config partition's reader honest.
- **It does not protect service keys at rest.** Felix and felixd load PEM
  files. Encryption at rest (S16) does that, at M3.
- **It does not cover storage and worker machines in M2.** Their tokens stay
  bearer tokens; the same steps apply to them once the image's TPM drivers
  and a measured UKI are in every release (M3).
- **It does not trust any TPM.** A genuine TPM from any vendor is not enough:
  the EK the operator pinned is.

## The exchange, with attestation

The join's messages ([join.md](join.md#the-exchange-with-the-issuer)) gain
two steps for a token whose record holds an EK. Every other token takes the
exchange as it is.

1. **Join**: unchanged.
2. **Challenge**: the nonce, as today, plus `attest = true`.
3. **Endorse**, machine to issuer: the EK's public area, its certificate from
   the TPM's NV index if it has one, and the public area of a new AK, a
   restricted signing key (ECC P-256) the join creates under the endorsement
   hierarchy.
4. **Activate**, issuer to machine: the issuer checks `SHA-256(EK public)`
   against the token's pinned value, then runs `MakeCredential` for the AK's
   name with a fresh 32-byte secret, encrypted to the EK. Only the TPM that
   holds both keys can open it.
5. **Proof**, machine to issuer: as today, plus
   - the secret, from `ActivateCredential`;
   - a `TPM2_Quote` by the AK over PCR 11, 12 and 13, with the qualifying
     data `SHA-256("ninelives-attest-v1" || exporter || nonce || token id)`,
     so the quote is bound to this TLS session and this redemption;
   - the cluster key's public area and its `TPM2_Certify` by the AK, which
     says the key is in this TPM, fixed to it and not duplicable.
6. **Issued** or **Refused**: the issuer checks, in order, the secret, the
   quote's signature and qualifying data, PCR 12 and 13 at their initial
   values, PCR 11 in its allowed set, and the certify's attributes. Any
   failure is `token_refused`, the token is spent, and the issuer raises an
   alert with the step that failed. On success the registry records the EK
   hash, the AK and the cluster key with the node.

The core role's operator approval ([join.md](join.md#the-exchange-with-the-issuer))
still applies after these checks, and shows the PCR 11 value and which
allowed image it matched.

## Allowed images

The issuer keeps a list of allowed PCR 11 values. Until images are signed
(M3), the build computes each UKI's expected PCR 11 with `systemd-measure`
and publishes it beside the `.efi` output; an operator adds a value to the
issuer's list with an Admin command, which shows the image it came from.
From M3 the list is replaced by the offline-signed expected PCR 11 values
the image design already plans (image.md, "PCR policy key"), and the issuer
checks the signature instead of a list.

An image update changes PCR 11. A machine already joined does not attest
again until it renews (below), so an operator adds the new image's value
before rolling it out, and removes old values once no machine runs them.

## Renewal

A core machine's renewal message gains a signature by its TPM-resident
cluster key over the renewal's own nonce. The issuer refuses a renewal
without it for a node registered with one. A quote is not required at
renewal in this slice; adding PCR 11 to renewal is the M3 step that makes an
updated image re-attest.

## Changes this needs elsewhere

| Where | Change | Owner |
|---|---|---|
| Kernel | `CONFIG_TCG_TPM`, `CONFIG_TCG_CRB` and `CONFIG_TCG_TIS` (x86_64), `CONFIG_TCG_TIS` over the platform's interface (aarch64), built in, no modules (S2) | kernel policy and fragments |
| Image | The UKI's expected PCR 11 as an output; the join's uid in the `tss` group for `/dev/tpmrm0`, and only the join's | image build, `users.toml` |
| Init | `/dev/tpmrm0` in the join's and the renewal helper's Landlock rules only | init config |
| Join | The TPM steps above, behind a small TPM 2.0 command encoder (below) | join |
| Issuer | The checks above, the EK pin on Make token, the allowed-images list and its Admin commands, the registry columns | issuer |
| CI | swtpm beside qemu for the core boot test, with a CI-only EK CA | ci.yml, `tools/boot.sh` |
| Threat model | T5 and T71 gain this mitigation for core joins; the stolen-token and copied-key rows for core machines move from gap to built when it ships | threat-model.md |

## The TPM code

The join speaks TPM 2.0 commands to `/dev/tpmrm0` itself, through a small
encoder and decoder for the commands it needs (CreatePrimary, Create, Load,
ReadPublic, NV_Read, StartAuthSession and PolicySecret for the EK's policy,
ActivateCredential, Quote, Certify, FlushContext), in safe Rust. The issuer
uses the same crate to parse `TPMS_ATTEST` and public areas, verifies with
the P-256 code it has, and computes `MakeCredential` in software against the
EK's public key (ECDH, KDFe, AES-128-CFB and an HMAC, from the TPM
specification), so it needs no TPM of its own. Both parsers take input from the other side, so
the crate gets a fuzz target in CI like the join's other parsers (#271).

Not `tss-esapi`: it wraps the C TSS libraries, which would add a C stack
with its own parsers to the join and the issuer, against 0005's preference
for safe Rust. Not a TPM daemon (`tpm2-abrmd`): the kernel's resource
manager (`/dev/tpmrm0`) does what the join needs.

## Invariants

- **A1.** A core token whose record holds an EK hash is redeemed only by a
  machine that activates a credential encrypted to that EK.
- **A2.** The issuer signs a core certificate only after a quote by the
  activated AK, whose qualifying data names this TLS session, this nonce and
  this token.
- **A3.** PCR 11 is in the allowed set and PCR 12 and 13 are at their initial
  values in that quote.
- **A4.** The node's cluster key is certified by the AK as fixed to the TPM,
  and renewals for the node require its signature.
- **A5.** An EK already registered to a live node is refused for another node
  until that node is revoked.

## Failure modes

| What | What happens | Why |
|---|---|---|
| The machine has no TPM, or the kernel sees none | The join cannot answer the Endorse step; `token_refused`, alert | A core token with an EK pin was meant for a machine with that TPM |
| The EK differs from the pin | `token_refused` before any credential is made, alert naming the token | A token used on another machine is the theft this exists for |
| PCR 11 is not on the list | `token_refused`, alert with the value | An image the operator has not allowed, or a modified one |
| PCR 12 or 13 changed | `token_refused`, alert | Something was loaded beside the UKI |
| A quote from another session | The qualifying data does not match; `token_refused` | A recorded quote cannot be replayed |
| The TPM is slow | Each command has a 10 s budget inside the run's 300 s; a timeout is a retry (exit 75) | Firmware TPMs can take seconds for key creation |
| The operator rolls out an image before allowing it | Joins of new core machines on it are refused; running machines are unaffected until M3 adds re-attestation at renewal | Visible in the alert, fixed by one Admin command |

## Test plan

| What | Proves | Where |
|---|---|---|
| A core join under swtpm with the pinned EK and an allowed image | A1 to A4 | qemu boot test with swtpm |
| The same token on a second swtpm instance | A1 | qemu, negative |
| An image built with one extra command-line word | A3 | qemu, negative |
| A quote captured from one run, replayed in another | A2 | issuer unit test |
| A cluster key created without `fixedTPM` | A4 | issuer unit test on Certify |
| A second node with a registered EK | A5 | issuer unit test |
| Every TPM structure decoder | No panics, bounded allocation | fuzz target in CI |

## Slices

1. This design, and the kernel and image changes (TPM drivers, PCR 11
   output), owned by the kernel and image work.
2. The TPM crate with its fuzz target.
3. swtpm in CI's qemu boots, with a CI-only EK CA.
4. The join's Endorse, Activate and Proof steps.
5. The issuer's checks, the EK pin, the allowed-images list and the Admin
   commands.
6. Renewal signed by the cluster key.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether to also accept any EK whose certificate chains to a listed manufacturer CA, for sites that cannot read EKs in advance, at the cost of A1 becoming "a genuine TPM" | Gabriel | Before slice 5 |
| How an issuer machine attests at the ceremony and on later starts, since issuer machines are not joined | Gabriel, with the issuer's ceremony design | Before slice 5 |
| Where clouds' vTPM EKs come from (each cloud's API) | With M5's cloud images | M5 |
