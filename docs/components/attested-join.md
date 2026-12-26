# Attested join

A core machine's join, checked by the issuer against the machine's TPM: that
the machine is the one the operator meant, that it booted a NineLives image
the cluster allows, and that its cluster key cannot leave it. Tracked in
[#268](https://github.com/GetFelix/ninelives/issues/268).

Status: designed here, partly built. The TPM structures and the issuer's
quote and certify checks are `join/src/tpm.rs`; the join's TPM commands
(EK, AK, cluster key, PCR read, quote, certify, ActivateCredential) are
`join/src/tpm/command.rs`; MakeCredential for an ECC EK is
`issuer/src/credential.rs`; the event log's replay to PCR 4 is
`join/src/tpm/eventlog.rs`; the kernel's TPM drivers are built in
(`kernel/fragments/common.config`); on a first boot the init gives the join
the device and a copy of the event log (`init/src/tpm.rs`). The version 2
messages are `join/src/wire.rs`,
and the join's steps (Endorse, Activate, the Proof's evidence, the AK and
cluster key kept for retries) are `join/src/attest.rs` and the exchange;
the join sends version 2 when `/dev/tpmrm0` opens. The issuer's side is
`issuer/src/join.rs` (the Endorse, the credential, step 6's checks), with
the EK pin and the allowed images in its registry and Admin commands. Not
built: swtpm in CI's boots, the kernel and image changes, the EK
certificate from NV, an RSA EK, and renewal by the cluster key. It pulls part of M4's measured boot
([image.md](image.md#rollback), [#9](https://github.com/GetFelix/ninelives/issues/9))
forward for the core role, and adds the steps below to the
[join](join.md#the-exchange-with-the-issuer) and the
[issuer](issuer.md). Storage and worker roles join as today until M4.

## Why

A join token is a bearer secret, not bound to hardware
([join.md, The token](join.md#the-token)). Whoever redeems it first, from
anywhere that reaches the issuer, gets the node id and role it names, and the
theft shows only when the real machine is refused. For a core machine that
is the control plane: its Raft token, every tenant's signing-key seeds (T24)
and the cluster-admin token (T25). The machine's keys are software keys in
files until M4, so a copied disk or a reused key is a working identity until
the next renewal.

## What it does

- **Binds a core token to one TPM.** The operator gives the expected
  endorsement key (EK) when making a core token, as its SHA-256. The issuer
  redeems the token only for a machine that proves it holds that EK's TPM.
  A stolen token is useless without the machine.
- **Checks what booted, as far as the firmware can say.** The machine
  quotes PCR 4, 11, 12 and 13 under a fresh nonce and sends the firmware's
  event log. PCR 4 is extended by the firmware, before the UKI runs, with
  the Authenticode hash of every EFI application it starts. The issuer
  replays the log to the quoted PCR 4 and requires the applications to be
  exactly an allowed image's: its UKI, then the kernel inside it, which the
  stub loads through the firmware. PCR 11 is what the systemd stub measures inside that
  UKI: the kernel and its command line with the root hash. PCR 12 and 13
  must be at their initial value: no override or extension was loaded
  ([image.md, The ESP](image.md#the-esp-is-input-to-the-stub)). PCR 11
  alone is not enough: the stub extends it, not the firmware, so a loader
  of someone's own could extend PCR 11 with an allowed image's published
  values and leave 12 and 13 alone. PCR 4 shows that loader. This trusts
  the firmware to measure honestly; until Secure Boot with only NineLives'
  keys (M4, S13), a machine whose firmware was replaced can still lie, so
  before M4 this pins the machine firmly and the image only as far as its
  firmware is honest.
- **Makes the cluster key TPM-resident.** The join creates the machine's
  cluster key in the TPM under the endorsement hierarchy, non-duplicable, and
  the TPM certifies it with the attestation key (AK). The issuer records it
  with the node. From then on every renewal needs a signature from that key
  (join.md, "From M4"), so a service key copied off the machine cannot renew
  past its 24 hours.

## What it does not do

- **It does not authenticate the issuer to the machine.** The machine still
  trusts the issuer root fingerprint in its config partition. A rewritten
  config makes the machine join someone else's cluster; attestation tells
  our issuer nothing about it, and that machine holds none of ours. Verified
  boot (S13) is what keeps the config partition's reader honest.
- **It does not protect service keys at rest.** Felix and felixd load PEM
  files. Encryption at rest (S16) does that, at M4.
- **It does not cover storage and worker machines in M2.** Their tokens stay
  bearer tokens; the same steps apply to them once the image's TPM drivers
  and a measured UKI are in every release (M4).
- **It does not trust any TPM.** A genuine TPM from any vendor is not enough:
  the EK the operator pinned is.
- **It does not stop someone on the TPM's bus.** Whoever holds the opened
  machine (X7) and sits between the CPU and a discrete TPM can keep back
  what the firmware measures and extend PCRs with an allowed image's values
  instead, and the TPM quotes them. The keys still cannot leave the TPM. The
  kernel's own HMAC sessions (`TCG_TPM2_HMAC`) would not help: they cover
  neither the firmware's commands nor those sent through `/dev/tpmrm0`.

## The exchange, with attestation

The join's messages ([join.md](join.md#the-exchange-with-the-issuer)) gain
two steps for a token whose record holds an EK. Every other token takes the
exchange as it is.

1. **Join**: unchanged.
2. **Challenge**: the nonce, as today, plus `attest = true`.
3. **Endorse**, machine to issuer: the EK's public area, its certificate from
   the TPM's NV index if it has one, and the public area of the AK, a
   restricted signing key (ECC P-256) the join creates under the endorsement
   hierarchy. The EK is the TCG's default template L-1 (RSA 2048) or L-2
   (ECC P-256), read from the TPM's persistent handle or created from the
   template; the pin is the SHA-256 of its public area, whichever it is.
4. **Activate**, issuer to machine: the issuer checks `SHA-256(EK public)`
   against the token's pinned value, and that the AK's public area has
   `restricted`, `sign`, `fixedTPM`, `fixedParent` and
   `sensitiveDataOrigin` set and `decrypt` clear, so only the TPM can have
   made it and it can sign only what the TPM itself produced. Then it runs
   `MakeCredential` for the AK's name with a fresh 32-byte secret,
   encrypted to the EK: RSA-OAEP for an RSA EK, ECDH for an ECC one. Only
   the TPM that holds both keys can open it.
5. **Proof**, machine to issuer: as today, plus
   - the secret, from `ActivateCredential`;
   - a `TPM2_Quote` by the AK over PCR 4, 11, 12 and 13 in the SHA-256
     bank, with the qualifying data
     `SHA-256("ninelives-attest-v1" || exporter || nonce || token id)`, so
     the quote is bound to this TLS session and this redemption;
   - the firmware's event log, for PCR 4;
   - the cluster key's public area and its `TPM2_Certify` by the AK, which
     says the key is in this TPM, fixed to it and not duplicable.
6. **Issued** or **Refused**: the issuer checks, in order:
   1. the secret;
   2. the quote's and the certify's `TPMS_ATTEST`: the `TPM_GENERATED`
      magic, the type (`TPM_ST_ATTEST_QUOTE`, `TPM_ST_ATTEST_CERTIFY`), the
      signature by the AK, and the qualifying data;
   3. the quote's selection: exactly PCRs 4, 11, 12 and 13, SHA-256 bank,
      and its digest against the PCR values sent;
   4. the event log replays to PCR 4; every event for PCR 4 is an EFI
      application or one of the fixed values firmware measures there (the
      quote covers digests and not event types, so a loader could be called
      something else); and the applications, in order, are exactly an
      allowed image's;
   5. PCR 12 and 13 at their initial values, PCR 11 in the allowed set for
      that UKI;
   6. the cluster key's attributes in the certify (`fixedTPM`,
      `fixedParent`, `sensitiveDataOrigin`, `sign`, not `decrypt`).

   An EK that does not match the pin is refused and alerted, and the token
   is not spent: with the EK pinned, a thief with the wrong TPM cannot use
   it, so spending it would only let the thief burn the real machine's
   token. Any later failure, with the pinned EK, is `token_refused` with
   the token spent, since the right TPM failing a check is either an
   image the operator has not allowed or the machine itself under attack;
   the issuer raises an alert with the step that failed. On success the
   registry records the EK hash, the AK and the cluster key with the node.

The exchange's messages are version 2 with the layouts
[below](#version-2-layouts): version 1 refuses unknown tags, so the new steps
cannot be added to it. A join with a token that holds no EK may use either
version.

**Retries.** A core join retries while it waits for approval, and a
different key set on a retry blocks the token (join.md). So the AK and the
cluster key are created once, on the first run, and their public and
private areas (wrapped by the TPM, useless off it) are kept under
`$DATA/join/pending` beside the service keys. A retry loads them and
runs the whole exchange again: the same AK, a fresh secret to activate, and
a new quote over the new nonce. Once the join succeeds the AK's file goes;
the cluster key's stays for renewals (slice 6). The fingerprint the operator compares at approval
covers the cluster key as well as the service keys.

The core role's operator approval ([join.md](join.md#the-exchange-with-the-issuer))
still applies after these checks, and shows the PCR 11 value and which
allowed image it matched.

## Version 2 layouts

Frames and records are [join.md's](join.md#the-exchange-with-the-issuer). Hello stays at
version 1; the machine picks the exchange with Join's version. TPM structures
are the bytes the TPM gives, without their `TPM2B` length.

| Message | Type | Version 2 adds or carries |
|---|---|---|
| Join | 2 | Tag 2, the version, is `2` |
| Challenge | 3 | Tag 5: `attest`, the byte `1`, or absent |
| Proof | 4 | Tag 3: the activated secret, 32. Tag 4: the quote's `TPMS_ATTEST`, up to 2048. Tag 5: its `TPMT_SIGNATURE`, up to 256. Tag 6: PCRs 4, 11, 12 and 13 in that order, 128. Tag 7: the event log's Spec ID event and PCR 4's events, up to 32 KiB. Tag 8: the cluster key's `TPMT_PUBLIC`, up to 1024. Tag 9: its certify's `TPMS_ATTEST`, up to 2048. Tag 10: that `TPMT_SIGNATURE`, up to 256. All of 3 to 10, or none |
| Endorse | 16 | Tag 2: the EK's `TPMT_PUBLIC`, up to 1024. Tag 3: the AK's, up to 1024. Tag 4: the EK's certificate, up to 4096, or absent |
| Activate | 17 | Tag 2: the credential (`TPM2B_ID_OBJECT`), up to 1024. Tag 3: the encrypted secret (`TPM2B_ENCRYPTED_SECRET`), up to 1024 |

A version 1 Join is never answered with `attest`, and a Proof carries tags 3
to 10 only after an Activate.

- **An older issuer.** An issuer that only knows version 1 answers a
  version 2 Join with `bad_request`. A join that sent version 2 and gets
  `bad_request` before any Challenge takes it as that older issuer: the
  token is untouched, so the run says on the console to upgrade the issuer,
  waits a minute and exits 75, and the machine joins once the issuer is
  upgraded. It does not fall back to version 1, which would join a machine
  built to attest without attestation. A `bad_request` after the Challenge
  stays permanent, as in version 1.
- **The event log** is the firmware's log with only its Spec ID event and
  PCR 4's events, so the Proof fits a frame. The join drops the other
  PCRs' events, which nothing checks; the replay to the quoted PCR 4 still
  holds the kept events to the TPM.
- **Qualifying data** for the quote and the certify is
  `SHA-256("ninelives-attest-v1" ‖ exporter ‖ nonce ‖ token id)`, with the
  Proof's 32 bytes of exporter output, the Challenge's nonce and the token
  id, 99 bytes in all.
- **The approval fingerprint** for an attested core join is SHA-256 over
  the kinds and public keys as join.md has it, then the byte `7` and the
  cluster key's `TPMT_PUBLIC`; Approve takes its first 16 bytes, as the
  console shows them.

A message out of this order, or a version 2 field in a version 1 exchange,
is the other side breaking the protocol: permanent on the join's side,
`bad_request` on the issuer's.

## Allowed images

The issuer keeps a list of allowed images, each the Authenticode hashes of the
EFI applications its boot starts and its expected PCR 11. The applications are
the UKI and, if the stub loads it with the firmware's `LoadImage`, the kernel
in its `.linux` section, which the firmware then measures as well. systemd
255's stub does (tried with OVMF and swtpm); the pinned one is checked in the
qemu boot test of slice 3. Until images are signed (M4), the build computes
both and publishes them beside the `.efi` output. PCR 11 is computed for
the stub's own measurements only, with no boot phase strings, since our
init never runs `systemd-pcrphase` and nothing extends PCR 11 after the
stub. An operator adds an image to the issuer's list with an Admin command,
which shows the image it came from.
From M4 the list is replaced by the offline-signed expected PCR 11 values
the image design already plans (image.md, "PCR policy key"), and the issuer
checks the signature instead of a list.

An image update changes PCR 11. A machine already joined does not attest
again until it renews (below), so an operator adds the new image's value
before rolling it out, and removes old values once no machine runs them.

**Issuer layouts.** Decided, in [issuer.md](issuer.md#admin-commands)'s
Admin wire and the registry's entry encoding:

- **The EK pin.** Make token takes tag 7, optional, the EK's pin: 32
  bytes, the SHA-256 of its `TPMT_PUBLIC`. Only a core token takes one; on
  another role the command is refused. TokenMade keeps it as tag 10, after
  its time, so entries written before it still read.
- **Allow image**, Admin command 16: tag 3 the UKI's Authenticode SHA-256,
  tag 4 its expected PCR 11, 32 bytes each, tag 5 a name for it, 1 to
  64 bytes of visible ASCII, which the build's output names, and tag 6,
  optional, the Authenticode SHA-256 of the kernel in its `.linux`
  section, where the stub loads it through the firmware, which measures it
  as a second application. Done, also if the same image is allowed already
  with the same PCR 11 and kernel; refused if it is allowed with another
  PCR 11 or another kernel (or none), or if 64 images are allowed already.
  Written as ImageAllowed, entry type 17: the UKI, PCR 11 and name, the
  operator, the time, and tag 7 the kernel where there is one. An image
  matches a join only when the log's applications are exactly its UKI, or
  its UKI then its kernel where it has one.
- **Remove image**, Admin command 17: tag 3 the UKI's hash. Done, also if
  it was removed already; not found if it was never allowed. Written as
  ImageRemoved, entry type 18: the hash, the operator and the time.
- **List** gains table 4, images, keyed by the UKI's hash. Its rows are of
  kind 7, since kind 4 is an alert's, and hold the hash, PCR 11, the
  name and, as tag 4, the kernel's hash where there is one.
- **Joined** for an attested join gains tag 8, the EK's pin, and tag 9, the
  cluster key's `TPMT_PUBLIC`, so renewal (slice 6) can check the cluster
  key's signature, and A5 can find a live node holding the same EK.
- **Held** for an attested core join gains tag 5, after its time, the
  cluster key's `TPMT_PUBLIC`, so the fingerprint an operator approves is
  the attested one, and a retry with another cluster key is a second key
  set, which blocks the token as another service key would.
- **A failed check** after the EK matched spends the token: an
  AttestationFailed entry, type 19, holds the token, the check's number
  (0 for the AK at the Endorse, then 1 to 6 from step 6) and the time, and
  closes the token as Blocked does, without needing a held redemption.
  Alert 11, `attestation`, follows, with the token id in hex as its
  subject. An EK that differs from the pin writes only alert 12,
  `ek_mismatch`, with the token id, and the token stays open; so does a
  version 1 Join for a token that holds a pin, which alert 12 also names.
- **Timing.** The Endorse is read within the connection's 60 seconds
  per message, since a slow TPM may take many seconds to make the AK and
  the cluster key on the first run. The Proof's 30-second window (check 7)
  starts again at the Activate.
- **An EK the issuer cannot use.** MakeCredential is built for an ECC
  P-256 EK, TCG template L-2. An EK of another shape that matches its pin
  is answered `bad_request` and the token stays open, since the machine is
  the right one and the issuer is what lacks.
- **A5** is checked at the Endorse: an EK pin in the Joined of a node
  that is not revoked, other than this token's node, refuses the join with
  alert 12, and the token stays open.

## Renewal

A core machine joined with attestation proves at each renewal that it
still holds its TPM: the Renew carries a signature by the TPM-resident
cluster key, and the issuer refuses a renewal without it for a node
registered with one. A quote is not required at renewal in this slice;
adding PCR 4 and 11 to renewal is the M4 step that makes an updated image
re-attest.

**Renewal layouts.** Decided for slice 6:

- **What is signed.** `SHA-256("ninelives-renew-tpm-v1" ‖ exporter)`, with
  the Renew connection's 32 bytes of exporter output (label
  `EXPORTER-ninelives-renew`), the same output each entry's signature
  covers. The exporter binds the signature to this TLS session, which the
  node's current certificate opened, so a signature cannot be replayed on
  another connection or by another node. The label keeps it apart from
  every other use of the key.
- **Renew** gains tag 4, the cluster key's `TPMT_SIGNATURE` over that
  digest, ECDSA with SHA-256, 1 to 256 bytes, once, after the entries and
  their signatures (tags 2 and 3).
- **The issuer** verifies it with the cluster key that the node's Joined
  recorded (tag 9). A node joined with attestation whose Renew has no tag 4,
  or one that does not verify, is refused as `token_refused` with alert 11
  (`attestation`), subject the node, and nothing is signed. A Renew with tag
  4 from a node with no cluster key is a bad request. A node joined without
  attestation renews as before.
- **No new state.** The issuer keeps no counter or nonce for this: the
  exporter is fresh per connection, and the rate limit on renewals already
  bounds how often a node asks.

**Who opens the TPM.** One small service, `nl-tpm`, core machines only, at
a uid and gid of its own, is the only process that opens `/dev/tpmrm0`
after the join; the join opens it during the join only. On every boot after
the first, the init gives the device to `nl-tpm`'s gid the way it gives it
to the join's on a first boot ([How the join reaches the TPM](#how-the-join-reaches-the-tpm)).

- **Its key.** On success the join moves the cluster key's wrapped blob from
  `join/pending/cluster-key` to `$DATA/tpm/cluster-key`, mode 0440, before
  it removes anything else, so a run stopped in between does it again. The init
  makes `$DATA/tpm` owned by the join's uid with `nl-tpm`'s gid, setgid,
  2750, so the join can write there once and the file takes `nl-tpm`'s group.
  `tpm` becomes a reserved name beside `join`, so no service takes it as
  its `state_dir`.
  The blob is wrapped by the TPM and useless off it, so its file mode only
  keeps other services from using it on this machine. `nl-tpm` reads it at
  start and loads the key under the EK.
- **Its socket.** `/run/ninelives/tpm/sign`, a stream socket in a directory
  that `nl-tpm` owns, 0755, the socket 0666. Access is checked by the
  caller's uid, read with `SO_PEERCRED`: only the uids of the config's
  renewal helpers (`renews`) are answered, since each helper runs at its own
  service's uid and no group can hold them all (the init sets no
  supplementary groups). The list is `nl-tpm`'s `--callers` argument in its
  service entry, which `init check` holds to exactly the uids of the renewal
  helpers that run on core machines, so the init's config stays the one place
  it is written.
- **Its one request.** The caller sends the 32 bytes of exporter output and
  nothing else; `nl-tpm` builds the digest itself and answers with a 2-byte
  length and the `TPMT_SIGNATURE`, or a single zero byte for a refusal. It
  never signs a digest it did not build, so the key signs nothing but
  renewal proofs, though the key itself, not being restricted, could. One
  request per connection, at most one signature a second for each helper,
  so a looping one neither keeps the TPM busy nor keeps the other services
  from renewing. A caller that is not a helper is turned away before
  anything it sends is read, since anyone may connect and connections are
  answered one at a time.
- **No cluster key.** On a machine that joined without attestation it makes
  no socket and waits to be stopped, since the init restarts a service that
  exits.
- **Its profile.** [`images/seccomp/tpm.toml`](../../images/seccomp/tpm.toml),
  recorded from `nl-tpm` signing against swtpm ([init design](init.md#service-profiles)):
  Unix stream sockets only, the caller's `SO_PEERCRED`, the device's reads
  and writes and no `ioctl` but `FIONBIO`, no TCP and no file writes.

A compromised `nl-tpm` can sign renewals for this machine's own identity,
which the machine already holds, and extend PCRs, which makes the next
attestation fail: a denial, not a forgery. A compromised renewal helper can
ask for a signature over any 32 bytes, so also over the exporter of a
session that a stolen certificate's holder opened elsewhere. `nl-tpm` cannot
tell the two apart. What the signature proves is that this machine, with
its TPM, took part in the renewal, so a certificate copied off it is
renewed no longer than something of the attacker's still runs on it.

**At M4.** image.md seals the machine's cluster key under a PCR 11 policy
with a minimum version (Rollback). Here the key has no policy, so any OS
booted on that machine can ask the TPM to sign a renewal. At M4 the key
gets the same policy: `PolicyAuthorize` with the PCR policy key over PCR 4
and 11, and the NV counter for the minimum version, so only an allowed,
current image on this machine can use it.

## How the join reaches the TPM

Two things on a booted machine belong to root and nothing else, and the
join runs at its own uid after the privilege drop:

- **`/dev/tpmrm0`**, which devtmpfs makes `root:root 0600`. In boot step
  5 the init opens it with `O_PATH | O_NOFOLLOW`, checks that it is a
  character device whose number matches `/sys/class/tpmrm/tpmrm0/dev`, and
  sets its owner and group and then its mode to 0660, through the fd: the
  owner and group with `fchownat` and `AT_EMPTY_PATH`, and the mode through
  the fd's `/proc/self/fd` link, since `fchown` and `fchmod` refuse an
  `O_PATH` fd. The device is never opened for reading or writing, so the
  init holds no TPM session. Who gets it (`tpm::access`):
  - On a first boot (no `$DATA/join/role`) with a join: group the join's
    own gid, owner `nl-tpm`'s uid, or root's with no `nl-tpm`. `nl-tpm` is
    role-gated, so on a first boot it starts once the join exits 0, in the
    same boot, when PID 1 has already dropped the privilege to change the
    device; the owner is the second slot that lets both reach it.
  - On any other boot, with `nl-tpm`: group `nl-tpm`'s, and root stays the
    owner, who alone could open the device to others.
  - Otherwise it stays `root:root 0600`.

  There is no shared `tss` group: the init sets no supplementary groups
  and `init check` gives every gid to one service, so the device's owner
  and group are the only two slots, and the join, which never runs again
  after it succeeds (T71), holds one only on its own boot.
  `/dev/tpm0`, the raw device without the resource manager, stays
  `root:root 0600`: nothing uses it. A machine with no TPM has no
  `/dev/tpmrm0`: the launcher leaves the device's Landlock rule out, and
  the join sends version 1 (above).
- **The firmware's event log**, `/sys/kernel/security/tpm0/binary_bios_measurements`,
  which securityfs makes `root:root 0440`. Right after the device is given,
  and only then, so securityfs is never mounted on a machine with no TPM,
  the init mounts securityfs read-only, reads the log (at most 256 KiB, the
  join's own bound), unmounts securityfs again, and writes the log to
  `$DATA/join/eventlog` (`nl-join`, group init like the rest of
  `$DATA/join`, 0440) under another name, synced, then renamed into place,
  all before any service runs. The join reads that file. A log over
  256 KiB, or none, leaves no file (one an unfinished earlier first boot
  left is removed), and an attested join stops with the reason on the
  console. A failed unmount is the step's failure and nothing is written.

Copying the log, not mounting securityfs for the join, keeps securityfs
unmounted after boot, as it is today: it holds lockdown and the LSMs'
files, which no service needs. The copy is the bytes the firmware logged,
and the issuer replays it against the PCR 4 the TPM quoted, so a changed
copy fails check 4 rather than passing. Turned down: setting the
securityfs file's owner, which leaves securityfs mounted, and giving the
join `CAP_DAC_READ_SEARCH`, which reaches every file on the machine.

## Changes this needs elsewhere

| Where | Change | Owner |
|---|---|---|
| Kernel | `CONFIG_TCG_TPM`, `CONFIG_TCG_CRB` and `CONFIG_TCG_TIS` (x86_64), `CONFIG_TCG_TIS` over the platform's interface (aarch64), built in, no modules (S2) | kernel policy and fragments |
| Image | The UKI's Authenticode hash and expected PCR 11 as outputs; no new group: the device goes to the join's or `nl-tpm`'s own gid | image build |
| Init | Built: in step 5, `/dev/tpmrm0` to the join and `nl-tpm` on a first boot and to `nl-tpm` after, 0660, and on a first boot the event log copied to `$DATA/join/eventlog` ([How the join reaches the TPM](#how-the-join-reaches-the-tpm)), each recorded (`tpm device`, `event log`) and neither stopping boot (`init/src/tpm.rs`); `/run/ninelives/tpm` for `nl-tpm` (`runtime.rs`); `init check` holds `nl-tpm` to a long-running core service whose `--callers` are exactly the renewal helpers' uids. Not built: `/dev/tpmrm0` in the join's and `nl-tpm`'s Landlock rules only; `nl-tpm` in the image's config | init, init config |
| Join | The TPM steps above, behind a small TPM 2.0 command encoder (below); messages version 2; the AK and cluster key kept under `join/pending`; the event log read from `$DATA/join/eventlog` | join |
| `nl-tpm` | Signs `SHA-256("ninelives-renew-tpm-v1" ‖ exporter)` with the cluster key for the renewal helpers' uids, nothing else ([Renewal](#renewal)) | new, small |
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
- **A3.** In that quote, PCR 4 replays from an event log whose EFI
  applications are exactly an allowed image's and which holds no event it
  cannot name, PCR 11 is that image's allowed value, and
  PCR 12 and 13 are at their initial values. Before Secure Boot this holds
  only as far as the firmware measures honestly.
- **A6.** The AK is a restricted signing key made in the TPM, and every
  quote and certify is `TPM_GENERATED` by it.
- **A4.** The node's cluster key is certified by the AK as fixed to the TPM,
  and renewals for the node require its signature.
- **A5.** An EK already registered to a live node is refused for another node
  until that node is revoked.

## Failure modes

| What | What happens | Why |
|---|---|---|
| The machine has no TPM, or the kernel sees none | The join cannot answer the Endorse step; `token_refused`, alert | A core token with an EK pin was meant for a machine with that TPM |
| The EK differs from the pin | Refused before any credential is made, alert naming the token; the token is not spent | A token used on another machine is the theft this exists for, and spending it would let the thief burn it |
| PCR 11 is not on the list | `token_refused`, alert with the value | An image the operator has not allowed, or a modified one |
| A loader of someone's own extends PCR 11 with an allowed image's values | PCR 4's event log shows the loader, not an allowed UKI; `token_refused`, alert | The firmware measures what it starts before the stub runs |
| The AK is not restricted or not made in the TPM | Refused at Activate, before a credential is made | Such a key could sign a made-up quote |
| PCR 12 or 13 changed | `token_refused`, alert | Something was loaded beside the UKI |
| A quote from another session | The qualifying data does not match; `token_refused` | A recorded quote cannot be replayed |
| The TPM is slow | Each command has a 10 s budget inside the run's 300 s; a timeout is a retry (exit 75) | Firmware TPMs can take seconds for key creation |
| The operator rolls out an image before allowing it | Joins of new core machines on it are refused; running machines are unaffected until M4 adds re-attestation at renewal | Visible in the alert, fixed by one Admin command |

## Test plan

| What | Proves | Where |
|---|---|---|
| A core join under swtpm with the pinned EK and an allowed image | A1 to A4 | qemu boot test with swtpm |
| The same token on a second swtpm instance | A1 | qemu, negative |
| An image built with one extra command-line word | A3 | qemu, negative |
| A quote captured from one run, replayed in another | A2 | issuer unit test |
| A cluster key created without `fixedTPM` | A4 | issuer unit test on Certify |
| A loader that extends PCR 11 itself with an allowed image's values, with its event in the log as it is and with another type | A3 | qemu with swtpm, negative |
| An AK without `restricted`, without `fixedTPM`, or with `decrypt`; a quote that is not `TPM_GENERATED`, of the wrong type, the wrong bank or the wrong PCR selection | A6 | issuer unit tests |
| A core join that waits for approval and retries three times | Same AK and cluster key each time; the token is not blocked | qemu with swtpm |
| An EK that differs from the pin | The token is not spent | issuer unit test |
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
6. Renewal signed by the cluster key: the layouts above, then the
   issuer's check (built: `tpm::check_renew_signature` and
   `issuer/src/renew.rs`), the join's move of the key to `$DATA/tpm` and the
   init's directory for it (built: `state::finish`, `init/src/data.rs`),
   `nl-tpm` (built: `tpmsign`, the `nl-tpm` binary and `command::sign`,
   checked against swtpm), the init's device, socket directory and
   `--callers` check for it, and the renewal helpers' request.
   The join's Landlock rule for `$DATA/tpm` comes with the join's place in
   the images.

## Open questions

| Question | Who decides | By when |
|---|---|---|
| Whether to also accept any EK whose certificate chains to a listed manufacturer CA, for sites that cannot read EKs in advance, at the cost of A1 becoming "a genuine TPM" | Gabriel | Before slice 5 |
| How an issuer machine attests at the ceremony and on later starts, since issuer machines are not joined | Gabriel, with the issuer's ceremony design | Before slice 5 |
| Where clouds' vTPM EKs come from (each cloud's API) | With M6's cloud images | M6 |
