# join

`nl-join`, a NineLives machine's first-boot join, in Rust
([#5](https://github.com/GetFelix/ninelives/issues/5)). The design is
[docs/components/join.md](../docs/components/join.md).

So far it has the config partition's reader and encoder, reading and zeroing
the partition through fd 3, the clock rules, and the run's files under
`$DATA` with the steps before and after the exchange, the exchange's frames
and every message, the machine's keys, step 8's checks on the issuer's
answer, the TLS connection to the issuer, the order of the exchange's
messages, the credential writes, and `nl-join`, the binary that runs them
in order. No image runs it yet.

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

## The partition and the clock

`sys::ConfigFd::take` takes fd 3 once, and only if it is a block device open
read-write; with no fd 3 the join fails closed. `partition::read` reads it
with `pread` alone (the join's seccomp filter allows no `ioctl`, so no size
query): exactly 1 MiB, then end of file, so a device of any other size, a
whole disk included, is refused. `partition::wipe` writes zeros in 64 KiB
pieces, `fdatasync`s, and reads the partition back to check every byte is
zero. Short transfers and `EINTR` are carried on.

`clock::ready` holds the join until `adjtimex` (read-only) reports the clock
synchronized and it reads no earlier than the image's build time; each wait
is a retry (exit 75) with nothing sent. `clock::cross_check` fails for good
when the issuer's time is more than 60 seconds from the local clock.

## Messages to and from the issuer

`records` splits a body into records and holds their order; the config
reader and the messages both use it, so there is one parser for both.
`wire::read_frame` reads one frame: a 4-byte length of 1 to 64 KiB, then
exactly that many bytes, never past it, with short reads and `EINTR`
carried on. `wire::Message` encodes and decodes Hello, Join, Challenge,
Proof, Issued, AwaitingApproval and Refused, in the layout join.md's "Message layout"
gives. Every message has one spelling: a frame that decodes must encode back
to the same bytes, which the tests check against every single-byte change
and truncation of each message, and random bodies. A Join's frame holds the
secret and is zeroed when dropped.

## The machine's keys

`keys` makes one ECDSA P-256 key per kind the Challenge asks for, with
`ring`, from `getrandom(2)` with flags 0 and no `/dev/urandom` fallback.
`prepare` is step 7: saved keys are used only if they are exactly the kinds
asked for, otherwise the run fails for good, since a second key set under
the same token is refused anyway. New keys are written to
`join/pending/keys`, mode 0600 in a 0700 directory, before the Proof can be
sent. `KeySet::sign` signs one kind's proof over the label, the TLS exporter
output, the nonce, the token id, the kind and the public key, each of a
fixed length. `KeySet::fingerprint` is what AwaitingApproval carries and the
console shows. Private keys are zeroed when dropped and never appear in
`Debug` output.

## Checking the issuer's answer

`answer::check` is step 8, before anything is written, held to every point
of join.md's "What the join checks in the answer". Any failure stops the
join for good, with its own line: the issuer's clock, the node id, role or
env values, the roots, or the certificates. The roots must match the
config's pins and be self-signed P-256 CAs valid now. Each leaf must hold
the key the join made for its kind, carry exactly that kind's EKUs, live at
most 24 hours and 5 minutes, and chain through exactly one intermediate to
the root 0008 names for its kind. The chain is checked with
`rustls-webpki`, the verifier `rustls` uses, on `ring` and ECDSA P-256 with
SHA-256 only. `der` is the small, strict reader that pulls out the fields
webpki leaves to the caller: the public key, the EKUs, the validity and
whether a certificate is a CA. The tests build their certificates by hand
(`testcert`) and try one bad answer for each check.

## The connection to the issuer

`tls::connect` opens one TCP connection to the first issuer address that
accepts, 10 seconds each, and runs the whole TLS 1.3 handshake before it
returns, so nothing is sent to an issuer that has not passed. rustls on
`ring`, with no TLS 1.2, no resumption and no early data. The only trust is
the config's pin: the issuer presents its leaf and its root, the root must
hash to the pin and be a self-signed P-256 CA valid now, and the leaf must
be signed by that root directly, name the config's issuer name, serve, and
be valid now. `Session` gives the exporter output a Proof signs and sends
and receives one message per frame. Any failure before the handshake ends
is a retry; a frame that does not read is the issuer breaking the protocol.
The tests run a real rustls server on loopback with one issuer that passes
and one for each way a fake or broken one could present itself.

## The exchange

`exchange::exchange` runs steps 6 to 8 on a connection that has passed
the issuer's checks: Hello and its time, the Join with the token, the
Challenge and its time, the keys for the kinds it names (only a role's
kinds), the Proof, then the answer. Issued must pass every step 8 check and
is saved as `join/pending/issued` before it returns, just after the pinned
issuer root, which step 9 installs and the answer does not carry. AwaitingApproval, only
for a core join, returns the join's own fingerprint for the console, after
checking the issuer's against it. Refused(`retry`) returns its delay; the
other refusals and any message out of turn are permanent. The tests script
an issuer through `Channel` and keep `$DATA` in memory: a join for each
role, each refusal at each point, each message out of turn, both clock
checks, the approval flow across two runs, and answers that fail their
checks.

## The credential writes

`install::load` reads what step 8 saved (the answer, the pinned issuer
root and, until step 10 removes them, the keys), and `install::install` is
step 9: each kind's key and certificate chain into its service's directory
under `credentials/` (`felixd`, `broker`, `control-plane`), the four roots
into `trust/`, then `join/env`. Every check comes before the first write:
the certificates are the role's kinds, each leaf holds its kind's key
(the saved one, or once those are gone, the one already installed), and the
env lines are well formed. `pem` writes the strict RFC 7468 form and reads
back only that form. The tests keep `$DATA` in memory: each role's files
and modes, a second run giving the same files, a run resumed after the keys
are removed, and saved state that is wrong in each way.

## The binary

`nl-join --data PATH [--join-env NAME[,NAME...]]` is `src/main.rs`. It takes
fd 3 before it opens anything else, so no other file can land on that
number when the init passed none, then opens `$DATA` and calls `run::run`.
Its arguments come from the image's init config: `--data` is the data
partition's mount, `--join-env` every name the image's services list in
`join_env` (left out when they list none), and `init check` holds both to
the config. A wrong argument exits 78 without writing `join/failed`, since
`--data` may be what is wrong.

`run::run` is steps 1 to 12 in order on a `Machine` (fd 3, the clock, the
network, sleeping and the output), so the tests run it whole on a fake
machine with a scripted issuer: a join for each role, a run resumed from a
saved answer with the config still there and with it already zero, each
config failure, a clock not yet trusted, an issuer that cannot be reached,
a requested retry, a core join held for approval and then joined, and a
refused token followed by a run that contacts nothing.

- An empty partition fails for good ("the config partition is empty"):
  cloud metadata comes in M5, and no image reads it until then. A partition
  that does not parse fails for good, as J9 says; one that is missing, not
  a block device or not 1 MiB too.
- A requested retry waits out its delay, or until 270 s into the run if
  that is sooner, then exits 75. The join's `run_timeout_s` is 300, so the
  run ends with its own status, not a kill.
- The image's build time, for the clock check, is `SOURCE_DATE_EPOCH` when
  the binary is built, never earlier than 2026-12-15. A value that is not a
  number of seconds stops the build.
- Output is one line per event on stderr, starting `nl-join: `. It never
  holds a config byte, the token or anything the issuer sent, apart from
  the clock's seconds and, for a core join, the join's own fingerprint.
- That output goes to a file, never the console, so a core join that waits
  for an operator also writes its fingerprint line to `join/fingerprint`.
  The init shows it on the console after each run that exits 75, and only
  in that exact form (init.md, "The fingerprint on the console").

## Its files and the order of a run

`state` holds join.md's "Files the join writes" around the exchange:

- `start` is steps 1 to 3. `join/failed` stops the run with exit 78,
  writing nothing and contacting nothing (J11). A saved answer
  (`join/pending/issued`) resumes at step 9 without reading the config,
  which may already be zero. With no saved answer, any file in a
  credential directory or `trust/`, or a `join/env`, is not the join's and
  fails the run for good; otherwise it starts fresh, noting whether saved
  keys are there for step 7.
- `finish` is steps 10 to 12: `syncfs`, remove the saved keys, zero the
  partition, `syncfs`, then write `join/role` last (J7, J10). Removing the
  saved answer and `join/fingerprint` after that is best effort, since
  neither holds a secret and the init never starts the join again once the
  role is there.
- `stop` ends a run that did not succeed: 75 to retry, or 78 after writing
  `join/failed`, one fixed line with no config, issuer or disk content in
  it. Filesystem errors are sorted by `classify`: a full disk, a quota, an
  I/O error or an interrupted call is retried; a link where the join
  writes, a missing directory or no permission means the disk is not as the
  init left it, and is permanent.

`data::DataDir` is `$DATA` on a machine. It resolves every path beneath the
`$DATA` descriptor with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS |
RESOLVE_NO_XDEV | RESOLVE_NO_MAGICLINKS)`, so a link or a mount on the way
is refused, never followed, and takes only lowercase names that cannot be a
temporary file's. A write goes to a fixed temporary name, is `fsync`ed,
renamed into place and the directory `fsync`ed, with its mode set exactly
whatever the umask; a link or FIFO at the temporary name is refused, and a
torn one from a power cut is overwritten.

## TPM structures

`tpm` decodes what the attested join ([attested-join.md](../docs/components/attested-join.md))
exchanges: `TPM2B_PUBLIC` (ECC and RSA), `TPMS_ATTEST` for quotes and
certifies, and ECDSA `TPMT_SIGNATURE`, in TPM 2.0 Part 2's layouts. On top
of them are the issuer's checks: the AK is a restricted, TPM-made P-256
signing key; a quote or certify is TPM-generated, of the kind asked for,
signed by the AK and carries this exchange's qualifying data; a quote
selects exactly PCRs 4, 11, 12 and 13 in the SHA-256 bank with the digest
of the values sent; a certify names the cluster key, which is a fixed,
TPM-made signing key. Its tests run on output from swtpm and tpm2-tools,
kept in `src/tpm/vectors/`.

`tpm::command` sends the join's TPM commands through `/dev/tpmrm0`: it
makes the EK from the TCG's template L-2, makes and loads the AK under it
through a PolicySecret session (the EK's policy), makes the cluster key and
certifies it with the AK, reads PCRs 4, 11, 12 and
13 and quotes them, and resends a command the TPM asks to retry. Its tests
replay a transcript recorded from swtpm byte for byte, and run live against
swtpm when `NINELIVES_SWTPM` names its port. ActivateCredential opens a
credential made for the AK; the tests use one made by tpm2-tools'
software `tpm2_makecredential`, until the issuer makes its own.

`tpm::eventlog` replays the firmware's crypto-agile event log to PCR 4's
SHA-256 value and lists the EFI applications it records, so the issuer can
check the quoted PCR 4 and that what was started is an allowed UKI and the
kernel inside it, and nothing before or between. An event it cannot name is
refused, because the quote does not cover what the log calls an event. Its
tests agree with the values tpm2-tools' `tpm2_eventlog` computes for the same
logs, one of them from a real boot of OVMF with swtpm.

## Fuzzing

`fuzz/` holds four [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz)
targets for the parsers a hostile disk, network or issuer reaches:

| Target | Input | What must hold, besides no panic |
|---|---|---|
| `config` | a config body, sealed with a right header and digest, and the raw start of a partition | an accepted config encodes to the same bytes; parsing holds at most 64 KiB |
| `frame` | a frame's body, and the raw bytes of a connection | an accepted message, the issuer's or one sent to it, encodes to the same frame; the reader stops at the frame's end; memory is bounded by the body's length, or by the frame limit while reading |
| `cert` | a certificate in DER | when webpki or x509-cert accepts it too, every field `der` read is the same; memory is bounded by the length |
| `tpm` | a TPM public area, `TPMS_ATTEST` or signature, or a firmware event log, as the attested join's two sides send them | an accepted public area decodes again from the bytes it kept, which its name and pin hash; memory is bounded by the length |
| `trustset` | a trust root set, as `nl-trust` reads it from its inbox | an accepted set encodes to the same bytes; memory is bounded by the length |

webpki checks the chains of the same certificates in the join, so a field
the two read differently would be a check on the wrong certificate. It shows
only the names and the key; x509-cert covers the rest. A certificate only
one parser accepts is not a finding, since `der` is stricter on purpose and
leaves what it does not read to webpki.

The crate is its own workspace with its own `Cargo.lock`, so nothing in it
reaches a shipped build. It uses the join's pinned toolchain: with
`--sanitizer none` cargo-fuzz needs no nightly, and the parsers have no
unsafe code for a sanitizer to watch.

CI runs each target for a minute on every pull request and for twenty on the
daily run or one started by hand, on inputs up to the largest frame. From
`fuzz/`:

```sh
mkdir -p corpus/frame
cargo fuzz run --sanitizer none frame corpus/frame seeds/frame -- -max_total_time=60
cargo test --locked   # every seed, and small damage to each, without a fuzzer
```

cargo-fuzz writes a failing input to `artifacts/`. Its regression test goes
with the parser's own tests, in the fix. [SECURITY.md](../SECURITY.md) says
how to report one that looks exploitable. In CI the public job log shows what
failed, and the input too if it is 256 bytes or less. That is fine while no
image is published, and is to be decided again before the first one is.

`seeds/` holds the starting inputs. The config and frame seeds are written by
`cargo test --locked -- --ignored write_seeds`, and a test fails when they no
longer match. The certificates are throwaway ones made with `openssl`: a root
with a path length, a leaf with key usages and a DNS name, and a root that
runs past 2049, whose end is a `GeneralizedTime`.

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
random configs, which must read back as written and encode the same again;
and a crash after every single change while finishing, after which the next
run must resume and finish, with the role never on disk before the keys are
gone and the partition is zero.
