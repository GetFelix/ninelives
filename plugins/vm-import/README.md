# nl-vm-import

Reads a Proxmox VM backup, or an export from ESXi, vCenter, Workstation or VirtualBox,
and decides what of it comes over to NineLives
([vm-import.md](../../docs/components/vm-import.md), #341). `fx vm import` is the
command on it. It opens no file and talks to nothing: it is given bytes and gives a
plan. No `unsafe`, and two dependencies, both in `fx` already: `flate2` for the blocks
of a `vmdk` and `ring` for the sums in a manifest.

| Module | What it is |
|---|---|
| `vma` | A reader for the file that `vzdump` writes. It takes a stream, hands each run of a disk's bytes to a `Sink` with its place, and holds 64 KiB of data at a time. Every length and place is checked first, a cluster may come once, and at the end every cluster must have come |
| `conf` | `qemu-server.conf`. It keeps the values that an import uses, and of every other setting the name alone, so a password in it has nowhere to come out |
| `export` | An `.ova`, or an `.ovf` with its files, which the caller opens by name through `Files`. It holds each file that it reads against the manifest, in the one pass that also reads the disk |
| `tar` | The list of the files in an `.ova`. A name that is a path, a link, a folder or a file twice is refused |
| `ovf` | What an OVF says of the VM, as the same `Conf` that a Proxmox configuration becomes, so `plan` decides on both alike |
| `xml` | As much of XML as that needs. A document type is refused, so nothing in it can grow or point elsewhere |
| `vmdk` | A disk in one file: the stream-optimized kind, which every exporter writes, and the sparse kind. One that has its data or its parent in another file is refused, wherever that is |
| `disk` | One disk in a file of its own, for `--conf` with `--disk`: raw, `qcow2` or `vmdk`, told apart by the file's name and never by its first bytes, which a guest can write. Zeros in a raw one are left out |
| `qcow2` | QEMU's own format, versions 2 and 3, with compressed clusters. The disk as it is now, not its snapshots. One with a backing file or an outside data file is refused, and so is one that claims more data than its file could hold |
| `plan` | What the VM becomes, what will differ, what stays behind and what isn't possible, with the option that goes on without it, and the report as text |

## The `vma` format

Proxmox describes it in `vma_spec.txt`, in its QEMU package. The reader is written from
that description, and from what Proxmox's developers have said its tools do instead:

- The lengths in the header's blob buffer are little endian. All else is big endian.
- The buffer's first byte is unused, so that no blob is at 0.
- Bit 0 of a cluster's mask is its first 4 KiB block.

The MD5 sums in it find damage in the headers. The blocks have none: a changed block in
an uncompressed backup can't be found, and in a compressed one the compression's own
checksum finds it.

## The `vmdk` format

Written from VMware's "Virtual Disk Format 5.0". Two ways to tell where a block is are
in use, and the header says which:

- **The tables come last.** Each block has a mark in front with its place, and they
  come in the disk's order. Exporters write this, since they can't go back. The marks
  are read and the tables are skipped. The file has to end with the end mark.
- **The tables come first**, as `qemu-img` writes both kinds. They are read, and then
  the blocks in the file's order, so that either way the file is read once.

A compressed block has a checksum of its own. A sparse disk's hasn't, and an export
without a manifest says nothing that would show a change there.

## The `qcow2` format

Written from QEMU's `docs/interop/qcow2.rst`. Two things aren't obvious there:

- A file that was in use when it was copied has a mark that says so. Its counts of
  references may then be wrong, which nothing here uses. Its data is where it says.
- Several small compressed clusters can share a sector, so what a cluster takes up in
  the file is known only once it has been inflated.

`extended_l2` and `zstd` clusters aren't read. The error has the command that turns
such a file into one that is.

## Fuzzing

`fuzz/` holds five [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets, set up
as the [join's](../../join/README.md#fuzzing) are:

| Target | Input | What must hold, besides no panic |
|---|---|---|
| `vma` | A backup, whose sums are made right first | No place of a disk comes twice or lies past its end, and there is no more data than the input could hold. The report has nothing that moves a terminal's cursor or hides text, and a plan that is possible is within what a VM can have |
| `export` | An `.ova` | The same |
| `disk` | A byte for the format, then a `vmdk`, `qcow2` or raw disk | The first two |
| `conf`, `ovf` | The two descriptions | What holds of the report and the plan. No file that an OVF names is a path |

CI runs each for a minute on a pull request that touches this crate, and for ten on the
daily run. From `fuzz/`:

```sh
mkdir -p corpus/export
cargo fuzz run --sanitizer none export corpus/export seeds/export -- -max_total_time=60
cargo test --locked   # every seed, and small damage to each, without a fuzzer
```

The `ovf` seeds are the tests' own. The others are made by hand and by `qemu-img`, small
enough for a fuzzer to go through. `seed` in `src/tests/vma.rs` writes the backup.

## Build and test

```sh
cargo test
```

`tests/fixtures/*.vmdk.gz` and `*.qcow2.gz` are one disk that `qemu-img` 8.2 wrote in two
kinds each. The tests also write one with its tables last (`marked` in `src/tests/export.rs`), and
`write_it_for_qemu` puts it in a file, which `qemu-img convert` turns into the same
bytes. The two `.ovf` are written by hand after what ESXi and VirtualBox write.

The tests write their own `vma` files (`src/tests/build.rs`), so they show that the
reader and that description agree. **They don't show that a file from a real Proxmox
reads**, nor an export from a real ESXi. That needs one of each, and is still to do before anything is offered to people.

**Not yet:** a file that Proxmox made and one that ESXi made; sending
the VM.
