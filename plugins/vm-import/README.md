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

## Build and test

```sh
cargo test
```

`tests/fixtures/*.vmdk.gz` are one disk that `qemu-img` 8.2 wrote in both kinds. The
tests also write one with its tables last (`marked` in `src/tests/export.rs`), and
`write_it_for_qemu` puts it in a file, which `qemu-img convert` turns into the same
bytes. The two `.ovf` are written by hand after what ESXi and VirtualBox write.

The tests write their own `vma` files (`src/tests/build.rs`), so they show that the
reader and that description agree. **They don't show that a file from a real Proxmox
reads**, nor an export from a real ESXi. That needs one of each, and is still to do before anything is offered to people.

**Not yet:** a file that Proxmox made and one that ESXi made; fuzz targets; `--conf`
with `--disk`; sending the VM.
