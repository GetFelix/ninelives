# nl-vm-import

Reads a Proxmox VM backup and decides what of it comes over to NineLives
([vm-import.md](../../docs/components/vm-import.md), #341). `fx vm import` is the
command on it. It opens no file and talks to nothing: it is given bytes and gives a
plan. No `unsafe`, and no dependencies.

| Module | What it is |
|---|---|
| `vma` | A reader for the file that `vzdump` writes. It takes a stream, hands each run of a disk's bytes to a `Sink` with its place, and holds 64 KiB of data at a time. Every length and place is checked first, a cluster may come once, and at the end every cluster must have come |
| `conf` | `qemu-server.conf`. It keeps the values that an import uses, and of every other setting the name alone, so a password in it has nowhere to come out |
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

## Build and test

```sh
cargo test
```

The tests write their own `vma` files (`src/tests/build.rs`), so they show that the
reader and that description agree. **They don't show that a file from a real Proxmox
reads.** That needs one, and is still to do before anything is offered to people.

**Not yet:** a file that Proxmox made; fuzz targets; `--conf` with `--disk`; `ova`,
`ovf` and `vmdk`; sending the VM.
