# qcow2 files for the reader's tests

Made with `qemu-img version 8.2.2 (Debian 1:8.2.2+ds-0ubuntu1.20)` from the
raw image `fixture_raw()` in `src/qcow2/tests.rs` builds (SHA-256
`22a7ebe874cb4d54a4b2cfc8c017776097a5708b03406dc5fe38388be18da14e`, 598528
bytes), so the tests need no qemu-img to run. Small clusters keep the files
small: QEMU writes a header, refcount and table cluster each.

| File | Made with |
|---|---|
| `v2-1k.qcow2` | `qemu-img convert -f raw -O qcow2 -o compat=0.10,cluster_size=1024` |
| `v2-4k-compressed.qcow2` | `-o compat=0.10,cluster_size=4096 -c` |
| `v3-4k.qcow2` | `-o compat=1.1,cluster_size=4096` |
| `v3-16k-compressed.qcow2` | `-o compat=1.1,cluster_size=16384 -c` |
| `v3-512-compressed.qcow2` | `-o compat=1.1,cluster_size=512 -c` |

Where qemu-img is installed, `reads_what_the_local_qemu_img_writes` also
converts the same raw bytes with it, at the default 64 KiB and 2 MiB
clusters too.
