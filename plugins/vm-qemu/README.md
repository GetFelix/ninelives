# vm-qemu

`ninelives:vm-qemu`'s host part ([#264](https://github.com/GetFelix/ninelives/issues/264), [0015](../../docs/decisions/0015-plugins.md)): what the VM driver needs to start a VM in a child of its pool ([0017](../../docs/decisions/0017-jailed-child-pools.md)). For now that is the VM spec and the QEMU command line built from it; the driver loop waits on felixd's driver runtime ([felixd docs/driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md)), and nothing in an image runs this yet.

| Call | Does |
|---|---|
| `VmSpec::check` | 1 to 64 vCPUs, 128 MiB to 1 TiB of memory in even MiB, 1 to 8 disks with one boot disk and unique serials, each on virtio, SCSI or SATA (up to 6 there, none read-only), a storage-local volume id for each disk and for UEFI's vars store, no two the same and at least one, up to 4 NICs with unique unicast MACs, each on a VLAN from 1 to 4094 |
| `fd_order(spec)` | The fds a start passes, in order: QMP socket, console socket, UEFI variables (not with BIOS), the app's channel socket (a VM with an app), each disk, the seed or the app's description, each tap. The pool puts them on fd 0, then 3 upward |
| `App` | The app runner's description ([app-runner.md](../../docs/components/app-runner.md), #508), in place of cloud-init: 1 byte to 64 KiB, no NUL; `App::image` is the description disk (serial `app`), the description then zeros to whole sectors, for the driver to pass as a sealed, read-only memfd. A VM with an app also gets a virtio serial bus with one port, `ninelives.app.0`, whose host end is a listening socket like the console's |
| `Source` | What holds a disk: a storage-local volume the VM owns, or an image of kind `disk` (64 lower-case hex, its SHA-256) and the namespace it is opened from, always read-only and shared, never copied |
| `args(spec)` | QEMU's arguments, naming each fd by the number the child sees |
| `CloudInit::image` | A cloud image's NoCloud seed (#329): `meta-data`, `user-data` and `network-config` on ISO 9660 labelled `cidata`, for the driver to pass as a sealed, read-only memfd |
| `qmp::Session` | QMP on the control socket: the handshake, `query-status`, `system_powerdown`, `quit`, and events, all bounded and parsed as untrusted; `add_screen_client`, which sends a descriptor with `getfd` and makes it a client of the VNC server with `add_client` ([vm-console.md](../../docs/components/vm-console.md)) |
| `next(desired, qemu, history, claim, now)` | The driver's next step for one VM: open its disks, start, power down, kill, drain, release, wait, or nothing |

`next` is the driver loop's decision, pure so each rule is tested alone (felixd's [driver-workloads.md](https://github.com/GetFelix/felixd/blob/main/docs/driver-workloads.md), "Reconciling"):

- A VM whose storage or port refused the driver's epoch is drained, whatever the claim says.
- With the claim in doubt or lost, no step at all: silence never kills a running VM.
- A desired entry older than the one last acted on, or than the one QEMU was started for, moves nothing, so a cache that is behind can't move a VM backwards.
- Restarted: a QEMU started from an entry with fewer `restarts` than the newest (`vm/restart@1`) gets the restart's stop, the power button or the plug, and is started again from the newest entry. A driver that doesn't know the entry its QEMU runs from restarts nothing.
- Off or deleted: ACPI power-down, then a kill after 2 minutes, or after the stop's own `within_s`. A forced stop kills at once (`force-off`), and its exit is asked for, so no crash. A deleted VM always gets the power button first. Deleted, and stopped: give up the claim.
- On: open the volumes, then start. A newer entry restarts nothing, with another spec or the same one, unless it asks for a restart: a running VM takes a changed spec at its next start, after a stop, a restart or a crash. The exception is an entry that only adds `virtio` data disks after the ones it has: those are plugged into the running guest, on PCIe ports each start leaves free (volumes-and-networks.md, "Attaching while a VM runs"). A start whose control socket doesn't answer in a minute is killed, wanted or not, and counts as a crash. A crash restarts after 10 s, doubling per crash in a row up to 5 minutes. A guest that powers itself off (QEMU exits 0, nobody asked) is no crash: it stays off until an entry newer than any acted on asks for it, which vm-placement writes once it has turned the VM off for it and a start comes.

The seed holds a user with SSH public keys only (no password can be given; password log-in and root log-in are off), the host name, and each NIC's addressing, DHCP or static, matched by MAC and named `nic<n>`. Every field is checked down to characters that need no escaping, and the files are written here rather than by a YAML library, so what the guest reads is what the tests show. The seed is one more read-only disk, so it counts against the 8.

CI's `guest-boot` job boots Debian's generic cloud image, pinned by sha512 in `guest-images.toml`, with the seed `examples/guest_seed.rs` writes, with the driver's own command line from `examples/guest_args.rs`: UEFI with a virtio disk, and BIOS with a SCSI and with a SATA one. Only the network, the disk's format and, without KVM, the processor are changed for it. It passes when the console shows cloud-init finishing on each: the host name, `nic0` with its static address, and the user's key (`scripts/guest_boot.py`, `tools/guest-boot.sh`).

What the command line holds, and why:

- **Nothing opened by path** but the firmware under `/usr`, OVMF, AAVMF or SeaBIOS and the display card's ROM (and `/dev/kvm`, which the pool's Landlock rule allows). Disks and the variable store come in through fd sets (`-add-fd`, `/dev/fdset/N`), the tap as `fd=`, QMP and the console as listening sockets the driver binds under its run directory and passes (`server=on,wait=off`), so a driver that restarts connects to them again. A read-only disk's fd must be opened read-only, since QEMU takes an fd from a set only if its access mode matches. The option ROMs QEMU would load for a virtio NIC and for the APIC are turned off; the firmware has its own network driver.
- **`-sandbox on`** with every option denied (obsolete calls, privilege changes, `execve`, resource changes), under the pool's own filter (T86).
- **No defaults** (`-nodefaults -no-user-config`), no display but a VNC server with no listener and a `bochs-display` device for the screen console (a VGA card with BIOS), which a client reaches only through a descriptor passed over QMP, no USB, no SMM, guest memory not merged with other guests' (`mem-merge=off`) and left out of core dumps.
- **Disks** are raw with `O_DIRECT` and native AIO, and pass discards through, so a guest's TRIM punches holes in its sparse file ([0021](../../docs/decisions/0021-vm-disks-are-files.md)).
- **Entropy** from `rng-builtin` (QEMU's `getrandom`), not a path under `/dev`.
- **`kernel-irqchip=split`**, because the compute kernel has no in-kernel I/O APIC ([kernel.md](../../docs/components/kernel.md)): KVM keeps the local APICs and QEMU does the rest.
- **UEFI without Secure Boot**, which needs SMM; the compute kernel leaves `KVM_SMM` out (#347).
- **BIOS for a system installed without UEFI** ([vm-import.md](../../docs/components/vm-import.md), #341): SeaBIOS from `seabios`, which QEMU's package depends on. It has no variable store, and starts from the boot disk or not at all (`-boot strict=on`). Its display is a VGA card. Such a system writes text to VGA's own memory, which `bochs-display` hasn't got: there the screen stopped at GRUB's last line, and with VGA it shows the kernel's messages and the login.
- **A disk's bus** is virtio unless the spec says otherwise. SCSI disks share one `virtio-scsi` controller, and SATA ones are on the controller that `q35` has anyway.
- **An Arm machine's VM** (`Board::Virt`) is QEMU's `virt` machine with AAVMF and KVM's own interrupt controller. It has no BIOS and no SATA disks, which `args` refuses, and its CD drives are on the SCSI controller. Its screen is `ramfb`, a framebuffer in the guest's own memory: a card's would be read stale, since a guest maps it uncached and QEMU doesn't. PS/2 isn't there either, so the screen has a virtio keyboard and pointer. `args` makes the command line of the machine it runs on, and `args_on` of either.

The largest spec, 8 disks and 4 NICs, takes 130 arguments and 15 fds, within the pool's 192 and 16.

```
cargo test
```
