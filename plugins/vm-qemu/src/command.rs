//! The command line, and the order of the fds it names.

use crate::spec::{Bus, Firmware, Source, SpecError, VmSpec};

/// OVMF's code from Debian's `ovmf` package, read-only under `/usr`. The 4M
/// build without Secure Boot, which needs SMM (see [`Firmware`]).
pub const FIRMWARE_CODE: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";

/// SeaBIOS from Debian's `seabios` package, which QEMU's own depends on.
/// Read-only under `/usr`, like OVMF, and run in the guest.
pub const FIRMWARE_BIOS: &str = "/usr/share/seabios/bios-256k.bin";

/// AAVMF's code from Debian's `qemu-efi-aarch64` package, on an Arm machine.
pub const ARM_FIRMWARE_CODE: &str = "/usr/share/AAVMF/AAVMF_CODE.no-secboot.fd";

/// The variable stores that come with the two, empty.
const FIRMWARE_VARS: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";
const ARM_FIRMWARE_VARS: &str = "/usr/share/AAVMF/AAVMF_VARS.fd";

/// The machine that QEMU makes, which follows from the processor it runs on:
/// KVM runs guests for that one alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Board {
    /// x86_64: a PC.
    Q35,
    /// aarch64: QEMU's `virt`, which has UEFI alone and no SATA controller.
    Virt,
}

impl Board {
    /// This machine's.
    pub const HERE: Self = if cfg!(target_arch = "aarch64") {
        Self::Virt
    } else {
        Self::Q35
    };

    /// The UEFI firmware's code.
    pub fn firmware_code(self) -> &'static str {
        match self {
            Self::Q35 => FIRMWARE_CODE,
            Self::Virt => ARM_FIRMWARE_CODE,
        }
    }

    /// The firmware's empty variable store, from the same package.
    pub fn firmware_vars(self) -> &'static str {
        match self {
            Self::Q35 => FIRMWARE_VARS,
            Self::Virt => ARM_FIRMWARE_VARS,
        }
    }

    /// The length of that store, which QEMU's flash device needs exactly.
    pub fn vars_bytes(self) -> u64 {
        match self {
            Self::Q35 => 540_672,
            Self::Virt => 64 << 20,
        }
    }

    /// Its processor, as a machine's label has it (vm-placement.md).
    pub fn processor(self) -> &'static str {
        match self {
            Self::Q35 => "x86-64",
            Self::Virt => "aarch64",
        }
    }

    /// The board of a processor's name.
    pub fn of(processor: &str) -> Option<Self> {
        [Self::Q35, Self::Virt]
            .into_iter()
            .find(|b| b.processor() == processor)
    }
}

/// The hot-plug ports, one for each place in a VM's disks that a disk can be
/// added at while it runs.
pub const HOT_PORTS: usize = crate::spec::MAX_DISKS;

/// The child pool's `args_max` for the VM driver's pool (0017), which its
/// config in the compute image sets to this (a test of the image's holds the
/// two together). 0017's example has 128; an app's VM with 7 disks and 4 NICs
/// has 132 already, so this leaves room.
pub const MAX_ARGS: usize = 192;
/// The child pool's limit on one argument.
pub const MAX_ARG_BYTES: usize = 4096;

/// What one passed fd is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fd {
    /// A listening Unix socket the driver connects to for QMP. The driver
    /// binds it under its own run directory and keeps the path, so a driver
    /// that restarts connects again to a QEMU it did not start.
    Control,
    /// A listening Unix socket for the guest's serial console, the same
    /// way.
    Console,
    /// The VM's UEFI variable store, a file opened read-write. Not for a VM
    /// with BIOS.
    FirmwareVars,
    /// A listening Unix socket for the app's channel (app-runner.md), the
    /// other end of the virtio serial port `ninelives.app.0`. Only for a VM
    /// with an app.
    AppChannel,
    /// The n-th disk's volume, opened read-write, or read-only for a
    /// read-only disk, or its image, opened read-only: QEMU takes an fd from
    /// its set only if the access mode matches.
    Disk(usize),
    /// The cloud-init seed image, read only: a sealed memfd the driver
    /// filled with [`crate::CloudInit::image`] and opened again read only.
    Seed,
    /// The app's description disk, read only: a sealed memfd the driver
    /// filled with [`crate::App::image`] and opened again read only.
    Description,
    /// The n-th NIC's tap.
    Nic(usize),
}

/// The fds a start passes for `spec`, in order. The pool puts the first on
/// fd 0 and the rest on 3 upward.
pub fn fd_order(spec: &VmSpec) -> Vec<Fd> {
    let mut out = vec![Fd::Control, Fd::Console];
    if spec.firmware.vars().is_some() {
        out.push(Fd::FirmwareVars);
    }
    if spec.app.is_some() {
        out.push(Fd::AppChannel);
    }
    out.extend((0..spec.disks.len()).map(Fd::Disk));
    if spec.cloud_init.is_some() {
        out.push(Fd::Seed);
    }
    if spec.app.is_some() {
        out.push(Fd::Description);
    }
    let wired = spec
        .nics
        .iter()
        .enumerate()
        .filter(|(_, n)| n.vlan.is_some());
    out.extend(wired.map(|(i, _)| Fd::Nic(i)));
    out
}

/// The fd number the child sees for the fd at `index` in [`fd_order`].
fn fd_number(index: usize) -> usize {
    if index == 0 {
        0
    } else {
        index.saturating_add(2)
    }
}

fn number_of(order: &[Fd], fd: Fd) -> usize {
    order
        .iter()
        .position(|f| *f == fd)
        .map(fd_number)
        .unwrap_or(usize::MAX)
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

/// QEMU's arguments for `spec` on this machine, without the program name,
/// which the pool fixes. Every value comes from the checked spec or from
/// constants here, so nothing a tenant writes reaches the command line
/// unchecked.
pub fn args(spec: &VmSpec) -> Result<Vec<String>, SpecError> {
    args_on(Board::HERE, spec)
}

/// QEMU's arguments for receiving a live migration (`-incoming defer`): the
/// guest stays paused until the driver passes the migration socket over QMP
/// (`migrate-incoming`).
pub fn args_incoming(spec: &VmSpec) -> Result<Vec<String>, SpecError> {
    args_incoming_on(Board::HERE, spec)
}

/// [`args_incoming`] for a machine that may be another.
pub fn args_incoming_on(board: Board, spec: &VmSpec) -> Result<Vec<String>, SpecError> {
    let mut a = args_on(board, spec)?;
    a.push("-incoming".to_owned());
    a.push("defer".to_owned());
    Ok(a)
}

/// [`args`] for a machine that may be another.
pub fn args_on(board: Board, spec: &VmSpec) -> Result<Vec<String>, SpecError> {
    spec.check()?;
    if board == Board::Virt && spec.needs_pc() {
        return Err(SpecError::NeedsPc);
    }
    let order = fd_order(spec);
    let n = |fd: Fd| number_of(&order, fd);
    let mut a: Vec<String> = Vec::new();
    let mut push = |pair: &[&str]| a.extend(pair.iter().map(|s| (*s).to_owned()));

    push(&[
        "-name",
        &format!("guest={},debug-threads=on", spec.id.as_str()),
    ]);
    // Nothing QEMU would add by itself: no default devices, no config files
    // read from the host, no display.
    push(&["-nodefaults", "-no-user-config", "-display", "none"]);
    // The screen (vm-console.md): QEMU's VNC server with no listener, so a
    // client reaches it only through QMP's add_client with a descriptor the
    // driver passes, and a display device the firmware drives. With BIOS
    // that is a VGA card: a system started that way writes its text to VGA's
    // memory, which bochs-display hasn't got, and its screen would stand
    // still at the boot loader's last line. On Arm it is a framebuffer in the
    // guest's own memory: QEMU would read a card's stale, since the guest maps
    // the card's memory uncached and QEMU doesn't.
    let display = match (board, &spec.firmware) {
        (Board::Virt, _) => "ramfb",
        (Board::Q35, Firmware::Uefi { .. }) => "bochs-display",
        (Board::Q35, Firmware::Bios) => "VGA",
    };
    push(&["-vnc", "none", "-device", display]);
    let uefi = spec.firmware.vars().is_some();
    let flash = if uefi {
        ",pflash0=fw-code,pflash1=fw-vars"
    } else {
        ""
    };
    let machine = match board {
        // The compute kernel has no in-kernel I/O APIC (KVM_IOAPIC, #347), so
        // the local APICs are KVM's and the rest is QEMU's.
        Board::Q35 => "q35,accel=kvm,kernel-irqchip=split,smm=off",
        // The interrupt controller is KVM's, of the version that the
        // machine's own processor has.
        Board::Virt => "virt,accel=kvm,gic-version=host",
    };
    push(&[
        "-machine",
        &format!("{machine},usb=off,dump-guest-core=off,mem-merge=off{flash}"),
    ]);
    push(&["-cpu", "host"]);
    if board == Board::Q35 {
        // An option ROM QEMU loads to patch 32-bit guests' TPR accesses.
        push(&["-global", "apic-common.vapic=off"]);
    }
    push(&["-smp", &spec.vcpus.to_string()]);
    push(&["-m", &format!("size={}M", spec.memory_mib)]);
    push(&["-overcommit", "mem-lock=off"]);
    // QEMU's own seccomp filter, under the pool's (T86): no execve, no
    // setuid, no scheduler or resource changes, no obsolete calls.
    push(&[
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
    ]);
    push(&["-msg", "timestamp=on"]);

    // Listening sockets QEMU accepts one connection on at a time, and
    // another once that one closes: a restarted driver connects again.
    // wait=off, so QEMU does not stop until the driver connects.
    push(&[
        "-chardev",
        &format!("socket,id=qmp,fd={},server=on,wait=off", n(Fd::Control)),
    ]);
    push(&["-mon", "chardev=qmp,mode=control"]);
    push(&[
        "-chardev",
        &format!("socket,id=console,fd={},server=on,wait=off", n(Fd::Console)),
    ]);
    push(&["-serial", "chardev:console"]);

    match spec.firmware {
        Firmware::Uefi { .. } => {
            push(&[
                "-blockdev",
                &format!(
                    "driver=file,node-name=fw-code-file,filename={},read-only=on",
                    board.firmware_code()
                ),
            ]);
            push(&[
                "-blockdev",
                "driver=raw,node-name=fw-code,file=fw-code-file,read-only=on",
            ]);
            let vars = n(Fd::FirmwareVars);
            push(&["-add-fd", &format!("fd={vars},set={vars}")]);
            push(&[
                "-blockdev",
                &format!("driver=file,node-name=fw-vars-file,filename=/dev/fdset/{vars}"),
            ]);
            push(&[
                "-blockdev",
                "driver=raw,node-name=fw-vars,file=fw-vars-file",
            ]);
        }
        // Only the boot disk: SeaBIOS would go on to the others, and a guest
        // would then start from a data disk that happens to hold a loader.
        Firmware::Bios => push(&["-bios", FIRMWARE_BIOS, "-boot", "strict=on"]),
    }

    // `virt` has no SATA controller, so a CD drive is on the SCSI one there,
    // which its firmware starts an installer from too.
    let scsi = |bus| bus == Bus::Scsi || board == Board::Virt && bus == Bus::Cd;
    if spec.disks.iter().any(|d| scsi(d.bus)) {
        push(&["-device", "virtio-scsi-pci,id=scsi"]);
    }
    let mut port: usize = 0;

    for (i, disk) in spec.disks.iter().enumerate() {
        let fd = n(Fd::Disk(i));
        let ro = on_off(disk.read_only);
        if let Source::Served { volume, .. } = &disk.source {
            // An NBD connection the driver opened to the volume's service,
            // since QEMU makes no socket of its own (#345).
            push(&[
                "-blockdev",
                &format!(
                    "driver=nbd,node-name=disk{i}-file,server.type=fd,server.str={fd},export={volume},read-only={ro}"
                ),
            ]);
        } else if matches!(disk.source, Source::Image { .. }) {
            push(&["-add-fd", &format!("fd={fd},set={fd}")]);
            // Shared read-only images come from storage-local's image cache
            // without O_DIRECT so multiple VMs share the host page cache and
            // QEMU's fdset lookup matches the O_RDONLY descriptor flags.
            push(&[
                "-blockdev",
                &format!(
                    "driver=file,node-name=disk{i}-file,filename=/dev/fdset/{fd},read-only=on"
                ),
            ]);
        } else {
            push(&["-add-fd", &format!("fd={fd},set={fd}")]);
            // O_DIRECT and native AIO (0021): the guest's own cache does the
            // caching, and the host's page cache stays out of the way.
            push(&[
                "-blockdev",
                &format!(
                    "driver=file,node-name=disk{i}-file,filename=/dev/fdset/{fd},cache.direct=on,aio=native,read-only={ro},discard=unmap"
                ),
            ]);
        }
        push(&[
            "-blockdev",
            &format!("driver=raw,node-name=disk{i},file=disk{i}-file,read-only={ro},discard=unmap"),
        ]);
        let boot = if disk.boot { ",bootindex=0" } else { "" };
        // A served disk whose connection is lost for good (the disk relay
        // gave up: the volume is held elsewhere now), or whose storage box
        // says no, stops the guest
        // rather than failing its reads and writes, so nothing it was told
        // was written is missing, and nothing it wrote is half there.
        let errors = if matches!(disk.source, Source::Served { .. }) {
            ",werror=stop,rerror=stop"
        } else {
            ""
        };
        let device = match disk.bus {
            Bus::Virtio => "virtio-blk-pci".to_owned(),
            Bus::Scsi => format!("scsi-hd,bus=scsi.0,scsi-id={i}"),
            Bus::Sata => {
                let here = port;
                port = port.saturating_add(1);
                format!("ide-hd,bus=ide.{here}")
            }
            // On the same ports, for every guest: an installer without
            // virtio's driver still finds it, with UEFI or BIOS.
            Bus::Cd if board == Board::Virt => format!("scsi-cd,bus=scsi.0,scsi-id={i}"),
            Bus::Cd => {
                let here = port;
                port = port.saturating_add(1);
                format!("ide-cd,bus=ide.{here}")
            }
        };
        push(&[
            "-device",
            &format!(
                "{device},drive=disk{i},serial={}{boot}{errors}",
                disk.serial
            ),
        ]);
    }
    if spec.cloud_init.is_some() {
        let fd = n(Fd::Seed);
        push(&["-add-fd", &format!("fd={fd},set={fd}")]);
        // A memfd: no O_DIRECT on tmpfs, so QEMU's defaults, and no boot
        // index, so the firmware never tries it.
        push(&[
            "-blockdev",
            &format!(
                "driver=raw,node-name=seed,read-only=on,file.driver=file,file.filename=/dev/fdset/{fd},file.read-only=on"
            ),
        ]);
        push(&["-device", "virtio-blk-pci,drive=seed,serial=cidata"]);
    }
    for (i, nic) in spec.nics.iter().enumerate() {
        // With its cable out it has no peer, so what the guest sends goes nowhere.
        let peer = if nic.vlan.is_some() {
            push(&["-netdev", &format!("tap,id=nic{i},fd={}", n(Fd::Nic(i)))]);
            format!("netdev=nic{i},")
        } else {
            String::new()
        };
        let mtu = nic.mtu().map(|m| format!("host_mtu={m},"));
        push(&[
            "-device",
            // No option ROM: the firmware has its own virtio-net driver.
            &format!(
                "virtio-net-pci,{peer}mac={},{}romfile=",
                nic.mac,
                mtu.unwrap_or_default()
            ),
        ]);
    }
    if spec.app.is_some() {
        let fd = n(Fd::Description);
        push(&["-add-fd", &format!("fd={fd},set={fd}")]);
        // As the seed: a memfd, read only, never booted.
        push(&[
            "-blockdev",
            &format!(
                "driver=raw,node-name=app,read-only=on,file.driver=file,file.filename=/dev/fdset/{fd},file.read-only=on"
            ),
        ]);
        push(&["-device", "virtio-blk-pci,drive=app,serial=app"]);
        // The channel (app-runner.md): one virtio serial port the runner
        // finds by name, its host end a listening socket like the console's.
        push(&[
            "-chardev",
            &format!(
                "socket,id=app-channel,fd={},server=on,wait=off",
                n(Fd::AppChannel)
            ),
        ]);
        push(&["-device", "virtio-serial-pci,id=app-bus"]);
        push(&[
            "-device",
            "virtserialport,bus=app-bus.0,chardev=app-channel,name=ninelives.app.0",
        ]);
    }
    // Entropy from QEMU's getrandom, not a path under /dev it cannot open.
    push(&["-object", "rng-builtin,id=rng"]);
    push(&["-device", "virtio-rng-pci,rng=rng"]);
    // The screen's keyboard and pointer. A PC has PS/2's.
    if board == Board::Virt {
        push(&["-device", "virtio-keyboard-pci"]);
        push(&["-device", "virtio-tablet-pci"]);
    }
    // A hot-plug port for each place a disk can be added at while the guest
    // runs (volumes-and-networks.md, "Attaching while a VM runs"): the root
    // bus takes none. `hp<i>` is the place `i` in the spec's disks. Last, so
    // that every device before keeps the PCI address it had, and a guest's
    // names for its cards with it.
    for i in spec.disks.len()..HOT_PORTS {
        push(&[
            "-device",
            &format!("pcie-root-port,id=hp{i},chassis={}", i.saturating_add(1)),
        ]);
    }
    Ok(a)
}

#[cfg(test)]
mod tests;
