//! Prints the command line that the driver would start QEMU with, for the
//! guest boot test (scripts/guest_boot.py): one argument to a line.
//!
//!   cargo run --example guest_args -- uefi|bios virtio|scsi|sata [x86-64|aarch64]
//!
//! For the processor it runs on, unless one is named.
//!
//! One disk, the seed of `guest_seed`, and one NIC with the MAC that the
//! seed names. The test hands it the fds in `fd_order`, which is the order
//! guest_boot.py opens them in.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;

use nl_vm_qemu::{
    Addressing, Board, Bus, CloudInit, Disk, Firmware, Mac, Nic, Source, VmId, VmSpec, args_on,
};

fn main() -> ExitCode {
    let mut err = std::io::stderr();
    let asked: Vec<String> = std::env::args().skip(1).collect();
    let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
    let firmware = match asked.first() {
        Some(&"uefi") => Some(Firmware::Uefi {
            vars: "vars".to_owned(),
        }),
        Some(&"bios") => Some(Firmware::Bios),
        _ => None,
    };
    let bus = match asked.get(1) {
        Some(&"virtio") => Some(Bus::Virtio),
        Some(&"scsi") => Some(Bus::Scsi),
        Some(&"sata") => Some(Bus::Sata),
        _ => None,
    };
    let board = match asked.get(2) {
        Some(name) => Board::of(name),
        None => Some(Board::HERE),
    };
    let (Some(firmware), Some(bus), Some(board), 2 | 3) = (firmware, bus, board, asked.len())
    else {
        let _ = writeln!(
            err,
            "usage: guest_args uefi|bios virtio|scsi|sata [x86-64|aarch64]"
        );
        return ExitCode::from(2);
    };
    let lines = (|| -> Result<String, String> {
        let spec = VmSpec {
            id: VmId::new("guest-boot").map_err(|e| e.to_string())?,
            vcpus: 2,
            memory_mib: 1024,
            disks: vec![Disk {
                source: Source::Volume("root".to_owned()),
                bus,
                serial: "root".to_owned(),
                read_only: false,
                boot: true,
            }],
            nics: vec![Nic {
                mac: Mac::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]).map_err(|e| e.to_string())?,
                vlan: Some(1),
                security_groups: Vec::new(),
                firewall: Vec::new(),
            }],
            firmware,
            // Only that there is one matters here: guest_seed writes it.
            cloud_init: Some(CloudInit {
                user: "nl".to_owned(),
                ssh_keys: Vec::new(),
                host_name: "nl-guest-boot".to_owned(),
                instance: None,
                networks: vec![Addressing::Dhcp],
            }),
            app: None,
        };
        let args = args_on(board, &spec).map_err(|e| e.to_string())?;
        Ok(args.iter().map(|a| format!("{a}\n")).collect())
    })();
    match lines.and_then(|l| {
        std::io::stdout()
            .write_all(l.as_bytes())
            .map_err(|e| e.to_string())
    }) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(err, "guest_args: {e}");
            ExitCode::from(1)
        }
    }
}
