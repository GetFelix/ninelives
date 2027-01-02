//! Writes the cloud-init seed the guest boot test boots a Debian cloud
//! image with (scripts/guest_boot.py), from `CloudInit` itself, so the test
//! reads what the driver would attach.
//!
//!   cargo run --example guest_seed -- OUT.iso
//!
//! The values here are the ones guest_boot.py looks for on the console:
//! the host name, a static address on qemu's user network for the NIC
//! named nic0, and the user with the key.

#![deny(unsafe_code)]

use std::io::Write as _;
use std::net::Ipv4Addr;
use std::process::ExitCode;

use nl_vm_qemu::{Addressing, CloudInit, Mac, Nic, VmId};

/// A public key only; nothing holds its private half.
const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIATbLI7LRLJ+3eCDhfuJaoppE5DG6XiiJ/I8cP8kSAq+ nl-guest-boot-test";

fn main() -> ExitCode {
    let mut err = std::io::stderr();
    let Some(out) = std::env::args_os().nth(1) else {
        let _ = writeln!(err, "usage: guest_seed OUT.iso");
        return ExitCode::from(2);
    };
    let built = (|| -> Result<Vec<u8>, String> {
        let id = VmId::new("guest-boot").map_err(|e| e.to_string())?;
        let nic = Nic {
            mac: Mac::new([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]).map_err(|e| e.to_string())?,
            // The VLAN is the helper's business; the seed does not carry it.
            vlan: Some(1),
            security_groups: Vec::new(),
            firewall: Vec::new(),
        };
        // qemu's user network: 10.0.2.2 is the host, 10.0.2.3 its DNS.
        let seed = CloudInit {
            user: "nl".into(),
            ssh_keys: vec![KEY.into()],
            host_name: "nl-guest-boot".into(),
            instance: None,
            networks: vec![Addressing::Static {
                address: Ipv4Addr::new(10, 0, 2, 15),
                prefix: 24,
                gateway: Some(Ipv4Addr::new(10, 0, 2, 2)),
                dns: vec![Ipv4Addr::new(10, 0, 2, 3)],
            }],
        };
        let nics = [nic];
        seed.check(&nics).map_err(|e| e.to_string())?;
        Ok(seed.image(&id, &nics))
    })();
    match built.and_then(|iso| std::fs::write(&out, iso).map_err(|e| e.to_string())) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(err, "guest_seed: {e}");
            ExitCode::from(1)
        }
    }
}
