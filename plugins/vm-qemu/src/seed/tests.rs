#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::spec::Mac;

const KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk2Y3Vq1M0y0yQ7rQjYb1sZ4aK3q0c3Yb7f8Z9qXyZ1 ops@laptop";

fn nics(n: u8) -> Vec<Nic> {
    (0..n)
        .map(|i| Nic {
            mac: Mac::new([0x52, 0x54, 0, 0, 0, i + 1]).unwrap(),
            vlan: Some(120),
            security_groups: Vec::new(),
            firewall: Vec::new(),
        })
        .collect()
}

fn good() -> CloudInit {
    CloudInit {
        user: "ops".to_owned(),
        ssh_keys: vec![KEY.to_owned()],
        host_name: "web-1.lab".to_owned(),
        instance: None,
        networks: vec![
            Addressing::Static {
                address: Ipv4Addr::new(10, 20, 0, 5),
                prefix: 24,
                gateway: Some(Ipv4Addr::new(10, 20, 0, 1)),
                dns: vec![Ipv4Addr::new(10, 20, 0, 2), Ipv4Addr::new(1, 1, 1, 1)],
            },
            Addressing::Dhcp,
        ],
    }
}

#[test]
fn the_files() {
    let c = good();
    let n = nics(2);
    assert_eq!(c.check(&n), Ok(()));
    let id = VmId::new("vm-7f3c").unwrap();
    assert_eq!(
        c.meta_data(&id),
        "instance-id: \"vm-7f3c\"\nlocal-hostname: \"web-1.lab\"\n"
    );
    // A copy's guest is told that it is the one it was.
    let copy = CloudInit {
        instance: Some(id),
        ..good()
    };
    assert_eq!(
        copy.meta_data(&VmId::new("try-7f3c").unwrap()),
        "instance-id: \"vm-7f3c\"\nlocal-hostname: \"web-1.lab\"\n"
    );
    assert_eq!(
        c.user_data(),
        format!(
            "#cloud-config\ndisable_root: true\nssh_pwauth: false\nusers:\n  - name: \"ops\"\n    lock_passwd: true\n    shell: /bin/bash\n    sudo: \"ALL=(ALL) NOPASSWD:ALL\"\n    ssh_authorized_keys:\n      - \"{KEY}\"\n"
        )
    );
    assert_eq!(
        c.network_config(&n),
        "version: 2\nethernets:\n  nic0:\n    match:\n      macaddress: \"52:54:00:00:00:01\"\n    set-name: \"nic0\"\n    dhcp4: false\n    addresses: [\"10.20.0.5/24\"]\n    routes:\n      - to: \"0.0.0.0/0\"\n        via: \"10.20.0.1\"\n    nameservers:\n      addresses: [\"10.20.0.2\", \"1.1.1.1\"]\n  nic1:\n    match:\n      macaddress: \"52:54:00:00:00:02\"\n    set-name: \"nic1\"\n    dhcp4: true\n"
    );
}

#[test]
fn refused_fields() {
    let n = nics(2);
    let with = |f: &dyn Fn(&mut CloudInit)| {
        let mut c = good();
        f(&mut c);
        c.check(&n)
    };
    for user in [
        "",
        "root",
        "default",
        "Ops",
        "1ops",
        "o ps",
        "ops\"",
        &"a".repeat(33),
    ] {
        assert_eq!(
            with(&|c| c.user = user.to_owned()),
            Err(SeedError::User),
            "{user}"
        );
    }
    for host in [
        "",
        "Web",
        "web_1",
        "-web",
        "web-",
        "a..b",
        "a\"b",
        &"a".repeat(64),
    ] {
        assert_eq!(
            with(&|c| c.host_name = host.to_owned()),
            Err(SeedError::HostName),
            "{host}"
        );
    }
    for key in [
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "ssh-dss AAAAB3NzaC1kc3MAAACBAP",
        "ssh-ed25519",
        "ssh-ed25519 not*base64*at*all*here",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk2 a\"quote",
        // A private key's data, and another type's.
        "ssh-ed25519 b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAA",
        "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIHk2Y3Vq1M0y0yQ7rQjYb1s",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk2 new\nline",
    ] {
        assert!(
            matches!(
                with(&|c| c.ssh_keys = vec![key.to_owned()]),
                Err(SeedError::Key(0, _))
            ),
            "{key}"
        );
    }
    assert!(matches!(
        with(&|c| c.ssh_keys = vec![KEY.to_owned(); MAX_KEYS + 1]),
        Err(SeedError::Key(..))
    ));
    let long = format!("ssh-rsa AAAAB3NzaC1yc2E{}", "A".repeat(7000));
    assert_eq!(with(&|c| c.ssh_keys = vec![long.clone(); 4]), Ok(()));
    assert!(matches!(
        with(&|c| c.ssh_keys = vec![long.clone(); 5]),
        Err(SeedError::Key(4, _))
    ));
    assert_eq!(
        with(&|c| c.networks.pop().map(drop).unwrap_or(())),
        Err(SeedError::Networks)
    );
    let bad_static = |address, prefix, gateway| Addressing::Static {
        address,
        prefix,
        gateway,
        dns: Vec::new(),
    };
    for net in [
        bad_static(Ipv4Addr::new(10, 0, 0, 1), 0, None),
        bad_static(Ipv4Addr::new(10, 0, 0, 1), 33, None),
        bad_static(Ipv4Addr::UNSPECIFIED, 24, None),
        bad_static(Ipv4Addr::new(224, 0, 0, 1), 24, None),
        bad_static(
            Ipv4Addr::new(10, 0, 0, 1),
            24,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        // A gateway outside the subnet, the subnet's own address and its
        // broadcast.
        bad_static(
            Ipv4Addr::new(10, 0, 0, 5),
            24,
            Some(Ipv4Addr::new(10, 0, 1, 1)),
        ),
        bad_static(
            Ipv4Addr::new(10, 0, 0, 5),
            32,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
        ),
        bad_static(Ipv4Addr::new(10, 0, 0, 0), 24, None),
        bad_static(Ipv4Addr::new(10, 0, 0, 255), 24, None),
    ] {
        assert_eq!(
            with(&|c| c.networks[1] = net.clone()),
            Err(SeedError::Address(1))
        );
    }
}

#[test]
fn small_subnets() {
    for (last, prefix, gateway) in [(5, 32, None), (0, 31, Some(1)), (1, 30, Some(2))] {
        let mut c = good();
        c.networks[1] = Addressing::Static {
            address: Ipv4Addr::new(10, 0, 0, last),
            prefix,
            gateway: gateway.map(|g| Ipv4Addr::new(10, 0, 0, g)),
            dns: Vec::new(),
        };
        assert_eq!(c.check(&nics(2)), Ok(()), "/{prefix}");
    }
}

#[test]
fn key_data_starts_with_its_type() {
    // As ssh-keygen writes them.
    assert_eq!(blob_start("ssh-ed25519"), "AAAAC3NzaC1lZDI1NTE5");
    assert!("AAAAB3NzaC1yc2EAAAADAQAB".starts_with(&blob_start("ssh-rsa")));
    assert!(
        "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTY"
            .starts_with(&blob_start("ecdsa-sha2-nistp256"))
    );
}

/// Reads a file back out of the image as a reader would: the primary
/// descriptor, its root record, then the root directory's entries.
fn read_back(img: &[u8], want: &str) -> Option<Vec<u8>> {
    let pvd = &img[16 * SECTOR..17 * SECTOR];
    assert_eq!(&pvd[1..6], b"CD001");
    let le32 = |b: &[u8]| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize;
    let root = &pvd[156..156 + 34];
    let (extent, len) = (le32(&root[2..]), le32(&root[10..]));
    let dir = &img[extent * SECTOR..extent * SECTOR + len];
    let mut at = 0;
    while at < dir.len() && dir[at] != 0 {
        let r = &dir[at..at + dir[at] as usize];
        let name = &r[33..33 + r[32] as usize];
        if name == format!("{want};1").as_bytes() {
            let (e, l) = (le32(&r[2..]), le32(&r[10..]));
            return Some(img[e * SECTOR..e * SECTOR + l].to_vec());
        }
        at += r[0] as usize;
    }
    None
}

#[test]
fn the_image() {
    let c = good();
    let n = nics(2);
    let id = VmId::new("vm-7f3c").unwrap();
    let img = c.image(&id, &n);
    assert_eq!(img.len() % SECTOR, 0);
    assert_eq!(&img[16 * SECTOR + 40..16 * SECTOR + 46], b"cidata");
    assert_eq!(&img[17 * SECTOR..17 * SECTOR + 6], b"\xffCD001");
    let total = u32::from_le_bytes(img[16 * SECTOR + 80..16 * SECTOR + 84].try_into().unwrap());
    assert_eq!(total as usize * SECTOR, img.len());
    assert_eq!(
        read_back(&img, "USER-DATA").unwrap(),
        c.user_data().as_bytes()
    );
    assert_eq!(
        read_back(&img, "META-DATA").unwrap(),
        c.meta_data(&id).as_bytes()
    );
    assert_eq!(
        read_back(&img, "NETWORK-CONFIG").unwrap(),
        c.network_config(&n).as_bytes()
    );
    // The same spec gives the same bytes.
    assert_eq!(img, c.image(&id, &n));
}
