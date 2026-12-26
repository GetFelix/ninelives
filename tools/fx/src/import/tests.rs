use std::io::Cursor;

use super::*;
use crate::config::{self, Command};

const NAME: &str = "vzdump-qemu-104-2026_12_24-21_04_00.vma";
const ZST: &[u8] =
    include_bytes!("../../tests/fixtures/vm-import/vzdump-qemu-104-2026_12_24-21_04_00.vma.zst");
const GZ: &[u8] =
    include_bytes!("../../tests/fixtures/vm-import/vzdump-qemu-104-2026_12_24-21_04_00.vma.gz");

fn words(line: &str) -> Vec<String> {
    line.split(' ').map(str::to_owned).collect()
}

/// Through fx's own command line, with nothing in the environment.
fn ask(line: &str) -> Result<Ask, String> {
    match config::parse(&words(line), &|_| None)? {
        Command::Import(ask) => Ok(*ask),
        other => panic!("{other:?}"),
    }
}

fn fixture(end: &str) -> String {
    format!(
        "{}/tests/fixtures/vm-import/{NAME}{end}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn report(line: &str) -> Result<(Plan, String), String> {
    run(&ask(line).unwrap())
}

#[test]
fn a_backup_says_what_comes_over() {
    let (plan, text) = report(&format!(
        "vm import {} --dry-run --network vmbr0.20=guests --address net0=192.0.2.14",
        fixture(".zst")
    ))
    .unwrap();
    assert!(plan.possible());
    assert_eq!(
        text,
        "\
shop, from Proxmox VM 104 \"shop\", backed up 2026-12-24 21:04 UTC

Comes over     2 vCPUs, 2 GiB memory
               1 disk: 64 MiB (16 KiB of data)
               1 network card with its MAC address
               192.0.2.14 on guests, as a reserved address
               UEFI firmware with its boot entries
Will differ    The processor is the machine's own, was kvm64
               The disk scsi0 grows from 64 MiB to 1 GiB
               Network cards may get other names in Linux (such as ens18
                 before). A guest that sets its address by that name starts
                 without a network. Its console works
Stays behind   The cloud-init settings. What they set is in the VM already
               Its notes and tags. --notes sends them too
Not possible   nothing
"
    );
    let (_, gz) = report(&format!(
        "vm import {} --dry-run --network vmbr0.20=guests --address net0=192.0.2.14",
        fixture(".gz")
    ))
    .unwrap();
    assert_eq!(gz, text);
}

#[test]
fn json_has_the_same_and_no_secret() {
    let line = format!("vm import {} --dry-run --json", fixture(".zst"));
    let (plan, text) = report(&line).unwrap();
    assert!(!plan.possible(), "its network wasn't named");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["possible"], false);
    assert_eq!(
        v["from"],
        json!({"kind": "proxmox", "id": "104", "name": "shop", "taken": 1_798_146_240})
    );
    assert_eq!(
        v["not_possible"][0]["option"],
        "--network vmbr0.20=<network>"
    );
    assert_eq!(
        v["vm"]["disks"],
        json!([{"was": "scsi0", "bytes": 64 << 20, "size_gib": 1, "bus": "scsi", "boot": true}])
    );
    assert_eq!(v["vm"]["nics"][0]["mac"], "bc:24:11:0a:33:01");
    assert!(!text.contains("hunter2") && !text.contains("Ana"));
    let (_, text) = report(&format!("{line} --notes")).unwrap();
    assert!(text.contains("ask Ana") && !text.contains("hunter2"));
}

fn read(raw: &[u8]) -> Result<Plan, String> {
    plan(Cursor::new(raw), &Options::default())
}

fn inflated() -> Vec<u8> {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(GZ)
        .read_to_end(&mut raw)
        .unwrap();
    raw
}

#[test]
fn the_compression_is_told_by_the_first_bytes() {
    let plain = read(&inflated()).unwrap();
    assert_eq!(read(ZST).unwrap(), plain);
    assert_eq!(read(GZ).unwrap(), plain);
    assert!(
        read(b"\x89LZO\0\r\n\x1a\n")
            .unwrap_err()
            .contains("run lzop -d")
    );
    for other in [&b""[..], b"VM", b"PK\x03\x04 an archive"] {
        assert_eq!(read(other).unwrap_err(), "this isn't a vma file");
    }
}

#[test]
fn a_damaged_or_short_backup_is_refused() {
    let whole = read(ZST).unwrap();
    for raw in [ZST, GZ] {
        for cut in [6, 100, raw.len() / 2, raw.len() - 1] {
            assert!(read(&raw[..cut]).is_err(), "{cut}");
        }
        // The compression's own checksum is what finds a changed block.
        let mut last = raw.to_vec();
        let at = last.len() - if raw == ZST { 1 } else { 5 };
        last[at] ^= 1;
        let error = read(&last).unwrap_err();
        assert!(error.contains("compressed data is damaged"), "{error}");
        // A change anywhere is refused, or was in a bit that says nothing.
        for at in (4..raw.len()).step_by(97) {
            let mut raw = raw.to_vec();
            raw[at] ^= 0x10;
            assert!(read(&raw).map_or(true, |plan| plan == whole), "{at}");
        }
    }
    let twice = [ZST, ZST].concat();
    assert!(
        read(&twice)
            .unwrap_err()
            .contains("several compressed files")
    );
}

#[test]
fn what_is_asked() {
    let got = ask(&format!(
        "vm import /a/{NAME}.zst --dry-run --name new --network vmbr0=x --without scsi1 --without net1 --notes"
    ))
    .unwrap();
    assert_eq!(got.options.id.as_deref(), Some("104"));
    assert_eq!(got.options.without.len(), 2);
    assert!(got.options.notes && !got.json);
    assert_eq!(ask("vm import - --dry-run").unwrap().options.id, None);
    for (line, says) in [
        ("vm", "or fx vm import <file> --dry-run"),
        ("vm list", "or fx vm import <file> --dry-run"),
        ("vm import --dry-run", "give the backup"),
        ("vm import a b --dry-run", "give one backup"),
        ("vm import a", "isn't built yet"),
        (
            "vm import a --dry-run --network vmbr0",
            "--network is <bridge>=<network>",
        ),
        (
            "vm import a --dry-run --network =x",
            "--network is <bridge>=<network>",
        ),
        (
            "vm import a --dry-run --network a=x --network a=y",
            "--network a given twice",
        ),
        (
            "vm import a --dry-run --address net0=nowhere",
            "--address is",
        ),
        ("vm import a --dry-run --name", "--name needs a value"),
        ("vm import a --dry-run --brokers b", "unknown flag"),
    ] {
        let error = ask(line).unwrap_err();
        assert!(error.contains(says), "{line}: {error}");
    }
    assert_eq!(
        config::parse(&words("vm import --help"), &|_| None),
        Ok(Command::Help)
    );
    let container = report("vm import /a/vzdump-lxc-105-2026.tar.zst --dry-run").unwrap_err();
    assert!(container.contains("container"), "{container}");
    assert!(
        report("vm import /not/there.vma --dry-run")
            .unwrap_err()
            .starts_with("/not/there.vma: ")
    );
}

fn ova() -> String {
    format!(
        "{}/tests/fixtures/vm-import/shop.ova",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[test]
fn an_export_says_what_comes_over() {
    let line = format!("vm import {} --dry-run --network NAT=office", ova());
    let (plan, text) = report(&line).unwrap();
    assert!(plan.possible());
    assert_eq!(
        text,
        "\
shop, from an OVF export of \"shop\"

Comes over     1 vCPU, 2 GiB memory
               1 disk: 5 MiB (256.5 KiB of data)
               1 network card with its MAC address
               BIOS firmware
Will differ    The disk sata0 grows from 5 MiB to 1 GiB
               net0 is a virtio card, was e1000. Linux has its driver, and
                 Windows needs it installed first
               Network cards may get other names in Linux (such as ens18
                 before). A guest that sets its address by that name starts
                 without a network. Its console works
Stays behind   The CD drive
               These settings and devices: a sound card
Not possible   nothing
"
    );
    let (_, text) = report(&format!("{line} --json")).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        v["from"],
        json!({"kind": "ovf", "id": null, "name": "shop", "taken": null, "manifest": true})
    );
    assert_eq!(v["vm"]["nics"][0]["mac"], "08:00:27:4e:a1:0b");
}

#[test]
fn an_ovf_is_read_with_the_files_beside_it() {
    let dir = std::env::temp_dir().join(format!("fx-ovf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let raw = std::fs::read(ova()).unwrap();
    // The archive's files, which are in this order.
    let mut at = 0;
    for name in ["shop.ovf", "shop-disk001.vmdk", "shop.mf"] {
        assert!(raw[at..].starts_with(name.as_bytes()));
        let size = std::str::from_utf8(&raw[at + 124..at + 135]).unwrap();
        let size = usize::from_str_radix(size, 8).unwrap();
        std::fs::write(dir.join(name), &raw[at + 512..at + 512 + size]).unwrap();
        at += 512 + size.next_multiple_of(512);
    }
    let line = |file: &str| {
        format!(
            "vm import {} --dry-run --network NAT=office",
            dir.join(file).display()
        )
    };
    let in_one = report(&format!(
        "vm import {} --dry-run --network NAT=office",
        ova()
    ));
    assert_eq!(report(&line("shop.ovf")).unwrap(), in_one.unwrap());

    // A link beside it could be to any file.
    let disk = dir.join("shop-disk001.vmdk");
    std::fs::rename(&disk, dir.join("elsewhere")).unwrap();
    let error = report(&line("shop.ovf")).unwrap_err();
    assert!(
        error.ends_with("shop.ovf: shop-disk001.vmdk is missing"),
        "{error}"
    );
    std::os::unix::fs::symlink(dir.join("elsewhere"), &disk).unwrap();
    let error = report(&line("shop.ovf")).unwrap_err();
    assert!(error.contains("it is a link or a folder"), "{error}");
    let error = report(&line("not.ovf")).unwrap_err();
    assert!(error.contains("not.ovf is missing"), "{error}");
    let error = report(&line("not.ova")).unwrap_err();
    assert!(error.contains("not.ova: "), "{error}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_configuration_and_its_disks() {
    let dir = std::env::temp_dir().join(format!("fx-conf-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let at = |name: &str| dir.join(name).display().to_string();
    let conf = "bios: ovmf\nboot: order=scsi0\ncores: 2\nefidisk0: a:1,efitype=4m\nmemory: 2048\nname: shop\nnet0: virtio=BC:24:11:0A:33:01,bridge=vmbr0\nscsi0: a:0\nscsi1: a:2\nscsihw: virtio-scsi-single\n";
    std::fs::write(at("104.conf"), conf).unwrap();
    let mut disk = vec![0; 3 << 20];
    disk[1 << 20] = 1;
    std::fs::write(at("vm-104-disk-0"), &disk).unwrap();
    std::fs::write(at("vars.raw"), vec![7; 528 << 10]).unwrap();
    let line = format!(
        "vm import --conf {} --dry-run --network vmbr0=office",
        at("104.conf")
    );
    let both = format!(
        "{line} --disk scsi0={} --disk efidisk0={}",
        at("vm-104-disk-0"),
        at("vars.raw")
    );
    let (plan, text) = report(&both).unwrap();
    assert!(plan.possible());
    assert!(
        text.starts_with("shop, from Proxmox VM 104 \"shop\"\n"),
        "{text}"
    );
    for line in [
        "1 disk: 3 MiB (64 KiB of data)",
        "UEFI firmware with its boot entries",
        "The disk scsi1: no --disk was given for it",
    ] {
        assert!(text.contains(line), "{line}\n{text}");
    }
    let (plan, text) = report(&line).unwrap();
    assert!(!plan.possible());
    assert!(text.contains("scsi0, can't come: no --disk was"), "{text}");
    let (_, json) = report(&format!("{both} --json")).unwrap();
    assert!(json.contains(r#""kind":"proxmox""#) && !json.contains("manifest"));

    for (more, says) in [
        (
            "--disk scsi2=/not/there",
            "--disk scsi2: it has no such disk",
        ),
        ("--disk scsi0=/not/there", "the disk scsi0, /not/there: "),
        ("--disk scsi0=/dev/null", "/dev/null: it is empty"),
    ] {
        let error = report(&format!("{line} {more}")).unwrap_err();
        assert!(error.contains(says), "{error}");
    }
    std::fs::remove_dir_all(&dir).unwrap();

    for (line, says) in [
        ("vm import a --conf b --dry-run", "not both"),
        (
            "vm import a --disk scsi0=b --dry-run",
            "--disk goes with --conf",
        ),
        (
            "vm import --conf a --conf b --dry-run",
            "--conf given twice",
        ),
        (
            "vm import --conf a --disk scsi0 --dry-run",
            "--disk is <drive>=<file>",
        ),
        (
            "vm import --conf a --disk scsi0=a --disk scsi0=b --dry-run",
            "--disk scsi0 given twice",
        ),
    ] {
        let error = ask(line).unwrap_err();
        assert!(error.contains(says), "{line}: {error}");
    }
}
