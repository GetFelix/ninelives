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
        ("vm", "give fx vm import"),
        ("vm list", "give fx vm import"),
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
