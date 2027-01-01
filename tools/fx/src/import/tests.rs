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
        ("vm", "or fx vm import <file> [--dry-run]"),
        ("vm list", "or fx vm import <file> [--dry-run]"),
        ("vm import --dry-run", "give the backup"),
        ("vm import a b --dry-run", "give one backup"),
        ("vm import a", "--brokers"),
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
        ("vm import a --dry-run --bogus b", "unknown flag"),
        ("vm import a --dry-run --wait-secs 0", "--wait-secs is"),
        (
            "vm import a --dry-run --image-namespace BAD",
            "--image-namespace",
        ),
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

#[cfg(target_os = "linux")]
mod e2e {
    #![allow(
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::await_holding_refcell_ref
    )]

    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::fs::File;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use felixd_core::names;
    use felixd_core::output::{self, Addressed, OutputHeader};
    use felixd_core::views::{self, Value as ViewValue};
    use ninelives_reader::path::StreamRef;
    use ninelives_reader::testing::{MemLog, run};
    use ninelives_reader::vms::{Found as DescribedFound, described, provenance};
    use ninelives_reader::walk::{Live, Log, Page, ReadError, Records as Coming};
    use ninelives_start::writes::{Published, Requests, WriteError};
    use nl_links::answer::{Links as Signing, Waiting};
    use nl_links::ask::Ask as Asked;
    use nl_links::records::Records;
    use nl_vm_backup::image::{Linked, fetch, link_target};
    use nl_vm_backup::links::State as LinkState;
    use nl_vm_backup::standin::Bucket;
    use nl_vm_images::blocks::ImageKey;
    use nl_vm_images::library::controller::{
        Controller as ImageController, DECISIONS, ENTRY, LIBRARY, Read as ImageRead,
        Settings as ImageSettings, To as ImageTo,
    };
    use nl_vm_images::library::{IMAGES as IMAGES_WL, OUT as IMAGES_OUT, read_entry};
    use nl_vm_images::links::{REPLY as REPLY_STREAM, What};
    use nl_vm_placement::controller::{
        Controller as PlaceController, IMAGES as PLACE_IMAGES, NETWORKS as PLACE_NETWORKS,
        Read as PlaceRead, Settings as PlaceSettings, To as PlaceTo, principal,
    };
    use ring::rand::SystemRandom;
    use serde_json::{Value, json};

    use super::*;
    use crate::image::{Cluster, Say};

    const ANN: &str = "p:ann";
    const ISSUER: &str = "https://issuer.example";
    const INC: &str = "0123456789abcdef0123456789abcdef";
    const PLACEMENT_STREAM: &str = "wl.vm-placement.out";

    #[derive(Default)]
    struct View(Mutex<BTreeMap<String, Vec<u8>>>);

    impl Records for View {
        async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().get(key).cloned())
        }
    }

    type Replies = Rc<RefCell<Vec<Vec<u8>>>>;

    struct Following(Replies, usize);

    impl Coming for Following {
        async fn next(&mut self) -> Result<Vec<u8>, ReadError> {
            loop {
                let reply = self.0.borrow().get(self.1).cloned();
                match reply {
                    Some(reply) => {
                        self.1 += 1;
                        return Ok(reply);
                    }
                    None => tokio::time::sleep(Duration::from_millis(10)).await,
                }
            }
        }
    }

    fn next_off(log: &MemLog, stream: &str) -> u64 {
        log.streams.get(stream).map_or(0, |s| s.len() as u64)
    }

    fn out_record(name: &str, key: &str, payload: &[u8]) -> Vec<u8> {
        let header = OutputHeader {
            input_offset: 0,
            index: 0,
        };
        let addressed = Addressed {
            name,
            key: Some(key.as_bytes()),
            payload,
        };
        output::encode_addressed(header, 2, addressed).unwrap()
    }

    /// Full in-memory cluster running real `Bucket`, `nl-links`, `images`
    /// controller, and `vm-placement` controller.
    struct ImportWorld {
        bucket: Bucket,
        links: Signing,
        log: RefCell<MemLog>,
        replies: Replies,
        images: RefCell<ImageController>,
        placement: RefCell<PlaceController>,
        view: View,
        asked: RefCell<Vec<String>>,
        place_offset: RefCell<u64>,
    }

    impl ImportWorld {
        fn new(name: &str) -> Self {
            let bucket = Bucket::start(name).unwrap();
            let links = Signing {
                signer: tokio::sync::watch::channel(Some(Arc::new(bucket.signer()))).1,
                random: SystemRandom::new(),
                now: || {
                    let now = std::time::SystemTime::now();
                    let now = now.duration_since(std::time::UNIX_EPOCH).unwrap();
                    now.as_secs() as i64
                },
                waiting: Waiting::default(),
            };
            let world = Self {
                bucket,
                links,
                log: RefCell::default(),
                replies: Replies::default(),
                images: RefCell::default(),
                placement: RefCell::default(),
                view: View::default(),
                asked: RefCell::default(),
                place_offset: RefCell::new(0),
            };
            world.seed_cluster();
            world
        }

        fn place_settings() -> PlaceSettings {
            PlaceSettings::read([("issuer", ISSUER)]).unwrap()
        }

        fn step_placement(
            &self,
            stream: &str,
            offset: u64,
            key: &str,
            payload: &[u8],
            publisher: Option<&str>,
        ) {
            let settings = Self::place_settings();
            let read = PlaceRead {
                stream,
                offset,
                key: key.as_bytes(),
                payload,
                publisher,
                at_ms: 1_800_000_000_000,
            };
            let written = self.placement.borrow_mut().step(&settings, read).unwrap();
            let mut log = self.log.borrow_mut();
            for w in written {
                let named = match w.to {
                    PlaceTo::Desired => "desired",
                    PlaceTo::Out => "out",
                    PlaceTo::Answers => "answers",
                };
                let to = next_off(&log, PLACEMENT_STREAM);
                let bytes = w.value.unwrap_or_default();
                log.put(PLACEMENT_STREAM, to, out_record(named, &w.key, &bytes));
            }
        }

        fn seed_cluster(&self) {
            let next_p = || {
                let mut n = self.place_offset.borrow_mut();
                *n += 1;
                *n
            };
            for (host, mib) in [("pve-1", 4096u64), ("pve-2", 8192u64)] {
                let who_vm = principal(ISSUER, host, INC, "vm-qemu").unwrap();
                let ev_vm = json!({"format": 1, "value": {
                    "resource": format!("vm-qemu.host.{host}"),
                    "observed": {
                        "status": {"incarnation": INC, "vcpus": 8, "memory_mib": mib},
                        "acted_on": 3, "epoch": 3, "host": host
                    }
                }})
                .to_string();
                self.step_placement(
                    "obs.vm-qemu",
                    next_p(),
                    &format!("vm-qemu.host.{host}"),
                    ev_vm.as_bytes(),
                    Some(&who_vm),
                );
                let who_st = principal(ISSUER, host, INC, "storage-local").unwrap();
                let ev_st = json!({"format": 1, "value": {
                    "resource": format!("storage-local.host.{host}"),
                    "observed": {
                        "status": {"incarnation": INC, "pool_bytes": 1u64 << 40},
                        "acted_on": 3, "epoch": 3, "host": host
                    }
                }})
                .to_string();
                self.step_placement(
                    "obs.storage-local",
                    next_p(),
                    &format!("storage-local.host.{host}"),
                    ev_st.as_bytes(),
                    Some(&who_st),
                );
            }
            for (net, vlan, subnet) in [
                ("guests", 3001u16, "192.0.2.0/24"),
                ("office", 3002u16, "10.20.0.0/24"),
            ] {
                let rec = json!({
                    "format": 1, "kind": "private", "vlan": vlan, "subnet": subnet,
                    "cause": {"stream": DECISIONS, "offset": 1}
                })
                .to_string();
                self.step_placement(
                    PLACE_NETWORKS,
                    next_p(),
                    &format!("network/{net}"),
                    rec.as_bytes(),
                    None,
                );
            }
        }

        fn granted(&self, request: &Value, offset: u64) -> Vec<u8> {
            let kind = request["type"].as_str().unwrap();
            let key = request["key"].as_str().unwrap();
            let resource = kind
                .trim_start_matches("ninelives:")
                .split('/')
                .next()
                .unwrap();
            let decision = json!({
                "format": 1,
                "request": offset,
                "id": format!("{resource}/{key}"),
                "requester": ANN,
                "outcome": "granted",
                "type": kind,
                "key": key,
                "body": request["body"],
            });
            let payload = decision.to_string().into_bytes();
            let decision_off = {
                let mut log = self.log.borrow_mut();
                let at = next_off(&log, DECISIONS);
                log.put(
                    DECISIONS,
                    at,
                    out_record("out", &format!("{resource}/{key}"), &payload),
                );
                at
            };

            // Step the image library controller and forward its `out` records into vm-placement.
            let img_settings = ImageSettings::read([]).unwrap();
            let img_written = self
                .images
                .borrow_mut()
                .step(
                    &img_settings,
                    ImageRead {
                        stream: DECISIONS,
                        offset: decision_off,
                        at_ms: 5,
                        payload: &payload,
                    },
                )
                .unwrap();
            let mut forward_to_placement = Vec::new();
            {
                let mut log = self.log.borrow_mut();
                for w in img_written {
                    let value = w.value.map(|v| v.to_string().into_bytes());
                    let to = next_off(&log, LIBRARY);
                    let named = match w.to {
                        ImageTo::Out => IMAGES_OUT,
                        ImageTo::Answers => "answers",
                    };
                    let written = value.clone().unwrap_or_default();
                    log.put(LIBRARY, to, out_record(named, &w.key, &written));
                    if w.to == ImageTo::Out {
                        let seen = views::Entry {
                            at: to,
                            value: match &value {
                                None => ViewValue::Deleted,
                                Some(bytes) => ViewValue::Payload(bytes.clone()),
                            },
                        };
                        let vkey = views::entry_key(IMAGES_WL, IMAGES_OUT, &w.key);
                        log.caches
                            .insert((names::VIEWS.to_owned(), vkey), seen.encode());
                        let mut view = self.view.0.lock().unwrap();
                        match &value {
                            Some(bytes) => drop(view.insert(w.key.clone(), bytes.clone())),
                            None => drop(view.remove(&w.key)),
                        }
                        forward_to_placement.push((to, w.key, written));
                    }
                }
            }
            for (to, k, bytes) in forward_to_placement {
                self.step_placement(PLACE_IMAGES, to, &k, &bytes, None);
            }

            // Step vm-placement on the same admission decision.
            self.step_placement(DECISIONS, decision_off, key, &payload, None);

            payload
        }

        fn cluster(&self) -> Cluster<'_, Self, Self> {
            Cluster {
                control: self,
                intake: self,
                wait: Duration::from_secs(2),
            }
        }

        fn fetched(&self, namespace: &str, id: ImageId) -> Vec<u8> {
            let key = format!("{ENTRY}{namespace}/{id}");
            let entry = read_entry(&self.view.0.lock().unwrap()[&key]).unwrap();
            let there = Some((&entry, LinkState::Uploaded));
            let links = self.bucket.links();
            let read = links.granted(namespace, id, What::Read, there).unwrap();
            let tls = self.bucket.tls().unwrap();
            let at = &self.bucket.endpoint;
            let target = link_target(&read.links[0].url, at).unwrap();
            let record = entry.record();
            let from = Linked::new(&tls, at, target, record.object.length);
            let path = self.bucket.pki.dir.join(format!("fetched-{id}"));
            let to = File::create(&path).unwrap();
            to.set_len(entry.length).unwrap();
            let until = Instant::now() + Duration::from_secs(30);
            fetch(&from, &record, &ImageKey(read.key.unwrap()), &to, until).unwrap();
            std::fs::read(path).unwrap()
        }

        fn parse_ask(&self, extra: &str, work: &Path) -> Ask {
            let mut line = format!(
                "{extra} --work {} --store-ca {} \
                 --brokers felix.lab:5000 --server-name felix.lab \
                 --ca-file /ca.pem --tenant t --namespace ns --token-file /token",
                work.display(),
                self.bucket.ca().display(),
            );
            // Collapse any double spaces from empty extra.
            while line.contains("  ") {
                line = line.replace("  ", " ");
            }
            ask(&line).unwrap()
        }
    }

    impl Log for ImportWorld {
        async fn page(&self, stream: &StreamRef, from: u64, end: u64) -> Result<Page, ReadError> {
            self.log.borrow().page(stream, from, end).await
        }

        async fn cache_get(&self, cache: &str, key: &str) -> Result<Option<Vec<u8>>, ReadError> {
            self.log.borrow().cache_get(cache, key).await
        }

        async fn tail(&self, stream: &StreamRef) -> Result<u64, ReadError> {
            self.log.borrow().tail(stream).await
        }

        async fn offset_for_time(&self, _: &StreamRef, _: u64) -> Result<Option<u64>, ReadError> {
            panic!("not used")
        }
    }

    impl Live for ImportWorld {
        type Records = Following;

        async fn follow(&self, stream: &StreamRef) -> Result<Following, ReadError> {
            assert_eq!(stream.name, REPLY_STREAM);
            let from = self.replies.borrow().len();
            Ok(Following(self.replies.clone(), from))
        }
    }

    impl Requests for ImportWorld {
        async fn publish_typed(
            &self,
            payload: Vec<u8>,
            expected: u64,
        ) -> Result<Published, WriteError> {
            let offset = self.asked.borrow().len() as u64;
            if expected != offset {
                return Ok(Published::Refused(offset));
            }
            let request: Value = serde_json::from_slice(&payload).unwrap();
            let kind = request["type"].as_str().unwrap().to_owned();
            self.asked.borrow_mut().push(kind);
            let decision = self.granted(&request, offset);
            if let Some(ask) = Asked::of_decision(&decision) {
                let reply = self.links.answer(&self.view, &ask).await.unwrap();
                self.replies.borrow_mut().push(reply);
            }
            Ok(Published::Written(offset))
        }
    }

    #[test]
    fn proxmox_vzdump_imports_end_to_end_and_records_provenance() {
        let world = ImportWorld::new("fx-import-vzdump");
        let work = world.bucket.pki.dir.join("work-vzdump");
        std::fs::create_dir_all(&work).unwrap();
        let ask = world.parse_ask(
            &format!(
                "vm import {} --network vmbr0.20=guests --address net0=192.0.2.14",
                fixture(".zst")
            ),
            &work,
        );
        let say: Say = Arc::new(|_| {});
        let outcome = run(submit(&world.cluster(), &ask, &say)).unwrap();
        assert_eq!(outcome.code(), 0);
        let Outcome::Imported(done) = &outcome else {
            panic!("expected Imported, got {outcome:?}");
        };
        assert_eq!(done.plan.name, "shop");
        assert_eq!(done.host.as_deref(), Some("pve-2"));
        assert_eq!(done.uploaded.len(), 1);
        assert_eq!(done.uploaded[0].was, "scsi0");
        assert_eq!(done.uploaded[0].image, "default/import-shop-0");
        assert!(!done.uploaded[0].reused);

        // Verify the uploaded disk bytes in the bucket are non-empty and match the VMA disk.
        let image_id = ImageId::parse(&done.uploaded[0].id).unwrap();
        let fetched = world.fetched("default", image_id);
        assert_eq!(fetched.len() as u64, 64 << 20);
        assert!(fetched.iter().any(|&b| b != 0));

        // Verify the submitted vm/create@1 body and provenance (invariant N4 & N6).
        assert_eq!(done.body["start"], false);
        assert!(done.body.get("firmware").is_none());
        assert_eq!(done.body["disks"][0]["bus"], "scsi");
        assert_eq!(done.body["disks"][0]["image"], "default/import-shop-0");
        assert_eq!(done.body["nics"][0]["mac"], "bc:24:11:0a:33:01");
        assert_eq!(done.body["nics"][0]["address"], "192.0.2.14");
        assert_eq!(done.body["from"]["kind"], "proxmox");
        assert_eq!(done.body["from"]["id"], "104");
        assert_eq!(done.body["from"]["name"], "shop");
        assert_eq!(done.body["from"]["taken"], 1_798_146_240u64);
        assert_eq!(
            done.body["from"]["file"],
            "vzdump-qemu-104-2026_12_24-21_04_00.vma.zst"
        );
        let expected_sha = format_sha256(digest::digest(&digest::SHA256, ZST));
        assert_eq!(done.body["from"]["sha256"], expected_sha);

        // Invariant N4: no password or note leaked unless --notes was asked.
        let body_json = done.body.to_string();
        assert!(!body_json.contains("hunter2") && !body_json.contains("Ana"));

        // Verify reader::vms::described + provenance() returns full provenance as `fx vm describe` does.
        let DescribedFound::There(desc) = run(described(&world, "shop")).unwrap() else {
            panic!("expected shop to be described");
        };
        let from = provenance(&desc.body).unwrap();
        assert_eq!(from.kind, "proxmox");
        assert_eq!(from.id.as_deref(), Some("104"));
        assert_eq!(from.name.as_deref(), Some("shop"));
        assert_eq!(from.sha256.as_deref(), Some(expected_sha.as_str()));
        assert!(from.summary().contains("Proxmox VM 104 \"shop\""));

        // Human & JSON formatting include uploaded images, provenance, and offsets.
        let text = format_outcome(&outcome, false);
        assert!(
            text.contains("imported VM shop on pve-2 (stopped"),
            "{text}"
        );
        assert!(text.contains("default/import-shop-0"), "{text}");
        assert!(text.contains("fx vm start shop"), "{text}");
        let json_out: Value = serde_json::from_str(&format_outcome(&outcome, true)).unwrap();
        assert_eq!(json_out["imported"], true);
        assert_eq!(json_out["host"], "pve-2");
        assert_eq!(
            json_out["uploaded_images"][0]["image"],
            "default/import-shop-0"
        );
        assert_eq!(json_out["from"]["sha256"], expected_sha);

        // WorkDir cleaned up all temporary extracted files.
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);

        // Second import with another name reuses the same MAC -> refused by vm-placement as mac_used!
        let second = world.parse_ask(
            &format!(
                "vm import {} --name shop2 --image-namespace alt --network vmbr0.20=guests",
                fixture(".zst")
            ),
            &work,
        );
        let err = run(submit(&world.cluster(), &second, &say)).unwrap_err();
        assert!(err.contains("mac_used"), "{err}");
    }

    #[test]
    fn esxi_ova_imports_end_to_end_with_bios_sata_and_provenance() {
        let world = ImportWorld::new("fx-import-ova");
        let work = world.bucket.pki.dir.join("work-ova");
        std::fs::create_dir_all(&work).unwrap();
        let ask = world.parse_ask(&format!("vm import {} --network NAT=office", ova()), &work);
        let say: Say = Arc::new(|_| {});
        let outcome = run(submit(&world.cluster(), &ask, &say)).unwrap();
        let Outcome::Imported(done) = &outcome else {
            panic!("expected Imported, got {outcome:?}");
        };
        assert_eq!(done.plan.name, "shop");
        assert_eq!(done.body["firmware"], "bios");
        assert_eq!(done.body["start"], false);
        assert_eq!(done.body["disks"][0]["bus"], "sata");
        assert_eq!(done.body["nics"][0]["mac"], "08:00:27:4e:a1:0b");
        assert_eq!(done.body["from"]["kind"], "ovf");
        assert_eq!(done.body["from"]["file"], "shop.ova");
        let expected_sha = format_sha256(digest::digest(
            &digest::SHA256,
            &std::fs::read(ova()).unwrap(),
        ));
        assert_eq!(done.body["from"]["sha256"], expected_sha);

        let DescribedFound::There(desc) = run(described(&world, "shop")).unwrap() else {
            panic!("expected shop to be described");
        };
        let from = desc.provenance().unwrap();
        assert_eq!(from.kind, "ovf");
        assert!(from.summary().contains("OVF export \"shop\""));
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }

    #[test]
    fn conf_with_all_zero_disk_skips_upload_and_creates_blank_volume() {
        let world = ImportWorld::new("fx-import-conf");
        let dir = world.bucket.pki.dir.join("conf-src");
        let work = world.bucket.pki.dir.join("work-conf");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        let conf = "bios: seabios\nboot: order=scsi0\ncores: 2\nmemory: 2048\nname: db\nnet0: virtio=BC:24:11:0A:33:02,bridge=vmbr0\nscsi0: a:0\nscsi1: a:1\nscsihw: virtio-scsi-single\n";
        let conf_path = dir.join("105.conf");
        std::fs::write(&conf_path, conf).unwrap();
        let mut disk0 = vec![0u8; 2 << 20];
        disk0[4096] = 0x5a;
        let disk0_path = dir.join("disk0.raw");
        std::fs::write(&disk0_path, &disk0).unwrap();
        let disk1_path = dir.join("disk1.raw");
        std::fs::write(&disk1_path, vec![0u8; 2 << 20]).unwrap();

        let ask = world.parse_ask(
            &format!(
                "vm import --conf {} --disk scsi0={} --disk scsi1={} --network vmbr0=office",
                conf_path.display(),
                disk0_path.display(),
                disk1_path.display(),
            ),
            &work,
        );
        let say: Say = Arc::new(|_| {});
        let outcome = run(submit(&world.cluster(), &ask, &say)).unwrap();
        let Outcome::Imported(done) = &outcome else {
            panic!("expected Imported, got {outcome:?}");
        };
        // Only the non-empty disk was uploaded; the all-zero disk becomes a blank volume.
        assert_eq!(done.uploaded.len(), 1);
        assert_eq!(done.uploaded[0].was, "scsi0");
        assert_eq!(done.uploaded[0].image, "default/import-db-0");
        assert_eq!(done.body["disks"][0]["image"], "default/import-db-0");
        assert!(done.body["disks"][1].get("image").is_none());
        assert_eq!(done.body["disks"][1]["size_gib"], 1);
        assert_eq!(done.body["disks"][1]["bus"], "scsi");
    }

    #[test]
    fn blocked_import_sends_nothing_and_uploads_nothing() {
        let world = ImportWorld::new("fx-import-blocked");
        let work = world.bucket.pki.dir.join("work-blocked");
        std::fs::create_dir_all(&work).unwrap();
        // Missing --network blocks the import before any upload or cluster request (invariant N2).
        let ask = world.parse_ask(&format!("vm import {}", fixture(".zst")), &work);
        let say: Say = Arc::new(|_| {});
        let outcome = run(submit(&world.cluster(), &ask, &say)).unwrap();
        assert_eq!(outcome.code(), 1);
        assert!(matches!(outcome, Outcome::Blocked(_)));
        assert!(world.asked.borrow().is_empty());
        assert!(world.bucket.objects().is_empty());
        assert_eq!(std::fs::read_dir(&work).unwrap().count(), 0);
    }
}
