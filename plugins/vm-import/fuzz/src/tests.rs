//! Every seed through its target's checks, and small damage to each, so that
//! `cargo test` alone shows that they still work.

use std::fs;
use std::path::PathBuf;

type Target = (&'static str, fn(&[u8]));

const TARGETS: [Target; 5] = [
    ("vma", super::vma),
    ("export", super::export),
    ("disk", super::disk),
    ("conf", super::conf),
    ("ovf", super::ovf),
];

#[test]
fn the_seeds_and_damage_to_them() {
    for (name, target) in TARGETS {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("seeds");
        let mut seeds = 0;
        for seed in fs::read_dir(dir.join(name)).unwrap() {
            let seed = fs::read(seed.unwrap().path()).unwrap();
            seeds += 1;
            target(&seed);
            for at in (0..seed.len()).step_by(seed.len() / 300 + 1) {
                let mut bad = seed.clone();
                bad[at] ^= 1 << (at % 8);
                target(&bad);
                target(&seed[..at]);
            }
        }
        assert!(seeds > 0, "{name}");
    }
}

/// A seed that is refused at once would start the fuzzer from nothing.
#[test]
fn the_seeds_are_read() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("seeds");
    let read = |name: &str| {
        let files = fs::read_dir(dir.join(name)).unwrap();
        files.map(|f| fs::read(f.unwrap().path()).unwrap())
    };
    use nl_vm_import::{conf::Conf, disk, export::Export, ovf::Ovf, vma::Reader};
    use std::io::Cursor;
    assert!(read("vma").all(|s| Reader::open(s.as_slice()).is_ok()));
    assert!(read("export").all(|s| {
        let mut export = Export::open_ova(Cursor::new(s)).unwrap();
        export.unpack(|_, _, _| Ok(())).is_ok()
    }));
    assert!(read("disk").all(|s| {
        let format = [disk::Format::Vmdk, disk::Format::Qcow2][usize::from(s[0])];
        disk::unpack(format, Cursor::new(&s[1..]), |_, _| Ok(())).is_ok()
    }));
    assert!(read("conf").all(|s| Conf::parse(&s).is_ok()));
    assert!(read("ovf").all(|s| Ovf::parse(&s).is_ok()));
}
