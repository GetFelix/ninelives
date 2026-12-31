//! Every seed through its target's checks, and small damage to each, so that
//! `cargo test` alone shows that they still work.

use std::fs;
use std::path::PathBuf;

type Target = (&'static str, fn(&[u8]));

const TARGETS: [Target; 2] = [("principal", super::principal), ("request", super::request)];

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

/// Every seed reaches the real logic instead of failing at the door.
#[test]
fn the_seeds_are_read() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("seeds");
    let read = |name: &str| {
        let files = fs::read_dir(dir.join(name)).unwrap();
        files.map(|f| fs::read(f.unwrap().path()).unwrap())
    };
    assert!(read("principal").any(|s| {
        std::str::from_utf8(&s)
            .ok()
            .and_then(nl_names::segment_of)
            .is_some()
    }));
    assert!(read("principal").any(|s| {
        std::str::from_utf8(&s)
            .ok()
            .and_then(nl_names::split_key)
            .is_some()
    }));
    assert!(read("request").any(|s| {
        let mut tree = nl_names::Tree::default();
        let policy = nl_names::Policy {
            operators: &["p:operator"],
        };
        let out = nl_names::decide(&policy, &mut tree, 0, Some("p:operator"), &s);
        out.len() == 2
    }));
}
