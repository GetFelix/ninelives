#![allow(clippy::unwrap_used, clippy::panic)]

use felixd_core::{module, spec};
use felixd_runtime::Runtime;
use ninelives_start::contract;

use super::*;
use crate::at::tests::{COUNTER, FAULTY, JOIN, THRESHOLD, set};

#[test]
fn a_module_felixd_would_refuse_is_refused_before_connecting() {
    assert!(check(b"\0asm\x01\0\0\0").is_err());
    assert!(check(b"not wasm").is_err());
    // A component that imports what felixd does not give.
    assert!(check(COUNTER).is_ok() && check(FAULTY).is_ok());
    let dir = std::env::temp_dir().join(format!("fx-run-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bad = dir.join("bad.wasm");
    std::fs::write(&bad, b"not wasm").unwrap();
    let error = read_module(bad.to_str().unwrap()).unwrap_err();
    assert!(format!("{error:#}").contains("not a module felixd runs"));
    let good = dir.join("counter.wasm");
    std::fs::write(&good, COUNTER).unwrap();
    let module = read_module(good.to_str().unwrap()).unwrap();
    assert_eq!(module.hash, module::hash(COUNTER));
    assert!(read_module(dir.join("missing.wasm").to_str().unwrap()).is_err());
}

#[test]
fn a_module_is_run_on_its_settings_before_connecting() {
    let dir = std::env::temp_dir().join(format!("fx-run-set-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, bytes).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let (threshold, counter) = (file("t.wasm", THRESHOLD), file("c.wasm", COUNTER));
    let (module, reads) = read_configured(&threshold, &set(&[("above", "80")])).unwrap();
    assert_eq!(module.hash, module::hash(THRESHOLD));
    // An older node does not know the module's contract.
    assert_eq!(reads, spec::SETTINGS_READS);
    // Each alone would do, and the module refuses them together.
    let crossed = read_configured(&threshold, &set(&[("above", "10"), ("below", "90")]));
    let why = crossed.unwrap_err().to_string();
    assert!(
        why.starts_with(&threshold) && why.contains("every reading is an alert"),
        "{why}"
    );
    assert!(read_configured(&threshold, &set(&[("abvoe", "80")])).is_err());

    let none = GuestSettings::default();
    assert_eq!(read_configured(&counter, &none).unwrap().1, 0);
    // One that goes by names does not run without them.
    let join = file("j.wasm", JOIN);
    let why = format!("{:#}", read_configured(&join, &none).unwrap_err());
    assert!(
        why.starts_with(&join) && why.contains("goes by names, and fx run gives none"),
        "{why}"
    );
    // One on a contract from before settings takes none.
    assert!(read_configured(&counter, &set(&[("above", "80")])).is_err());
}

/// Mission control has no Wasm engine, and reads a module with
/// `ninelives_start::contract` instead.
#[test]
fn the_reader_mission_control_uses_agrees_with_felixds_runtime() {
    let runtime = Runtime::new().unwrap();
    let both = |bytes: &[u8]| {
        let compiled = runtime.compile(bytes).map(|c| c.contract());
        (
            compiled.map_err(|why| why.to_string()),
            contract::read(bytes),
        )
    };
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/components");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "wasm") {
            let (felixd, read) = both(&std::fs::read(&path).unwrap());
            assert_eq!(read.ok(), felixd.ok(), "{path:?}");
            seen += 1;
        }
    }
    assert!(seen >= 7, "{seen}");
    for bytes in [&b"not wasm"[..], b"\0asm\x01\0\0\0"] {
        let (felixd, read) = both(bytes);
        assert!(felixd.is_err() && read.is_err(), "{felixd:?} {read:?}");
    }
    // An empty component: the same words, too.
    let (felixd, read) = both(b"\0asm\x0d\0\x01\0");
    assert_eq!(read, felixd);
}
