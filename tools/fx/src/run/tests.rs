#![allow(clippy::unwrap_used, clippy::panic)]

use felixd_core::{module, spec};

use super::*;
use crate::at::tests::{COUNTER, FAULTY, JOIN, THRESHOLD, set};

#[test]
fn a_module_felixd_would_refuse_is_refused_before_connecting() {
    let runtime = shared::host().unwrap();
    assert!(shared::check(&runtime, b"\0asm\x01\0\0\0").is_err());
    assert!(shared::check(&runtime, b"not wasm").is_err());
    // A component that imports what felixd does not give.
    assert!(shared::check(&runtime, COUNTER).is_ok() && shared::check(&runtime, FAULTY).is_ok());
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
