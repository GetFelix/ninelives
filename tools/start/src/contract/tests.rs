#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use super::*;

fn exporting(names: &[&str]) -> Result<&'static str, String> {
    let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
    rule(&[], &names)
}

#[test]
fn the_contract_is_the_one_whose_interfaces_are_all_exported() {
    let step = "felixd:workload/step@0.4.0";
    let state = "felixd:workload/state@0.4.0";
    assert_eq!(exporting(&[step, state]), Ok("0.4.0"));
    assert!(exporting(&[step]).unwrap_err().contains("does not export"));
    // 0.5 and 0.6 have a settings interface too.
    let (step, state) = ("felixd:workload/step@0.5.0", "felixd:workload/state@0.5.0");
    assert!(exporting(&[step, state]).is_err());
    let settings = "felixd:workload/settings@0.5.0";
    assert_eq!(exporting(&[step, state, settings]), Ok("0.5.0"));
}

#[test]
fn an_import_an_old_contract_and_a_newer_one_are_refused_in_felixds_words() {
    let clock = ["wasi:clocks/wall-clock@0.2.0".to_owned()];
    let why = rule(&clock, &[]).unwrap_err();
    assert!(why.contains("may import nothing"), "{why}");
    let why = exporting(&["step", "snapshot", "restore", "inspect"]).unwrap_err();
    assert!(why.contains("rebuild it against 0.6"), "{why}");
    let why = exporting(&["felixd:workload/step@0.9.0"]).unwrap_err();
    assert!(why.contains("this build does not know"), "{why}");
    assert!(exporting(&[]).unwrap_err().ends_with("it exports nothing"));
}

#[test]
fn bytes_that_are_no_component_are_refused() {
    assert!(read(b"not wasm").is_err());
    let why = read(b"\0asm\x01\0\0\0").unwrap_err();
    assert!(why.contains("not a valid component"), "{why}");
    let why = read(b"\0asm\x0d\0\x01\0").unwrap_err();
    assert!(why.ends_with("it exports nothing"), "{why}");
}

#[test]
fn settings_for_a_contract_without_them_are_refused() {
    let set: BTreeMap<String, String> = [("above".to_owned(), "80".to_owned())].into();
    let set = GuestSettings::try_from(set).unwrap();
    let why = check_settings("0.4.0", &set).unwrap_err();
    assert!(why.contains("takes none"), "{why}");
    assert!(check_settings("0.5.0", &set).is_ok());
    assert!(check_settings("0.4.0", &GuestSettings::default()).is_ok());
}
