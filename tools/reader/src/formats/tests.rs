use std::collections::BTreeMap;

use felixd_core::output::{Record, decode as output};
use felixd_core::{merge, response};

use super::*;
use crate::testing::{FIXTURES, fixture, pinned_felixd, records};

#[test]
fn i9_every_record_of_every_release_is_read() {
    for (release, text) in FIXTURES {
        assert!(FELIXD.contains(&release), "{release}");
        for (name, bytes) in records(text) {
            let read = match name.as_str() {
                n if n.starts_with("merge-") => merge::decode(&bytes).map(|_| ()).is_ok(),
                n if n.starts_with("response-") => response::decode(&bytes).is_ok(),
                n if n.starts_with("spec-record-") => spec_record(&bytes).is_ok(),
                "workloads-value" => workloads_value(&bytes).is_ok(),
                _ => output(&bytes).is_ok(),
            };
            assert!(read, "{name} as felixd {release} wrote it");
        }
    }
    assert_eq!(FIXTURES.last().map(|(release, _)| *release), Some(NEWEST));
}

#[test]
fn i9_releases_write_the_records_they_share_alike() {
    // Later releases add kinds and fields and change none, so what is read
    // of an older release's record is what a newer one's would say.
    let mut seen: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for (release, text) in FIXTURES {
        let now: BTreeMap<_, _> = records(text).into_iter().collect();
        for (name, bytes) in &seen {
            assert_eq!(now.get(name), Some(bytes), "{name} at {release}");
        }
        seen = now;
    }
}

#[test]
fn i9_a_request_says_what_it_acts_on() {
    let bytes = fixture("effect-request-addressed");
    let Record::Request(written, request) = output(&bytes).unwrap() else {
        panic!("not a request");
    };
    assert_eq!((written.epoch, written.header.input_offset), (6, 32));
    assert_eq!(request.kind, "acme:vm/start@0.1.0");
    assert_eq!(request.target, Some("vm/7f3c"));
    assert_eq!(request.key, Some("vm/7f3c/start/4"));
}

#[test]
fn i9_specs_name_the_module_and_the_streams_of_each_step() {
    let several = spec_record(&fixture("spec-record-several-inputs")).unwrap();
    assert_eq!(several.id, "alerts");
    assert_eq!(several.admitted, Some(55));
    assert_eq!(several.spec.module_at(99), "a".repeat(64));
    assert_eq!(several.spec.module_at(100), "b".repeat(64));
    assert_eq!(several.spec.sources(), ["wl.stats.out", "sensors.humidity"]);

    let bound = spec_record(&fixture("spec-record-effects")).unwrap().spec;
    assert!(bound.merged());
    assert_eq!(bound.sources(), ["sensors.temp", "wl.weather.resp"]);

    // An upgrade from the start ran the earlier steps too, but wrote nothing
    // there.
    let owned = spec_record(&fixture("spec-record-owned")).unwrap();
    assert_eq!(owned.spec.owner.as_deref(), Some("alice"));
    assert_eq!(owned.spec.module_at(99), "a".repeat(64));

    let viewed = spec_record(&fixture("spec-record-view")).unwrap();
    assert_eq!(viewed.spec.view.as_deref(), Some("latest"));
    let cached = workloads_value(&fixture("workloads-value")).unwrap();
    assert_eq!(cached.inputs, ["sensors.temp"]);
}

#[test]
fn i6_a_record_from_a_newer_felixd_is_called_that() {
    let newer = |bytes: &[u8]| refused(&output(bytes).unwrap_err());
    let mut record = fixture("output-unnamed");
    record[0] = 5;
    assert!(newer(&record).0);
    assert!(newer(&record).1.contains(NEWEST));
    record[0] = 4;
    record[1] = 200;
    assert!(newer(&record).0);
    let mut answer = fixture("response-held");
    let last = answer.len() - 1;
    answer[last] = 9;
    assert!(refused(&response::decode(&answer).unwrap_err()).0);

    let (newer, why) = refused(&output(&[]).unwrap_err());
    assert!(!newer);
    assert!(why.starts_with("the record could not be read"), "{why}");
}

#[test]
fn i6_cut_records_never_panic() {
    for (_, text) in FIXTURES {
        for (_, full) in records(text) {
            for len in 0..full.len() {
                let cut = &full[..len];
                let _ = output(cut);
                let _ = merge::decode(cut);
                let _ = response::decode(cut);
                let _ = spec_record(cut);
                let _ = workloads_value(cut);
            }
        }
    }
}

#[test]
fn i6_names_in_a_spec_are_checked() {
    let module = "a".repeat(64);
    let spec = |id: &str, module: &str, input: &str, output: &str| {
        format!(
            r#"{{"format":1,"id":"{id}","spec":{{"module":"{module}","input":"{input}","output":"{output}","state":"running"}}}}"#
        )
    };
    assert!(spec_record(spec("a", &module, "s", "wl.a.out").as_bytes()).is_ok());
    for bad in [
        spec("A", &module, "s", "wl.a.out"),
        spec("a", "x", "s", "wl.a.out"),
        spec("a", &module, r"s\u001b", "wl.a.out"),
        spec("a", &module, "s", "wl a"),
    ] {
        assert!(spec_record(bad.as_bytes()).is_err(), "{bad}");
    }
}

#[test]
fn i9_the_pinned_felixd_is_one_whose_records_are_read() {
    let pinned = pinned_felixd(include_str!("../../../../images/components.toml"));
    assert!(
        pinned.as_deref().is_some_and(|v| FELIXD.contains(&v)),
        "images/components.toml pins felixd {pinned:?}, not one of {}; check docs/records.md at \
         the new release and add its fixtures",
        releases()
    );
    assert_eq!(FELIXD.last(), Some(&NEWEST));
    assert!(releases().ends_with(" and 0.2.0-preview.3"));
}
