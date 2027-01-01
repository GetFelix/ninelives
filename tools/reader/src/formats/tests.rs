use std::collections::BTreeMap;

use felixd_core::admission::{Decision, TypedRequest};
use felixd_core::output::{Record, decode as output};
use felixd_core::{merge, module, response, snapshot};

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
                n if n.starts_with("snapshot-") => snapshot::decode(&bytes).is_ok(),
                "module-head-keyed" => {
                    module::read_head("m", &bytes).is_ok_and(|head| head != module::Head::Whole)
                }
                "intake-typed" => TypedRequest::decode(&bytes).is_ok(),
                n if n.starts_with("decision-") => Decision::decode(&bytes).is_ok(),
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

    // An upgrade can change the settings alone.
    let set = spec_record(&fixture("spec-record-settings")).unwrap().spec;
    assert_eq!(set.module_at(10), set.module_at(9));
    assert_eq!(set.settings_at(9).get("above"), Some("80"));
    assert_eq!(set.settings_at(10).get("above"), Some("90"));

    // Or what its names are bound to alone.
    let named = spec_record(&fixture("spec-record-names")).unwrap().spec;
    assert_eq!(named.reads, 14);
    let bound = |at: u64| named.names_at(at).get("rates").unwrap().to.to_string();
    assert!(bound(19).ends_with(" on https://rates.example/v1/"));
    assert!(bound(20).ends_with("/v2/ with credential rates"));
    assert_eq!(
        named.names_at(19).reading("shop.products"),
        Some("reference")
    );

    // One that may ask for an alarm reads its firings.
    let timed = spec_record(&fixture("spec-record-alarm")).unwrap().spec;
    assert_eq!(timed.reads, 16);
    assert_eq!(timed.sources(), ["sensors.temp", "wl.timed.resp"]);

    let archived = spec_record(&fixture("spec-record-archive")).unwrap().spec;
    assert_eq!((archived.archive_every, archived.reads), (Some(10), 11));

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
fn i6_unknown_versions_and_kinds_are_refused_everywhere() {
    let changed = |name: &str, at: usize, to: u8| {
        let mut bytes = fixture(name);
        bytes[at] = to;
        bytes
    };
    // Kinds added in version 4 are not version 3 kinds.
    assert!(refused(&output(&changed("rejection", 0, 3)).unwrap_err()).0);
    assert!(refused(&output(&changed("effect-request", 0, 3)).unwrap_err()).0);
    for (at, to) in [(0, 2), (1, 200)] {
        assert!(refused(&response::decode(&changed("response-ok", at, to)).unwrap_err()).0);
        assert!(refused(&merge::decode(&changed("merge-entry", at, to)).unwrap_err()).0);
    }
    // Only the format differs from what felixd wrote.
    let of = |name: &str, format: &str| {
        let written = String::from_utf8(fixture(name)).unwrap();
        assert!(written.contains("\"format\":1"), "{written}");
        written.replacen("\"format\":1", format, 1).into_bytes()
    };
    let name = "spec-record-several-inputs";
    assert!(spec_record(&of(name, "\"format\":1")).is_ok());
    assert!(spec_record(&of(name, "\"format\":99")).is_err());
    assert!(workloads_value(&of("workloads-value", "\"format\":1")).is_ok());
    assert!(workloads_value(&of("workloads-value", "\"format\":99")).is_err());
}

#[test]
fn i6_cut_and_overlong_records_are_refused() {
    for (_, text) in FIXTURES {
        for (_, full) in records(text) {
            for len in 0..full.len() {
                // Never panics. A record whose last field is "the rest"
                // reads as the shorter one it now is.
                let cut = &full[..len];
                let _ = output(cut);
                let _ = merge::decode(cut);
                let _ = response::decode(cut);
                let _ = spec_record(cut);
                let _ = workloads_value(cut);
            }
        }
    }
    let entry = fixture("merge-entry");
    assert!(matches!(
        merge::decode(&entry[..entry.len() - 1]),
        Err(DecodeError::Truncated { .. })
    ));
    assert!(matches!(
        output(&fixture("output-named-keyed")[..10]),
        Err(DecodeError::Truncated { .. })
    ));
    for (name, spare) in [("merge-entry", 1), ("response-start", 1)] {
        let mut long = fixture(name);
        long.push(0);
        let error = if name == "merge-entry" {
            merge::decode(&long).err()
        } else {
            response::decode(&long).err()
        };
        assert_eq!(error, Some(DecodeError::TrailingBytes(spare)), "{name}");
    }
}

#[test]
fn i6_hostile_fields_are_refused() {
    // A key length far past the record, a flag that is not one, and a name
    // with an escape in it.
    let mut keyed = fixture("output-named-keyed");
    let flag = 2 + 8 + 8 + 4 + 1 + "alerts".len();
    assert_eq!(keyed[flag], 1);
    keyed[flag + 1..flag + 5].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(matches!(output(&keyed), Err(DecodeError::Truncated { .. })));
    keyed[flag] = 2;
    assert_eq!(output(&keyed), Err(DecodeError::InvalidKeyFlag(2)));
    let mut named = fixture("output-named-keyed");
    named[flag - 1] = 0x1b;
    assert_eq!(output(&named), Err(DecodeError::InvalidName));

    // An effect request whose kind or credential breaks felixd's rule.
    let request = fixture("effect-request");
    let kind_at = 2 + 8 + 8 + 4;
    let kind_len = usize::from(request[kind_at]);
    let mut bad = request.clone();
    bad[kind_at + 1] = 0x1b;
    assert_eq!(output(&bad), Err(DecodeError::InvalidRequest));
    let mut bad = request.clone();
    bad[kind_at + 1 + kind_len + 1] = b'A';
    assert_eq!(output(&bad), Err(DecodeError::InvalidRequest));
    let mut bad = request;
    bad[kind_at + 1 + kind_len] = u8::MAX;
    assert!(matches!(output(&bad), Err(DecodeError::Truncated { .. })));

    // An error detail that is not UTF-8.
    let mut detail = fixture("response-error");
    let last = detail.len() - 1;
    detail[last] = 0xff;
    assert!(response::decode(&detail).is_err());

    let module = "a".repeat(64);
    let read = |rest: &str| {
        let spec = format!(
            r#"{{"format":1,"id":"a","spec":{{"module":"{module}","output":"wl.a.out","state":"running",{rest}}}}}"#
        );
        spec_record(spec.as_bytes()).is_ok()
    };
    assert!(read(r#""input":"s""#));
    for rest in [
        r#""input":"s","inputs":["a","b"]"#,
        r#""input":"s","effects":{"kinds":"x"}"#,
    ] {
        assert!(!read(rest), "{rest}");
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

/// Whether every record of the felixd `components` pins can be read.
fn reads_pinned(components: &str) -> bool {
    pinned_felixd(components).is_some_and(|v| FELIXD.contains(&v.as_str()))
}

#[test]
fn i9_the_pinned_felixd_is_one_whose_records_are_read() {
    let components = include_str!("../../../../images/components.toml");
    assert!(
        reads_pinned(components),
        "images/components.toml pins felixd {:?}, not one of {}; check docs/records.md at the \
         new release and add its fixtures",
        pinned_felixd(components),
        releases()
    );
    assert_eq!(FELIXD.last(), Some(&NEWEST));
    assert!(releases().ends_with(" and 0.2.0-preview.8"));
}

#[test]
fn i9_a_felixd_not_listed_fails_the_check() {
    let manifest = |v: &str| format!("[[component]]\nname = \"felixd\"\nversion = \"{v}\"\n");
    for known in FELIXD {
        assert!(reads_pinned(&manifest(known)), "{known}");
    }
    for unknown in ["0.2.0", "0.3.0-preview.1", "0.0.9", ""] {
        assert!(!reads_pinned(&manifest(unknown)), "{unknown}");
    }
    assert!(!reads_pinned(
        "[[component]]\nname = \"felix\"\nversion = \"0.1.0\"\n"
    ));
}

#[test]
fn the_output_a_spec_names_for_an_input_is_read_beside_it() {
    let read = |text: &str| {
        outputs_read(text.as_bytes())
            .into_iter()
            .collect::<Vec<_>>()
    };
    let summary = [("wl.load.out".to_owned(), "summary".to_owned())];
    let spec = r#"{"reads_output":{"wl.load.out":"summary","b\u0007d":"x","wl.a.out":7}}"#;
    assert_eq!(read(&format!(r#"{{"format":1,"value":{spec}}}"#)), summary);
    assert_eq!(read(spec), summary);
    for none in ["{}", "", r#"{"reads_output":[]}"#] {
        assert_eq!(read(none), [], "{none}");
    }
}
