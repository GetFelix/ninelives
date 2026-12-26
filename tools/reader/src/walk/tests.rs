#![allow(clippy::arithmetic_side_effects)]

use std::collections::VecDeque;

use super::*;
use crate::path::parse_at;
use crate::testing::{
    MemLog, claim, effects_pipeline, entry, fixture, module, output, pipeline, run, spec,
};

fn walk(log: &MemLog, at: &str) -> Walk {
    run(why(log, parse_at(at).unwrap(), Limits::default()))
}

fn step(hop: &Hop) -> &Step {
    match &hop.what {
        What::Step(step) => step,
        other => panic!("{other:?}"),
    }
}

/// One admission can decide for several namespaces, and its records say where.
#[test]
fn a_decision_in_another_namespace_is_named_with_it() {
    let mut log = pipeline();
    let record = log.streams.get_mut("sys.specs").unwrap().last_mut();
    let record = record.unwrap();
    let mut json: serde_json::Value = serde_json::from_slice(&record.payload).unwrap();
    json["admitted_in"] = "system".into();
    record.payload = json.to_string().into_bytes();
    let w = walk(&log, "/proc/alerts@1");
    let there = Admitted {
        at: 3,
        namespace: Some("system".to_owned()),
    };
    assert_eq!(
        step(&w.hops[0]).spec.as_ref().unwrap().admitted,
        Some(there)
    );
}

#[test]
fn i5_walks_through_a_merge_log_and_one_input_to_the_source() {
    let log = pipeline();
    let w = walk(&log, "/proc/alerts@1");
    assert_eq!(w.end, End::Source);
    let at: Vec<String> = w.hops.iter().map(|h| h.at.to_string()).collect();
    assert_eq!(at, ["wl.alerts.out@1", "wl.stats.out@1", "sensors.temp@7"]);

    let alerts = step(&w.hops[0]);
    assert_eq!(alerts.epoch, 2);
    assert_eq!(alerts.claim.as_ref().unwrap().offset, 0);
    let spec = alerts.spec.as_ref().unwrap();
    assert_eq!(spec.from, SpecFrom::Record(11));
    // Step 6 is after the upgrade at 5.
    assert_eq!(spec.module, module('b'));
    let here = Admitted {
        at: 3,
        namespace: None,
    };
    assert_eq!(spec.admitted, Some(here));
    match alerts.via.as_ref().unwrap() {
        Via::Merge {
            entry,
            index,
            input,
            ..
        } => {
            assert_eq!(entry.to_string(), "wl.alerts.merge@6");
            assert_eq!(*index, 0);
            assert_eq!(input.to_string(), "wl.stats.out@1");
        }
        other => panic!("{other:?}"),
    }
    let stats = step(&w.hops[1]);
    assert_eq!(
        stats.via,
        Some(Via::Single {
            input: parse_source("sensors.temp", 7)
        })
    );
    assert_eq!(stats.spec.as_ref().unwrap().module, module('b'));
    match &w.hops[2].what {
        What::Source { payload } => assert_eq!(payload.kept, b"21.5"),
        other => panic!("{other:?}"),
    }
}

fn parse_source(stream: &str, offset: u64) -> At {
    At {
        stream: StreamRef::named(stream),
        offset,
    }
}

#[test]
fn i5_a_merge_entry_naming_an_input_the_spec_lacks_stops_the_walk() {
    let mut log = pipeline();
    log.streams.remove("wl.alerts.merge");
    log.put("wl.alerts.merge", 6, entry(2, 2, 1));
    let w = walk(&log, "/proc/alerts@1");
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::BadMerge(_),
                ..
            }
        ),
        "{:?}",
        w.end
    );
    // The hop found so far is kept.
    assert_eq!(w.hops.len(), 1);
    assert!(step(&w.hops[0]).via.is_none());
}

#[test]
fn i4_without_the_claim_the_spec_comes_from_the_cache_and_says_so() {
    let mut log = pipeline();
    log.streams.get_mut("wl.stats.out").unwrap().remove(0);
    log.cache.insert(
        "stats".into(),
        format!(
            r#"{{"format":1,"value":{{"module":"{}","input":"sensors.temp","output":"wl.stats.out","state":"running"}}}}"#,
            module('c')
        )
        .into_bytes(),
    );
    let w = walk(&log, "/proc/stats@1");
    assert_eq!(w.end, End::Source);
    let stats = step(&w.hops[0]);
    assert!(stats.claim.is_none());
    let spec = stats.spec.as_ref().unwrap();
    assert_eq!(spec.from, SpecFrom::Cache);
    assert_eq!(spec.module, module('c'));
}

#[test]
fn i4_with_neither_claim_nor_cache_the_walk_stops_and_says_why() {
    let mut log = pipeline();
    log.streams.get_mut("wl.stats.out").unwrap().remove(0);
    let w = walk(&log, "/proc/stats@1");
    assert_eq!(
        w.end,
        End::Stopped {
            at: Some(parse_at("/proc/stats@1").unwrap()),
            why: Stop::NoSpec("stats".into())
        }
    );
}

#[test]
fn i4_a_spec_record_of_another_workload_is_refused() {
    let mut log = pipeline();
    log.streams.get_mut("wl.stats.out").unwrap()[0].payload = claim(1, Some(11), "node-a");
    let w = walk(&log, "/proc/stats@1");
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::BadSpec(_),
                ..
            }
        ),
        "{:?}",
        w.end
    );
}

#[test]
fn i3_a_loop_is_stopped() {
    let mut log = MemLog::default();
    log.put("sys.specs", 0, spec("a", &["wl.b.out"]));
    log.put("sys.specs", 1, spec("b", &["wl.a.out"]));
    log.put("wl.a.out", 0, claim(1, Some(0), "n"));
    log.put("wl.a.out", 1, output(1, 1, b""));
    log.put("wl.b.out", 0, claim(1, Some(1), "n"));
    log.put("wl.b.out", 1, output(1, 1, b""));
    let w = walk(&log, "/proc/a@1");
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::Loop,
                ..
            }
        ),
        "{:?}",
        w.end
    );
    assert_eq!(w.hops.len(), 2);
}

#[test]
fn i3_a_deep_pipeline_stops_at_the_hop_limit() {
    let mut log = MemLog::default();
    for n in 0..70u64 {
        let up = format!("wl.p{}.out", n + 1);
        log.put("sys.specs", n, spec(&format!("p{n}"), &[&up]));
        log.put(&format!("wl.p{n}.out"), 0, claim(1, Some(n), "n"));
        log.put(&format!("wl.p{n}.out"), 1, output(1, 1, b""));
    }
    let w = walk(&log, "/proc/p0@1");
    assert_eq!(w.hops.len(), 64);
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::Hops(64),
                ..
            }
        ),
        "{:?}",
        w.end
    );
}

#[test]
fn i3_the_claim_search_is_bounded() {
    let mut log = MemLog::default();
    log.put("wl.s.out", 0, claim(1, Some(0), "n"));
    for o in 1..=1000u64 {
        log.put("wl.s.out", o, output(1, 0, b""));
    }
    log.put("sensors.x", 0, b"x".to_vec());
    log.put("sys.specs", 0, spec("s", &["sensors.x"]));
    let limits = Limits {
        hops: 64,
        claim_search: 300,
        page: 256,
    };
    let w = run(why(&log, parse_at("/proc/s@1000").unwrap(), limits));
    // Not found within 300 records, so the cache is tried, and is empty.
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::NoSpec(_),
                ..
            }
        ),
        "{:?}",
        w.end
    );
    // 300 records searched, plus the record itself.
    assert_eq!(log.reads.get(), 301);
}

#[test]
fn a_trimmed_or_missing_record_ends_the_walk_with_the_reason() {
    let mut log = pipeline();
    log.floors.insert("sensors.temp".into(), 8);
    let w = walk(&log, "/proc/stats@1");
    assert_eq!(
        w.end,
        End::Stopped {
            at: Some(parse_source("sensors.temp", 7)),
            why: Stop::Trimmed { oldest: 8 }
        }
    );
    assert_eq!(w.hops.len(), 1);
    assert!(matches!(
        walk(&log, "/proc/stats@9").end,
        End::Stopped {
            why: Stop::NotWritten,
            ..
        }
    ));
    assert!(matches!(
        walk(&log, "/proc/nobody@0").end,
        End::Stopped {
            why: Stop::NoStream,
            ..
        }
    ));
}

#[test]
fn a_stream_is_unknown_when_felix_says_so_twice() {
    let log = pipeline();
    let stats = StreamRef::named("wl.stats.out");
    let nobody = StreamRef::named("wl.nobody.out");
    let tail = log.streams["wl.stats.out"].len() as u64;
    let after = |times| {
        let mut unserved = log.unserved.borrow_mut();
        unserved.insert(stats.name.clone(), times);
        drop(unserved);
        run(known_tail(&log, &stats)).unwrap()
    };
    assert_eq!(
        [after(0), after(1), after(2)],
        [Some(tail), Some(tail), None]
    );
    // Several take as long as one.
    let (tails, took) = run(async {
        let began = Instant::now();
        let tails = known_tails(&log, &[nobody.clone(), stats.clone(), nobody]).await;
        (tails, began.elapsed())
    });
    assert_eq!(tails, [Ok(None), Ok(Some(tail)), Ok(None)]);
    assert!(took < SERVED_PAUSE * 2, "{took:?}");
}

#[test]
fn short_and_empty_pages_are_read_on_from() {
    // The claim and the record it is searched back from are on one page
    // of wl.stats.out; a page that stops short must not hide it.
    let mut log = pipeline();
    for o in 2..200 {
        log.put("wl.stats.out", o, output(1, 7, b"warm"));
    }
    let whole = walk(&log, "/proc/stats@150");
    assert_eq!(whole.end, End::Source);
    assert_eq!(step(&whole.hops[0]).claim.as_ref().unwrap().offset, 0);
    log.cuts.borrow_mut().insert(
        "wl.stats.out".into(),
        VecDeque::from([0, 0, 1, 0, 0, 40, 0]),
    );
    log.cuts
        .borrow_mut()
        .insert("sensors.temp".into(), VecDeque::from([0]));
    assert_eq!(walk(&log, "/proc/stats@150"), whole);
    assert!(log.cuts.borrow().values().all(VecDeque::is_empty));
}

#[test]
fn a_record_not_committed_stops_the_walk_and_is_not_called_absent() {
    let mut log = pipeline();
    log.commits.insert("wl.stats.out".into(), 1);
    match walk(&log, "/proc/stats@1").end {
        End::Stopped {
            why: Stop::ReadFailed(why),
            ..
        } => assert_eq!(why, "reading wl.stats.out made no progress past offset 1"),
        other => panic!("{other:?}"),
    }
    // The offset the next record will have is past the end, and says so
    // without waiting.
    assert!(matches!(
        walk(&pipeline(), "/proc/stats@2").end,
        End::Stopped {
            why: Stop::NotWritten,
            ..
        }
    ));
}

#[test]
fn a_claim_trimmed_away_falls_back_to_the_cache() {
    let mut log = pipeline();
    log.floors.insert("wl.stats.out".into(), 1);
    let w = walk(&log, "/proc/stats@1");
    assert!(
        matches!(
            w.end,
            End::Stopped {
                why: Stop::NoSpec(_),
                ..
            }
        ),
        "{:?}",
        w.end
    );
}

#[test]
fn i6_a_record_from_a_newer_felixd_ends_the_walk() {
    let mut log = pipeline();
    log.streams.get_mut("wl.stats.out").unwrap()[1].payload[0] = 5;
    let w = walk(&log, "/proc/stats@1");
    match w.end {
        End::Stopped {
            why: Stop::Unknown(e),
            ..
        } => assert!(e.contains("version 5"), "{e}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn records_felixd_wrote_itself_are_the_answer() {
    let mut log = pipeline();
    log.put("wl.stats.out", 2, fixture("failure"));
    let w = walk(&log, "/proc/stats@2");
    assert_eq!(w.end, End::Marker);
    let w = walk(&log, "/proc/stats@0");
    assert_eq!(w.end, End::Marker);
}

#[test]
fn a_record_felixd_wrote_keeps_every_field() {
    let says = |name: &str| {
        let mut log = pipeline();
        log.put("wl.stats.out", 2, fixture(name));
        let w = walk(&log, "/proc/stats@2");
        match &w.hops[0].what {
            What::Marker { says, body, .. } => (says.clone(), body.kept.clone()),
            other => panic!("{other:?}"),
        }
    };
    let field = |(name, value): (&'static str, &str)| (name, Said::Word(value.to_owned()));
    let node = |text: &str| ("node", Said::Text(Bytes::of(text.as_bytes())));
    assert_eq!(says("claim").0, [node("node-a")]);
    let (fields, body) = says("failure");
    assert_eq!(fields[1], field(("spec version", "17")));
    assert_eq!(body, b"trap");
    // One with no text still says what is wrong.
    let (fields, _) = says("needs-operator");
    assert_eq!(
        fields,
        [field(("reason", "module missing")), field(("spec", "17"))]
    );
    let (fields, _) = says("degraded");
    assert_eq!(fields.len(), 3);
    assert_eq!(fields[1], field(("spec", "17")));
    assert!(
        matches!(&fields[2], ("node", Said::Text(n)) if n.kept.starts_with(b"node")),
        "{fields:?}"
    );
    let (fields, _) = says("host-trap");
    assert_eq!(fields[0], field(("spec", "17")));
    assert_eq!(fields.len(), 3);
}

#[test]
fn a_divergence_names_the_builds_that_disagree() {
    let record = felixd_core::output::encode_divergence(
        3,
        &felixd_core::output::Diverged {
            spec: 17,
            header: felixd_core::output::OutputHeader {
                input_offset: 41,
                index: 1,
            },
            snapshot: Some(30),
            node: b"node-a",
            abi: felixd_core::output::Abi {
                contract: b"0.4",
                wasmtime: b"50.0.5",
                felixd: b"0.2.0-preview.4",
            },
            expected: Some(&[0xab; 32]),
            actual: None,
            detail: b"an output is missing",
        },
    );
    let mut log = pipeline();
    log.put("wl.stats.out", 2, record);
    let w = walk(&log, "/proc/stats@2");
    let What::Marker { says, body, .. } = &w.hops[0].what else {
        panic!("{:?}", w.hops[0].what)
    };
    let word = |s: &str| Said::Word(s.to_owned());
    let text = |s: &str| Said::Text(Bytes::of(s.as_bytes()));
    assert_eq!(
        *says,
        [
            ("spec", word("17")),
            ("input", word("41")),
            ("output", word("1")),
            ("node", text("node-a")),
            ("recorded", word(&"ab".repeat(32))),
            ("replayed", word("nothing")),
            ("contract", text("0.4")),
            ("wasmtime", text("50.0.5")),
            ("felixd", text("0.2.0-preview.4")),
            ("snapshot", word("30")),
        ]
    );
    assert_eq!(body.kept, b"an output is missing");
}

#[test]
fn a_rejection_is_walked_to_the_input_it_refused() {
    let mut log = pipeline();
    let mut rejection = fixture("rejection");
    // Epoch 1 and input 7, so it is stats' and reads sensors.temp@7.
    rejection[2..10].copy_from_slice(&1u64.to_be_bytes());
    rejection[10..18].copy_from_slice(&7u64.to_be_bytes());
    log.put("wl.stats.out", 2, rejection);
    let w = walk(&log, "/proc/stats@2");
    assert_eq!(w.end, End::Source);
    assert!(matches!(
        step(&w.hops[0]).result,
        StepResult::Rejection { code: 7, .. }
    ));
}

#[test]
fn a_stream_walk_starts_at_a_source() {
    let log = pipeline();
    let w = walk(&log, "/stream/sensors.temp@7");
    assert_eq!(w.end, End::Source);
    assert_eq!(w.hops.len(), 1);
}

#[test]
fn a_step_at_a_response_ends_at_the_effects_answer() {
    let log = effects_pipeline();
    let w = walk(&log, "/proc/weather@2");
    assert_eq!(w.end, End::Response);
    assert!(w.end.complete());
    assert_eq!(w.hops.len(), 2);
    match &step(&w.hops[0]).via {
        Some(Via::Merge { index, input, .. }) => {
            assert_eq!(*index, 1);
            assert_eq!(input.to_string(), "wl.weather.resp@2");
        }
        other => panic!("{other:?}"),
    }
    match &w.hops[1].what {
        What::Response {
            workload,
            request,
            outcome,
            body,
            ..
        } => {
            assert_eq!(workload, "weather");
            assert_eq!(*request, (30, 1, 6));
            assert_eq!(outcome, "ok");
            assert_eq!(body.kept, b"{\"temp\":21.5}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_alarms_firing_ends_the_walk_with_the_time_it_answers() {
    let mut log = MemLog::default();
    log.put("wl.timed.resp", 0, fixture("response-fired"));
    let w = walk(&log, "/stream/wl.timed.resp@0");
    assert_eq!(w.end, End::Response);
    let What::Response { outcome, body, .. } = &w.hops[0].what else {
        panic!("{:?}", w.hops[0].what)
    };
    assert_eq!(outcome, "ok");
    assert_eq!(body.kept, 1_700_000_060_000_250u64.to_be_bytes());
}

#[test]
fn an_effect_request_is_walked_to_the_input_that_asked_for_it() {
    let log = effects_pipeline();
    let w = walk(&log, "/proc/weather@1");
    assert_eq!(w.end, End::Source);
    let first = step(&w.hops[0]);
    assert!(matches!(
        &first.result,
        StepResult::Request { index: 1, held: false, kind, credential: Some(c), .. }
            if kind == "felixd:http/fetch@0.1.0" && c == "weather-api"
    ));
    assert_eq!(w.hops[1].at.to_string(), "sensors.temp@7");
}

#[test]
fn an_executors_own_records_and_host_traps_are_felixds() {
    let mut log = effects_pipeline();
    log.put("wl.weather.out", 3, fixture("host-trap"));
    assert_eq!(walk(&log, "/proc/weather@3").end, End::Marker);
    assert_eq!(walk(&log, "/stream/wl.weather.resp@0").end, End::Marker);
    assert_eq!(walk(&log, "/stream/wl.weather.resp@1").end, End::Marker);
    assert_eq!(walk(&log, "/stream/wl.weather.resp@2").end, End::Response);
}

#[test]
fn a_merge_entry_past_the_response_stream_is_refused() {
    let mut log = effects_pipeline();
    log.streams.remove("wl.weather.merge");
    log.put("wl.weather.merge", 3, entry(6, 2, 2));
    let w = walk(&log, "/proc/weather@2");
    match &w.end {
        End::Stopped {
            why: Stop::BadMerge(why),
            ..
        } => assert!(why.contains("names input 2, the spec steps 2"), "{why}"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn an_unknown_response_outcome_stops_as_too_new() {
    let mut log = effects_pipeline();
    let mut answer = fixture("response-held");
    let last = answer.len() - 1;
    answer[last] = 9;
    log.streams.remove("wl.weather.resp");
    log.put("wl.weather.resp", 2, answer);
    let w = walk(&log, "/proc/weather@2");
    match &w.end {
        End::Stopped {
            why: Stop::Unknown(why),
            ..
        } => assert!(
            why.contains("felixd's formats up to 0.2.0-preview.6"),
            "{why}"
        ),
        other => panic!("{other:?}"),
    }
}
