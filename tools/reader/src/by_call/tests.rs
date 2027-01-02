use super::*;
use felixd_core::whatif::Tracker;

/// A step stream written down: what each input is, and what both versions
/// decided. The report comes from felixd's own tracker.
#[derive(Default)]
struct Story {
    inputs: Vec<Given>,
    recorded: Vec<Vec<Produced>>,
    candidate: Vec<Vec<Produced>>,
}

fn record(head: &str, body: &str) -> Vec<u8> {
    let length = u32::try_from(head.len()).unwrap().to_be_bytes();
    [&length, head.as_bytes(), body.as_bytes()].concat()
}

fn call(id: &str, key: &str, body: &str) -> Vec<u8> {
    let head = format!(r#"{{"call":1,"id":"{id}","what":"d:desk/file@1","key":"{key}","by":9}}"#);
    record(&head, body)
}

fn answer(key: &str, text: &str) -> Produced {
    output("answer", key, text)
}

fn output(name: &str, key: &str, text: &str) -> Produced {
    Produced::Output {
        name: name.into(),
        key: Some(key.into()),
        payload: text.into(),
    }
}

fn ask(kind: &str, body: Vec<u8>) -> Produced {
    Produced::Request {
        kind: kind.into(),
        credential: None,
        body,
        held: false,
        target: None,
        key: None,
    }
}

fn model(text: &str) -> Produced {
    ask("felixd:http/fetch@0.1.0", text.into())
}

fn refusal() -> Produced {
    Produced::Rejection {
        code: 7,
        detail: b"no".to_vec(),
    }
}

impl Story {
    fn step(&mut self, given: Given, was: &[Produced], now: &[Produced]) -> u64 {
        let at = given.at;
        self.inputs.push(given);
        self.recorded.push(was.to_vec());
        self.candidate.push(now.to_vec());
        at
    }

    fn next(&self) -> u64 {
        self.inputs.len() as u64
    }

    fn sent(&mut self, id: &str, key: &str, was: &[Produced], now: &[Produced]) -> u64 {
        self.sent_by(Some("p:okta|ana"), id, key, was, now)
    }

    fn sent_by(
        &mut self,
        who: Option<&str>,
        id: &str,
        key: &str,
        was: &[Produced],
        now: &[Produced],
    ) -> u64 {
        let given = Given::record(self.next(), who, None, &call(id, key, "body"));
        self.step(given, was, now)
    }

    fn answered(&mut self, request: (u64, u32), was: &[Produced], now: &[Produced]) -> u64 {
        let header = OutputHeader {
            input_offset: request.0,
            index: request.1,
        };
        let given = Given::answer(self.next(), header);
        self.step(given, was, now)
    }

    fn keyed(&mut self, key: &str, was: &[Produced], now: &[Produced]) -> u64 {
        let given = Given::record(self.next(), None, Some(key.as_bytes()), b"said");
        self.step(given, was, now)
    }

    fn told(&self, keys: Keys) -> ByCall {
        self.told_from(0, keys)
    }

    fn told_from(&self, from: u64, keys: Keys) -> ByCall {
        let header = |at: usize, index: usize| OutputHeader {
            input_offset: at as u64,
            index: index as u32,
        };
        let pairs = self.recorded.iter().enumerate().flat_map(|(at, all)| {
            let all = all.iter().enumerate();
            all.map(move |(index, one)| (header(at, index), one.clone()))
        });
        let recorded = Decisions::from_pairs(pairs);
        let mut tracker = Tracker::new(&recorded, 0, 0);
        for (at, given) in self.inputs.iter().enumerate() {
            let request = match given.of {
                Of::Answer(request) => Some(request),
                _ => None,
            };
            let admitted = request.is_none_or(|request| {
                let request = felixd_core::output::EffectId {
                    header: request,
                    epoch: 1,
                };
                let outcome = felixd_core::response::Outcome::Ok(Vec::new());
                let response = felixd_core::response::Response { request, outcome };
                tracker.admit(at as u64, &response)
            });
            if admitted {
                tracker.stepped(at as u64, &self.candidate[at]);
            }
        }
        let report = tracker.finish(self.inputs.len() as u64);
        gather(
            "receipts-desk",
            &self.inputs,
            &recorded,
            &report,
            from,
            keys,
        )
    }
}

fn verdicts(told: &ByCall) -> Vec<(&str, Verdict)> {
    told.calls.iter().map(|c| (&*c.id, c.verdict)).collect()
}

#[test]
fn calls_that_are_under_way_at_once_are_told_apart() {
    let mut story = Story::default();
    let done = |id: &str| [answer(&format!("p/p:okta|ana/{id}"), "filed")];
    let a = [output("log", "a", "came"), model("read a")];
    let b = [model("read b")];
    story.sent("a", "ana", &a, &a);
    story.sent("b", "bo", &b, &b);
    // b asks twice, one after the other, and a is answered in between.
    let more = [model("read b again")];
    story.answered((1, 0), &more, &more);
    story.answered((0, 1), &done("a"), &done("a"));
    story.answered((2, 0), &done("b"), &done("b"));
    // Something that belongs to nobody.
    story.keyed("other", &[], &[]);
    let told = story.told(Keys::Together);
    let inputs: Vec<_> = told.calls.iter().map(|c| c.inputs.clone()).collect();
    assert_eq!(inputs, [vec![0, 3], vec![1, 2, 4]]);
    assert_eq!((told.between, told.between_changed), (1, 0));
    assert_eq!(told.count(Verdict::Same), 2);
    let first = &told.calls[0];
    assert_eq!(first.caller, "p/p:okta|ana");
    assert_eq!(
        (&*first.what, first.key.as_deref()),
        ("d:desk/file@1", Some("ana"))
    );
    assert_eq!(first.recorded.len(), 3);
    let answers: Vec<_> = first.recorded.iter().filter(|d| is_answer(d)).collect();
    assert_eq!(answers, [&done("a")[0]]);
}

#[test]
fn a_call_sent_again_is_one_call() {
    let mut story = Story::default();
    story.sent("a", "ana", &[], &[]);
    story.sent("a", "ana", &[], &[]);
    // Somebody else's with the same id isn't.
    story.sent_by(Some("p:okta|a/n%a"), "a", "ana", &[], &[]);
    let told = story.told(Keys::Together);
    assert_eq!(told.calls.len(), 2);
    assert_eq!((told.calls[0].again, told.calls[0].inputs.len()), (1, 2));
    assert_eq!(told.calls[1].caller, "p/p:okta|a%2Fn%25a");
}

/// A question to a person: the program calls `approvals`, whose answer comes
/// at once, and what the person says comes later under that call's id.
#[test]
fn what_a_person_said_belongs_to_the_call_that_asked() {
    let mut story = Story::default();
    let question = [ask(CALL_KIND, call("q-17", "", "File it?"))];
    story.sent("a", "ana", &question, &question);
    story.sent("b", "bo", &[], &[]);
    story.answered((0, 0), &[], &[]);
    let filed = [answer("p/p:okta|ana/a", "filed")];
    let refused = [answer("p/p:okta|ana/a", "refused")];
    story.keyed("w/receipts-desk/q-17", &filed, &refused);
    story.keyed("w/other/q-17", &[], &filed);
    let told = story.told(Keys::Together);
    assert_eq!(told.calls[0].inputs, [0, 2, 3]);
    let wanted = [("a", Verdict::Different), ("b", Verdict::Same)];
    assert_eq!(verdicts(&told), wanted);
    assert_eq!((told.between, told.between_changed), (1, 1));
    assert_eq!(told.calls[0].candidate.last(), refused.last());
}

#[test]
fn a_call_that_asked_something_new_cant_be_told() {
    let mut story = Story::default();
    let (old, new) = ([model("prompt")], [model("better prompt")]);
    let done = [answer("k", "done")];
    // Before it, at it, after it for the same key, and for another.
    story.sent("before", "bo", &done, &done);
    story.sent("open", "eve", &old, &old);
    let asked = story.sent("asks", "ana", &old, &new);
    story.answered((asked, 0), &done, &done);
    story.sent("same key", "ana", &done, &done);
    story.sent("other key", "bo", &done, &[answer("k", "other")]);
    // It began before the gap, and goes on after it.
    story.answered((1, 0), &done, &done);

    let cant = Verdict::CantTell;
    assert_eq!(
        verdicts(&story.told(Keys::Together)),
        [
            ("before", Verdict::Same),
            ("open", cant),
            ("asks", cant),
            ("same key", cant),
            ("other key", cant),
        ]
    );
    // When the version says that keys are apart, the others can be told.
    assert_eq!(
        verdicts(&story.told(Keys::Apart)),
        [
            ("before", Verdict::Same),
            ("open", Verdict::Same),
            ("asks", cant),
            ("same key", cant),
            ("other key", Verdict::Different),
        ]
    );
}

#[test]
fn a_gap_that_belongs_to_no_key_reaches_everything_after_it() {
    let mut story = Story::default();
    let done = [answer("k", "done")];
    story.sent("before", "ana", &done, &done);
    story.keyed("an alarm", &[], &[model("new")]);
    story.sent("after", "bo", &done, &done);
    let told = story.told(Keys::Apart);
    let wanted = [("before", Verdict::Same), ("after", Verdict::CantTell)];
    assert_eq!(verdicts(&told), wanted);
}

/// The old version asked a model and the new one decides by itself: every
/// answer it rests on was given.
#[test]
fn asking_less_is_no_gap() {
    let mut story = Story::default();
    let done = |text| [answer("k", text)];
    let asked = story.sent("a", "ana", &[model("prompt")], &done("small, filed"));
    story.answered((asked, 0), &done("filed"), &[]);
    story.sent("b", "ana", &done("x"), &done("x"));
    let told = story.told(Keys::Together);
    let wanted = [("a", Verdict::Different), ("b", Verdict::Same)];
    assert_eq!(verdicts(&told), wanted);
    let call = &told.calls[0];
    assert_eq!(call.inputs, [0, 1]);
    assert_eq!(call.candidate, done("small, filed"));
}

#[test]
fn order_and_refusals_are_told() {
    let mut story = Story::default();
    let (a, b) = (output("log", "k", "a"), output("log", "k", "b"));
    let (ab, ba) = ([a.clone(), b.clone()], [b.clone(), a.clone()]);
    story.sent("order", "ana", &ab, &ba);
    story.sent("fails", "ana", &ab, &[refusal()]);
    story.sent("failed then too", "ana", &[refusal()], &[refusal()]);
    story.sent("no longer fails", "ana", &[refusal()], &ab);
    story.sent("fewer", "ana", &ab, &ab[..1]);
    story.sent("twice", "ana", &ab, &[a.clone(), a.clone()]);
    let told = story.told(Keys::Together);
    assert_eq!(
        verdicts(&told),
        [
            ("order", Verdict::SameAnotherWay),
            ("fails", Verdict::Failed),
            ("failed then too", Verdict::Same),
            ("no longer fails", Verdict::Different),
            ("fewer", Verdict::Different),
            ("twice", Verdict::Different),
        ]
    );
}

/// Records come from anyone, and most workloads take no calls.
#[test]
fn a_record_that_is_no_call_is_none() {
    let good = r#"{"call":1,"id":"a","what":"w"}"#;
    assert!(Head::read(&record(good, "")).is_some());
    for bad in [
        Vec::new(),
        vec![0, 0, 0],
        vec![0xff; 8],
        record("{}", ""),
        record("", ""),
        record("[1]", ""),
        record(r#"{"call":2,"id":"a","what":"w"}"#, ""),
        record(r#"{"call":1,"id":7,"what":"w"}"#, ""),
        record(r#"{"call":1,"id":"a"}"#, ""),
        record(good, "")[..20].to_vec(),
        record(&format!("{}{good}", " ".repeat(MAX_HEAD)), ""),
    ] {
        assert!(Head::read(&bad).is_none(), "{bad:?}");
    }
    // Nor one that nobody is known to have sent.
    let mut story = Story::default();
    story.sent_by(None, "a", "ana", &[], &[]);
    assert_eq!(story.told(Keys::Together).between, 1);
}

#[test]
fn calls_from_before_the_comparison_are_left_out() {
    let mut story = Story::default();
    let done = [answer("k", "done")];
    story.keyed("nobody", &[], &done);
    story.sent("a", "ana", &[model("old")], &[model("new")]);
    story.sent("b", "ana", &done, &done);
    story.keyed("nobody", &[], &[]);
    let told = story.told_from(2, Keys::Together);
    // What was missing before it still counts.
    assert_eq!(verdicts(&told), [("b", Verdict::CantTell)]);
    assert_eq!(
        (told.earlier, told.between, told.between_changed),
        (1, 1, 0)
    );
}

#[test]
fn counts_divergence_and_field_diff_grouping_work_over_multi_call_traces() {
    let mut story = Story::default();
    let ans = |decision: &str, amount: u64| {
        [answer(
            "k",
            &format!(r#"{{"decision":"{decision}","amount":{amount}}}"#),
        )]
    };
    // 2 calls decided the same
    story.sent("r1", "ana", &ans("file", 120), &ans("file", 120));
    story.sent("r2", "bo", &ans("file", 200), &ans("file", 200));
    // 3 calls changed the same way: decision "file" -> "ask_person"
    story.sent("r3", "ana", &ans("file", 600), &ans("ask_person", 600));
    story.sent("r4", "bo", &ans("file", 750), &ans("ask_person", 750));
    story.sent("r5", "cy", &ans("file", 900), &ans("ask_person", 900));
    // 1 call asks a new model question -> divergence point!
    let gap_at = story.sent("r6", "dan", &[model("v1")], &[model("v2")]);
    story.answered((gap_at, 0), &ans("file", 400), &ans("file", 400));
    // 1 call after gap for another key -> exact when Keys::Apart, CantTell when Together
    story.sent("r7", "eve", &ans("file", 100), &[refusal()]);

    let apart = story.told(Keys::Apart);
    let counts = apart.counts();
    assert_eq!(
        counts,
        Counts {
            total: 7,
            same: 2,
            same_another_way: 0,
            changed: 3,
            cant_tell: 1,
            failed: 1,
        }
    );
    let div = apart.divergence.as_ref().expect("divergence recorded");
    assert_eq!(div.first_unanswered_input, gap_at);
    assert_eq!(div.call_id.as_deref(), Some("r6"));
    assert_eq!(div.key.as_deref(), Some("dan"));
    assert!(div.keys_apart);
    assert_eq!(div.affected_calls, 1);

    let groups = apart.grouped_diffs();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].field, "decision");
    assert_eq!(groups[0].before, "file");
    assert_eq!(groups[0].after, "ask_person");
    assert_eq!(groups[0].call_ids, ["r3", "r4", "r5"]);

    let parts = apart.calls[5].recorded_parts();
    assert_eq!(parts.requests.len(), 1);
    assert_eq!(parts.answers.len(), 1);
}
