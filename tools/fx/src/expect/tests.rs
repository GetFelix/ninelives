#![allow(clippy::unwrap_used, clippy::panic)]

use ninelives_reader::testing::{MemLog, module, run};
use ninelives_start::Settled;

use super::*;

fn args(words: &str) -> Vec<String> {
    let conn = " --brokers a:5000 --server-name a --ca-file /ca --token-file /t --tenant t";
    let all = words.split_whitespace().chain(conn.split_whitespace());
    all.map(str::to_owned).collect()
}

fn given(words: &str) -> Result<Given, String> {
    match parse(&args(words), &|_| None)? {
        Command::Expect(given) => Ok(*given),
        other => panic!("{other:?}"),
    }
}

fn pace(text: &str) -> Pace {
    Pace::read(text).unwrap()
}

#[test]
fn it_shows_without_a_time_and_changes_with_one() {
    let show = given("/proc/stats --json").unwrap();
    assert_eq!(
        (show.id.as_str(), show.change, show.json),
        ("stats", None, true)
    );
    assert_eq!(show.wait.as_secs(), WAIT_SECS);
    let set = given("/proc/stats 30s --wait-secs 5").unwrap();
    assert_eq!(set.change, Some((1, Some(pace("30s")))));
    assert_eq!(set.wait.as_secs(), 5);
    let clear = given("/proc/both nothing --input 2").unwrap();
    assert_eq!(clear.change, Some((2, None)));
    for (bad, said) in [
        ("", "give fx expect"),
        ("/proc/a 1s 2s", "give fx expect"),
        ("/proc/a soon", "from 1s to 30d"),
        ("/stream/a 1s", "/proc/<id>"),
        ("/proc/a --input 1", "go with a time"),
        ("/proc/a 1s --input 0", "1 to 1000"),
        ("/proc/a 1s --input 1 --input 2", "given twice"),
        ("/proc/a 1s --root", "unknown flag"),
    ] {
        let why = given(bad).unwrap_err();
        assert!(why.contains(said), "{bad:?}: {why}");
    }
}

#[test]
fn each_input_is_shown_with_what_is_expected_of_it() {
    let mut log = MemLog::default();
    let spec = format!(
        r#"{{"module":"{}","inputs":["temp","humidity"],"output":"wl.both.out","state":"running","labels":{{"expect.1":"30s"}}}}"#,
        module('a')
    );
    log.cache.insert("both".into(), spec.into_bytes());
    // Written in 2023, so long stopped.
    log.put("temp", 0, b"21".to_vec());
    for n in 0..12 {
        log.put("humidity", n, b"40".to_vec());
    }
    let found = run(read(&log, "both")).unwrap();
    let text = shown("both", &found, false);
    let lines: Vec<&str> = text.lines().collect();
    let [head, first, second] = lines.as_slice() else {
        panic!("{text}");
    };
    assert_eq!(*head, "workload both");
    assert!(
        first.starts_with("input 1 /stream/temp: data at least every 30s; STOPPED"),
        "{first}"
    );
    assert!(
        second.contains("nothing expected; last data 2023-"),
        "{second}"
    );
    assert!(
        second.ends_with("lately usually at least every 1s"),
        "{second}"
    );
    let json: Value = serde_json::from_str(&shown("both", &found, true)).unwrap();
    let state = |n| json.pointer(&format!("/inputs/{n}/state")).cloned();
    assert_eq!((state(0), state(1)), (Some(json!("stopped")), None));
    let why = run(read(&log, "nobody")).err().unwrap();
    assert!(why.contains("there is no workload nobody"), "{why}");
}

#[test]
fn each_answer_is_said_in_both_forms() {
    let accepted = Answer::Asked {
        request: 7,
        settled: Settled::Accepted {
            decision: 3,
            record: 5,
        },
    };
    let every = Some(pace("30s"));
    assert_eq!(
        answered("stats", 1, every, &accepted, false),
        "workload stats\n30s expected on input 1, asked for at sys.intake:7\n\
         accepted by wl.admission.out:3, recorded at sys.specs:5\n"
    );
    let parsed = |pace, answer| {
        let json = answered("stats", 1, pace, answer, true);
        serde_json::from_str::<Value>(&json).unwrap()
    };
    let json = parsed(every, &accepted);
    let field = |name: &str| json.get(name).cloned();
    assert_eq!(field("every_seconds"), Some(json!(30)));
    assert_eq!(field("outcome"), Some(json!("accepted")));
    let already = answered("stats", 1, None, &Answer::Already, false);
    assert!(already.contains("expects nothing already"), "{already}");
    let json = parsed(None, &Answer::Already);
    assert_eq!(json.get("outcome"), Some(&json!("already_expected")));
}
