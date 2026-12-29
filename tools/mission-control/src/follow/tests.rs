use ninelives_reader::cluster::{Behind, Standing};
use ninelives_reader::status::{Failure, Lease, NodeInfo, WorkloadSpec};

use super::*;

const AT: Millis = 1_797_689_100_000;

fn found(id: &str, holder: Option<&str>, state: State) -> Found {
    Found {
        id: id.to_string(),
        system: false,
        holder: Ok(holder.map(|owner| Lease::held(owner, 3))),
        found: Ok(Standing {
            state,
            spec: WorkloadSpec::decode(
                br#"{"module":"aa","input":"in","output":"wl.x.out","state":"running"}"#,
            )
            .unwrap(),
            reads_output: BTreeMap::new(),
            outputs: 1_235,
            last_written: Some(1_233),
            last_micros: None,
            behind: Some(Behind {
                at_least: 12,
                at_most: 1_012,
            }),
            expected: Vec::new(),
        }),
    }
}

fn node(draining: bool, leases: usize) -> Node {
    let info = br#"{"version":"0.2.0","max_workloads":8,"held":1}"#;
    Node {
        info: Ok(NodeInfo::decode(info).unwrap()),
        draining,
        leases,
    }
}

fn nodes(all: &[(&str, bool, usize)]) -> BTreeMap<String, Node> {
    all.iter()
        .map(|(id, draining, leases)| (id.to_string(), node(*draining, *leases)))
        .collect()
}

fn lost(hosts: &[Host]) -> Vec<&str> {
    let lost = hosts.iter().filter(|h| h.lost);
    lost.map(|h| h.id.as_str()).collect()
}

#[test]
fn a_machine_whose_entry_goes_away_is_lost_until_it_is_back() {
    let mut seen = Seen::default();
    let both = nodes(&[("node-a", false, 1), ("node-b", false, 0)]);
    let first = seen.hosts(both.clone(), &[], AT);
    assert!(lost(&first).is_empty());
    assert_eq!(first[0].word, "1 of 8");
    let one = nodes(&[("node-b", false, 1)]);
    assert_eq!(lost(&seen.hosts(one.clone(), &[], AT + 2_000)), ["node-a"]);
    assert!(lost(&seen.hosts(both, &[], AT + 4_000)).is_empty());
    seen.hosts(one.clone(), &[], AT + 6_000);
    let later = seen.hosts(one, &[], AT + 4_000 + LOST_FOR_MS);
    assert_eq!(later.len(), 1);
}

#[test]
fn a_drained_machine_that_goes_is_not_lost() {
    let mut seen = Seen::default();
    seen.hosts(nodes(&[("node-a", true, 0), ("node-b", true, 1)]), &[], AT);
    let after = seen.hosts(BTreeMap::new(), &[], AT + 2_000);
    assert_eq!(lost(&after), ["node-b"]);
}

#[test]
fn a_lease_names_a_machine_lost_before_the_app_was_opened() {
    let held = [found("stats", Some("node-a"), State::Running)];
    let hosts = Seen::default().hosts(nodes(&[("node-b", false, 0)]), &held, AT);
    assert_eq!(lost(&hosts), ["node-a"]);
}

#[test]
fn a_draining_machine_keeps_its_mark_and_what_it_says() {
    let info = br#"{"version":"0.2.0","max_workloads":8,"held":2,"draining":7,
        "labels":{"zone":"a\u202e"},"resources":{"cores":4}}"#;
    let node = Node {
        info: Ok(NodeInfo::decode(info).unwrap()),
        draining: true,
        leases: 2,
    };
    let all = BTreeMap::from([("node-a".to_string(), node)]);
    let host = Seen::default().hosts(all, &[], AT).remove(0);
    assert!(host.draining && !host.lost);
    assert_eq!((host.word.as_str(), host.holds), ("draining", 2));
    let Report::Read(says) = host.report else {
        panic!("{:?}", host.report);
    };
    assert!(says.acked_drain);
    assert_eq!((says.max, says.held, says.cores), (8, 2, Some(4)));
    assert_eq!(says.labels, ["zone=a\u{fffd}"]);
}

#[test]
fn an_entry_this_build_cannot_read_says_why() {
    let node = Node {
        info: Err("unknown\u{1b} format".to_string()),
        draining: false,
        leases: 1,
    };
    let all = BTreeMap::from([("node-a".to_string(), node)]);
    let host = Seen::default().hosts(all, &[], AT).remove(0);
    assert_eq!(host.word, "not readable");
    assert_eq!(
        host.report,
        Report::Unreadable("unknown\u{fffd} format".to_string())
    );
}

#[test]
fn a_lost_machine_counts_its_leases_and_says_when_it_was_seen() {
    let held = [
        found("a", Some("node-a"), State::Running),
        found("b", Some("node-a"), State::Running),
        found("c", Some("node-b"), State::Running),
    ];
    let mut seen = Seen::default();
    let never = seen.hosts(BTreeMap::new(), &held, AT);
    assert_eq!((never[0].holds, never[1].holds), (2, 1));
    assert_eq!(never[0].report, Report::Gone { seen: None });
    seen.hosts(nodes(&[("node-a", false, 2)]), &held, AT + 2_000);
    let after = seen.hosts(BTreeMap::new(), &held, AT + 4_000);
    assert_eq!(
        after[0].report,
        Report::Gone {
            seen: Some(AT + 2_000)
        }
    );
}

#[test]
fn a_row_says_what_the_records_say() {
    let r = row(&found("stats", Some("node-a"), State::Running), None, AT);
    assert_eq!((r.holder.as_str(), r.epoch.as_str()), ("node-a", "3"));
    assert_eq!((r.lag.as_str(), r.last.as_str()), ("up to 1,012", "@1,234"));
    assert!(r.falls_behind());

    let failure = Failure {
        class: ninelives_reader::status::ErrorClass::Poison,
        detail: "bad \u{1b}[2J step\u{202e}".to_string(),
    };
    let r = row(&found("stats", None, State::Failed(failure)), None, AT);
    assert!(r.needs_operator() && !r.falls_behind());
    assert_eq!(r.holder, "none");
    assert!(
        r.state.contains("bad \u{fffd}[2J step\u{fffd}"),
        "{}",
        r.state
    );

    let mut unread = found("stats", None, State::Running);
    unread.found = Err(Unread::Read(ReadError::NotReady("no leader".to_string())));
    let r = row(&unread, None, AT);
    assert_eq!(r.stand, Stand::Unknown);
    assert_eq!(r.holder, "none");
    assert_eq!(r.state, "not known: its records can't be read right now");
    assert_eq!(
        (r.lag.as_str(), r.last.as_str()),
        ("not known", "not known")
    );

    let mut lease = found("stats", None, State::Running);
    lease.holder = Err("not a lease".to_string());
    assert_eq!(row(&lease, None, AT).holder, "not known");
}

#[test]
fn what_needs_someone_is_first_and_felixds_own_last() {
    let needs = State::NeedsOperator(ninelives_reader::status::Parked {
        reason: "module_missing".to_string(),
        detail: String::new(),
    });
    let mut own = found("admission", None, State::Running);
    own.system = true;
    let all = vec![
        own,
        found("b", None, State::Running),
        found("z", None, needs),
        found("a", None, State::Stopped),
    ];
    let names: Vec<String> = rows(&all, None, AT).into_iter().map(|w| w.name).collect();
    assert_eq!(names, ["z", "a", "b", "admission"]);
}

#[test]
fn a_request_has_its_asker_and_its_answer() {
    let asked = |answer| Asked {
        offset: 7,
        micros: AT * 1000,
        by: Some("sam@acme".to_string()),
        what: Some(("stats".to_string(), Change::Stop)),
        answer,
        answered_at: Some(3),
    };
    let refused = entry(asked(Answer::Refused {
        reason: "not_owner".to_string(),
        detail: "owned by lee".to_string(),
    }));
    assert_eq!(refused.outcome, Outcome::Refused);
    assert_eq!(refused.why.as_deref(), Some("/proc/admission@3"));
    assert_eq!(refused.detail, "not_owner: owned by lee");
    assert_eq!((refused.who.as_str(), refused.at_ms), ("sam@acme", AT));
    assert_eq!(
        (refused.what.as_str(), refused.object.as_str()),
        ("stop", "stats")
    );
    assert_eq!(entry(asked(Answer::Unknown)).outcome, Outcome::Unknown);
    assert_eq!(entry(asked(Answer::Waiting)).outcome, Outcome::Waiting);
}

#[test]
fn hidden_characters_are_replaced() {
    for c in [
        '\u{ad}',
        '\u{202e}',
        '\u{200b}',
        '\u{3164}',
        '\u{e0041}',
        '\u{7}',
    ] {
        assert_eq!(clean(&format!("a{c}b")), "a\u{fffd}b", "{c:?}");
    }
    assert_eq!(clean("Grüße 東京 🐈"), "Grüße 東京 🐈");
}

#[test]
fn long_text_is_cut() {
    assert_eq!(clean(&"x".repeat(MOST)).chars().count(), MOST);
    assert!(clean(&"x".repeat(MOST + 1)).ends_with('…'));
}

/// Runs `look` with a feed nothing was read into, as a page's scope would.
fn with_feed(look: impl FnOnce(Feed)) {
    let mut dom = VirtualDom::new(VNode::empty);
    dom.rebuild_in_place();
    dom.in_scope(ScopeId::ROOT, || look(Feed::unread()));
}

#[test]
fn volumes_that_cannot_be_read_spoil_nothing_else() {
    use ninelives_reader::volumes::Volumes;
    with_feed(|feed| {
        let mut seen = Seen::default();
        let look = Look {
            workloads: vec![found("stats", None, State::Running)],
            nodes: Ok(nodes(&[("node-a", false, 0)])),
        };
        tell(feed, &mut seen, News::Cluster(Ok(look)), AT);
        tell(feed, &mut seen, News::Volumes(Ok(Volumes::default())), AT);
        assert!(feed.volumes.peek().current());
        let late = ReadError::NotReady("no answer within 5 seconds".to_string());
        tell(feed, &mut seen, News::Volumes(Err(late)), AT + 2_000);
        assert!(feed.volumes.peek().stale());
        let no = ReadError::Refused("no".to_string());
        tell(feed, &mut seen, News::Volumes(Err(no)), AT + 4_000);
        let refused = Read::Refused {
            grant: volumes::kept::GRANT.to_string(),
        };
        assert_eq!(*feed.volumes.peek(), refused);
        assert!(feed.machines.peek().current() && feed.workloads.peek().current());
        tell(
            feed,
            &mut seen,
            News::Lost("closed".to_string()),
            AT + 6_000,
        );
        assert!(matches!(*feed.volumes.peek(), Read::Failed { .. }));
        assert!(feed.machines.peek().stale());
    });
}

fn no_grant<T>(grant: &str) -> Read<T> {
    Read::Refused {
        grant: grant.to_string(),
    }
}

/// Where the VMs are and how they run are two reads, and the networks a third.
#[test]
fn vms_and_networks_that_cannot_be_read_spoil_nothing_else() {
    use ninelives_reader::networks::Networks;
    use ninelives_reader::resources::{KINDS, Listed};
    use ninelives_reader::volumes::Volumes;
    with_feed(|feed| {
        let mut seen = Seen::default();
        let no = || ReadError::Refused("no".to_string());
        let mut tell = |news| tell(feed, &mut seen, news, AT);
        tell(News::Volumes(Ok(Volumes::default())));
        tell(News::Networks(Ok(Networks::default())));
        tell(News::Resources(&KINDS[0], Err(no())));
        assert_eq!(*feed.runs.peek(), no_grant(vms::RUNS_GRANT));
        assert_eq!(*feed.vms.peek(), no_grant(vms::RUNS_GRANT));
        assert!(feed.placed.peek().current() && feed.networks.peek().current());
        tell(News::Resources(&KINDS[0], Ok(Listed::default())));
        tell(News::Volumes(Err(no())));
        tell(News::Networks(Err(no())));
        assert_eq!(*feed.placed.peek(), no_grant(vms::PLACED_GRANT));
        assert_eq!(*feed.networks.peek(), no_grant(networks::kept::GRANT));
        assert!(feed.runs.peek().current() && feed.vms.peek().current());
        tell(News::Lost("closed".to_string()));
        assert!(matches!(*feed.networks.peek(), Read::Failed { .. }));
        assert!(feed.runs.peek().stale());
    });
}

#[test]
fn a_program_that_misses_data_is_told_of_until_it_comes() {
    use crate::inputs::Now;
    use ninelives_reader::expect::{Expected, Last, Pace};
    let now_micros = AT * 1_000;
    let missing = |seconds: u64| {
        let mut w = found("stats", Some("node-a"), State::Running);
        let at = w.found.as_mut().unwrap();
        at.expected = vec![Expected {
            input: 1,
            stream: "in".to_string(),
            pace: Pace::read("1s"),
            last: Last::At {
                offset: 7,
                micros: now_micros - seconds * 1_000_000,
            },
            seen_ago: None,
        }];
        w
    };
    let r = row(&missing(75), None, AT);
    assert!(r.misses_data() && !r.needs_operator());
    let (what, rest) = r.inputs[0].alert(&r.name).unwrap();
    assert_eq!(what, "stats no longer gets data from /stream/in.");
    assert!(
        rest.starts_with("Nothing came for 1 minute 15 seconds."),
        "{rest}"
    );
    let again = row(&missing(0), None, AT);
    assert!(!again.misses_data());
    assert_eq!(again.inputs[0].expected.as_ref().unwrap().now, Now::Arrives);
    // One with nothing expected of it is listed, and not told of.
    let silent = row(&found("stats", None, State::Running), None, AT);
    assert_eq!(silent.inputs[0].path, "/stream/in");
    assert!(silent.inputs[0].expected.is_none() && !silent.misses_data());
    // It comes before those that are well.
    let all = vec![found("a", None, State::Running), missing(75)];
    let names: Vec<String> = rows(&all, None, AT).into_iter().map(|w| w.name).collect();
    assert_eq!(names, ["stats", "a"]);
}
