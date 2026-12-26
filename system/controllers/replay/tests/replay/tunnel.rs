//! The tunnel's list, in felixd's runtime.

use std::sync::OnceLock;

use felixd_runtime::{Compiled, Emit, Input, Runtime, Stepped, Workload};
use nl_tunnel_list::list::{List, principal};
use nl_tunnel_list::machines::{KEY, Machines, OUTPUT};
use nl_tunnel_list::report::{EVERY_MS, Report, STREAM};
use nl_tunnel_list::{Key, MAX_MACHINES, Place};

use super::{T, build, load, moved};

const ISSUER: &str = "https://issuer.example";

fn loaded(set: &[(&str, &str)]) -> Option<Workload> {
    static BUILT: OnceLock<(Runtime, Compiled)> = OnceLock::new();
    load(BUILT.get_or_init(|| build("nl-tunnel-workload")), set).ok()
}

fn new() -> Workload {
    loaded(&[("issuer", ISSUER)]).unwrap()
}

/// What machine `n` says after it started for the `boot`th time.
fn report(n: usize, boot: u8) -> Report {
    let [.., a, b] = n.to_be_bytes();
    let mut key = [boot; 32];
    key[..2].copy_from_slice(&[a, b]);
    Report {
        machine: format!("node-{n}"),
        incarnation: format!("{n:032x}"),
        place: Place {
            key: Key(key),
            address: [10, 0, a, b].into(),
        },
    }
}

/// The list that the record made it write, or why it was refused.
fn run(
    workload: &mut Workload,
    offset: u64,
    r: &Report,
    by: &str,
    at: u64,
) -> Result<Option<String>, String> {
    let input = Input {
        stream: STREAM,
        incarnation: 0,
        offset,
        timestamp_micros: at * 1000,
        key: None,
        payload: &r.write(),
        publisher: Some(by),
        response: None,
    };
    match workload.step(input).unwrap() {
        Stepped::Rejected { detail, .. } => Err(detail),
        Stepped::Outputs(mut all) => {
            assert!(all.len() <= 1);
            Ok(all.pop().map(|emit| match emit {
                Emit::Record(o) => {
                    assert_eq!((&*o.name, o.key.as_deref()), (OUTPUT, Some(KEY.as_bytes())));
                    String::from_utf8(o.payload).unwrap()
                }
                Emit::Request(r) => panic!("it asks for {}", r.kind),
            }))
        }
    }
}

/// Two hours of four machines: one starts again, one goes and one speaks for
/// another. The module says what the library does, also from a snapshot that is
/// taken after every record.
#[test]
fn the_tunnels_list_is_the_librarys() {
    let (mut whole, mut again, mut native) = (new(), new(), List::default());
    let (mut lists, mut refused, mut offset) = (0, 0, 0);
    for round in 0..240u64 {
        for n in 1..=4 {
            if n == 3 && round > 100 {
                continue;
            }
            let r = report(n, 1 + u8::from(n == 2 && round > 50));
            let said_by = if n == 4 && round % 10 == 9 { 1 } else { n };
            let by = report(said_by, 1);
            let by = principal(ISSUER, &by.machine, &by.incarnation);
            let at = T + round * EVERY_MS + u64::try_from(n).unwrap() * 100;
            let expected = native
                .step(&r.write(), ISSUER, &by, at)
                .map(|list| list.map(|l| l.write()))
                .map_err(|e| e.word().to_owned());
            assert_eq!(run(&mut whole, offset, &r, &by, at), expected);
            assert_eq!(run(&mut again, offset, &r, &by, at), expected);
            again = moved(&mut again, new());
            lists += u32::from(matches!(expected, Ok(Some(_))));
            refused += u32::from(expected.is_err());
            offset += 1;
        }
    }
    // Each of the four, the new key, the one that went, and once an hour.
    assert_eq!((lists, refused), (7, 24));
}

#[test]
fn the_tunnels_settings() {
    assert!(loaded(&[]).is_none());
    assert!(loaded(&[("issuer", "")]).is_none());
    assert!(loaded(&[("issuer", ISSUER), ("vlans", "1")]).is_none());
}

/// As many machines as there can be, all starting again at once: each writes
/// the whole list, and no step takes a third of the fuel felixd gives one.
#[test]
fn a_full_tunnel_stays_within_the_limits() {
    let mut workload = new();
    let mut offset = 0;
    let mut most = 0;
    for boot in 1..=2 {
        for n in 0..MAX_MACHINES {
            let r = report(n, boot);
            let by = principal(ISSUER, &r.machine, &r.incarnation);
            let list = run(&mut workload, offset, &r, &by, T + offset * 20).unwrap();
            most = most.max(workload.step_fuel());
            let list = Machines::read(list.unwrap().as_bytes()).unwrap();
            assert_eq!(list.0[&r.machine], r.place);
            offset += 1;
        }
    }
    println!("{most} fuel at most");
    assert!(most < super::Limits::default().fuel_per_call / 3);
}
