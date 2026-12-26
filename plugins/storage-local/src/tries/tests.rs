#![allow(clippy::arithmetic_side_effects)]

use super::*;

const GIB: u64 = 1 << 30;
const FAST: u64 = 3_000_000_000;

fn id(s: &str) -> VolumeId {
    VolumeId::new(s).unwrap()
}

fn a_try(copy: &str, ends: u64, pieces: &[u64]) -> Try {
    Try {
        copy: id(copy),
        ends,
        volumes: pieces
            .iter()
            .enumerate()
            .map(|(n, p)| (id(&format!("{copy}-{n}")), *p))
            .collect(),
    }
}

#[test]
fn the_line_is_two_gib_or_what_is_written_until_the_room_is_back() {
    assert_eq!(line(&[], FAST), 2 * GIB);
    // 100 ms and 1,000 pieces are 0.26 s, 780 MB: under the least.
    assert_eq!(line(&[a_try("a", 9, &[1_000])], FAST), 2 * GIB);
    // Every volume of every try counts: 40,000 pieces are 6.4 s.
    let two = [a_try("a", 9, &[10_000, 10_000]), a_try("b", 9, &[20_000])];
    assert_eq!(line(&two, FAST), 19_500_000_000);
    assert_eq!(line(&two, 100_000_000), 2 * GIB);
    // No sum wraps into a low line.
    assert_eq!(
        line(&[a_try("a", 9, &[u64::MAX, u64::MAX])], u64::MAX),
        u64::MAX
    );
    assert_eq!(needed(&[a_try("a", 9, &[u64::MAX])], u64::MAX), u64::MAX);
}

#[test]
fn told_at_twice_the_line_and_ended_at_the_line() {
    let tries = [a_try("b", 50, &[10]), a_try("a", 90, &[10])];
    assert_eq!(look(&tries, 4 * GIB, 10, FAST), Verdict::default());
    let low = look(&tries, 4 * GIB - 1, 10, FAST);
    assert_eq!((low.end, low.pause), (vec![], vec![id("b"), id("a")]));
    let low = look(&tries, 2 * GIB, 10, FAST);
    assert_eq!((low.end, low.pause), (vec![], vec![id("b"), id("a")]));
    // The one with the least time left goes, the other waits for the next look.
    let under = look(&tries, 2 * GIB - 1, 10, FAST);
    assert_eq!(under.end, vec![(id("b"), Why::Room)]);
    assert_eq!(under.pause, vec![id("a")]);
    // The same time: by name, whatever the order they come in.
    let same = [a_try("b", 50, &[10]), a_try("a", 50, &[10])];
    assert_eq!(look(&same, 0, 10, FAST).end, vec![(id("a"), Why::Room)]);
    // With no try there is nothing it could end.
    assert_eq!(look(&[], 0, 10, FAST), Verdict::default());
}

#[test]
fn a_try_ends_at_its_time_whatever_is_free() {
    let tries = [a_try("a", 50, &[10]), a_try("b", 90, &[10])];
    assert_eq!(look(&tries, u64::MAX, 49, FAST), Verdict::default());
    assert_eq!(
        look(&tries, u64::MAX, 50, FAST),
        Verdict {
            end: vec![(id("a"), Why::Time)],
            pause: vec![]
        }
    );
    // Under the line one more goes beside it: a try that is over and still
    // there, since its VM writes on, must not keep the next one from going.
    let three = [tries[1].clone(), tries[0].clone(), a_try("c", 95, &[10])];
    let under = look(&three, 0, 50, FAST);
    assert_eq!(under.end, vec![(id("a"), Why::Time), (id("b"), Why::Room)]);
    assert_eq!(under.pause, vec![id("c")]);
}

#[test]
fn a_copy_is_made_only_where_it_would_not_stop_at_once() {
    let new = a_try("new", 90, &[20_000]);
    let need = needed(std::slice::from_ref(&new), FAST);
    assert_eq!(need, 9_900_000_000 * 3);
    assert_eq!(may_run(&[], &new, need, FAST), Ok(()));
    assert_eq!(
        may_run(&[], &new, need - 1, FAST),
        Err(No::Room {
            need,
            free: need - 1
        })
    );
    // The ones there are count with it, and one that goes on not twice.
    let other = a_try("other", 90, &[20_000]);
    let both = [other, new.clone()];
    let need = needed(&both, FAST);
    assert_eq!(may_run(&both[..1], &new, need, FAST), Ok(()));
    assert!(may_run(&both[..1], &new, need - 1, FAST).is_err());
    assert_eq!(may_run(&both, &new, need, FAST), Ok(()));
    let torn = a_try("torn", 90, &[5, 20_001]);
    assert_eq!(
        may_run(&[], &torn, u64::MAX, FAST),
        Err(No::Pieces {
            volume: id("torn-1"),
            pieces: 20_001
        })
    );
}

/// The originals write as fast as the disk goes, every byte of it to a block
/// that a try still shares, and a try gives back its room only at the end of
/// its delete, which may be none while another shares it. The disk never
/// fills before the last try is gone.
#[test]
fn the_room_is_back_before_the_disk_is_full() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let mut ended_for_room = 0;
    for _ in 0..2_000 {
        let rate = 50_000_000 + random(14_000_000_000);
        let mut tries: Vec<Try> = (0..1 + random(4))
            .map(|n| {
                let pieces: Vec<u64> = (0..1 + random(3)).map(|_| 1 + random(20_000)).collect();
                a_try(&format!("t{n}"), 1_000_000, &pieces)
            })
            .collect();
        let mut free = i128::from(needed(&tries, rate)) + i128::from(random(rate));
        let written = |micros: u128| (u128::from(rate) * micros / 1_000_000) as i128;
        while !tries.is_empty() {
            let verdict = look(&tries, u64::try_from(free).unwrap(), 0, rate);
            if verdict.end.is_empty() {
                free -= written(LOOK.as_micros());
            }
            for (copy, why) in verdict.end {
                assert_eq!(why, Why::Room);
                ended_for_room += 1;
                let gone = tries.remove(tries.iter().position(|t| t.copy == copy).unwrap());
                free -= written(PER_PIECE.as_micros() * u128::from(gone.pieces()));
                if random(3) == 0 {
                    free += i128::from(random(rate));
                }
            }
            assert!(free >= 0, "the disk was full with {} left", tries.len());
        }
    }
    assert!(ended_for_room > 2_000);
}
