#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::PathBuf;
use std::sync::Barrier;

use super::Room;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-room-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn nothing_is_known_until_every_other_has_said() {
    let d = dir("says");
    let [a, b, c] = ["a", "b", "c"].map(|n| d.join(n));
    let first = Room::new(a.clone(), vec![b.clone(), c.clone()]);
    let second = Room::new(b.clone(), vec![a.clone(), c.clone()]);
    let third = Room::new(c, vec![a, b.clone()]);
    assert_eq!(first.say(10).unwrap(), None);
    assert_eq!(second.say(5).unwrap(), None);
    assert_eq!(third.say(0).unwrap(), Some(15));
    assert_eq!(first.others().unwrap(), Some(5));
    assert_eq!(second.say(7).unwrap(), Some(10));
    assert_eq!(first.others().unwrap(), Some(7));
    fs::write(b, "seven").unwrap();
    assert!(first.others().is_err());
    fs::remove_dir_all(d).unwrap();
}

/// Two that promise at once never both get the last of the room.
#[test]
fn two_at_once_never_promise_more_than_there_is() {
    let d = dir("race");
    let files = [d.join("a"), d.join("b")];
    let rooms = [
        Room::new(files[0].clone(), vec![files[1].clone()]),
        Room::new(files[1].clone(), vec![files[0].clone()]),
    ];
    for _ in 0..500 {
        for room in &rooms {
            room.say(0).unwrap();
        }
        let start = Barrier::new(2);
        let got = std::thread::scope(|s| {
            let asks = rooms.each_ref().map(|room| {
                s.spawn(|| {
                    start.wait();
                    room.say(6).unwrap().is_some_and(|others| others + 6 <= 10)
                })
            });
            asks.map(|ask| ask.join().unwrap())
        });
        assert_ne!(got, [true, true]);
    }
    fs::remove_dir_all(d).unwrap();
}
