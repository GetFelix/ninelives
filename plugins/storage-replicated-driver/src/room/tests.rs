#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn copies_get_what_the_volumes_beside_them_leave() {
    let dir = std::env::temp_dir().join(format!("nl-copies-room-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let (own, other) = (dir.join("own"), dir.join("other"));
    let room = Room::Shared {
        shared: Shared::new(own.clone(), vec![other.clone()]),
        total: of_partition(1000),
    };
    let local = Shared::new(other, vec![own]);

    // Nothing is known of the volumes yet, so nothing new is promised.
    assert_eq!(room.now(100).unwrap(), 100);
    let said = room.take(100, 1).unwrap_err().to_string();
    assert!(said.contains("hasn't said yet"), "{said}");
    assert_eq!(local.say(500).unwrap(), Some(100));

    assert_eq!(room.now(100).unwrap(), 490);
    room.take(100, 390).unwrap();
    assert_eq!(local.others().unwrap(), Some(490));
    let said = room.take(100, 391).unwrap_err().to_string();
    assert!(said.contains("100 of 490"), "{said}");
    // One that was refused isn't counted.
    assert_eq!(local.others().unwrap(), Some(100));

    assert_eq!(Room::Given(7).now(100).unwrap(), 7);
    Room::Given(7).take(100, 100).unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}
