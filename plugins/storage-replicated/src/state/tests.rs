#![allow(clippy::unwrap_used)]

use super::*;

fn dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-replicated-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn parses_strictly() {
    let good = State {
        copy: "9f3a".into(),
        epoch: 12,
        failed: false,
    };
    assert_eq!(State::parse(&good.text()), Some(good.clone()));
    let failed = State {
        failed: true,
        ..good
    };
    assert_eq!(State::parse(&failed.text()), Some(failed));
    for bad in [
        "",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch 12",
        "ninelives storage-replicated state 2\ncopy 9f3a\nepoch 12\n",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch 12\nmore\n",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch 12\nfailed\nmore\n",
        "ninelives storage-replicated state 1\ncopy ../x\nepoch 12\n",
        "ninelives storage-replicated state 1\ncopy \nepoch 12\n",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch +12\n",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch -1\n",
        "ninelives storage-replicated state 1\ncopy 9f3a\nepoch \n",
    ] {
        assert_eq!(State::parse(bad), None, "{bad:?}");
    }
}

#[test]
fn written_read_and_raised_only_upward() {
    let dir = dir("state");
    let states = States::new(&dir);
    assert_eq!(states.read("v").unwrap(), None);
    assert!(states.raise("v", 1).is_err());
    states
        .write(
            "v",
            &State {
                copy: "ab".into(),
                epoch: 3,
                failed: false,
            },
        )
        .unwrap();
    states.raise("v", 2).unwrap();
    assert_eq!(states.read("v").unwrap().unwrap().epoch, 3);
    states.raise("v", 5).unwrap();
    assert_eq!(
        states.read("v").unwrap(),
        Some(State {
            copy: "ab".into(),
            epoch: 5,
            failed: false,
        })
    );
    // No temporary file is left behind.
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::write(dir.join("w"), "epoch 9\n").unwrap();
    assert_eq!(
        states.read("w").unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_dir_all(dir).unwrap();
}
