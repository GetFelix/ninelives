use super::*;

fn key(b: u8) -> Key {
    Key::new(&[b, 0xa5]).unwrap()
}

#[test]
fn round_trip() {
    let mut r = Record {
        epoch: 7,
        length: 1 << 30,
        deleted: false,
        owner: None,
        of_try: None,
        attach: 0,
        version: 0,
        attached: false,
        snapshots: Vec::new(),
        rolling: None,
        rolled: 0,
        keys: VecDeque::new(),
    };
    r.remember(key(1));
    r.remember(key(2));
    let text = r.encode();
    assert_eq!(
        text,
        "epoch 7\nlength 1073741824\ndeleted no\nkey 01a5\nkey 02a5\n"
    );
    assert_eq!(Record::decode(&text).unwrap(), r);
}

#[test]
fn keeps_the_newest_keys() {
    let mut r = Record {
        epoch: 1,
        length: 4096,
        deleted: false,
        owner: None,
        of_try: None,
        attach: 0,
        version: 0,
        attached: false,
        snapshots: Vec::new(),
        rolling: None,
        rolled: 0,
        keys: VecDeque::new(),
    };
    for i in 0..=MAX_KEYS {
        r.remember(Key::new(&(i as u32).to_be_bytes()).unwrap());
    }
    assert_eq!(r.keys.len(), MAX_KEYS);
    assert_eq!(r.keys[0], Key::new(&1u32.to_be_bytes()).unwrap());
    // A key already held is not added twice.
    let last = r.keys.back().unwrap().clone();
    r.remember(last);
    assert_eq!(r.keys.len(), MAX_KEYS);
}

#[test]
fn refuses_anything_else() {
    for text in [
        "",
        "epoch 1\nlength 1\n",
        "epoch x\nlength 1\ndeleted no\n",
        "epoch 1\nlength 1\ndeleted maybe\n",
        "length 1\nepoch 1\ndeleted no\n",
        "epoch 1\nlength 1\ndeleted no\nkey 0\n",
        "epoch 1\nlength 1\ndeleted no\nkey AB\n",
        "epoch 1\nlength 1\ndeleted no\nwhat\n",
        "epoch 1\nlength 4096\ndeleted yes\n",
        "epoch 1\nlength 1\ndeleted no",
        "epoch  1\nlength 1\ndeleted no\n",
        "epoch +1\nlength 1\ndeleted no\n",
        "epoch 01\nlength 1\ndeleted no\n",
        "epoch 1\r\nlength 1\r\ndeleted no\r\n",
    ] {
        assert!(Record::decode(text).is_err(), "{text:?}");
    }
}

#[test]
fn ids_and_keys() {
    assert!(crate::VolumeId::new("vm-7f3c-disk0").is_ok());
    for bad in ["", "-a", "A", "a/b", "a.b", "..", "a b", &"a".repeat(65)] {
        assert!(crate::VolumeId::new(bad).is_err(), "{bad:?}");
    }
    assert!(Key::new(&[]).is_err());
    assert!(Key::new(&[0; 33]).is_err());
    assert_eq!(Key::from_hex("00ff").unwrap(), Key::new(&[0, 255]).unwrap());
    for bad in ["", "0", "0g", "FF"] {
        assert!(Key::from_hex(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn snapshots_round_trip_and_are_checked() {
    let mut r = Record {
        epoch: 2,
        length: 8192,
        deleted: false,
        owner: None,
        of_try: None,
        attach: 0,
        version: 0,
        attached: false,
        snapshots: vec![
            (crate::VolumeId::new("s1").unwrap(), 4096),
            (crate::VolumeId::new("s2").unwrap(), 8192),
        ],
        rolling: None,
        rolled: 0,
        keys: VecDeque::new(),
    };
    r.remember(key(3));
    let text = r.encode();
    assert_eq!(
        text,
        "epoch 2\nlength 8192\ndeleted no\nsnapshot s1 4096\nsnapshot s2 8192\nkey 03a5\n"
    );
    assert_eq!(Record::decode(&text).unwrap(), r);
    r.rolling = Some(crate::VolumeId::new("s1").unwrap());
    let text = r.encode();
    assert!(text.contains("snapshot s2 8192\nrolling s1\nkey "));
    assert_eq!(Record::decode(&text).unwrap(), r);
    r.rolled = 7;
    let text = r.encode();
    assert!(text.contains("deleted no\nrolled 7\nsnapshot s1 "));
    assert_eq!(Record::decode(&text).unwrap(), r);
    for bad in [
        "epoch 1\nlength 4096\ndeleted no\nrolling s1\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 1\nrolling s2\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 1\nrolling s1\nrolling s1\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 1\nrolling s1\nsnapshot s2 1\n",
        "epoch 1\nlength 4096\ndeleted no\nrolled 0\n",
        "epoch 1\nlength 4096\ndeleted no\nrolled 1\nrolled 2\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 1\nrolled 1\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot S1 4096\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 x\n",
        "epoch 1\nlength 4096\ndeleted no\nsnapshot s1 1\nsnapshot s1 1\n",
        "epoch 1\nlength 4096\ndeleted no\nkey 01\nsnapshot s1 1\n",
        "epoch 1\nlength 0\ndeleted yes\nsnapshot s1 1\n",
    ] {
        assert!(Record::decode(bad).is_err(), "{bad:?}");
    }
    let many: String = (0..=MAX_SNAPSHOTS)
        .map(|i| format!("snapshot s{i} 1\n"))
        .collect();
    assert!(Record::decode(&format!("epoch 1\nlength 4096\ndeleted no\n{many}")).is_err());
}

#[test]
fn owner_and_attach_round_trip() {
    let mut r = Record {
        epoch: 3,
        length: 4096,
        deleted: false,
        owner: Some(crate::VolumeId::new("web-1").unwrap()),
        of_try: None,
        attach: 7,
        version: 12,
        attached: true,
        snapshots: vec![(crate::VolumeId::new("s1").unwrap(), 4096)],
        rolling: None,
        rolled: 0,
        keys: VecDeque::new(),
    };
    r.remember(key(1));
    let text = r.encode();
    assert_eq!(
        text,
        format!(
            "epoch 3\nlength 4096\ndeleted no\nowner web-1\nattach 7 12 yes\nsnapshot s1 4096\nkey {}\n",
            key(1).hex()
        )
    );
    assert_eq!(Record::decode(&text).unwrap(), r);
    for bad in [
        "epoch 3\nlength 4096\ndeleted no\nattach 7 12 yes\nowner web-1\n",
        "epoch 3\nlength 4096\ndeleted no\nowner web-1\nowner web-2\n",
        "epoch 3\nlength 4096\ndeleted no\nsnapshot s1 4096\nowner web-1\n",
        "epoch 3\nlength 4096\ndeleted no\nattach 7 12 maybe\n",
        "epoch 3\nlength 4096\ndeleted no\nattach 0 0 no\n",
        "epoch 3\nlength 4096\ndeleted no\nattach 7 yes\n",
        "epoch 3\nlength 4096\ndeleted no\nattach 7 12 yes 1\n",
        "epoch 3\nlength 4096\ndeleted no\nowner Web\n",
    ] {
        assert!(Record::decode(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_mark_of_a_try() {
    let text = "epoch 1\nlength 4096\ndeleted no\nowner web-1\ntry shop-try 1798300000 runs\n\
                attach 2 3 yes\nkey 01a5\n";
    let r = Record::decode(text).unwrap();
    assert_eq!(
        r.of_try,
        Some(OfTry {
            copy: VolumeId::new("shop-try").unwrap(),
            ends: 1_798_300_000,
            ended: false
        })
    );
    assert_eq!(r.encode(), text);
    let ended = text.replace("runs", "ended");
    assert!(Record::decode(&ended).unwrap().of_try.unwrap().ended);
    for bad in [
        text.replace("runs", "yes"),
        text.replace("1798300000", "soon"),
        text.replace("1798300000", "01798300000"),
        text.replace("shop-try ", ""),
        text.replace("attach 2 3 yes\n", "try shop-try 1 runs\n"),
        text.replace("owner web-1\n", "")
            .replace("runs\n", "runs\nowner web-1\n"),
        text.replace("key 01a5", "snapshot s 4096"),
    ] {
        assert!(Record::decode(&bad).is_err(), "{bad}");
    }
}
