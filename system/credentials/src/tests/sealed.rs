use super::*;
use crate::sealed::*;

fn secret(text: &str) -> Secret {
    Secret::new(text.into()).unwrap()
}

fn sealed() -> (Sealed, DataKey) {
    Sealed::new(nas(), 3, targets(&[iscsi(BOX)]), &secret("hunter2hunter2")).unwrap()
}

#[test]
fn a_core_machine_opens_what_was_sealed_to_it() {
    let (sealed, key) = sealed();
    let (core, other) = (
        SealingKey::generate().unwrap(),
        SealingKey::generate().unwrap(),
    );
    let entry = key.seal_to(&core.public(), &sealed).unwrap();
    assert_eq!(entry.to, core.public().id());
    let kept = SealingKey::from_bytes(&core.to_bytes()).unwrap();
    for core in [&core, &kept] {
        let opened = sealed.open(&entry.open(core).unwrap()).unwrap();
        assert_eq!(opened, secret("hunter2hunter2"));
    }
    assert!(entry.open(&other).is_err());
    // It opens the data key for a machine that joins, and changes no hash.
    let entry = entry
        .open(&core)
        .unwrap()
        .seal_to(&other.public(), &sealed)
        .unwrap();
    assert_eq!(entry.value, sealed.hash());
    assert!(sealed.open(&entry.open(&other).unwrap()).is_ok());
}

/// C4: with another name, version or target it is another value.
#[test]
fn what_is_bound_to_the_value() {
    let (sealed, key) = sealed();
    let changes: [fn(&mut Sealed); 3] = [
        |s| s.name = name("home/other/nas-login"),
        |s| s.version = 4,
        |s| s.targets = targets(&[iscsi("10.0.0.6:3260")]),
    ];
    for change in changes {
        let mut other = sealed.clone();
        change(&mut other);
        assert_ne!(other.hash(), sealed.hash());
        assert_eq!(other.open(&key), Err(Closed));
    }
    let core = SealingKey::generate().unwrap();
    let mut entry = key.seal_to(&core.public(), &sealed).unwrap();
    entry.value[0] ^= 1;
    assert!(entry.open(&core).is_err(), "an entry is for one value");
    let (another, _) = super::sealed::sealed();
    assert_ne!(
        another.hash(),
        sealed.hash(),
        "the same value has a new key each time"
    );
    assert_eq!(another.open(&key), Err(Closed));
}

#[test]
fn how_long_a_value_may_be() {
    assert_eq!(Secret::new(Vec::new()), None);
    assert_eq!(Secret::new(vec![0; MAX_VALUE + 1]), None);
    let longest = Secret::new(vec![7; MAX_VALUE]).unwrap();
    let (sealed, key) = Sealed::new(nas(), 1, targets(&[iscsi(BOX)]), &longest).unwrap();
    let sealed = Sealed::decode(&sealed.encode()).unwrap();
    assert_eq!(sealed.open(&key), Ok(longest));
    let drawn = Secret::draw(32).unwrap();
    assert_eq!(drawn.as_bytes().len(), 32);
    assert_ne!(drawn, Secret::draw(32).unwrap());
    assert_eq!(format!("{drawn:?}"), "Secret(..)");
}

#[test]
fn records() {
    let (sealed, key) = sealed();
    only_whole(&sealed.encode(), Sealed::decode, Sealed::encode);
    let core = SealingKey::generate().unwrap();
    let entry = key.seal_to(&core.public(), &sealed).unwrap();
    only_whole(&entry.encode(), KeyEntry::decode, KeyEntry::encode);

    assert!(SealingKey::from_bytes(&[4; 97]).is_none());
    let mut mixed = core.to_bytes().to_vec();
    mixed[32..].copy_from_slice(SealingKey::generate().unwrap().public().as_bytes());
    assert!(
        SealingKey::from_bytes(&mixed).is_none(),
        "halves of two keys"
    );
}

#[test]
fn a_recovery_key_on_paper_is_the_same_key() {
    let key = SealingKey::generate().unwrap();
    let paper = key.to_paper();
    assert_eq!(paper.len(), "nl-recovery".len() + 18 * 5, "{}", *paper);
    let same = |text: &str| SealingKey::from_paper(text).map(|k| k.public());
    assert_eq!(same(&paper), Some(key.public()));
    // As people copy it.
    let spoken = paper.to_uppercase().replace('-', " ");
    assert_eq!(same(&spoken), Some(key.public()));
    // One digit is another, or two changed places.
    let last = paper.len() - 1;
    for at in "nl-recovery-".len()..=last {
        let mut wrong = paper.as_bytes().to_vec();
        if wrong[at] == b'-' {
            continue;
        }
        wrong[at] = if wrong[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(same(str::from_utf8(&wrong).unwrap()), None, "{at}");
    }
    assert_eq!(same(&paper[..last]), None);
    assert_eq!(same(""), None);
    assert_eq!(same(&format!("nl-recovery-{}", "0".repeat(72))), None);
}
