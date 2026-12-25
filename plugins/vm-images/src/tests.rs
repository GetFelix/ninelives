#![allow(clippy::unwrap_used)]

use super::*;

const HELLO: &str = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";

#[test]
fn an_id_is_64_lower_case_hex_and_prints_back() {
    let id = ImageId::parse(HELLO).unwrap();
    assert_eq!(id.to_string(), HELLO);
    assert_eq!(id.bytes()[0], 0x2c);
    for bad in [
        &HELLO[..63],
        &format!("{HELLO}0"),
        &HELLO.to_uppercase(),
        &HELLO.replace('2', "g"),
        "",
    ] {
        assert_eq!(ImageId::parse(bad), None, "{bad}");
    }
}

fn entry(name: &str, kind: Kind, length: u64) -> Entry {
    Entry {
        id: ImageId::parse(HELLO).unwrap(),
        name: name.into(),
        kind,
        length,
        parts: vec![[0; 32]; parts::count(length) as usize],
        source: None,
    }
}

#[test]
fn an_entry_checks_its_name_and_length() {
    assert_eq!(entry("debian-13.1", Kind::Disk, 512).check(), Ok(()));
    assert_eq!(entry("installer", Kind::Iso, 2048 * 3).check(), Ok(()));
    assert_eq!(entry("x", Kind::Disk, MAX_LENGTH).check(), Ok(()));
    for name in ["", "Debian", "a b", "a_b", &"a".repeat(65)] {
        assert_eq!(
            entry(name, Kind::Disk, 512).check(),
            Err(EntryError::Name),
            "{name}"
        );
    }
    assert_eq!(entry("x", Kind::Disk, 0).check(), Err(EntryError::Length));
    assert_eq!(entry("x", Kind::Disk, 513).check(), Err(EntryError::Length));
    assert_eq!(entry("x", Kind::Iso, 512).check(), Err(EntryError::Length));
    assert_eq!(
        entry("x", Kind::Disk, MAX_LENGTH + 512).check(),
        Err(EntryError::Length)
    );
}

#[test]
fn an_entry_has_a_sha256_per_part() {
    let mut e = entry("x", Kind::Disk, parts::PART + 512);
    assert_eq!(e.parts.len(), 2);
    assert_eq!(e.check(), Ok(()));
    e.parts.pop();
    assert_eq!(e.check(), Err(EntryError::Parts));
}
