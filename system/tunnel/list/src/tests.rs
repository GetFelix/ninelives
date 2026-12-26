#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use crate::machines::Machines;
use crate::report::{MAX, Refused, Report};
use crate::{Key, Place};

fn place(n: u8) -> Place {
    Place {
        key: Key([n; 32]),
        address: [10, 0, 0, n].into(),
    }
}

fn machines(of: &[(&str, u8)]) -> Machines {
    Machines(
        of.iter()
            .map(|(m, n)| ((*m).to_owned(), place(*n)))
            .collect(),
    )
}

#[test]
fn a_key_is_64_digits() {
    let key = Key(std::array::from_fn(|i| u8::try_from(i * 8 % 256).unwrap()));
    assert_eq!(Key::read(&key.to_string()), Some(key));
    let hex = key.to_string();
    for bad in [
        "",
        &hex[1..],
        &format!("{hex}0"),
        &hex.replace('f', "F"),
        &hex.replace('8', "é"),
    ] {
        assert_eq!(Key::read(bad), None, "{bad}");
    }
}

#[test]
fn a_report_reads_as_it_was_written() {
    let report = Report {
        machine: "core-2".to_owned(),
        incarnation: "0f".repeat(16),
        place: place(2),
    };
    let raw = report.write();
    assert_eq!(Report::read(&raw), Ok(report));
    let text = String::from_utf8(raw).unwrap();
    // A newer machine may say more.
    let more = text.replace("{\"", "{\"port\":1,\"");
    assert!(Report::read(more.as_bytes()).is_ok());
    let long = text.replace("{\"", &format!("{{\"more\":\"{}\",\"", "x".repeat(MAX)));
    let bad = [
        "",
        "[]",
        &long,
        &text.replace("\"format\":1", "\"format\":2"),
        &text.replace("core-2", "core/2"),
        &text.replace("0f0f", "0F0f"),
        &text.replace("0202", "02"),
        &text.replace("10.0.0.2", "127.0.0.1"),
        &text.replace("10.0.0.2", "0.0.0.0"),
        &text.replace("10.0.0.2", "239.0.0.2"),
        &text.replace("10.0.0.2", "fe80::1"),
    ];
    for bad in bad {
        assert_eq!(
            Report::read(bad.as_bytes()),
            Err(Refused::Unreadable),
            "{bad}"
        );
    }
}

#[test]
fn a_list_reads_as_it_was_written_or_not_at_all() {
    let list = machines(&[("core-1", 1), ("core-2", 2)]);
    let raw = list.write();
    assert_eq!(Machines::read(raw.as_bytes()), Some(list));
    let none = Machines(BTreeMap::new());
    assert_eq!(Machines::read(none.write().as_bytes()), Some(none));
    let bad = [
        "",
        "{\"format\":1}",
        &raw.replace("\"format\":1", "\"format\":2"),
        &raw.replace("core-2", "Core-2"),
        &raw.replace("0202", "02"),
        &raw.replace("10.0.0.2", "0.0.0.0"),
        // One key twice.
        &raw.replace("0202", "0101"),
    ];
    for bad in bad {
        assert_eq!(Machines::read(bad.as_bytes()), None, "{bad}");
    }
}

/// A machine acts only on a list that has it with the key of this boot.
#[test]
fn others_are_everybody_else() {
    let list = machines(&[("core-1", 1), ("core-2", 2), ("core-3", 3)]);
    assert_eq!(
        list.others("core-2", place(2).key),
        Some(vec![place(1), place(3)])
    );
    assert_eq!(list.others("core-2", place(9).key), None);
    assert_eq!(list.others("core-4", place(4).key), None);
}
