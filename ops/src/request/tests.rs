use super::*;
use crate::testutil::{BOOT, NOW, request};

fn text() -> String {
    format!(
        "ninelives:node/op@1\nkind reboot\nmachine core-2\nboot {BOOT}\ndeadline {}\nrequest {}\nby gabriel@getfelix.dev\n",
        NOW + 300,
        "01".repeat(16)
    )
}

#[test]
fn the_record_round_trips() {
    let r = request(1);
    assert_eq!(r.encode(), text());
    assert_eq!(Request::parse(text().as_bytes()).unwrap(), r);
    let mut off = r.clone();
    off.kind = Kind::PowerOff;
    assert_eq!(Request::parse(off.encode().as_bytes()).unwrap(), off);
}

#[test]
fn only_reboot_and_poweroff_are_ours() {
    for kind in ["power", "reimage"] {
        let t = text().replace("kind reboot", &format!("kind {kind}"));
        assert_eq!(
            Request::parse(t.as_bytes()),
            Err(ParseError::OtherKind),
            "{kind}"
        );
    }
    for kind in ["", "Reboot", "re-boot"] {
        let t = text().replace("kind reboot", &format!("kind {kind}"));
        assert_eq!(
            Request::parse(t.as_bytes()),
            Err(ParseError::Malformed),
            "{kind:?}"
        );
    }
}

#[test]
fn every_other_spelling_is_refused() {
    let good = text();
    let deadline = (NOW + 300).to_string();
    let cases: Vec<(String, ParseError)> = vec![
        // Missing, extra, repeated or reordered lines.
        (
            good.replace("ninelives:node/op@1\n", ""),
            ParseError::Malformed,
        ),
        (
            good.replace("ninelives:node/op@1", "ninelives:node/op@2"),
            ParseError::Malformed,
        ),
        (format!("{good}extra x\n"), ParseError::Malformed),
        (
            good.replace(
                "kind reboot\nmachine core-2\n",
                "machine core-2\nkind reboot\n",
            ),
            ParseError::Malformed,
        ),
        (
            good.replace("by gabriel@getfelix.dev\n", ""),
            ParseError::Malformed,
        ),
        (
            good.trim_end_matches('\n').to_owned(),
            ParseError::Malformed,
        ),
        (format!("{good}\n"), ParseError::Malformed),
        // Spacing and line ends.
        (
            good.replace("kind reboot", "kind  reboot"),
            ParseError::Malformed,
        ),
        (
            good.replace("kind reboot", "kind\treboot"),
            ParseError::Malformed,
        ),
        (good.replace('\n', "\r\n"), ParseError::Malformed),
        // Each field outside its spellings.
        (
            good.replace("machine core-2", "machine Core-2"),
            ParseError::Malformed,
        ),
        (
            good.replace("machine core-2", "machine -core"),
            ParseError::Malformed,
        ),
        (
            good.replace("machine core-2", &format!("machine {}", "x".repeat(64))),
            ParseError::Malformed,
        ),
        (
            good.replace(BOOT, &BOOT.to_uppercase()),
            ParseError::Malformed,
        ),
        (
            good.replace(BOOT, &BOOT.replace('-', "")),
            ParseError::Malformed,
        ),
        (
            good.replace(&deadline, &format!("+{deadline}")),
            ParseError::Malformed,
        ),
        (
            good.replace(&deadline, &format!("0{deadline}")),
            ParseError::Malformed,
        ),
        (
            good.replace(&deadline, "18446744073709551616"),
            ParseError::Malformed,
        ),
        (
            good.replace(&"01".repeat(16), &"01".repeat(15)),
            ParseError::Malformed,
        ),
        (
            good.replace(&"01".repeat(16), &"0A".repeat(16)),
            ParseError::Malformed,
        ),
        (
            good.replace("by gabriel@getfelix.dev", "by "),
            ParseError::Malformed,
        ),
        (
            good.replace("by gabriel@getfelix.dev", "by gabriel\u{7f}"),
            ParseError::Malformed,
        ),
        (
            good.replace(
                "by gabriel@getfelix.dev",
                &format!("by {}", "x".repeat(257)),
            ),
            ParseError::Malformed,
        ),
    ];
    for (t, want) in cases {
        assert_eq!(Request::parse(t.as_bytes()), Err(want), "{t:?}");
    }
    assert_eq!(Request::parse(&[0xff, b'\n']), Err(ParseError::Malformed));
}

#[test]
fn a_deadline_of_zero_is_written_as_zero() {
    let mut r = request(1);
    r.deadline = 0;
    assert_eq!(Request::parse(r.encode().as_bytes()).unwrap().deadline, 0);
}

#[test]
fn a_record_over_1_kib_is_not_read() {
    let mut r = request(1);
    r.by = "x".repeat(256);
    let fits = r.encode();
    assert!(fits.len() <= MAX_LEN);
    assert!(Request::parse(fits.as_bytes()).is_ok());
    let long = format!("{fits}{}", " ".repeat(MAX_LEN + 1 - fits.len()));
    assert_eq!(Request::parse(long.as_bytes()), Err(ParseError::TooLong));
}

#[test]
fn boot_ids_are_the_kernels_spelling() {
    assert!(BootId::from_proc(&format!("{BOOT}\n")).is_some());
    assert!(BootId::from_proc(BOOT).is_none());
    assert!(BootId::parse("2c91a4d8_0e71-4f0a-9b55-3a1d6c0e8f21").is_none());
    assert!(BootId::parse(&BOOT[1..]).is_none());
}

#[test]
fn the_fifo_bytes_are_r_and_p() {
    assert_eq!(Kind::Reboot.byte(), b'r');
    assert_eq!(Kind::PowerOff.byte(), b'p');
}
