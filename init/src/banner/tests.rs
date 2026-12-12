#![allow(clippy::arithmetic_side_effects)]

use super::*;

const OS_RELEASE_TEXT: &[u8] = b"NAME=\"NineLives\"\nID=ninelives\nPRETTY_NAME=\"NineLives\"\n\
VARIANT_ID=production\nBUILD_ID=4fdc0fde32d3\nHOME_URL=\"https://github.com/GetFelix/ninelives\"\n";

fn id() -> Identity<'static> {
    Identity::new(OS_RELEASE_TEXT, b"6.18.64", b"x86_64")
}

fn rendered(style: Style, id: &Identity<'_>) -> Vec<u8> {
    let mut out = Vec::new();
    render(&mut out, style, id);
    out
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).expect("the banner is UTF-8")
}

/// The columns a line takes on a terminal: colour codes take none, and a
/// braille cell takes one.
fn columns(line: &str) -> usize {
    let mut cols = 0;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            cols += 1;
        }
    }
    cols
}

#[test]
fn identity_line_reads_os_release_and_uname() {
    assert_eq!(
        text(&rendered(Style::Plain, &id())),
        "ninelives  production 4fdc0fde32d3  linux 6.18.64  x86_64\n"
    );
}

#[test]
fn plain_is_only_the_identity_line() {
    let out = text(&rendered(Style::Plain, &id()));
    assert_eq!(out.lines().count(), 1);
    assert!(!out.contains('\x1b'));
}

#[test]
fn colour_ends_with_the_same_identity_line() {
    let plain = rendered(Style::Plain, &id());
    let colour = rendered(Style::Colour, &id());
    assert!(colour.ends_with(&plain));
    let out = text(&colour);
    let last = out.lines().last().unwrap();
    assert!(!last.contains('\x1b'), "the grepped line is never coloured");
    assert!(out.contains("\x1b[38;2;245;166;35m"), "amber eyes and tip");
    assert!(out.contains("nine\x1b[22mlives"));
}

#[test]
fn colour_resets_every_line() {
    let out = text(&rendered(Style::Colour, &id()));
    for line in out.lines() {
        if line.contains('\x1b') {
            assert!(line.ends_with(RESET_STR), "{line:?}");
        }
    }
}

const RESET_STR: &str = "\x1b[0m";

#[test]
fn every_line_fits_80_columns() {
    let long = [b'x'; 200];
    let worst = Identity {
        variant: Some(&long),
        build: Some(&long),
        release: Some(&long),
        arch: Some(&long),
    };
    for style in [Style::Plain, Style::Colour] {
        for case in [id(), worst] {
            let out = text(&rendered(style, &case));
            for line in out.lines() {
                assert!(columns(line) <= 80, "{} columns: {line:?}", columns(line));
            }
        }
    }
    let worst_line = text(&rendered(Style::Plain, &worst));
    assert_eq!(columns(worst_line.trim_end()), 78);
}

#[test]
fn the_whole_banner_fits_its_buffer() {
    let long = [b'x'; 200];
    let worst = Identity {
        variant: Some(&long),
        build: Some(&long),
        release: Some(&long),
        arch: Some(&long),
    };
    let out = rendered(Style::Colour, &worst);
    assert!(out.len() < BANNER_MAX, "{} bytes", out.len());
    let mut fixed = crate::record::FixedBuf::<BANNER_MAX>::new();
    render(&mut fixed, Style::Colour, &worst);
    assert_eq!(fixed.as_bytes(), &out[..]);
}

#[test]
fn a_full_buffer_drops_the_rest_without_panicking() {
    let mut tiny = crate::record::FixedBuf::<10>::new();
    render(&mut tiny, Style::Colour, &id());
    assert_eq!(tiny.as_bytes().len(), 10);
}

#[test]
fn missing_and_empty_fields_print_unknown() {
    let empty = Identity::new(b"", b"", b"");
    assert_eq!(
        text(&rendered(Style::Plain, &empty)),
        "ninelives  unknown unknown  linux unknown  unknown\n"
    );
    let none = Identity::default();
    assert_eq!(
        text(&rendered(Style::Plain, &none)),
        "ninelives  unknown unknown  linux unknown  unknown\n"
    );
}

#[test]
fn hostile_values_cannot_reach_the_terminal() {
    let os = b"VARIANT_ID=\"a b\x1b[2Jc\"\nBUILD_ID=\xff\xfe\n";
    let id = Identity::new(os, b"6.1\n0", b"x86\t64");
    let out = text(&rendered(Style::Plain, &id));
    assert_eq!(out, "ninelives  a?b?[2Jc ??  linux 6.1?0  x86?64\n");
}

#[test]
fn os_release_parsing() {
    let t = b"ID=x\nVARIANT_ID='dev'\nBUILD_ID=\"abc\"\r\nVARIANT_ID_LIKE=no\nBUILD_ID=later\n#BUILD_ID=comment\n";
    assert_eq!(os_release_field(t, b"VARIANT_ID"), Some(&b"dev"[..]));
    assert_eq!(os_release_field(t, b"BUILD_ID"), Some(&b"later"[..]));
    assert_eq!(os_release_field(t, b"NAME"), None);
    assert_eq!(
        os_release_field(b"BUILD_ID=\"", b"BUILD_ID"),
        Some(&b"\""[..])
    );
    assert_eq!(os_release_field(b"", b"BUILD_ID"), None);
}

#[test]
fn style_needs_a_tty_and_a_real_term() {
    assert_eq!(style(true, Some(b"linux")), Style::Colour);
    assert_eq!(style(true, Some(b"vt220")), Style::Colour);
    assert_eq!(style(false, Some(b"linux")), Style::Plain);
    assert_eq!(style(true, Some(b"dumb")), Style::Plain);
    assert_eq!(style(true, Some(b"")), Style::Plain);
    assert_eq!(style(true, None), Style::Plain);
}

#[test]
fn the_mark_is_well_formed() {
    assert_eq!(mark::ROWS.len(), mark::TINTS.len());
    for (row, tints) in mark::ROWS.iter().zip(mark::TINTS.iter()) {
        assert_eq!(row.chars().count(), tints.len(), "{row}");
        for (c, t) in row.chars().zip(tints.bytes()) {
            assert!(c == ' ' || ('\u{2801}'..='\u{28ff}').contains(&c));
            assert_eq!(c == ' ', t == b' ');
            assert!(b" hta".contains(&t));
        }
    }
}

#[test]
fn no_banner_line_looks_like_a_record() {
    for style in [Style::Plain, Style::Colour] {
        let out = text(&rendered(style, &id()));
        assert!(out.lines().all(|l| !l.starts_with("ninelives-init")));
    }
}
