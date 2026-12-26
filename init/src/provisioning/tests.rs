use super::*;

/// `nl-issuer`'s header.
const ISSUER: &[u8] = b"nl-issuer provisioning block v1";

const FP: &str = "0a1b-2c3d-4e5f-6789-abcd-ef01-2345-6789";

/// `chars` base64url characters, cycling through the whole alphabet.
fn encoded(chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    ALPHABET
        .iter()
        .cycle()
        .take(chars)
        .map(|b| char::from(*b))
        .collect()
}

/// A block as `nl-issuer`'s `Block::text` lays it out.
fn block(chars: usize, fp: &str) -> String {
    let mut out = String::from("nl-issuer provisioning block v1\n");
    for line in encoded(chars).as_bytes().chunks(WIDTH) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("fingerprint ");
    out.push_str(fp);
    out.push('\n');
    out
}

/// The size `nl-issuer` writes: six records of fixed length, 660
/// characters, ten full lines and one of 20.
const REAL: usize = 660;

#[test]
fn the_issuer_s_block_is_shown_line_by_line() {
    let text = block(REAL, FP);
    assert_eq!(text.len(), 755);
    let parsed = parse(text.as_bytes(), ISSUER).unwrap();
    let lines = parsed.lines();
    assert_eq!(lines.len(), 13);
    let shown: Vec<&[u8]> = lines.iter().map(Line::as_bytes).collect();
    let want: Vec<&[u8]> = text.lines().map(str::as_bytes).collect();
    assert_eq!(shown, want);
    assert_eq!(
        lines.iter().map(Line::number).collect::<Vec<_>>(),
        (1..=13).collect::<Vec<u8>>()
    );
    assert_eq!(lines[0].as_bytes(), b"nl-issuer provisioning block v1");
    assert_eq!(lines[11].as_bytes().len(), 20);
    assert_eq!(lines[12].as_bytes(), format!("fingerprint {FP}").as_bytes());
    assert_eq!(
        format!("{:?}", lines[0]),
        "1 nl-issuer provisioning block v1"
    );
}

/// The last base64url line may be any length up to 64, but not one
/// character over a group of four, which no encoding leaves.
#[test]
fn the_last_line_may_be_short_or_full() {
    for chars in [2, 3, 4, 63, 64, 66, 128, 130] {
        assert!(
            parse(block(chars, FP).as_bytes(), ISSUER).is_ok(),
            "{chars}"
        );
    }
    for chars in [1, 5, 65, 129] {
        assert_eq!(
            parse(block(chars, FP).as_bytes(), ISSUER),
            Err("block malformed"),
            "{chars}"
        );
    }
}

#[test]
fn anything_else_is_malformed() {
    let good = block(REAL, FP);
    let short_line = {
        // A full line made one shorter, the next one longer.
        let mut lines: Vec<String> = good.lines().map(str::to_owned).collect();
        let moved = lines[1].pop().unwrap();
        lines[2].insert(0, moved);
        lines.join("\n") + "\n"
    };
    let bad = [
        String::new(),
        "\n".to_string(),
        // No newline after the last line, or a carriage return before it.
        good.trim_end().to_string(),
        good.replace('\n', "\r\n"),
        // An extra line before, after or inside.
        format!("\n{good}"),
        format!("{good}\n"),
        format!("{good}more\n"),
        good.replacen("\n", "\n\n", 2),
        // The header.
        good.replacen("v1", "v2", 1),
        good.replacen("nl-issuer", "NL-issuer", 1),
        good.replacen("block v1", "block v1 ", 1),
        good.replacen("nl-issuer provisioning block v1\n", "", 1),
        // The base64url lines.
        block(0, FP),
        short_line,
        good.replacen('A', "=", 1),
        good.replacen('A', "+", 1),
        good.replacen('A', "/", 1),
        good.replacen('A', " ", 1),
        good.replacen('A', "\x1b", 1),
        good.replacen('A', "\u{e9}", 1),
        // The fingerprint line.
        block(REAL, &FP.to_uppercase()),
        block(REAL, &FP.replace('-', " ")),
        block(REAL, &FP.replace('-', "")),
        block(REAL, &FP.replacen('a', "g", 1)),
        block(REAL, &format!("{FP}-0000")),
        block(REAL, &FP[..34]),
        block(REAL, &format!("{FP} ")),
        good.replacen("fingerprint ", "fingerprint  ", 1),
        good.replacen("fingerprint ", "Fingerprint ", 1),
        good.replacen("fingerprint ", "fingerprint:", 1),
        good.replacen(&format!("fingerprint {FP}\n"), "", 1),
    ];
    for content in bad {
        assert_eq!(
            parse(content.as_bytes(), ISSUER),
            Err("block malformed"),
            "{content:?}"
        );
    }
    assert!(parse(&[0xff; 755], ISSUER).is_err());
}

/// More than 1 KiB is malformed, whatever its form; at the limit it is
/// read.
#[test]
fn a_block_over_1_kib_is_malformed() {
    // The header and fingerprint lines take 84 bytes; 940 characters of
    // base64url in 14 full lines and one of 44 take 955 more: 1039.
    let over = block(940, FP);
    assert!(over.len() > FILE_MAX);
    assert_eq!(parse(over.as_bytes(), ISSUER), Err("block malformed"));
    // 14 full lines and one of 10: 84 + 14 * 65 + 11 = 1005.
    let under = block(906, FP);
    assert!(under.len() <= FILE_MAX);
    assert!(parse(under.as_bytes(), ISSUER).is_ok());
}

/// `nl-people`'s block, as its `Block::text` lays it out: the same form
/// under its own header.
fn people_block(chars: usize) -> String {
    block(chars, FP).replacen("nl-issuer", "nl-people", 1)
}

#[test]
fn each_partition_has_its_own_header() {
    assert_eq!(header(config_partition::LABEL), Some(ISSUER));
    assert_eq!(
        header(config_partition::PEOPLE_LABEL),
        Some(b"nl-people provisioning block v1".as_slice())
    );
    assert_eq!(header("ninelives-data"), None);
    assert_eq!(header(""), None);
    for label in config_partition::LABELS {
        assert!(header(label).is_some(), "{label}");
    }
}

#[test]
fn a_block_is_shown_only_under_its_own_partition_s_header() {
    let people = header(config_partition::PEOPLE_LABEL).unwrap();
    // `nl-people`'s: three records, 250 characters.
    let text = people_block(250);
    let parsed = parse(text.as_bytes(), people).unwrap();
    assert_eq!(parsed.lines().len(), 6);
    assert_eq!(
        parsed.lines()[0].as_bytes(),
        b"nl-people provisioning block v1"
    );
    // Neither service's block passes as the other's.
    assert_eq!(parse(text.as_bytes(), ISSUER), Err("block malformed"));
    assert_eq!(
        parse(block(REAL, FP).as_bytes(), people),
        Err("block malformed")
    );
}
