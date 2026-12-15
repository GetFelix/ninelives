use super::*;

const SHOWN: &str = "0a1b 2c3d 4e5f 6789 abcd ef01 2345 6789";

#[test]
fn the_join_s_line_is_a_fingerprint() {
    let with_newline = parse(format!("{SHOWN}\n").as_bytes()).unwrap();
    assert_eq!(with_newline.as_bytes(), SHOWN.as_bytes());
    assert_eq!(parse(SHOWN.as_bytes()).unwrap(), with_newline);
    assert_eq!(format!("{with_newline:?}"), SHOWN);
}

#[test]
fn anything_else_is_malformed() {
    let bad = [
        String::new(),
        "\n".to_string(),
        SHOWN.to_uppercase(),
        format!("{SHOWN}\n\n"),
        format!("{SHOWN} "),
        format!(" {SHOWN}"),
        format!("{SHOWN}\r\n"),
        SHOWN.replace(' ', ""),
        SHOWN.replace(' ', ":"),
        SHOWN.replacen('a', "g", 1),
        SHOWN.replacen('0', "\x1b", 1),
        format!("{SHOWN} 0000"),
        SHOWN.get(..34).unwrap().to_string(),
    ];
    for content in bad {
        assert_eq!(
            parse(content.as_bytes()),
            Err("fingerprint malformed"),
            "{content:?}"
        );
    }
    assert!(parse(&[0xff; LEN]).is_err());
}
