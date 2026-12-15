//! PEM against RFC 4648's vectors, and the one form it reads back.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

fn block(der: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push(&mut out, CERTIFICATE, der);
    out
}

#[test]
fn rfc_4648_vectors() {
    for (der, b64) in [
        (&b""[..], ""),
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ] {
        let mut want = b"-----BEGIN CERTIFICATE-----\n".to_vec();
        if !b64.is_empty() {
            want.extend_from_slice(b64.as_bytes());
            want.push(b'\n');
        }
        want.extend_from_slice(b"-----END CERTIFICATE-----\n");
        assert_eq!(block(der), want, "{der:?}");
        assert_eq!(decode(CERTIFICATE, &want).unwrap().as_slice(), der);
    }
}

#[test]
fn lines_are_64_characters_and_every_length_reads_back() {
    for len in 0..=200usize {
        let der: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
        let text = block(&der);
        let lines: Vec<&[u8]> = text.split(|&b| b == b'\n').collect();
        for line in &lines[1..lines.len() - 2] {
            assert!(line.len() <= 64);
        }
        assert_eq!(
            decode(CERTIFICATE, &text).unwrap().as_slice(),
            der.as_slice()
        );
        assert!(text.len() <= capacity(len), "{len}");
    }
}

#[test]
fn only_the_written_form_reads_back() {
    let der: Vec<u8> = (0..100u8).collect();
    let good = block(&der);
    let text = String::from_utf8(good.clone()).unwrap();
    let bad = [
        text.replace("CERTIFICATE", "PRIVATE KEY"),
        text.replacen('\n', "\r\n", 1),
        text.trim_end().to_owned(),
        format!("{text}{text}"),
        format!("\n{text}"),
        text.replacen('A', " A", 1),
        text.replacen("BEGIN CERTIFICATE-----\n", "BEGIN CERTIFICATE-----\n\n", 1),
    ];
    for b in &bad {
        assert!(decode(CERTIFICATE, b.as_bytes()).is_none(), "{b}");
    }
    // A line split elsewhere carries the same base64 but is not the form.
    let mut lines: Vec<&str> = text.lines().collect();
    let joined = format!("{}{}", lines[1], lines[2]);
    lines[1] = &joined;
    lines.remove(2);
    let rejoined = lines.join("\n") + "\n";
    assert!(decode(CERTIFICATE, rejoined.as_bytes()).is_none());
    assert!(decode(PRIVATE_KEY, &good).is_none());
}
