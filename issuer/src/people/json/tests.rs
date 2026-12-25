//! The JSON reader: what a token's parts hold, and what it refuses.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;

#[test]
fn it_reads_what_an_id_token_holds() {
    let v = parse(
        r#" {"iss":"https://idp.example","aud":["a","b"],"exp":1800000600,"iat":1800000000.25,
            "amr":["pwd","mfa"],"email_verified":true,"x":null,"neg":-5,"s":"a\"b\\c\/\u00e9\ud83d\ude00\n"} "#,
    )
    .unwrap();
    assert_eq!(
        v.get("iss").and_then(Value::as_str),
        Some("https://idp.example")
    );
    assert_eq!(v.get("exp").and_then(Value::as_int), Some(1_800_000_600));
    assert_eq!(v.get("iat").and_then(Value::as_int), Some(1_800_000_000));
    assert_eq!(v.get("neg").and_then(Value::as_int), Some(-5));
    assert_eq!(
        v.get("aud").and_then(Value::as_array).map(<[Value]>::len),
        Some(2)
    );
    assert_eq!(v.get("email_verified"), Some(&Value::Bool(true)));
    assert_eq!(v.get("x"), Some(&Value::Null));
    assert_eq!(v.get("s").and_then(Value::as_str), Some("a\"b\\c/é😀\n"));
    assert_eq!(v.get("missing"), None);
    assert_eq!(parse("[]"), Ok(Value::Array(vec![])));
    assert_eq!(parse("{}"), Ok(Value::Object(vec![])));
    assert_eq!(parse("0"), Ok(Value::Int(0)));
}

#[test]
fn it_refuses_what_two_readers_could_read_two_ways() {
    for bad in [
        r#"{"sub":"a","sub":"b"}"#,
        r#"{"a":1,}"#,
        r#"[1,]"#,
        r#"{"a" 1}"#,
        "01",
        "1e3",
        "1.",
        "-",
        "\"\u{1}\"",
        r#""\x""#,
        r#""\ud83d""#,
        r#""\ud83dx""#,
        r#""\ude00""#,
        "\"open",
        "{} {}",
        "tru",
        "nul",
        "",
        "9223372036854775808",
        "--1",
    ] {
        assert_eq!(parse(bad), Err(JsonError), "{bad:?}");
    }
    let deep = format!("{}{}", "[".repeat(MAX_DEPTH + 2), "]".repeat(MAX_DEPTH + 2));
    assert_eq!(parse(&deep), Err(JsonError));
    let fine = format!("{}{}", "[".repeat(MAX_DEPTH), "]".repeat(MAX_DEPTH));
    assert!(parse(&fine).is_ok());
    let long = format!("\"{}\"", "a".repeat(MAX_LEN));
    assert_eq!(parse(&long), Err(JsonError));
}
