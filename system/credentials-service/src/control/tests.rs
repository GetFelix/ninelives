use super::*;

#[test]
fn an_answer_is_whole_or_none() {
    let answer = |status: &str, length: usize, text: &str| {
        format!("HTTP/1.1 {status}\r\ncontent-type: x\r\nContent-Length: {length}\r\n\r\n{text}")
            .into_bytes()
    };
    assert_eq!(body(&answer("200 OK", 2, "[]")).unwrap(), b"[]");
    for (raw, why) in [
        (answer("200 OK", 3, "[]"), "its answer was cut off"),
        (answer("200 OK", 1, "[]"), "its answer was cut off"),
        (answer("403 Forbidden", 2, "{}"), "it answered 403"),
        (
            b"HTTP/1.1 200 OK\r\n\r\n[]".to_vec(),
            "its answer was cut off",
        ),
        (Vec::new(), "its answer has no end to the head"),
    ] {
        assert_eq!(body(&raw).unwrap_err().to_string(), why);
    }
}
