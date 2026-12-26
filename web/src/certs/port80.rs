//! Port 80: an authority's question, and nothing else.

use crate::host;

/// Where an authority looks (RFC 8555, 8.3).
const PATH: &str = "/.well-known/acme-challenge/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// 200, `application/octet-stream`: what the token is to be answered with.
    Challenge(String),
    /// 308: the same address on HTTPS.
    Https(String),
    /// 404. Not an address here.
    Nothing,
}

/// Answers a request for `target`, the path and query as they were sent, with
/// the `host` header that came. `open` says whether a name is an open address,
/// and `challenge` what a token is answered with now, on any edge machine.
pub fn answer(
    header: Option<&str>,
    target: &str,
    open: impl Fn(&str) -> bool,
    challenge: impl Fn(&str) -> Option<String>,
) -> Answer {
    // Only a name that is open gets anything, so a link to this machine under
    // another name leads nowhere.
    let Some(host) = header.and_then(host::asked).filter(|host| open(host)) else {
        return Answer::Nothing;
    };
    if let Some(token) = target.strip_prefix(PATH) {
        return challenge(token).map_or(Answer::Nothing, Answer::Challenge);
    }
    if !target.starts_with('/') || !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Answer::Nothing;
    }
    Answer::Https(format!("https://{host}{target}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(host: &str, target: &str) -> Answer {
        let open = |host: &str| host == "desk.example";
        let token = |token: &str| (token == "tok").then(|| "tok.print".to_owned());
        answer(Some(host), target, open, token)
    }

    #[test]
    fn it_answers_the_authority_and_sends_the_rest_to_https() {
        let question = "/.well-known/acme-challenge/tok";
        assert_eq!(
            ask("desk.example", question),
            Answer::Challenge("tok.print".into())
        );
        assert_eq!(
            ask("DESK.example:80", "/a?b=c"),
            Answer::Https("https://desk.example/a?b=c".into())
        );
        assert_eq!(
            ask("desk.example", "//other.example/"),
            Answer::Https("https://desk.example//other.example/".into())
        );
    }

    #[test]
    fn nothing_else_is_there() {
        for (host, target) in [
            ("other.example", "/"),
            ("other.example", "/.well-known/acme-challenge/tok"),
            ("10.0.0.1", "/"),
            ("desk.example", "/.well-known/acme-challenge/other"),
            ("desk.example", "/.well-known/acme-challenge/"),
            ("desk.example", "http://other.example/"),
            ("desk.example", ""),
            ("desk.example", "/\r\nset-cookie: a=b"),
            ("desk.example@other.example", "/"),
        ] {
            assert_eq!(ask(host, target), Answer::Nothing, "{host} {target:?}");
        }
        assert_eq!(answer(None, "/", |_| true, |_| None), Answer::Nothing);
    }
}
