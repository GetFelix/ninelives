//! What a browser gets for a path.
#![deny(unsafe_code)]
// clippy.toml allows these in tests, but not in their helpers.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nl_web::files::{Answer, answer};
use nl_web::site::Site;

fn entry(name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    header[..name.len()].copy_from_slice(name.as_bytes());
    header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
    header[148..156].fill(b' ');
    header[156] = b'0';
    let sum: usize = header.iter().map(|&b| usize::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header.extend_from_slice(bytes);
    header.resize(header.len().next_multiple_of(512), 0);
    header
}

fn site() -> Site {
    let mut tar = [
        entry("index.html", b"<h1>front</h1>"),
        entry("docs/index.html", b"docs"),
        entry("docs/two words.txt", b"words"),
        entry("docs/50%.txt", b"half"),
        entry("a b/index.html", b"space"),
        entry("app.JS", b"let x"),
        entry("data", b"?"),
        entry(".well-known/security.txt", b"Contact"),
    ]
    .concat();
    tar.resize(tar.len() + 1024, 0);
    Site::read(&tar).expect("a site")
}

fn get<'a>(site: &'a Site, target: &str) -> Answer<'a> {
    answer(site, "GET", target, None)
}

#[test]
fn a_path_is_a_file() {
    let site = site();
    for (target, body, kind) in [
        ("/", &b"<h1>front</h1>"[..], "text/html; charset=utf-8"),
        ("/index.html", b"<h1>front</h1>", "text/html; charset=utf-8"),
        ("/?a=/../b", b"<h1>front</h1>", "text/html; charset=utf-8"),
        ("/docs/", b"docs", "text/html; charset=utf-8"),
        (
            "/docs/two%20words.txt",
            b"words",
            "text/plain; charset=utf-8",
        ),
        // Decoded once, and not again.
        ("/docs/50%25.txt", b"half", "text/plain; charset=utf-8"),
        ("/app.JS", b"let x", "text/javascript; charset=utf-8"),
        ("/data", b"?", "application/octet-stream"),
        (
            "/.well-known/security.txt",
            b"Contact",
            "text/plain; charset=utf-8",
        ),
    ] {
        let answer = get(&site, target);
        assert_eq!((answer.status, answer.body), (200, body), "{target}");
        assert_eq!(answer.header("content-type"), Some(kind), "{target}");
        let length = body.len().to_string();
        assert_eq!(answer.header("content-length"), Some(&*length), "{target}");
    }
}

#[test]
fn what_is_no_file_is_not_found_and_what_is_no_path_is_refused() {
    let site = site();
    for target in [
        "/nothing",
        "/docs/nothing/",
        "//",
        "//docs/",
        "/docs//",
        "/INDEX.html",
        "/index.html/",
    ] {
        assert_eq!(get(&site, target).status, 404, "{target}");
    }
    let long = format!("/{}", "a".repeat(5_000));
    for target in [
        "",
        "docs/",
        "*",
        "https://other.example/",
        "/docs/../index.html",
        "/docs/%2e%2e/index.html",
        "/docs%2findex.html",
        "/docs%5cindex.html",
        "/docs\\index.html",
        "/%00",
        "/a%0d%0ab",
        "/%",
        "/%2",
        "/%zz",
        "/%+1",
        "/%ff",
        "/./index.html",
        &long,
    ] {
        assert_eq!(get(&site, target).status, 400, "{target}");
    }
}

#[test]
fn a_directory_without_its_slash_is_sent_to_it_and_nowhere_else() {
    let site = site();
    let to = |target| {
        let answer = get(&site, target);
        assert_eq!((answer.status, answer.body), (308, &b""[..]), "{target}");
        answer.header("location").expect("a place").to_owned()
    };
    assert_eq!(to("/docs"), "/docs/");
    assert_eq!(to("/docs?page=2&x=%2F"), "/docs/?page=2&x=%2F");
    assert_eq!(to("/a%20b"), "/a%20b/");
    assert_eq!(
        to("/docs?a b"),
        "/docs/",
        "a query that is none is left out"
    );
    for target in ["//docs", "/%2Fdocs", "///other.example"] {
        assert!(get(&site, target).header("location").is_none(), "{target}");
    }
}

#[test]
fn an_unchanged_file_is_not_sent_again() {
    let site = site();
    let etag = get(&site, "/").header("etag").expect("an etag").to_owned();
    assert_eq!(etag.len(), 66);
    assert_ne!(Some(&*etag), get(&site, "/docs/").header("etag"));
    for given in [
        etag.clone(),
        format!("W/{etag}"),
        format!("\"other\", {etag}"),
        "*".to_owned(),
    ] {
        let again = answer(&site, "GET", "/", Some(&given));
        assert_eq!((again.status, again.body), (304, &b""[..]), "{given}");
        assert_eq!(again.header("etag"), Some(&*etag));
        assert!(again.header("content-security-policy").is_some());
        assert!(again.header("content-length").is_none());
    }
    for given in ["", "\"other\"", etag.trim_matches('"')] {
        assert_eq!(
            answer(&site, "GET", "/", Some(given)).status,
            200,
            "{given}"
        );
    }
}

#[test]
fn head_is_get_without_its_body_and_nothing_else_is_answered() {
    let site = site();
    for target in ["/", "/docs", "/nothing", "/%"] {
        let (get, head) = (get(&site, target), answer(&site, "HEAD", target, None));
        assert_eq!((get.status, &get.headers), (head.status, &head.headers));
        assert_eq!(head.body, b"");
    }
    for method in ["POST", "DELETE", "get", "OPTIONS", ""] {
        let answer = answer(&site, method, "/", None);
        assert_eq!(answer.status, 405, "{method}");
        assert_eq!(answer.header("allow"), Some("GET, HEAD"));
    }
}

#[test]
fn every_answer_has_the_security_headers() {
    let site = site();
    for target in ["/", "/docs", "/nothing", "/%"] {
        let answer = get(&site, target);
        assert_eq!(answer.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(answer.header("referrer-policy"), Some("same-origin"));
        assert!(answer.header("strict-transport-security").is_some());
        let policy = answer.header("content-security-policy").expect("a policy");
        assert!(policy.contains("frame-ancestors 'none'"), "{target}");
        let file = answer.status == 200;
        assert_eq!(policy.contains("default-src 'self'"), file, "{target}");
        let kept = answer.header("cache-control");
        assert_eq!(
            kept,
            Some(if file {
                "private, no-cache"
            } else {
                "no-store"
            })
        );
        if target == "/docs" {
            continue;
        }
        let mut names: Vec<_> = answer.headers.iter().map(|(name, _)| name).collect();
        names.sort();
        names.dedup();
        assert_eq!(
            names.len(),
            answer.headers.len(),
            "{target}: a header twice"
        );
    }
}
