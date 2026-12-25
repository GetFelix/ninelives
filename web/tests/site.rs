//! What is a site and what isn't: tars as the usual programs write them, and
//! ones that no program should have written.
#![deny(unsafe_code)]
// clippy.toml allows these in tests, but not in their helpers.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nl_web::site::{MAX_BYTES, MAX_FILES, Refused, Site};

/// One entry: a header with a right checksum, the bytes, the padding.
fn entry(name: &[u8], kind: u8, bytes: &[u8]) -> Vec<u8> {
    raw_entry(
        name,
        kind,
        bytes,
        &format!("{:011o}\0", bytes.len()),
        |_| {},
    )
}

fn raw_entry(
    name: &[u8],
    kind: u8,
    bytes: &[u8],
    size: &str,
    change: impl Fn(&mut [u8]),
) -> Vec<u8> {
    let mut header = vec![0u8; 512];
    header[..name.len()].copy_from_slice(name);
    header[124..124 + size.len()].copy_from_slice(size.as_bytes());
    header[156] = kind;
    header[257..265].copy_from_slice(b"ustar\x0000");
    change(&mut header);
    header[148..156].fill(b' ');
    let sum: usize = header.iter().map(|&b| usize::from(b)).sum();
    header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    header.extend_from_slice(bytes);
    header.resize(header.len().next_multiple_of(512), 0);
    header
}

fn tar(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut tar = entries.concat();
    tar.resize(tar.len() + 1024, 0);
    tar
}

fn note(key: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {key}={value}\n");
    let mut len = rest.len();
    while format!("{len}{rest}").len() != len {
        len = format!("{len}{rest}").len();
    }
    format!("{len}{rest}").into_bytes()
}

fn paths(tar: &[u8]) -> Vec<String> {
    let site = Site::read(tar).expect("a site");
    site.paths().map(str::to_owned).collect()
}

fn why(tar: &[u8]) -> String {
    Site::read(tar).expect_err("not a site").to_string()
}

#[test]
fn files_are_found_by_their_path() {
    let tar = tar(&[
        entry(b"./", b'5', b""),
        entry(b"./index.html", b'0', b"<h1>hello</h1>"),
        entry(b"./docs/", b'5', b""),
        entry(b"docs/a.txt", b'\0', &[b'a'; 512]),
        entry(b".well-known/security.txt", b'0', b"Contact: x"),
    ]);
    assert_eq!(
        paths(&tar),
        [".well-known/security.txt", "docs/a.txt", "index.html"]
    );
}

#[test]
fn a_long_name_is_read_as_each_kind_of_tar_writes_it() {
    let long = format!("assets/{}.js", "x".repeat(150));
    let gnu = tar(&[
        entry(b"././@LongLink", b'L', format!("{long}\0").as_bytes()),
        entry(&long.as_bytes()[..100], b'0', b"1"),
    ]);
    assert_eq!(paths(&gnu), [&*long]);
    let notes = [note("mtime", "1798190400.5"), note("path", &long)].concat();
    let pax = tar(&[
        entry(b"PaxHeader/x", b'x', &notes),
        entry(&long.as_bytes()[..100], b'0', b"1"),
        entry(b"b.txt", b'0', b"the note was for one file"),
    ]);
    assert_eq!(paths(&pax), [long, "b.txt".to_owned()]);
    let split = tar(&[raw_entry(b"a.js", b'0', b"1", "00000000001\0", |header| {
        header[345..351].copy_from_slice(b"assets");
    })]);
    assert_eq!(paths(&split), ["assets/a.js"]);
}

#[test]
#[cfg(target_os = "linux")]
fn it_reads_what_tar_writes() {
    let dir = std::env::temp_dir().join(format!("nl-web-site-{}", std::process::id()));
    let long = format!("assets/{}", "y".repeat(90));
    std::fs::create_dir_all(dir.join(&long)).expect("a directory");
    std::fs::write(dir.join("index.html"), "<p>").expect("a file");
    let deep = format!("{long}/{}.css", "é".repeat(40));
    std::fs::write(dir.join(&deep), "p{}").expect("a file");
    for format in ["gnu", "pax", "ustar"] {
        let made = std::process::Command::new("tar")
            .args(["--create", "--format", format, "--directory"])
            .args([&dir, std::path::Path::new(".")])
            .output()
            .expect("tar runs");
        assert!(made.status.success(), "{format}: {made:?}");
        assert_eq!(
            paths(&made.stdout),
            [deep.clone(), "index.html".to_owned()],
            "{format}"
        );
    }
    std::fs::remove_dir_all(&dir).expect("cleaned up");
}

#[test]
fn what_would_not_be_served_is_refused_and_named() {
    let one = |name: &[u8], kind| why(&tar(&[entry(name, kind, b"")]));
    assert_eq!(
        one(b"docs/.env", b'0'),
        "\"docs/.env\" can't be in a site: its name starts with a dot"
    );
    for (name, what) in [
        (&b"._index.html"[..], "starts with a dot"),
        (b"docs/.well-known/x", "starts with a dot"),
        (b".git/config", "starts with a dot"),
        (b"../etc/passwd", "points elsewhere"),
        (b"a/../../b", "points elsewhere"),
        (b"a/./b", "points elsewhere"),
        (b"/etc/passwd", "empty part"),
        (b"a//b", "empty part"),
        (b"a\\b", "backslash"),
        (b"a\nb", "control character"),
        (b"a\xff", "UTF-8"),
        (b"", "empty part"),
    ] {
        assert!(
            one(name, b'0').contains(what),
            "{name:?}: {}",
            one(name, b'0')
        );
    }
    for kind in *b"12346S7V" {
        assert!(one(b"a", kind).contains("a link or a device"), "{kind}");
    }
    let twice = tar(&[entry(b"a", b'0', b"1"), entry(b"./a", b'0', b"2")]);
    assert!(why(&twice).contains("there twice"));
    assert_eq!(
        why(&tar(&[entry(b"docs/", b'5', b"")])),
        "the site has no files"
    );
}

/// Each of these is read in two ways by two programs, or not at all.
#[test]
fn a_tar_that_does_not_add_up_is_refused() {
    let good = entry(b"a", b'0', b"12345");
    let whole = tar(std::slice::from_ref(&good));
    assert!(Site::read(&whole).is_ok());
    for cut in [0, 1, 511, 512, 515, 1023, 1024] {
        assert!(why(&whole[..cut]).contains("cut off"), "{cut}");
    }
    let mut flipped = whole.clone();
    flipped[3] = b'b';
    assert!(why(&flipped).contains("checksum"));

    let after = [tar(std::slice::from_ref(&good)), good.clone()].concat();
    assert!(why(&after).contains("goes on after its end"));

    let size = |size: &str| why(&tar(&[raw_entry(b"a", b'0', b"12345", size, |_| {})]));
    for bad in ["", "9", "+5", "-1", "0x5", "77777777777", "5 5"] {
        assert!(
            size(bad).contains("size") || size(bad).contains("cut off"),
            "{bad:?}"
        );
    }
    let binary = raw_entry(b"a", b'0', b"12345", "", |header| {
        header[124] = 0x80;
        header[135] = 5;
    });
    assert!(why(&tar(&[binary])).contains("size"));

    // A file inside what another reader takes for a directory's bytes.
    let hidden = entry(b"docs/", b'5', &good);
    assert!(why(&tar(&[hidden, good.clone()])).contains("directory has a size"));

    let notes = |notes: &[u8], kind| why(&tar(&[entry(b"x", kind, notes), good.clone()]));
    assert!(notes(&note("size", "1"), b'x').contains("change its size"));
    assert!(notes(&note("GNU.sparse.major", "1"), b'x').contains("change its size"));
    assert!(notes(&note("size", "1"), b'g').contains("change its size"));
    assert!(notes(&note("path", "b"), b'g').contains("all files at once"));
    for bad in [
        &b"path=b\n"[..],
        b"99 path=b\n",
        b"3 path=b\n",
        b"0 path=b\n",
        b"9 path=b",
        b"10 path b\n",
        b"+10 path=b\n",
        b"18446744073709551615 path=b\n",
    ] {
        assert!(notes(bad, b'x').contains("can't be read"), "{bad:?}");
    }
    let two = tar(&[
        entry(b"x", b'L', b"b\0"),
        entry(b"x", b'x', &note("path", "c")),
        good.clone(),
    ]);
    assert!(why(&two).contains("two long names"));
    let none = tar(&[good, entry(b"x", b'L', b"b\0")]);
    assert!(why(&none).contains("no file after it"));
}

#[test]
fn a_site_has_limits() {
    let files = |n: usize| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| entry(format!("f{i}").as_bytes(), b'0', b""))
            .collect()
    };
    assert_eq!(paths(&tar(&files(MAX_FILES))).len(), MAX_FILES);
    assert_eq!(
        Site::read(&tar(&files(MAX_FILES + 1))),
        Err(Refused::TooLarge("more than 2,000 files"))
    );
    assert_eq!(
        Site::read(&vec![0; MAX_BYTES + 1]),
        Err(Refused::TooLarge("more than 32 MiB"))
    );
}

#[test]
fn a_store_that_gives_other_bytes_is_found_out() {
    let empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    assert_eq!(
        Site::fetched(b"", &empty.replace('e', "f")),
        Err(Refused::Hash)
    );
    // The right hash of no tar at all.
    assert!(matches!(
        Site::fetched(b"", empty),
        Err(Refused::Damaged(0, _))
    ));
}
