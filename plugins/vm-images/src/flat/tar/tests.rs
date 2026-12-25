#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::flat::tests::{TarBuf, header};

fn entries(bytes: &[u8]) -> Result<Vec<Entry>, TarError> {
    let mut r = Reader::new(bytes);
    let mut out = Vec::new();
    while let Some(e) = r.next()? {
        out.push(e);
    }
    Ok(out)
}

#[test]
fn ustar_prefix_and_gnu_long_names() {
    let mut h = header("name", b'0', 0o644, 0, "", 5);
    // A ustar prefix.
    h[345..348].copy_from_slice(b"pre");
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let e = entries(&[h, vec![0; 1024]].concat()).unwrap();
    assert_eq!(e[0].path, b"pre/name");

    let long = "x".repeat(300);
    let mut t = header("././@LongLink", b'L', 0o644, long.len() as u64 + 1, "", 0);
    t.extend(long.as_bytes());
    t.push(0);
    while !t.len().is_multiple_of(512) {
        t.push(0);
    }
    t.extend(header("short", b'5', 0o755, 0, "", 0));
    t.extend(vec![0; 1024]);
    let e = entries(&t).unwrap();
    assert_eq!(e[0].path, long.as_bytes());
    assert_eq!(e[0].kind, Kind::Dir);
}

#[test]
fn numbers_in_base_256() {
    let mut h = header("big", b'0', 0o644, 0, "", 0);
    // uid 2^32 - 1 in GNU's base-256.
    h[108..116].copy_from_slice(&[0x80, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]);
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    let e = entries(&[h.clone(), vec![0; 1024]].concat()).unwrap();
    assert_eq!(e[0].uid, u32::MAX);
    // Negative is refused.
    h[108] = 0xff;
    h[148..156].copy_from_slice(b"        ");
    let sum: u64 = h.iter().map(|b| u64::from(*b)).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    assert!(matches!(entries(&h), Err(TarError::Header(_))));
}

#[test]
fn a_bad_checksum_or_a_short_archive() {
    let mut t = TarBuf::default().file("a", 0o644, b"hello").end();
    let good = t.clone();
    t[0] = b'b';
    assert!(matches!(entries(&t), Err(TarError::Header("checksum"))));
    // Cut inside the file's data.
    let cut = &good[..512 + 3];
    let mut r = Reader::new(cut);
    r.next().unwrap().unwrap();
    assert!(matches!(r.data(&mut |_| Ok(())), Err(TarError::Short)));
    // Cut inside a header.
    assert!(matches!(entries(&good[..100]), Err(TarError::Short)));
    // No end marker: a clean end of the stream.
    assert_eq!(entries(&good[..1024]).unwrap().len(), 1);
}

#[test]
fn headers_only_kinds_carry_no_data() {
    // A symlink with a size field: Go's reader takes no data, so neither
    // does this one.
    let mut t = header("l", b'2', 0o777, 600, "t", 0);
    t.extend(header("f", b'0', 0o644, 0, "", 0));
    t.extend(vec![0; 1024]);
    let e = entries(&t).unwrap();
    assert_eq!(e.len(), 2);
    assert_eq!(e[1].path, b"f");
}

#[test]
fn pax_records_that_do_not_hold() {
    for body in [&b"5 a=b"[..], b"3 x=y\n", b"99 path=a\n", b"x path=a\n"] {
        let mut t = header("PaxHeader", b'x', 0o644, body.len() as u64, "", 0);
        t.extend(body);
        while !t.len().is_multiple_of(512) {
            t.push(0);
        }
        t.extend(header("f", b'0', 0o644, 0, "", 0));
        t.extend(vec![0; 1024]);
        assert!(matches!(entries(&t), Err(TarError::Header(_))), "{body:?}");
    }
}

#[test]
fn a_sparse_file_in_pax_form_is_refused() {
    let t = TarBuf::default()
        .pax(&[("GNU.sparse.major", b"1"), ("GNU.sparse.name", b"db")])
        .file("GNUSparseFile.0/db", 0o644, b"1\n0\n5\nhello")
        .end();
    assert!(matches!(entries(&t), Err(TarError::Kind(b'S'))));
}
