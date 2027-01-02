use super::*;

#[test]
fn a_path_is_a_slash_and_one_to_sixteen_segments() {
    let path = Path::parse("/svc/orders").unwrap();
    assert_eq!(path.segments, ["svc", "orders"]);
    assert_eq!(path.top(), "svc");
    let sixteen = "/a".repeat(16);
    assert_eq!(Path::parse(&sixteen).unwrap().segments.len(), 16);
    assert!(Path::parse(&"/a".repeat(17)).is_err());
}

#[test]
fn a_path_is_refused_for_its_form() {
    for bad in [
        "",
        "/",
        "svc/orders",
        "/svc/",
        "/svc//orders",
        "/svc/Orders",
        "/svc/./orders",
        "/svc/../orders",
        "/svc/or ders",
        "/svc/or:ders",
        "/svc/ördérs",
    ] {
        assert!(Path::parse(bad).is_err(), "{bad:?} parsed");
    }
    // Dots and underscores are fine inside a segment, and a lone `...` is
    // just a name.
    assert!(Path::parse("/svc/.orders_v2/...").is_ok());
}

#[test]
fn a_segment_is_at_most_64_bytes_and_a_path_at_most_255() {
    let long = "a".repeat(64);
    assert!(Path::parse(&format!("/svc/{long}")).is_ok());
    assert!(Path::parse(&format!("/svc/{long}a")).is_err());
    // Four segments of 62 bytes and a short one: 255 bytes, then 256.
    let seg = "b".repeat(62);
    let at_limit = format!("/{seg}/{seg}/{seg}/{seg}/ab");
    assert_eq!(at_limit.len(), 255);
    assert!(Path::parse(&at_limit).is_ok());
    assert!(Path::parse(&format!("{at_limit}c")).is_err());
}

#[test]
fn principals_are_written_as_segments_one_to_one() {
    assert_eq!(segment_of("p:alice").as_deref(), Some("p_3aalice"));
    assert_eq!(segment_of("alice").as_deref(), Some("alice"));
    assert_eq!(segment_of("a_b").as_deref(), Some("a_5fb"));
    assert_eq!(segment_of("Bob").as_deref(), Some("_42ob"));
    assert_eq!(segment_of("zoë").as_deref(), Some("zo_c3_ab"));
    let hex_id = "0123456789abcdef".repeat(4);
    assert_eq!(segment_of(&hex_id).as_deref(), Some(hex_id.as_str()));
    for principal in [
        "p:alice", "a_b", "Bob", "zoë", "x y", "p:_3a", "-.-", "日本",
    ] {
        let segment = segment_of(principal).unwrap();
        assert!(valid_segment(&segment), "{segment}");
        assert_eq!(principal_of(&segment).as_deref(), Some(principal));
    }
}

#[test]
fn a_principal_whose_segment_is_not_one_has_no_subtree() {
    assert_eq!(segment_of(""), None);
    assert_eq!(segment_of("."), None);
    assert_eq!(segment_of(".."), None);
    assert!(segment_of(&"a".repeat(64)).is_some());
    assert_eq!(segment_of(&"a".repeat(65)), None);
    // 22 colons are 66 bytes written as a segment.
    assert_eq!(segment_of(&":".repeat(22)), None);
}

#[test]
fn a_segment_that_does_not_decode_is_no_principal() {
    for bad in [
        "_", "a_", "a_3", "a_3A", "a_zz", "_61", "_2e", "_2d", "_30", "_ff", "_c3",
    ] {
        assert_eq!(principal_of(bad), None, "{bad:?} decoded");
    }
    // Not a segment at all.
    assert_eq!(principal_of(""), None);
    assert_eq!(principal_of("A"), None);
}

#[test]
fn every_byte_round_trips() {
    for b in 0..=255u8 {
        let Ok(principal) = String::from_utf8(vec![b'x', b]) else {
            continue;
        };
        let segment = segment_of(&principal).unwrap();
        assert_eq!(principal_of(&segment).as_deref(), Some(principal.as_str()));
    }
}

#[test]
fn no_two_principals_share_a_segment() {
    let principals = ["p:a", "p_3aa", "p_a", "P:a", "p.a", "p-a", "p:A"];
    let mut segments: Vec<String> = principals.iter().map(|p| segment_of(p).unwrap()).collect();
    segments.sort();
    segments.dedup();
    assert_eq!(segments.len(), principals.len());
}

#[test]
fn the_built_ins_include_505s() {
    for segment in [
        "proc", "stream", "sys", "vm", "vol", "net", "node", "app", "lib", "web",
    ] {
        assert!(BUILT_IN.contains(&segment), "{segment}");
    }
    assert!(!BUILT_IN.contains(&USERS));
    assert!(!BUILT_IN.contains(&"svc"));
}

#[test]
fn names_and_directories_are_checked_apart() {
    assert_eq!(check_name("/svc/orders"), Ok(()));
    assert!(check_name("/svc/").is_err());
    assert!(check_name("/").is_err());
    assert_eq!(check_dir("/"), Ok(()));
    assert_eq!(check_dir("/svc/"), Ok(()));
    assert_eq!(check_dir("/u/p_3aalice/"), Ok(()));
    for bad in ["", "/svc", "//", "/svc//", "svc/", "/Svc/", "/../"] {
        assert!(check_dir(bad).is_err(), "{bad:?}");
    }
}
