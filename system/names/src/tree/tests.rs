use super::*;

fn entry(stream: &str, request: u64) -> Entry {
    Entry {
        target: Target::Stream {
            stream: stream.to_owned(),
        },
        bound_by: "p:operator".to_owned(),
        request,
    }
}

#[test]
fn views_are_counted_by_their_key_prefix() {
    let mut tree = Tree::default();
    tree.bind("root:/svc/a".to_owned(), entry("a", 0));
    tree.bind("root:/svc/b".to_owned(), entry("b", 1));
    tree.bind("u:alice:/svc/a".to_owned(), entry("c", 2));
    tree.bind("u:alice.b:/svc/a".to_owned(), entry("d", 3));
    tree.bind("u:alice_3a:/svc/a".to_owned(), entry("e", 4));
    assert_eq!(tree.len(), 5);
    assert_eq!(tree.view_len("root"), 2);
    assert_eq!(tree.view_len("u:alice"), 1);
    assert_eq!(tree.view_len("u:alice.b"), 1);
    assert_eq!(tree.view_len("u:bob"), 0);
    tree.unbind("root:/svc/a");
    assert_eq!(tree.view_len("root"), 1);
}

#[test]
fn the_rendering_is_the_snapshot_and_reads_back() {
    let mut tree = Tree::default();
    tree.bind("root:/svc/a".to_owned(), entry("a", 7));
    tree.bind(
        "u:p_3aalice:/u/p_3aalice/today".to_owned(),
        Entry {
            target: Target::Cache {
                cache: "prices".to_owned(),
                key: "eur".to_owned(),
            },
            bound_by: "p:alice".to_owned(),
            request: 9,
        },
    );
    let bytes = tree.encode().unwrap();
    assert_eq!(
        String::from_utf8(bytes.clone()).unwrap(),
        r#"{"format":1,"entries":{"root:/svc/a":{"target":{"stream":"a"},"bound_by":"p:operator","request":7},"u:p_3aalice:/u/p_3aalice/today":{"target":{"cache":"prices","key":"eur"},"bound_by":"p:alice","request":9}}}"#
    );
    assert_eq!(Tree::decode(&bytes).unwrap(), tree);
    assert_eq!(
        Tree::default().encode().unwrap(),
        br#"{"format":1,"entries":{}}"#
    );
}

#[test]
fn a_tree_of_another_format_or_shape_is_refused() {
    assert!(Tree::decode(br#"{"format":2,"entries":{}}"#).is_err());
    assert!(Tree::decode(br#"{"format":1}"#).is_err());
    assert!(Tree::decode(br#"{"format":1,"entries":{},"more":1}"#).is_err());
    assert!(Tree::decode(b"not json").is_err());
}

#[test]
fn keys_split_back_into_their_view_and_path() {
    assert_eq!(own_view("p:alice").as_deref(), Some("u:p_3aalice"));
    assert_eq!(own_view(&"x".repeat(65)), None);
    for (view, path) in [
        ("root", "/svc/orders"),
        ("u:p_3aalice", "/svc/orders"),
        ("u:a.b-c", "/u/a.b-c/x"),
    ] {
        let key = entry_key(view, path);
        assert_eq!(split_key(&key), Some((view, path)), "{key}");
    }
    for bad in [
        "",
        "root",
        "root:svc",
        "u:",
        "u:alice",
        "u:alice:svc",
        "u::/svc",
        "u:Alice:/svc",
        "other:/svc",
        "u:_zz:/svc",
        "root:/",
        "root:/svc/",
        "root:/svc/../a",
        "root:/svc/\u{1b}[2J",
        "root:/svc/a\nb",
    ] {
        assert_eq!(split_key(bad), None, "{bad:?}");
    }
}

#[test]
fn entry_outputs_fold_into_the_tree() {
    let mut tree = Tree::default();
    let a = entry("a", 0);
    tree.apply("root:/svc/a", &a.encode().unwrap()).unwrap();
    tree.apply("u:alice:/svc/a", &entry("b", 1).encode().unwrap())
        .unwrap();
    tree.apply("root:/svc/a", &entry("c", 2).encode().unwrap())
        .unwrap();
    assert_eq!(tree.get("root:/svc/a"), Some(&entry("c", 2)));
    tree.apply("u:alice:/svc/a", b"").unwrap();
    tree.apply("u:alice:/svc/gone", b"").unwrap();
    let keys: Vec<&str> = tree.entries().map(|(key, _)| key).collect();
    assert_eq!(keys, ["root:/svc/a"]);
    assert!(tree.apply("nobody:/svc/a", b"").is_err());
    let hostile = "root:/svc/\u{1b}[2Jb";
    let payload = entry("d", 3).encode().unwrap();
    assert!(tree.apply(hostile, &payload).is_err());
    assert!(tree.apply("root:/svc/b", b"{}").is_err());
    assert_eq!(tree.len(), 1);
}
