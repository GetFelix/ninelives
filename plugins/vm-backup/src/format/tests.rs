use super::*;

fn key(b: u8) -> RepoKey {
    RepoKey::new(&[b; 32]).unwrap()
}

fn manifest(k: &RepoKey) -> Manifest {
    Manifest {
        vm: "vm-7f3c".into(),
        backup: "b-0001".into(),
        time: 1_798_048_800,
        spec: r#"{"name":"büro","vcpus":2}"#.into(),
        disks: vec![
            ManifestDisk {
                serial: "root".into(),
                length: 3 * CHUNK + 4096,
                chunks: vec![(0, k.chunk_id(b"a")), (3 * CHUNK, k.chunk_id(b"b"))],
            },
            ManifestDisk {
                serial: "data".into(),
                length: CHUNK,
                chunks: vec![],
            },
        ],
    }
}

#[test]
fn chunks_seal_the_same_way_and_open_only_as_themselves() {
    let k = key(1);
    let (id, object) = k.seal_chunk(b"some disk bytes").unwrap();
    let (id2, object2) = k.seal_chunk(b"some disk bytes").unwrap();
    assert_eq!((id, &object), (id2, &object2));
    assert_ne!(&object[..15], b"some disk bytes");
    assert_eq!(
        k.open_chunk(&id, object.clone()).unwrap(),
        b"some disk bytes"
    );
    // Under another chunk's id, flipped, or with another key: refused.
    let (other, _) = k.seal_chunk(b"other bytes").unwrap();
    assert_eq!(
        k.open_chunk(&other, object.clone()),
        Err(FormatError::Sealed)
    );
    let mut flipped = object.clone();
    flipped[0] ^= 1;
    assert_eq!(k.open_chunk(&id, flipped), Err(FormatError::Sealed));
    assert_eq!(key(2).open_chunk(&id, object), Err(FormatError::Sealed));
    // Ids depend on the key, so the bucket's owner cannot match chunks to
    // known content.
    assert_ne!(key(2).chunk_id(b"some disk bytes"), id);
}

#[test]
fn manifests_round_trip_and_bind_to_their_name() {
    let k = key(1);
    let m = manifest(&k);
    let text = m.encode();
    assert!(text.starts_with(
        "format 1\nvm vm-7f3c\nbackup b-0001\ntime 1798048800\n\
         spec {\"name\":\"büro\",\"vcpus\":2}\ndisk root 12587008\nchunk 0 "
    ));
    assert_eq!(Manifest::decode(&text).unwrap(), m);
    let at = m.object("c1");
    assert_eq!(at, "c1/backups/vm-7f3c/b-0001");
    let sealed = k.seal_manifest(&at, &text).unwrap();
    assert_ne!(sealed, k.seal_manifest(&at, &text).unwrap(), "random nonce");
    assert_eq!(k.open_manifest(&at, &sealed).unwrap(), text);
    assert_eq!(
        k.open_manifest("c1/backups/vm-7f3c/b-0002", &sealed),
        Err(FormatError::Sealed)
    );
    assert_eq!(key(2).open_manifest(&at, &sealed), Err(FormatError::Sealed));
    assert_eq!(k.open_manifest(&at, &sealed[..5]), Err(FormatError::Sealed));
}

#[test]
fn bad_manifests() {
    let k = key(1);
    let good = manifest(&k).encode();
    let id = k.chunk_id(b"a").hex();
    for bad in [
        good.replace("format 1", "format 2"),
        good.replace("vm vm-7f3c", "vm VM"),
        good.replace("time 1798048800", "time -1"),
        good.replace("disk data", "disk root"),
        good.replace(&format!("chunk 0 {id}"), &format!("chunk 1 {id}")),
        good.replace(
            &format!("chunk 0 {id}"),
            &format!("chunk 0 {}", id.to_uppercase()),
        ),
        good.replace(
            "disk data 4194304",
            &("disk data 4194304\nchunk 4194304 ".to_owned() + &id),
        ),
        good.replace("\n", "\r\n"),
        format!("{good}extra\n"),
        "format 1\nvm a\nbackup b\ntime 0\nspec {}\n".to_owned(),
        good.replace(r#"spec {"name":"büro","vcpus":2}"#, "spec "),
        good.replace("\nspec ", "\nspec \u{7}"),
        good.replace("\"vcpus\":2", &"x".repeat(MAX_SPEC)),
    ] {
        assert!(Manifest::decode(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn config_names_the_key() {
    let k = key(1);
    let c = config_text(&k);
    assert_eq!(
        c,
        format!("format 1\nchunk 4194304\nkey {}\n", k.fingerprint_hex())
    );
    assert_eq!(k.fingerprint_hex().len(), 32);
    assert_ne!(k.fingerprint_hex(), key(2).fingerprint_hex());
    assert_eq!(k.fingerprint_hex(), key(1).fingerprint_hex());
}

#[test]
fn chunk_ids_in_hex() {
    let id = key(1).chunk_id(b"x");
    assert_eq!(ChunkId::from_hex(&id.hex()), Some(id));
    assert_eq!(ChunkId::from_hex("ab"), None);
    assert!(
        id.object("p")
            .starts_with(&format!("p/chunks/{}/", &id.hex()[..2]))
    );
}
