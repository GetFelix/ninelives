use nl_machine_felix::credentials::Told;
use serde_json::{Value, json};

use super::*;

fn told(entries: &[(&str, &str, Value)]) -> Told {
    let record = |state: &str, targets: &Value| {
        json!({"format": 1, "type": "credential.version", "state": state, "for": targets})
            .to_string()
            .into_bytes()
    };
    let entries = entries
        .iter()
        .map(|(key, state, targets)| (*key, record(state, targets)));
    entries.collect()
}

#[test]
fn the_buckets_newest_key_and_the_oldest_images_key() {
    let at = |place: &str| json!([{"bucket": format!("https://s3.example/{place}")}]);
    let ours = json!([{"cluster": "images-key"}]);
    let all = [
        ("bucket/1/core-1", "in_use", at("a")),
        ("bucket/2/core-1", "in_use", at("b")),
        ("bucket/3/core-1", "waits", at("c")),
        ("images-key/1/core-1", "split", ours.clone()),
        ("images-key/2/core-1", "in_use", ours.clone()),
        ("images-key/3/core-1", "in_use", ours),
    ];
    let want = Wanted {
        bucket: (2, Target::bucket("https://s3.example/b").unwrap()),
        images: (2, Target::cluster(IMAGES_KEY).unwrap()),
        backups: None,
    };
    assert_eq!(wanted(&told(&all)).unwrap(), want);

    // A repository is of one key, so its oldest too.
    let mut more = all.to_vec();
    let theirs = json!([{"cluster": "backup-key"}]);
    more.push(("backup-key/1/core-1", "in_use", theirs.clone()));
    more.push(("backup-key/2/core-1", "in_use", theirs));
    let backups = Some((1, Target::cluster(BACKUP_KEY).unwrap()));
    assert_eq!(wanted(&told(&more)).unwrap().backups, backups);

    let why = |left: &[usize]| {
        let some: Vec<_> = left.iter().map(|i| all[*i].clone()).collect();
        wanted(&told(&some)).unwrap_err()
    };
    assert!(why(&[2, 4]).contains("set the credential `bucket`"));
    assert!(why(&[0, 3]).contains("make the credential `images-key`"));

    // Each for something that it isn't.
    let web = json!([{"web": "https://s3.example/"}]);
    let two = json!([{"bucket": "https://a.example/x"}, {"bucket": "https://b.example/x"}]);
    for targets in [web.clone(), two] {
        let mut other = all.clone();
        other[1].2 = targets;
        assert!(wanted(&told(&other)).unwrap_err().contains("one bucket"));
    }
    let mut other = all;
    other[4].2 = web;
    assert_eq!(wanted(&told(&other)).unwrap().images.0, 3);
}

#[test]
fn an_address_and_a_value_make_what_signs() {
    let images = [7; 32];
    let read = |address, key: &str| signer(address, key.as_bytes(), &images, None);
    // A secret key may have a colon.
    let got = read(
        "https://s3.example.net:9000/lives/home/lab",
        "eu-1:AKID:a+b/c:d",
    );
    let got = got.ok().unwrap();
    let at = &got.endpoint;
    assert_eq!((at.host.as_str(), at.port), ("s3.example.net", Some(9000)));
    assert_eq!((at.region.as_str(), at.bucket.as_str()), ("eu-1", "lives"));
    assert_eq!(got.prefix, "home/lab");
    assert_eq!(got.creds.access_key, "AKID");
    assert_eq!(got.images_key, images);

    let got = read("https://[2001:db8::1]/lives", "eu-1:AKID:x")
        .ok()
        .unwrap();
    assert_eq!(got.endpoint.host, "[2001:db8::1]");
    assert_eq!((got.endpoint.port, got.prefix.as_str()), (None, PREFIX));

    let secret = "hush-hush";
    for (address, key) in [
        ("https://s3.example.net", "eu-1:AKID:hush-hush"),
        ("https://s3.example.net/a/b?c", "eu-1:AKID:hush-hush"),
        ("https://s3.example.net:x/lives", "eu-1:AKID:hush-hush"),
        ("https://ann@s3.example.net/lives", "eu-1:AKID:hush-hush"),
        ("https://s3.example.net/lives", "hush-hush"),
        ("https://s3.example.net/lives", "eu-1:hush-hush"),
        ("https://s3.example.net/lives", "Eu 1:AKID:hush-hush"),
        ("https://s3.example.net/lives", "eu-1:AKID:hush-hush\n\n"),
        ("https://s3.example.net/lives", "eu-1::hush-hush"),
    ] {
        let why = read(address, key).err().expect(key);
        assert!(!why.contains(secret), "{why}");
    }
    let at = "https://s3.example.net/lives";
    let short = signer(at, b"eu-1:AKID:x", &[7; 31], None);
    assert!(short.err().unwrap().contains("32 bytes"));
    let short = signer(at, b"eu-1:AKID:x", &images, Some(&[7; 31]));
    assert!(
        short
            .err()
            .unwrap()
            .contains("`backup-key` is not 32 bytes")
    );
    let both = signer(at, b"eu-1:AKID:x", &images, Some(&[8; 32]));
    assert_eq!(both.ok().unwrap().repository_key, Some([8; 32]));
}
