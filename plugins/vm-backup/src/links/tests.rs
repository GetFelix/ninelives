#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use nl_vm_images::blocks::{self, Present};
use nl_vm_images::links::Answer;
use nl_vm_images::{ImageId, Kind};
use ring::rand::SystemRandom;

use super::*;

const TIME: i64 = 1_766_620_800; // 2025-12-25T00:00:00Z

fn signer() -> Signer {
    Signer {
        endpoint: Endpoint {
            host: "s3.example".to_owned(),
            port: None,
            region: "us-east-1".to_owned(),
            bucket: "nl-images".to_owned(),
        },
        creds: Credentials::new("AKIAEXAMPLE", "secretsecretsecretsecret"),
        prefix: "cluster".to_owned(),
        images_key: [7; 32],
        repository_key: None,
    }
}

fn who(machine: bool, upload: bool, delete: bool) -> Who {
    Who {
        principal: "user:ana".to_owned(),
        machine,
        upload,
        delete,
    }
}

/// An entry for an image of `parts` object parts, its key wrapped for
/// `namespace`, and that key.
fn entry(namespace: &str, parts: usize) -> (Entry, ImageKey) {
    let id = ImageId::from_digest([3; 32]);
    let rng = SystemRandom::new();
    let key = ImageKey::random(&rng).unwrap();
    let wrapped = NamespaceKey::derive(&[7; 32], namespace)
        .unwrap()
        .wrap(&rng, &id, &key)
        .unwrap();
    // Every block present, and just enough of them for `parts` parts.
    let stored = blocks::BLOCK + blocks::TAG;
    let n_blocks = ((parts as u64 - 1) * nl_vm_images::parts::PART).div_ceil(stored) + 1;
    let length = n_blocks * blocks::BLOCK;
    let mut bits = vec![0xffu8; n_blocks.div_ceil(8) as usize];
    let spare = (bits.len() as u64 * 8 - n_blocks) as u32;
    if spare > 0 {
        let last = bits.len() - 1;
        bits[last] = 0xffu8 >> spare;
    }
    let present = Present::from_bits(bits, length).unwrap();
    let object = blocks::object_len(length, &present);
    let n = nl_vm_images::parts::count(object) as usize;
    assert_eq!(n, parts);
    (
        Entry {
            id,
            name: "debian-13".to_owned(),
            kind: Kind::Disk,
            length,
            present,
            key: wrapped,
            parts: (0..n).map(|i| [i as u8; 32]).collect(),
            source: None,
        },
        key,
    )
}

fn request(what: What, namespace: &str) -> Request {
    Request {
        request: [1; 16],
        what,
        namespace: namespace.to_owned(),
        image: ImageId::from_digest([3; 32]),
        key: [2; 32],
    }
}

fn ask(r: &Request, who: &Who, entry: Option<&Entry>, state: Option<&State>) -> Answer {
    signer().answer(r, who, Facts { entry, state }, TIME, &SystemRandom::new())
}

fn granted(a: Answer) -> Granted {
    match a {
        Answer::Granted(g) => g,
        Answer::Refused(why) => panic!("refused {why}"),
    }
}

fn refusal(a: Answer) -> String {
    match a {
        Answer::Refused(why) => why,
        Answer::Granted(_) => panic!("granted"),
    }
}

#[test]
fn a_machine_reads_an_uploaded_image_and_gets_its_key() {
    let (e, key) = entry("acme", 1);
    let r = request(What::Read, "acme");
    for state in [State::Uploaded, State::Ready] {
        let g = granted(ask(&r, &who(true, false, false), Some(&e), Some(&state)));
        assert_eq!(g.key, Some(key.0));
        assert_eq!(g.wrapped, None);
        assert_eq!(g.links.len(), 1);
        assert_eq!(g.links[0].method, "GET");
        assert!(
            g.links[0]
                .url
                .starts_with("https://s3.example/nl-images/cluster/images/acme/0303"),
            "{}",
            g.links[0].url
        );
        assert!(g.links[0].url.contains("X-Amz-Expires=900"));
    }
    // Not a machine; not uploaded yet; refused by the controller.
    let ana = who(false, true, true);
    assert_eq!(
        refusal(ask(&r, &ana, Some(&e), Some(&State::Ready))),
        "grant"
    );
    for state in [
        State::Uploading {
            writer: "user:ana".to_owned(),
        },
        State::Refused,
    ] {
        assert_eq!(
            refusal(ask(&r, &who(true, false, false), Some(&e), Some(&state))),
            "state"
        );
    }
    assert_eq!(
        refusal(ask(&r, &who(true, false, false), None, None)),
        "record"
    );
    // A record whose key was wrapped for another namespace does not open.
    let r = request(What::Read, "beta");
    assert_eq!(
        refusal(ask(
            &r,
            &who(true, false, false),
            Some(&e),
            Some(&State::Ready)
        )),
        "record"
    );
}

#[test]
fn a_create_makes_a_new_key_wrapped_for_the_namespace() {
    let r = request(What::Create, "acme");
    let g = granted(ask(&r, &who(false, true, false), None, None));
    let key = g.key.unwrap();
    let wrapped = g.wrapped.unwrap();
    let opened = NamespaceKey::derive(&[7; 32], "acme")
        .unwrap()
        .unwrap(&r.image, &wrapped)
        .unwrap();
    assert_eq!(opened.0, key);
    assert!(
        NamespaceKey::derive(&[7; 32], "beta")
            .unwrap()
            .unwrap(&r.image, &wrapped)
            .is_err()
    );
    assert_eq!(g.links.len(), 1);
    assert_eq!(g.links[0].method, "POST");
    assert!(g.links[0].url.contains("&uploads=&") || g.links[0].url.contains("?uploads=&"));
    assert!(g.links[0].url.contains("x-amz-checksum-algorithm"));
    // Two creates, two keys.
    let again = granted(ask(&r, &who(false, true, false), None, None));
    assert_ne!(again.key, Some(key));

    assert_eq!(
        refusal(ask(&r, &who(true, false, true), None, None)),
        "grant"
    );
    let (e, _) = entry("acme", 1);
    assert_eq!(
        refusal(ask(
            &r,
            &who(false, true, false),
            Some(&e),
            Some(&State::Uploading {
                writer: "user:ana".to_owned()
            })
        )),
        "state"
    );
}

#[test]
fn an_upload_gets_its_parts_in_batches_with_their_checksums() {
    let (e, key) = entry("acme", 1201);
    let uploading = State::Uploading {
        writer: "user:ana".to_owned(),
    };
    let up = |first| {
        request(
            What::Upload {
                upload_id: "2~x/y".to_owned(),
                first,
            },
            "acme",
        )
    };
    let ana = who(false, true, false);
    let g = granted(ask(&up(0), &ana, Some(&e), Some(&uploading)));
    // With the key, for an fx that stopped after its create.
    assert_eq!(g.key, Some(key.0));
    assert_eq!(g.wrapped, None);
    assert_eq!(g.links.len(), 1000 + 2);
    assert!(g.links[..1000].iter().all(|l| l.method == "PUT"));
    assert!(g.links[0].url.contains("partNumber=1&"));
    assert!(g.links[0].url.contains("uploadId=2~x%2Fy"));
    assert!(g.links[0].url.contains("x-amz-checksum-sha256"));
    assert_eq!(g.links[1000].method, "GET");
    assert!(g.links[1000].url.contains("part-number-marker=0&"));
    assert_eq!(g.links[1001].method, "POST");
    let g = granted(ask(&up(1000), &ana, Some(&e), Some(&uploading)));
    assert_eq!(g.links.len(), 201 + 2);
    assert!(g.links[200].url.contains("partNumber=1201&"));
    assert!(g.links[201].url.contains("part-number-marker=1000&"));
    assert_eq!(
        refusal(ask(&up(1201), &ana, Some(&e), Some(&uploading))),
        "record"
    );
    // Another principal's upload, an upload that is done, no grant.
    let bo = Who {
        principal: "user:bo".to_owned(),
        ..ana.clone()
    };
    assert_eq!(
        refusal(ask(&up(0), &bo, Some(&e), Some(&uploading))),
        "grant"
    );
    assert_eq!(
        refusal(ask(&up(0), &ana, Some(&e), Some(&State::Uploaded))),
        "state"
    );
    assert_eq!(
        refusal(ask(
            &up(0),
            &who(true, false, true),
            Some(&e),
            Some(&uploading)
        )),
        "grant"
    );
}

#[test]
fn the_part_link_signs_the_records_checksum() {
    let (e, _) = entry("acme", 1);
    let r = request(
        What::Upload {
            upload_id: "u".to_owned(),
            first: 0,
        },
        "acme",
    );
    let uploading = State::Uploading {
        writer: "user:ana".to_owned(),
    };
    let a = granted(ask(
        &r,
        &who(false, true, false),
        Some(&e),
        Some(&uploading),
    ));
    let mut other = e.clone();
    other.parts[0] = [9; 32];
    let b = granted(ask(
        &r,
        &who(false, true, false),
        Some(&other),
        Some(&uploading),
    ));
    // Same request, same time: only the checksum differs, so only the
    // signature does.
    assert_ne!(a.links[0].url, b.links[0].url);
    assert_eq!(a.links[1].url, b.links[1].url);
}

#[test]
fn abort_and_delete() {
    let (e, _) = entry("acme", 1);
    let ana = who(false, true, true);
    let abort = request(
        What::Abort {
            upload_id: "u".to_owned(),
        },
        "acme",
    );
    let uploading = State::Uploading {
        writer: "user:ana".to_owned(),
    };
    let g = granted(ask(&abort, &ana, Some(&e), Some(&uploading)));
    assert_eq!(g.links[0].method, "DELETE");
    assert!(g.links[0].url.contains("uploadId=u"));
    assert_eq!(
        refusal(ask(&abort, &ana, Some(&e), Some(&State::Ready))),
        "state"
    );

    let delete = request(What::Delete, "acme");
    let g = granted(ask(&delete, &ana, None, None));
    assert_eq!(g.links[0].method, "DELETE");
    assert!(!g.links[0].url.contains("uploadId"));
    // Not while a record names it, and not without the grant.
    assert_eq!(
        refusal(ask(&delete, &ana, Some(&e), Some(&State::Ready))),
        "state"
    );
    assert_eq!(
        refusal(ask(&delete, &who(true, true, false), None, None)),
        "grant"
    );
}

#[test]
fn a_record_for_another_image_or_a_bad_namespace_is_refused() {
    let (mut e, _) = entry("acme", 1);
    e.id = ImageId::from_digest([4; 32]);
    let r = request(What::Read, "acme");
    assert_eq!(
        refusal(ask(
            &r,
            &who(true, false, false),
            Some(&e),
            Some(&State::Ready)
        )),
        "record"
    );
    for ns in ["", "Acme", "a/b", "-x", "../x"] {
        let r = request(What::Create, ns);
        assert_eq!(
            refusal(ask(&r, &who(false, true, false), None, None)),
            "record"
        );
    }
}
