#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use ring::rand::SystemRandom;

use super::*;

fn request(key: [u8; 32], what: What) -> Request {
    Request {
        request: [4; 16],
        what,
        namespace: "acme".into(),
        image: ImageId::from_digest([7; 32]),
        key,
    }
}

#[test]
fn requests_read_back() {
    for what in [
        What::Read,
        What::Create,
        What::Upload {
            upload_id: "2~abc".into(),
            first: 1000,
        },
        What::Abort {
            upload_id: "2~abc".into(),
        },
        What::Delete,
    ] {
        let r = request([1; 32], what);
        assert_eq!(Request::decode(&r.encode()), Ok(r));
    }
    let mut long = request([1; 32], What::Read).encode();
    long.push(0);
    assert_eq!(Request::decode(&long), Err(Malformed));
    assert_eq!(Request::decode(&[0; 10]), Err(Malformed));
}

#[test]
fn answers_read_back_and_odd_ones_do_not() {
    let links = vec![
        Link {
            method: "GET".into(),
            url: "https://s3.example/b/images/x?X-Amz-Signature=ab".into(),
        },
        Link {
            method: "PUT".into(),
            url: "https://s3.example/b/images/x?partNumber=1".into(),
        },
    ];
    for (key, wrapped) in [
        (None, None),
        (Some([9; 32]), None),
        (Some([9; 32]), Some(vec![3; 60])),
    ] {
        let answer = Answer::Granted(Granted {
            links: links.clone(),
            key,
            wrapped,
        });
        assert_eq!(Answer::decode(&answer.encode()), Ok(answer));
    }
    let refused = Answer::Refused("grant".into());
    assert_eq!(Answer::decode(&refused.encode()), Ok(refused));
    for bad in [
        &b""[..],
        b"link GET http://plain/x\n",
        b"link FETCH https://x\n",
        b"link GET https://x y\n",
        b"link GET https://x",
        b"refused two words\n",
        b"key CQkJ\n",
        b"link GET https://x\nkey AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nlink GET https://y\n",
        b"link GET https://x\nwrapped \n",
        b"other\n",
    ] {
        assert_eq!(
            Answer::decode(bad),
            Err(Malformed),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn a_sealed_answer_opens_only_with_its_requests_key_and_id() {
    let rng = SystemRandom::new();
    let answer = Answer::Granted(Granted {
        links: vec![Link {
            method: "GET".into(),
            url: "https://s3.example/b/k".into(),
        }],
        key: Some([4; 32]),
        wrapped: None,
    });

    let opener = Opener::new(&rng).unwrap();
    let req = request(opener.public(), What::Read);
    let sealed = seal(&rng, &req, &answer).unwrap();
    // The link is not in the sealed bytes.
    assert!(!sealed.windows(6).any(|w| w == b"s3.exa"));
    assert_eq!(opener.open(&req.request, &sealed), Ok(answer.clone()));

    // Another request's key, another request id, a changed byte.
    let other = Opener::new(&rng).unwrap();
    assert_eq!(other.open(&req.request, &sealed), Err(SealError));
    let opener = Opener::new(&rng).unwrap();
    let req = request(opener.public(), What::Read);
    let sealed = seal(&rng, &req, &answer).unwrap();
    assert_eq!(opener.open(&[5; 16], &sealed), Err(SealError));
    let opener = Opener::new(&rng).unwrap();
    let req = request(opener.public(), What::Read);
    let mut sealed = seal(&rng, &req, &answer).unwrap();
    let last = sealed.len() - 1;
    sealed[last] ^= 1;
    assert_eq!(opener.open(&req.request, &sealed), Err(SealError));
}

#[test]
fn a_reply_record_carries_its_request_id_in_the_clear() {
    let rng = SystemRandom::new();
    let opener = Opener::new(&rng).unwrap();
    let req = request(opener.public(), What::Read);
    let answer = Answer::Refused("state".into());
    let record = reply(&req.request, &seal(&rng, &req, &answer).unwrap());
    let (id, sealed) = split_reply(&record).unwrap();
    assert_eq!(id, &req.request);
    assert_eq!(opener.open(id, sealed), Ok(answer));
    assert_eq!(split_reply(&[1; 15]), None);
}
