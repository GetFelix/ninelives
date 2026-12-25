#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use ring::rand::SystemRandom;

use super::*;

/// Blocks 0 and 2 hold data, 1 is zeros, 3 is a short last block of data.
fn image() -> Vec<u8> {
    let mut v: Vec<u8> = (0..BLOCK).map(|i| (i % 7) as u8 + 1).collect();
    v.extend(vec![0u8; BLOCK as usize]);
    v.extend((0..BLOCK).map(|i| (i % 5) as u8 + 1));
    v.extend(vec![9u8; 4096]);
    v
}

#[test]
fn scan_finds_the_present_blocks_and_the_id() {
    let raw = image();
    let (id, length, present) = scan(&raw[..]).unwrap();
    assert_eq!(length, raw.len() as u64);
    assert_eq!(present.bits(), &[0b1101]);
    assert_eq!((present.blocks(), present.count()), (4, 3));
    assert_eq!(present.rank(3), 2);
    assert_eq!(
        *id.bytes(),
        <[u8; 32]>::try_from(ring::digest::digest(&SHA256, &raw).as_ref()).unwrap()
    );
    assert_eq!(object_len(length, &present), 2 * (BLOCK + TAG) + 4096 + TAG);
    assert_eq!(object_offset(&present, 3), 2 * (BLOCK + TAG));
}

#[test]
fn an_object_opens_back_to_the_image() {
    let rng = SystemRandom::new();
    let raw = image();
    let (id, length, present) = scan(&raw[..]).unwrap();
    let key = ImageKey::random(&rng).unwrap();
    let mut object = Vec::new();
    encrypt(&raw[..], &key, &id, &present, |b| {
        object.extend_from_slice(b);
        Ok(())
    })
    .unwrap();
    assert_eq!(object.len() as u64, object_len(length, &present));
    // No plain block is in the object.
    assert!(!object.windows(64).any(|w| w == &raw[..64]));
    let mut check = ImageCheck::new(length);
    let mut back = Vec::new();
    for i in 0..present.blocks() {
        if present.has(i) {
            let at = object_offset(&present, i) as usize;
            let len = (block_len(length, i) + TAG) as usize;
            let plain = open_block(&key, &id, i, &object[at..at + len]).unwrap();
            check.block(Some(&plain));
            back.extend(plain);
        } else {
            check.block(None);
            back.extend(vec![0u8; block_len(length, i) as usize]);
        }
    }
    assert!(back == raw);
    assert!(check.finish(&id));
}

#[test]
fn a_block_opens_only_as_itself() {
    let rng = SystemRandom::new();
    let key = ImageKey::random(&rng).unwrap();
    let other_key = ImageKey::random(&rng).unwrap();
    let id = ImageId::from_digest([1; 32]);
    let sealed = seal_block(&key, &id, 5, b"block five").unwrap();
    assert_eq!(open_block(&key, &id, 5, &sealed).unwrap(), b"block five");
    assert_eq!(open_block(&key, &id, 6, &sealed), Err(KeyError));
    assert_eq!(
        open_block(&key, &ImageId::from_digest([2; 32]), 5, &sealed),
        Err(KeyError)
    );
    assert_eq!(open_block(&other_key, &id, 5, &sealed), Err(KeyError));
    let mut changed = sealed.clone();
    changed[0] ^= 1;
    assert_eq!(open_block(&key, &id, 5, &changed), Err(KeyError));
}

#[test]
fn a_wrapped_key_opens_only_in_its_namespace_for_its_image() {
    let rng = SystemRandom::new();
    let cluster = [3u8; 32];
    let key = ImageKey::random(&rng).unwrap();
    let id = ImageId::from_digest([1; 32]);
    let acme = NamespaceKey::derive(&cluster, "acme").unwrap();
    let wrapped = acme.wrap(&rng, &id, &key).unwrap();
    assert_eq!(acme.unwrap(&id, &wrapped).unwrap(), key);
    assert!(
        NamespaceKey::derive(&cluster, "other")
            .unwrap()
            .unwrap(&id, &wrapped)
            .is_err()
    );
    assert!(
        NamespaceKey::derive(&[4; 32], "acme")
            .unwrap()
            .unwrap(&id, &wrapped)
            .is_err()
    );
    assert!(
        acme.unwrap(&ImageId::from_digest([2; 32]), &wrapped)
            .is_err()
    );
}

#[test]
fn present_bits_must_fit_the_length() {
    assert!(Present::from_bits(vec![0b1111], 4 * BLOCK).is_some());
    assert!(Present::from_bits(vec![0b1_0000], 4 * BLOCK).is_none());
    assert!(Present::from_bits(vec![0, 0], 4 * BLOCK).is_none());
    // Rank past a word of 64 blocks.
    let p = Present::from_bits(vec![0xff; 16], 128 * BLOCK).unwrap();
    assert_eq!(p.rank(100), 100);
    assert_eq!(p.count(), 128);
}

#[test]
fn an_image_that_changed_between_reads_is_refused() {
    let rng = SystemRandom::new();
    let raw = image();
    let (id, _, present) = scan(&raw[..]).unwrap();
    let mut other = raw.clone();
    other[BLOCK as usize + 3] = 1;
    let key = ImageKey::random(&rng).unwrap();
    assert!(encrypt(&other[..], &key, &id, &present, |_| Ok(())).is_err());
}
