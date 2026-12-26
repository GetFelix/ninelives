#![allow(clippy::unwrap_used)]

use super::*;
use crate::parts::PART;
use crate::present::BLOCK;

#[test]
fn base64_reads_back_and_only_canonical() {
    for bytes in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        b"fooba",
        b"foobar",
        &[0xff; 7],
    ] {
        let t = base64(bytes);
        assert_eq!(unbase64(&t).as_deref(), Some(bytes), "{t}");
    }
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    assert_eq!(base64(b"fo"), "Zm8=");
    for bad in ["Zm8", "Zm9=", "Z===", "Zm=8", "Zm8=Zm8=", "Zm8!"] {
        assert_eq!(unbase64(bad), None, "{bad}");
    }
}

#[test]
fn a_record_as_text_must_fit_its_blocks() {
    let length = 3 * BLOCK + 512;
    // Blocks 0 and 3 present: two whole... block 0 whole, block 3 short.
    let present = Present::from_bits(vec![0b1001], length).unwrap();
    let object_length = (BLOCK + 16) + (512 + 16);
    let object = Parts {
        length: object_length,
        part: PART,
        parts: vec![[5; 32]],
    };
    let r = Record {
        id: ImageId::from_digest([1; 32]),
        length,
        present,
        object,
    };
    assert!(r.check());
    assert_eq!(Record::from_text(&r.to_text()), Some(r.clone()));
    let mut off = r.clone();
    off.object.length += 1;
    assert!(!off.check());
    assert_eq!(Record::from_text(&off.to_text()), None);
}
