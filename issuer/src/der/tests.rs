use super::*;

#[test]
fn lengths_take_their_shortest_form() {
    assert_eq!(tlv(0x04, &[]).unwrap(), [0x04, 0]);
    assert_eq!(tlv(0x04, &[1; 127]).unwrap()[..2], [0x04, 127]);
    assert_eq!(tlv(0x04, &[1; 128]).unwrap()[..3], [0x04, 0x81, 128]);
    assert_eq!(tlv(0x04, &[1; 256]).unwrap()[..4], [0x04, 0x82, 1, 0]);
    assert_eq!(tlv(0x04, &vec![1; 65_536]), Err(DerError));
    for n in [0, 1, 127, 128, 255, 256, 65_535] {
        let content = vec![7; n];
        let bytes = tlv(0x04, &content).unwrap();
        let t = read(&bytes).unwrap();
        assert_eq!(
            (t.tag, t.content, t.rest),
            (0x04, content.as_slice(), &[][..])
        );
    }
}

#[test]
fn long_forms_that_could_be_shorter_do_not_read() {
    assert_eq!(
        read(&[0x04, 0x81, 0x05, 0, 0, 0, 0, 0]).err(),
        Some(DerError)
    );
    assert_eq!(read(&[0x04, 0x82, 0x00, 0x90]).err(), Some(DerError));
    assert_eq!(read(&[0x04, 0x83, 0, 0, 1]).err(), Some(DerError));
    assert_eq!(read(&[0x04, 0x80]).err(), Some(DerError));
    assert_eq!(read(&[0x1f, 0x01, 0x00]).err(), Some(DerError));
    assert_eq!(read(&[0x04, 0x02, 0x00]).err(), Some(DerError));
}

#[test]
fn unsigned_integers_are_minimal_and_read_back() {
    assert_eq!(unsigned(&[0, 0, 0x01]).unwrap(), [0x02, 1, 0x01]);
    assert_eq!(unsigned(&[0, 0x80]).unwrap(), [0x02, 2, 0x00, 0x80]);
    assert_eq!(unsigned(&[0x7f, 0xff]).unwrap(), [0x02, 2, 0x7f, 0xff]);
    assert_eq!(unsigned(&[0, 0]).unwrap(), [0x02, 1, 0x00]);
    for v in [
        [0u8; 16],
        [0x7f; 16],
        {
            let mut a = [0u8; 16];
            a[15] = 1;
            a
        },
        {
            let mut a = [0u8; 16];
            a[1] = 0x80;
            a
        },
    ] {
        let e = unsigned(&v).unwrap();
        let t = read(&e).unwrap();
        assert_eq!(read_unsigned::<16>(t.content).unwrap(), v);
    }
    assert!(read_unsigned::<16>(&[0, 1]).is_err());
    assert!(read_unsigned::<16>(&[0x80]).is_err());
    assert!(read_unsigned::<16>(&[1; 17]).is_err());
    assert!(read_unsigned::<16>(&[]).is_err());
}

#[test]
fn times_are_utc_until_2050_then_generalized() {
    // 2025-12-15T00:00:00Z.
    assert_eq!(
        time(1_765_756_800).unwrap(),
        tlv(UTC_TIME, b"251215000000Z").unwrap()
    );
    // 1970-01-01T00:00:00Z.
    assert_eq!(time(0).unwrap(), tlv(UTC_TIME, b"700101000000Z").unwrap());
    // 2049-12-31T23:59:59Z, then 2050-01-01T00:00:00Z.
    assert_eq!(
        time(2_524_607_999).unwrap(),
        tlv(UTC_TIME, b"491231235959Z").unwrap()
    );
    assert_eq!(
        time(2_524_608_000).unwrap(),
        tlv(GENERALIZED_TIME, b"20500101000000Z").unwrap()
    );
    // 2028-02-29T12:34:56Z, a leap day.
    assert_eq!(
        time(1_835_440_496).unwrap(),
        tlv(UTC_TIME, b"280229123456Z").unwrap()
    );
}
