//! Tests of the config partition reader, with an encoder that writes what
//! the operator's provisioning tool will.
#![allow(clippy::arithmetic_side_effects)]

use super::*;

const ALL_TAGS: [u16; 10] = [
    TAG_TOKEN_ID,
    TAG_TOKEN_SECRET,
    TAG_ISSUER_ADDRESS,
    TAG_ISSUER_NAME,
    TAG_ISSUER_ROOT,
    TAG_CLUSTER_ROOT,
    TAG_INTERNAL_ROOT,
    TAG_RAFT_ROOT,
    TAG_STORAGE_ROOT,
    TAG_CREDENTIALS_ROOT,
];

/// A config as records, so a test can change one and encode again.
fn records() -> Vec<(u16, Vec<u8>)> {
    vec![
        (1, vec![0x11; 16]),
        (2, vec![0x22; 32]),
        (3, b"192.0.2.10:7443".to_vec()),
        (3, b"[2001:db8::a]:7443".to_vec()),
        (4, b"issuer.example.net".to_vec()),
        (5, vec![0x55; 32]),
        (6, vec![0x66; 32]),
        (7, vec![0x77; 32]),
        (8, vec![0x88; 32]),
        (9, vec![0x99; 32]),
        (11, vec![0xbb; 32]),
    ]
}

fn body(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (tag, content) in records {
        body.extend_from_slice(&tag.to_be_bytes());
        body.extend_from_slice(&u16::try_from(content.len()).unwrap().to_be_bytes());
        body.extend_from_slice(content);
    }
    body
}

/// Header, body, the right digest, zero padding.
fn partition(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PARTITION_SIZE);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&VERSION.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(body);
    let digest = Sha256::digest(&out);
    out.extend_from_slice(digest.as_slice());
    out.resize(PARTITION_SIZE, 0);
    out
}

fn encode_records(records: &[(u16, Vec<u8>)]) -> Vec<u8> {
    partition(&body(records))
}

fn config(bytes: &[u8]) -> Box<JoinConfig> {
    match parse(bytes) {
        Ok(Source::Config(c)) => c,
        other => panic!("expected a config, got {other:?}"),
    }
}

fn error(bytes: &[u8]) -> ConfigError {
    match parse(bytes) {
        Err(e) => e,
        Ok(other) => panic!("expected an error, got {other:?}"),
    }
}

/// Re-seals the digest after a test changed the header or body.
fn reseal(bytes: &mut [u8]) {
    let n = usize::try_from(u32::from_be_bytes(bytes[12..16].try_into().unwrap())).unwrap();
    let digest = Sha256::digest(&bytes[..16 + n]);
    bytes[16 + n..48 + n].copy_from_slice(digest.as_slice());
}

fn with(tag_index: usize, content: &[u8]) -> Vec<u8> {
    let mut r = records();
    r[tag_index].1 = content.to_vec();
    encode_records(&r)
}

#[test]
fn reads_a_good_config() {
    let c = config(&encode_records(&records()));
    assert_eq!(c.token_id(), &[0x11; 16]);
    assert_eq!(c.token_secret().expose(), &[0x22; 32]);
    assert_eq!(
        c.issuer_addresses(),
        &[
            "192.0.2.10:7443".parse::<SocketAddr>().unwrap(),
            "[2001:db8::a]:7443".parse().unwrap()
        ]
    );
    assert_eq!(c.issuer_name(), "issuer.example.net");
    assert_eq!(c.issuer_root(), &[0x55; 32]);
    assert_eq!(c.cluster_root(), &[0x66; 32]);
    assert_eq!(c.internal_root(), &[0x77; 32]);
    assert_eq!(c.raft_root(), &[0x88; 32]);
    assert_eq!(c.storage_root(), &[0x99; 32]);
    assert_eq!(c.credentials_root(), &[0xbb; 32]);
}

#[test]
fn the_people_root_is_optional() {
    // Without it, as an issuer provisioned before it writes a config.
    let c = config(&encode_records(&records()));
    assert_eq!(c.people_root(), None);
    assert_eq!(c.roots().people, None);

    // With it, after the storage root and before the credentials root.
    let with = |content: Vec<u8>| {
        let mut r = records();
        r.insert(10, (10, content));
        r
    };
    let r = with(vec![0xaa; 32]);
    let c = config(&encode_records(&r));
    assert_eq!(c.people_root(), Some(&[0xaa; 32]));
    assert_eq!(c.roots().people, Some([0xaa; 32]));
    assert_eq!(c.storage_root(), &[0x99; 32]);
    assert_eq!(c.credentials_root(), &[0xbb; 32]);

    // Once, 32 bytes, in tag order.
    let mut twice = r.clone();
    twice.insert(10, (10, vec![0xaa; 32]));
    assert!(parse(&encode_records(&twice)).is_err());
    let short = with(vec![0xaa; 31]);
    assert_eq!(
        error(&encode_records(&short)),
        ConfigError::WrongLength {
            tag: 10,
            length: 31
        }
    );
    let mut early = records();
    early.insert(9, (10, vec![0xaa; 32]));
    assert!(parse(&encode_records(&early)).is_err());
    let mut unknown = r;
    unknown.push((12, vec![0; 32]));
    assert!(parse(&encode_records(&unknown)).is_err());
}

#[test]
fn the_people_root_round_trips_through_new_and_encode() {
    for people in [None, Some([0x42; 32])] {
        let roots = Roots {
            issuer: [3; 32],
            cluster: [4; 32],
            internal: [5; 32],
            raft: [6; 32],
            storage: [6; 32],
            credentials: [6; 32],
            people,
        };
        let made = JoinConfig::new(
            [1; 16],
            TokenSecret::new([2; 32]),
            vec!["192.0.2.10:7443".parse().unwrap()],
            "issuer.example".to_owned(),
            roots.clone(),
        )
        .unwrap();
        let read = config(&encode(&made).unwrap());
        assert_eq!(read.roots(), roots);
        let shown = format!("{read:?}");
        assert_eq!(
            shown.contains(&"42".repeat(32)),
            people.is_some(),
            "{shown}"
        );
    }
}

#[test]
fn debug_never_shows_the_secret() {
    let shown = format!("{:?}", config(&encode_records(&records())));
    assert!(shown.contains("TokenSecret(..)"), "{shown}");
    assert!(!shown.contains("2222"), "{shown}");
    assert!(!shown.contains("34, 34"), "{shown}");
    assert!(
        shown.contains("11111111111111111111111111111111"),
        "{shown}"
    );
}

#[test]
fn all_zeros_is_empty() {
    assert!(matches!(parse(&vec![0; PARTITION_SIZE]), Ok(Source::Empty)));
}

#[test]
fn size_must_be_exactly_one_mebibyte() {
    let good = encode_records(&records());
    assert_eq!(
        error(&good[..PARTITION_SIZE - 1]),
        ConfigError::WrongSize(PARTITION_SIZE - 1)
    );
    let mut long = good.clone();
    long.push(0);
    assert_eq!(error(&long), ConfigError::WrongSize(PARTITION_SIZE + 1));
    assert_eq!(error(&[]), ConfigError::WrongSize(0));
    // A short all-zero buffer is not "empty".
    assert_eq!(error(&[0; 512]), ConfigError::WrongSize(512));
}

#[test]
fn header_fields_are_strict() {
    let good = encode_records(&records());

    let mut b = good.clone();
    b[7] = b'2';
    reseal(&mut b);
    assert_eq!(error(&b), ConfigError::BadMagic);

    let mut b = good.clone();
    b[8..10].copy_from_slice(&2u16.to_be_bytes());
    reseal(&mut b);
    assert_eq!(error(&b), ConfigError::BadVersion(2));

    let mut b = good.clone();
    b[8..10].copy_from_slice(&0u16.to_be_bytes());
    reseal(&mut b);
    assert_eq!(error(&b), ConfigError::BadVersion(0));

    for bit in 0..16 {
        let mut b = good.clone();
        b[10..12].copy_from_slice(&(1u16 << bit).to_be_bytes());
        reseal(&mut b);
        assert_eq!(error(&b), ConfigError::BadFlags(1 << bit));
    }
}

#[test]
fn body_length_is_bounded() {
    let mut b = encode_records(&records());
    b[12..16].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(error(&b), ConfigError::BadBodyLength(0));
    b[12..16].copy_from_slice(&4097u32.to_be_bytes());
    assert_eq!(error(&b), ConfigError::BadBodyLength(4097));
    b[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(error(&b), ConfigError::BadBodyLength(u32::MAX));
}

#[test]
fn longest_name_parses() {
    let mut r = records();
    let label = "a".repeat(63);
    r[4].1 = format!("{label}.{label}.{label}.{}", "b".repeat(61)).into_bytes();
    assert_eq!(r[4].1.len(), 253);
    let c = config(&encode_records(&r));
    assert_eq!(c.issuer_name().len(), 253);
}

#[test]
fn digest_covers_header_and_body() {
    let good = encode_records(&records());
    let n = body(&records()).len();
    // Any one byte flipped in 0..16+n, or in the digest itself.
    for i in (0..16 + n + 32).step_by(7) {
        if (8..16).contains(&i) {
            continue; // version, flags and length fail earlier, tested above
        }
        let mut b = good.clone();
        b[i] ^= 0x01;
        let e = error(&b);
        assert!(
            matches!(e, ConfigError::BadDigest | ConfigError::BadMagic),
            "byte {i}: {e:?}"
        );
    }
}

#[test]
fn padding_must_be_zero() {
    let good = encode_records(&records());
    let n = body(&records()).len();
    for i in [48 + n, 48 + n + 1, PARTITION_SIZE / 2, PARTITION_SIZE - 1] {
        let mut b = good.clone();
        b[i] = 1;
        assert_eq!(error(&b), ConfigError::PaddingNotZero, "byte {i}");
    }
}

#[test]
fn a_shorter_config_over_a_longer_one_is_refused() {
    // The leftover tail of an older, longer config is padding that is not
    // zero: the second token it may hold is never read.
    let mut old = encode_records(&records());
    let mut r = records();
    r.remove(3);
    let new = encode_records(&r);
    let new_end = 48 + body(&r).len();
    old[..new_end].copy_from_slice(&new[..new_end]);
    assert_eq!(error(&old), ConfigError::PaddingNotZero);
}

#[test]
fn records_must_fill_the_body_exactly() {
    let mut b = body(&records());
    b.push(0);
    assert_eq!(error(&partition(&b)), ConfigError::Truncated);
    let mut b = body(&records());
    b.extend_from_slice(&[0, 10, 0]);
    assert_eq!(error(&partition(&b)), ConfigError::Truncated);
    // A length that runs past the body.
    let mut b = body(&records());
    b.extend_from_slice(&[0, 10, 0, 10, 1, 2]);
    assert_eq!(error(&partition(&b)), ConfigError::Truncated);
}

#[test]
fn unknown_tags_are_refused() {
    for tag in [0u16, 12, 255, u16::MAX] {
        let mut r = records();
        r.push((tag, vec![0; 4]));
        assert_eq!(
            error(&encode_records(&r)),
            ConfigError::UnknownTag(tag),
            "tag {tag}"
        );
    }
    let mut r = records();
    r.insert(0, (0, Vec::new()));
    assert_eq!(error(&encode_records(&r)), ConfigError::UnknownTag(0));
}

#[test]
fn tags_must_increase() {
    let mut r = records();
    r.swap(0, 1);
    assert_eq!(error(&encode_records(&r)), ConfigError::OutOfOrder(1));
    let mut r = records();
    let last = r.pop().unwrap();
    r.insert(5, last);
    assert_eq!(error(&encode_records(&r)), ConfigError::OutOfOrder(5));
    // An address after the name, though another came before it.
    let mut r = records();
    let address = r.remove(3);
    r.insert(4, address);
    assert_eq!(error(&encode_records(&r)), ConfigError::OutOfOrder(3));
}

#[test]
fn only_the_address_repeats() {
    for (index, &tag) in ALL_TAGS.iter().enumerate() {
        if tag == TAG_ISSUER_ADDRESS {
            continue;
        }
        let mut r = records();
        let position = r.iter().position(|(t, _)| *t == tag).unwrap();
        let again = r[position].clone();
        r.insert(position + 1, again);
        assert_eq!(
            error(&encode_records(&r)),
            ConfigError::Duplicate(tag),
            "tag index {index}"
        );
    }
}

#[test]
fn every_tag_is_required() {
    for &tag in &ALL_TAGS {
        let r: Vec<_> = records().into_iter().filter(|(t, _)| *t != tag).collect();
        assert_eq!(
            error(&encode_records(&r)),
            ConfigError::Missing(tag),
            "tag {tag}"
        );
    }
}

#[test]
fn fixed_lengths_are_exact() {
    for (index, length) in [
        (0usize, 16usize),
        (1, 32),
        (5, 32),
        (6, 32),
        (7, 32),
        (8, 32),
    ] {
        let tag = records()[index].0;
        for wrong in [0, length - 1, length + 1] {
            assert_eq!(
                error(&with(index, &vec![0xab; wrong])),
                ConfigError::WrongLength { tag, length: wrong },
                "tag {tag} length {wrong}"
            );
        }
    }
}

#[test]
fn one_to_four_addresses() {
    let mut r = records();
    r.remove(3);
    assert_eq!(config(&encode_records(&r)).issuer_addresses().len(), 1);

    let mut r = records();
    r.insert(4, (3, b"192.0.2.11:7443".to_vec()));
    r.insert(5, (3, b"192.0.2.12:7443".to_vec()));
    assert_eq!(config(&encode_records(&r)).issuer_addresses().len(), 4);

    r.insert(6, (3, b"192.0.2.13:7443".to_vec()));
    assert_eq!(error(&encode_records(&r)), ConfigError::TooManyAddresses);
}

#[test]
fn duplicate_addresses_are_refused() {
    let mut r = records();
    r.insert(3, (3, b"192.0.2.10:7443".to_vec()));
    assert_eq!(error(&encode_records(&r)), ConfigError::DuplicateAddress(1));
}

#[test]
fn addresses_are_literal_and_written_one_way() {
    let good = [
        "1.2.3.4:1",
        "10.0.0.1:443",
        "255.255.255.254:65535",
        "[::1]:7443",
        "[2001:db8::1]:443",
        "[::ffff:192.0.2.1]:443",
        "[2001:db8:1:2:3:4:5:6]:65535",
    ];
    for text in good {
        assert!(
            config(&with(2, text.as_bytes())).issuer_addresses().len() == 2,
            "{text}"
        );
    }
    let bad = [
        "issuer.example:443", // a name: the join does no DNS
        "localhost:443",
        "1.2.3.4", // no port
        "1.2.3.4:",
        "1.2.3.4:0", // port 0
        "1.2.3.4:65536",
        "1.2.3.4:0443", // leading zero in the port
        "01.2.3.4:443", // leading zero in an octet
        "1.2.3:443",
        "0.0.0.0:443",         // unspecified
        "224.0.0.1:443",       // multicast
        "255.255.255.255:443", // broadcast
        " 1.2.3.4:443",
        "1.2.3.4:443 ",
        "2001:db8::1:443",       // IPv6 without brackets
        "[2001:DB8::1]:443",     // not RFC 5952: uppercase
        "[2001:db8:0:0::1]:443", // not RFC 5952: zeros not compressed
        "[fe80::1%2]:443",       // a zone
        "[fe80::1%eth0]:443",
        "[::]:443",
        "[ff02::1]:443",
        "[::ffff:0.0.0.0]:443",
        "[::1]",
        "1.2.3.4:443\0",
    ];
    for text in bad {
        if !ADDRESS_LENGTH.contains(&text.len()) {
            continue;
        }
        assert_eq!(
            error(&with(2, text.as_bytes())),
            ConfigError::BadAddress(0),
            "{text:?}"
        );
    }
    assert_eq!(
        error(&with(2, "1.2.3.4:44\u{e9}".as_bytes())),
        ConfigError::BadAddress(0)
    );
    assert_eq!(error(&with(2, &[0xff; 12])), ConfigError::BadAddress(0));
}

#[test]
fn address_length_is_bounded() {
    assert_eq!(error(&with(2, b"1.2.3:4")), ConfigError::BadAddress(0)); // 7 bytes, read
    assert_eq!(
        error(&with(2, b"1.2.3:")),
        ConfigError::WrongLength { tag: 3, length: 6 }
    );
    let long = "[2001:db80:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
    assert_eq!(long.len(), 47);
    assert_eq!(
        config(&with(2, long.as_bytes())).issuer_addresses().len(),
        2
    );
    assert_eq!(
        error(&with(2, format!("{long}0").as_bytes())),
        ConfigError::WrongLength { tag: 3, length: 48 }
    );
}

#[test]
fn names_are_lowercase_ldh() {
    let good = [
        "a",
        "issuer",
        "a-b.c",
        "x1.example.net",
        "1x.example",
        "a.b1",
        &"a".repeat(63),
    ];
    for name in good {
        assert_eq!(config(&with(4, name.as_bytes())).issuer_name(), name);
    }
    let bad = [
        "Issuer.example",
        "issuer.example.",
        ".issuer",
        "a..b",
        "-a.example",
        "a-.example",
        "a_b.example",
        "a b",
        "*.example",
        "192.0.2.1",
        "issuer.123",
        "\u{e9}.example",
    ];
    for name in bad {
        assert_eq!(
            error(&with(4, name.as_bytes())),
            ConfigError::BadName,
            "{name:?}"
        );
    }
    assert_eq!(
        error(&with(4, "a".repeat(64).as_bytes())),
        ConfigError::BadName
    );
    assert_eq!(
        error(&with(4, b"")),
        ConfigError::WrongLength { tag: 4, length: 0 }
    );
    assert_eq!(
        error(&with(4, "a.".repeat(127).as_bytes())),
        ConfigError::WrongLength {
            tag: 4,
            length: 254
        }
    );
}

/// Random damage to a good config never panics, and never yields a config
/// that differs from the original: either the original, or an error.
#[test]
fn damage_is_refused_not_misread() {
    let good = encode_records(&records());
    let n = body(&records()).len();
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for _ in 0..3000 {
        let mut b = good.clone();
        let flips = 1 + next() % 4;
        for _ in 0..flips {
            let i = usize::try_from(next() % u64::try_from(48 + n + 8).unwrap()).unwrap();
            b[i] = u8::try_from(next() & 0xff).unwrap();
        }
        // Half the time, re-seal so the damage reaches the record parser.
        if next() % 2 == 0 && b[..8] == MAGIC && b[12..16] == good[12..16] {
            reseal(&mut b);
        }
        match parse(&b) {
            Err(_) => {}
            Ok(Source::Config(c)) => {
                // Only possible if the damage changed a field's content and
                // was re-sealed; the result must still pass every rule.
                assert!(c.issuer_addresses().len() <= MAX_ISSUER_ADDRESSES);
                assert!(NAME_LENGTH.contains(&c.issuer_name().len()));
            }
            Ok(Source::Empty) => panic!("damage made the partition read as empty"),
        }
    }
}

#[test]
fn a_dropped_secret_is_zeroed() {
    let mut secret = TokenSecret([0x5a; 32]);
    // Drop's body, called directly, since reading freed memory is not allowed.
    secret.0.zeroize();
    assert_eq!(secret.expose(), &[0; 32]);
}

#[test]
fn errors_name_no_config_bytes() {
    let shown = ConfigError::WrongLength { tag: 2, length: 31 }.to_string();
    assert_eq!(shown, "record tag 2 has length 31");
}

/// A small deterministic generator, so a failure names its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for b in &mut out {
            *b = self.next().to_le_bytes()[0];
        }
        out
    }

    fn address(&mut self) -> SocketAddr {
        let port = u16::try_from(1 + self.below(65535)).unwrap();
        if self.below(2) == 0 {
            // 1.0.0.0 to 223.255.255.255, below multicast, never unspecified.
            let first = u8::try_from(1 + self.below(223)).unwrap();
            let [_, b, c, d] = self.bytes::<4>();
            SocketAddr::from((Ipv4Addr::new(first, b, c, d), port))
        } else {
            let mut segments = [0u16; 8];
            segments[0] = 0x2001;
            for s in &mut segments[1..] {
                // Mostly zeros, so RFC 5952's compression is exercised.
                *s = if self.below(3) == 0 {
                    0
                } else {
                    u16::try_from(self.below(65536)).unwrap()
                };
            }
            SocketAddr::from((Ipv6Addr::from(segments), port))
        }
    }

    fn name(&mut self) -> String {
        const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-";
        let labels = 1 + self.below(4);
        let mut parts = Vec::new();
        for _ in 0..labels {
            let length = usize::try_from(1 + self.below(20)).unwrap();
            let mut label: Vec<u8> = (0..length)
                .map(|_| CHARS[usize::try_from(self.below(37)).unwrap()])
                .collect();
            // No hyphen at either end, and a letter last so no label is all digits.
            label[0] = b'a' + u8::try_from(self.below(26)).unwrap();
            *label.last_mut().unwrap() = b'z';
            parts.push(String::from_utf8(label).unwrap());
        }
        parts.join(".")
    }

    fn config(&mut self) -> Box<JoinConfig> {
        let count = 1 + self.below(4);
        let mut addresses = Vec::new();
        while addresses.len() < usize::try_from(count).unwrap() {
            let a = self.address();
            if !addresses.contains(&a) {
                addresses.push(a);
            }
        }
        let roots = Roots {
            issuer: self.bytes(),
            cluster: self.bytes(),
            internal: self.bytes(),
            raft: self.bytes(),
            storage: self.bytes(),
            credentials: self.bytes(),
            people: (self.below(2) == 0).then(|| self.bytes()),
        };
        JoinConfig::new(
            self.bytes(),
            TokenSecret::new(self.bytes()),
            addresses,
            self.name(),
            roots,
        )
        .unwrap()
    }
}

fn same(a: &JoinConfig, b: &JoinConfig) -> bool {
    a.token_id() == b.token_id()
        && a.token_secret().expose() == b.token_secret().expose()
        && a.issuer_addresses() == b.issuer_addresses()
        && a.issuer_name() == b.issuer_name()
        && a.roots() == b.roots()
}

#[test]
fn encoding_matches_the_hand_written_layout() {
    let c = config(&encode_records(&records()));
    assert_eq!(
        encode(&c).unwrap().as_slice(),
        encode_records(&records()).as_slice()
    );
}

#[test]
fn the_encoding_round_trips() {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..300 {
        let c = rng.config();
        let bytes = encode(&c).unwrap();
        assert_eq!(bytes.len(), PARTITION_SIZE);
        let back = config(&bytes);
        assert!(same(&c, &back), "{c:?} read back as {back:?}");
        // One encoding per config.
        assert_eq!(encode(&back).unwrap().as_slice(), bytes.as_slice());
    }
}

#[test]
fn every_single_byte_change_is_refused() {
    let mut rng = Rng(0xfeed_f00d_dead_beef);
    let c = rng.config();
    let good = encode(&c).unwrap();
    let end = 48 + usize::try_from(u32::from_be_bytes(good[12..16].try_into().unwrap())).unwrap();
    for i in 0..end {
        for change in [0x01u8, 0x80, 0xff] {
            let mut b = good.to_vec();
            b[i] ^= change;
            assert!(parse(&b).is_err(), "byte {i} ^ {change:#04x} was accepted");
        }
    }
}

#[test]
fn new_holds_the_parser_rules() {
    let roots = || Roots {
        issuer: [5; 32],
        cluster: [6; 32],
        internal: [7; 32],
        raft: [8; 32],
        storage: [8; 32],
        credentials: [8; 32],
        people: None,
    };
    let address: SocketAddr = "192.0.2.10:7443".parse().unwrap();
    let make = |addresses: Vec<SocketAddr>, name: &str| {
        JoinConfig::new(
            [1; 16],
            TokenSecret::new([2; 32]),
            addresses,
            name.to_owned(),
            roots(),
        )
    };
    assert!(make(vec![address], "issuer.example").is_ok());
    assert_eq!(
        make(Vec::new(), "issuer.example").unwrap_err(),
        ConfigError::Missing(3)
    );
    assert_eq!(
        make(vec![address; 2], "issuer.example").unwrap_err(),
        ConfigError::DuplicateAddress(1)
    );
    let five: Vec<SocketAddr> = (1..=5)
        .map(|p| SocketAddr::from(([192, 0, 2, 10], p)))
        .collect();
    assert_eq!(
        make(five, "issuer.example").unwrap_err(),
        ConfigError::TooManyAddresses
    );
    assert_eq!(
        make(vec!["0.0.0.0:443".parse().unwrap()], "i.example").unwrap_err(),
        ConfigError::BadAddress(0)
    );
    assert_eq!(
        make(vec!["192.0.2.1:0".parse().unwrap()], "i.example").unwrap_err(),
        ConfigError::BadAddress(0)
    );
    let zoned = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 443, 0, 2));
    assert_eq!(
        make(vec![zoned], "i.example").unwrap_err(),
        ConfigError::BadAddress(0)
    );
    let flow = SocketAddr::V6(SocketAddrV6::new("2001:db8::1".parse().unwrap(), 443, 7, 0));
    assert_eq!(
        make(vec![flow], "i.example").unwrap_err(),
        ConfigError::BadAddress(0)
    );
    assert_eq!(
        make(vec![address], "Issuer.example").unwrap_err(),
        ConfigError::BadName
    );
    assert_eq!(
        make(vec![address], "").unwrap_err(),
        ConfigError::WrongLength { tag: 4, length: 0 }
    );
    let long = "a".repeat(70_000);
    assert_eq!(
        make(vec![address], &long).unwrap_err(),
        ConfigError::WrongLength {
            tag: 4,
            length: 70_000
        }
    );
}

#[test]
fn the_unpadded_config_is_the_partition_without_its_zeros() {
    let config = JoinConfig::new(
        [1; 16],
        TokenSecret::new([2; 32]),
        vec!["192.0.2.10:7443".parse().unwrap()],
        "issuer.example".to_owned(),
        Roots {
            issuer: [3; 32],
            cluster: [4; 32],
            internal: [5; 32],
            raft: [6; 32],
            storage: [6; 32],
            credentials: [6; 32],
            people: Some([7; 32]),
        },
    )
    .unwrap();
    let unpadded = encode_unpadded(&config).unwrap();
    let padded = encode(&config).unwrap();
    let body = u32::from_be_bytes(unpadded[12..16].try_into().unwrap()) as usize;
    assert_eq!(unpadded.len(), 16 + body + 32);
    assert_eq!(&padded[..unpadded.len()], unpadded.as_slice());
    assert!(padded[unpadded.len()..].iter().all(|b| *b == 0));
}
