//! X.509 certificates for the tests, built by hand and signed here: the join
//! crate's own test certificates do the same with ring.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};

use super::{HOUR, NOW};
use crate::cert::{Root, Signer};

/// ecdsa-with-SHA256.
const ALGORITHM: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
/// id-ecPublicKey on prime256v1.
const P256: &[u8] = &[
    0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d,
    0x03, 0x01, 0x07,
];
const CLIENT: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 2];
const SERVER: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let long = match n {
        0..0x80 => vec![n as u8],
        0x80..0x100 => vec![0x81, n as u8],
        _ => vec![0x82, (n >> 8) as u8, n as u8],
    };
    [&[tag][..], &long, content].concat()
}

fn seq(parts: &[&[u8]]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn common_name(name: &str) -> Vec<u8> {
    let attribute = seq(&[&der(0x06, &[0x55, 4, 3]), &der(0x0c, name.as_bytes())]);
    seq(&[&der(0x31, &attribute)])
}

/// GeneralizedTime. webpki takes it for years before 2050 too.
fn time(unix: u64) -> Vec<u8> {
    let days = (unix / 86_400) as i64 + 719_468;
    let era = days / 146_097;
    let doe = days % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let s = unix % 86_400;
    let (h, m, s) = (s / 3600, s % 3600 / 60, s % 60);
    der(
        0x18,
        format!("{year:04}{month:02}{day:02}{h:02}{m:02}{s:02}Z").as_bytes(),
    )
}

pub(super) struct Leaf {
    /// The tag of a GeneralName, and the name.
    names: Vec<(u8, String)>,
    from: u64,
    to: u64,
    usage: &'static [u8],
}

impl Leaf {
    pub(super) fn dns(name: &str, from: u64, to: u64) -> Leaf {
        Leaf {
            names: vec![(0x82, name.to_owned())],
            from,
            to,
            usage: CLIENT,
        }
    }

    pub(super) fn uri(uri: &str, from: u64, to: u64) -> Leaf {
        Leaf {
            names: vec![(0x86, uri.to_owned())],
            ..Leaf::dns("", from, to)
        }
    }

    pub(super) fn and_dns(mut self, name: &str) -> Leaf {
        self.names.push((0x82, name.to_owned()));
        self
    }

    pub(super) fn for_a_server(mut self) -> Leaf {
        self.usage = SERVER;
        self
    }
}

struct Key {
    pair: EcdsaKeyPair,
    pkcs8: Vec<u8>,
}

impl Key {
    fn new() -> Key {
        let (alg, random) = (&ECDSA_P256_SHA256_ASN1_SIGNING, SystemRandom::new());
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(alg, &random).unwrap();
        let pkcs8 = pkcs8.as_ref().to_vec();
        Key {
            pair: EcdsaKeyPair::from_pkcs8(alg, &pkcs8).unwrap(),
            pkcs8,
        }
    }
}

pub(super) struct Ca {
    root: Vec<u8>,
    between: Vec<u8>,
    key: Key,
    name: String,
}

impl Ca {
    pub(super) fn new(name: &str) -> Ca {
        let (top, key) = (Key::new(), Key::new());
        let between = format!("{name} intermediate");
        Ca {
            root: certificate(name, &top, (name, &top), None),
            between: certificate(&between, &key, (name, &top), None),
            key,
            name: between,
        }
    }

    pub(super) fn root(&self) -> Root {
        Root::new([self.root.as_slice()]).unwrap()
    }

    /// A new key with a certificate of this CA.
    pub(super) fn signer(&self, leaf: &Leaf) -> Signer {
        let key = Key::new();
        let cert = certificate("", &key, (&self.name, &self.key), Some(leaf));
        Signer::new(&key.pkcs8, vec![cert, self.between.clone()]).unwrap()
    }

    /// The certificate of `leaf`, with another key than the one it names.
    pub(super) fn signer_with_another_key(&self, leaf: &Leaf) -> Signer {
        let (key, other) = (Key::new(), Key::new());
        let cert = certificate("", &key, (&self.name, &self.key), Some(leaf));
        Signer::new(&other.pkcs8, vec![cert, self.between.clone()]).unwrap()
    }
}

fn certificate(subject: &str, key: &Key, by: (&str, &Key), leaf: Option<&Leaf>) -> Vec<u8> {
    let extension = |id: &[u8], critical: bool, value: &[u8]| {
        let critical = match critical {
            true => der(0x01, &[0xff]),
            false => Vec::new(),
        };
        seq(&[&der(0x06, id), &critical, &der(0x04, value)])
    };
    let extensions = match leaf {
        None => vec![
            extension(&[0x55, 0x1d, 0x13], true, &seq(&[&der(0x01, &[0xff])])),
            extension(&[0x55, 0x1d, 0x0f], true, &der(0x03, &[1, 6])),
        ],
        Some(leaf) => {
            let names: Vec<u8> = leaf
                .names
                .iter()
                .flat_map(|(tag, name)| der(*tag, name.as_bytes()))
                .collect();
            vec![
                extension(&[0x55, 0x1d, 0x0f], true, &der(0x03, &[7, 0x80])),
                extension(&[0x55, 0x1d, 0x25], false, &seq(&[&der(0x06, leaf.usage)])),
                extension(&[0x55, 0x1d, 0x11], true, &seq(&[&names])),
            ]
        }
    };
    let (from, to) = match leaf {
        Some(leaf) => (leaf.from, leaf.to),
        None => (NOW - 1000 * HOUR, NOW + 1000 * HOUR),
    };
    let subject = match subject {
        "" => seq(&[]),
        subject => common_name(subject),
    };
    let point = [&[0], key.pair.public_key().as_ref()].concat();
    let tbs = seq(&[
        &der(0xa0, &der(0x02, &[2])),
        &der(0x02, &[1]),
        &seq(&[ALGORITHM]),
        &common_name(by.0),
        &seq(&[&time(from), &time(to)]),
        &subject,
        &seq(&[&seq(&[P256]), &der(0x03, &point)]),
        &der(0xa3, &seq(&[&extensions.concat()])),
    ]);
    let signature = by.1.pair.sign(&SystemRandom::new(), &tbs).unwrap();
    let signature = [&[0], signature.as_ref()].concat();
    seq(&[&tbs, &seq(&[ALGORITHM]), &der(0x03, &signature)])
}
