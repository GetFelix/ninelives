//! Break-glass authorizations: their layout, their window and their
//! signature.
#![allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]

use super::*;
use crate::operators::tests::Root;
use crate::testutil::NOW;

const HOUR: u64 = 3600 * 1000;

fn contents(opens: u64, closes: u64) -> Unsigned {
    Unsigned {
        issuer: "issuer.lab.example".into(),
        window: Window { opens, closes },
    }
}

#[test]
fn a_signed_authorization_reads_back_and_checks_against_its_cluster() {
    let root = Root::new();
    let bytes = root.break_glass(&contents(NOW, NOW + 48 * HOUR)).unwrap();
    let a = Authorization::read(&bytes).unwrap();
    assert_eq!(a.contents, contents(NOW, NOW + 48 * HOUR));
    assert_eq!(a.root.as_slice(), root.public_spki().as_slice());
    assert_eq!(a.check(&root.start()), Ok(()));
    assert!(bytes.len() < 300, "{}", bytes.len());
}

#[test]
fn another_clusters_authorization_does_not_check() {
    let root = Root::new();
    let other = Root::new();
    let a = Authorization::read(&other.break_glass(&contents(NOW, NOW + HOUR)).unwrap()).unwrap();
    assert_eq!(a.check(&root.start()), Err(AuthorizationError::WrongRoot));
    let mut c = contents(NOW, NOW + HOUR);
    c.issuer = "issuer.other.example".into();
    let a = Authorization::read(&root.break_glass(&c).unwrap()).unwrap();
    assert_eq!(a.check(&root.start()), Err(AuthorizationError::WrongIssuer));
}

#[test]
fn a_window_is_open_from_its_start_up_to_its_end() {
    let w = Window {
        opens: NOW,
        closes: NOW + HOUR,
    };
    assert!(!w.contains(NOW - 1));
    assert!(w.contains(NOW));
    assert!(w.contains(NOW + HOUR - 1));
    assert!(!w.contains(NOW + HOUR));
}

#[test]
fn a_window_that_is_empty_backwards_or_over_72_hours_is_refused() {
    let root = Root::new();
    for (opens, closes) in [(NOW, NOW), (NOW, NOW - 1), (NOW, NOW + MAX_WINDOW + 1)] {
        assert_eq!(
            root.break_glass(&contents(opens, closes)),
            Err(AuthorizationError::Window)
        );
        // Signed anyway, in the layout, it still does not read.
        let bytes = root.sign_records(
            DOMAIN,
            &[
                (TAG_VERSION, VERSION.to_be_bytes().to_vec()),
                (TAG_ROOT, root.public_spki()),
                (TAG_ISSUER, b"issuer.lab.example".to_vec()),
                (TAG_OPENS, opens.to_be_bytes().to_vec()),
                (TAG_CLOSES, closes.to_be_bytes().to_vec()),
            ],
            TAG_SIGNATURE,
        );
        assert_eq!(Authorization::read(&bytes), Err(AuthorizationError::Window));
    }
    assert!(root.break_glass(&contents(NOW, NOW + MAX_WINDOW)).is_ok());
}

#[test]
fn a_changed_byte_or_another_domain_fails_the_signature() {
    let root = Root::new();
    let mut bytes = root.break_glass(&contents(NOW, NOW + HOUR)).unwrap();
    // The last byte of the close time, inside the signed part.
    let at = bytes.len() - 64 - 4 - 1;
    bytes[at] ^= 1;
    assert_eq!(
        Authorization::read(&bytes),
        Err(AuthorizationError::Signature)
    );
    // An operator list's domain does not sign an authorization.
    let bytes = root.sign_records(
        crate::operators::DOMAIN,
        &[
            (TAG_VERSION, VERSION.to_be_bytes().to_vec()),
            (TAG_ROOT, root.public_spki()),
            (TAG_ISSUER, b"issuer.lab.example".to_vec()),
            (TAG_OPENS, NOW.to_be_bytes().to_vec()),
            (TAG_CLOSES, (NOW + HOUR).to_be_bytes().to_vec()),
        ],
        TAG_SIGNATURE,
    );
    assert_eq!(
        Authorization::read(&bytes),
        Err(AuthorizationError::Signature)
    );
}

#[test]
fn a_bad_layout_is_refused_by_field() {
    let root = Root::new();
    let good = |skip: u16| -> Vec<u8> {
        let recs: Vec<(u16, Vec<u8>)> = [
            (TAG_VERSION, VERSION.to_be_bytes().to_vec()),
            (TAG_ROOT, root.public_spki()),
            (TAG_ISSUER, b"issuer.lab.example".to_vec()),
            (TAG_OPENS, NOW.to_be_bytes().to_vec()),
            (TAG_CLOSES, (NOW + HOUR).to_be_bytes().to_vec()),
        ]
        .into_iter()
        .filter(|(t, _)| *t != skip)
        .collect();
        root.sign_records(DOMAIN, &recs, TAG_SIGNATURE)
    };
    for tag in [TAG_VERSION, TAG_ROOT, TAG_ISSUER, TAG_OPENS, TAG_CLOSES] {
        assert_eq!(
            Authorization::read(&good(tag)),
            Err(AuthorizationError::Field(tag)),
            "{tag}"
        );
    }
    let v2 = root.sign_records(
        DOMAIN,
        &[
            (TAG_VERSION, 2u16.to_be_bytes().to_vec()),
            (TAG_ROOT, root.public_spki()),
            (TAG_ISSUER, b"issuer.lab.example".to_vec()),
            (TAG_OPENS, NOW.to_be_bytes().to_vec()),
            (TAG_CLOSES, (NOW + HOUR).to_be_bytes().to_vec()),
        ],
        TAG_SIGNATURE,
    );
    assert_eq!(
        Authorization::read(&v2),
        Err(AuthorizationError::Version(2))
    );
    let bad_issuer = root.sign_records(
        DOMAIN,
        &[
            (TAG_VERSION, VERSION.to_be_bytes().to_vec()),
            (TAG_ROOT, root.public_spki()),
            (TAG_ISSUER, b"Not A Name".to_vec()),
            (TAG_OPENS, NOW.to_be_bytes().to_vec()),
            (TAG_CLOSES, (NOW + HOUR).to_be_bytes().to_vec()),
        ],
        TAG_SIGNATURE,
    );
    assert_eq!(
        Authorization::read(&bad_issuer),
        Err(AuthorizationError::Issuer)
    );
    assert_eq!(Authorization::read(&[]), Err(AuthorizationError::Size));
    assert_eq!(
        Authorization::read(&vec![0; MAX_BREAK_GLASS + 1]),
        Err(AuthorizationError::Size)
    );
}
