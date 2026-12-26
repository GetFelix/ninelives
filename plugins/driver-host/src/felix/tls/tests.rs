#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;

const A_CERT: &str = include_str!("../testdata/a.pem");
const A_KEY: &str = include_str!("../testdata/a.key");
const B_CERT: &str = include_str!("../testdata/b.pem");
const B_KEY: &str = include_str!("../testdata/b.key");

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nl-driver-host-tls-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(d: &Path, cert: &str, key: &str) {
    std::fs::write(d.join("cert.pem"), cert).unwrap();
    std::fs::write(d.join("key.pem"), key).unwrap();
}

fn presented(c: &ClientCert) -> Vec<u8> {
    c.resolve(&[], &[]).unwrap().cert[0].as_ref().to_vec()
}

fn der(pem: &str) -> Vec<u8> {
    CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .as_ref()
        .to_vec()
}

/// N6: a certificate renewed in place is the one the next handshake
/// presents, with no restart.
#[test]
fn a_renewed_certificate_is_presented_at_the_next_handshake() {
    let d = dir("renewed");
    write(&d, A_CERT, A_KEY);
    let c = ClientCert::from_files(d.join("cert.pem"), d.join("key.pem")).unwrap();
    assert_eq!(presented(&c), der(A_CERT));
    write(&d, B_CERT, B_KEY);
    assert_eq!(presented(&c), der(B_CERT));
}

/// A renewal caught between its two writes, or files gone, keeps the last
/// good pair until the files match again.
#[test]
fn a_half_written_pair_keeps_the_last_good_one() {
    let d = dir("half");
    write(&d, A_CERT, A_KEY);
    let c = ClientCert::from_files(d.join("cert.pem"), d.join("key.pem")).unwrap();
    std::fs::write(d.join("cert.pem"), B_CERT).unwrap();
    assert_eq!(presented(&c), der(A_CERT));
    std::fs::remove_file(d.join("key.pem")).unwrap();
    assert_eq!(presented(&c), der(A_CERT));
    std::fs::write(d.join("key.pem"), B_KEY).unwrap();
    assert_eq!(presented(&c), der(B_CERT));
}

/// At the start the pair has to be there and match, as before.
#[test]
fn a_pair_that_doesnt_match_at_the_start_is_refused() {
    let d = dir("start");
    write(&d, A_CERT, B_KEY);
    let e = ClientCert::from_files(d.join("cert.pem"), d.join("key.pem")).unwrap_err();
    let text = format!("{e:#}");
    assert!(text.contains("isn't the certificate's"), "{text}");
    assert!(!text.contains("PRIVATE KEY"), "{text}");
    assert!(ClientCert::from_files(d.join("none.pem"), d.join("key.pem")).is_err());
}

/// Sessions made with the old certificate aren't resumed after a renewal,
/// since a resumed handshake would show the broker none.
#[test]
fn sessions_go_with_the_certificate_they_were_made_with() {
    let d = dir("tickets");
    write(&d, A_CERT, A_KEY);
    let c = ClientCert::from_files(d.join("cert.pem"), d.join("key.pem")).unwrap();
    let t = Tickets::new(c);
    let first = t.sessions_for_current();
    assert!(Arc::ptr_eq(&first, &t.sessions_for_current()));
    write(&d, B_CERT, B_KEY);
    let after = t.sessions_for_current();
    assert!(!Arc::ptr_eq(&first, &after));
    assert!(Arc::ptr_eq(&after, &t.sessions()));
}

/// The config builds with the pair and the CA, as `Felix::connect` makes it.
#[test]
fn the_broker_config_builds() {
    let d = dir("config");
    write(&d, A_CERT, A_KEY);
    let c = ClientCert::from_files(d.join("cert.pem"), d.join("key.pem")).unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(B_CERT.as_bytes()).unwrap())
        .unwrap();
    broker_quic_config(roots, &c).unwrap();
}
