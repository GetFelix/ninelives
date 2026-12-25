#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::net::TcpListener;
use std::thread;

use super::*;
use crate::copy::CopyFile;
use crate::frame::REGION;
use crate::gate::{Gate, Ticket};
use crate::keeper::{self, Caller as _, Ended, Volumes};
use crate::peer::{PeerError, PeerSession};

/// The certificates `testdata/make.py` wrote: node-a and node-b under the
/// storage root, and stranger-a, which also names node-a, under another.
fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/link/testdata")
}

/// A machine's credentials directory, as the join leaves it.
fn machine(name: &str, file: &str) -> PathBuf {
    let dir = crate::copy::tests::dir(name);
    fs::create_dir_all(&dir).unwrap();
    fs::copy(testdata().join(format!("{file}.pem")), dir.join("peer.pem")).unwrap();
    fs::copy(testdata().join(format!("{file}.key")), dir.join("peer.key")).unwrap();
    dir
}

fn credentials(name: &str, file: &str, root: &str) -> Credentials {
    let dir = machine(name, file);
    let c = Credentials::load(&dir, &testdata().join(format!("{root}-root.pem"))).unwrap();
    fs::remove_dir_all(dir).unwrap();
    c
}

/// One copy kept here, taken only from the record's holder, node-a.
struct Kept {
    gate: Arc<Gate>,
    copy: Arc<CopyFile>,
}

impl Volumes for Kept {
    fn accept(
        &self,
        volume: &str,
        _: &str,
        _: Ticket,
        caller: &dyn keeper::Caller,
    ) -> Option<(Arc<Gate>, Arc<CopyFile>)> {
        (volume == "v" && caller.is("node-a")).then(|| (self.gate.clone(), self.copy.clone()))
    }
    fn persist(&self, _: &str, _: u64) -> io::Result<()> {
        Ok(())
    }
    fn failed(&self, _: &str) -> io::Result<()> {
        Ok(())
    }
    fn process(&self) -> u64 {
        9
    }
}

fn kept(name: &str) -> (Arc<Kept>, PathBuf) {
    let dir = crate::copy::tests::dir(name);
    fs::create_dir_all(&dir).unwrap();
    let copy = CopyFile::create(&dir.join("copy.raw"), REGION).unwrap();
    (
        Arc::new(Kept {
            gate: Arc::new(Gate::new(0)),
            copy: Arc::new(copy),
        }),
        dir,
    )
}

/// A keeper on `keeper`'s credentials taking one session over loopback, and
/// a holder on `holder`'s opening it to the name `node`: what the holder's
/// hello got, and how the keeper's side ended (`None` if its handshake
/// failed).
fn session(
    keeper: &Credentials,
    holder: &Credentials,
    node: &str,
    name: &str,
) -> (Result<(), PeerError>, Option<Ended>) {
    let (kept, dir) = kept(name);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = keeper.keeper().unwrap();
    let k = kept.clone();
    let served = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        match accept(server, tcp) {
            Ok((mut stream, caller)) => Some(keeper::serve(&mut stream, &caller, &*k)),
            Err(_) => None,
        }
    });
    let tcp = TcpStream::connect(address).unwrap();
    let hello = match connect(holder.holder().unwrap(), node, tcp) {
        // The session is dropped at once, which closes it for the keeper.
        Ok(stream) => PeerSession::open(
            stream,
            "v",
            "c",
            Ticket {
                epoch: 1,
                session: 1,
            },
        )
        .map(drop),
        Err(e) => Err(PeerError::Io(io::Error::other(e.to_string()))),
    };
    let ended = served.join().unwrap();
    fs::remove_dir_all(dir).unwrap();
    (hello, ended)
}

#[test]
fn the_holder_opens_a_session_to_the_keeper_it_names() {
    let a = credentials("link-a", "node-a", "storage");
    let b = credentials("link-b", "node-b", "storage");
    let (hello, ended) = session(&b, &a, "node-b", "link-ok");
    hello.unwrap();
    assert!(matches!(ended, Some(Ended::Closed | Ended::Io(_))));
}

#[test]
fn a_storage_peer_that_is_not_the_holder_is_turned_away_after_the_handshake() {
    // node-b holds a good certificate, but the record names node-a.
    let b = credentials("link-b2", "node-b", "storage");
    let (hello, ended) = session(&b, &b, "node-b", "link-not-holder");
    assert!(hello.is_err());
    assert!(matches!(ended, Some(Ended::NotAccepted)));
}

#[test]
fn a_certificate_under_another_root_does_not_get_through_the_handshake() {
    // stranger-a names node-a, but under a root the keeper does not trust.
    let b = credentials("link-b3", "node-b", "storage");
    let stranger = credentials("link-s", "stranger-a", "other");
    let (hello, ended) = session(&b, &stranger, "node-b", "link-stranger");
    assert!(hello.is_err());
    assert!(ended.is_none());
}

#[test]
fn the_holder_refuses_a_keeper_whose_certificate_names_another_machine() {
    // The holder means node-a's copy, and node-b answers.
    let a = credentials("link-a4", "node-a", "storage");
    let b = credentials("link-b4", "node-b", "storage");
    let (hello, ended) = session(&b, &a, "node-a", "link-wrong-keeper");
    assert!(hello.is_err());
    assert!(ended.is_none());
}

/// Whoever connects is nobody until its certificate is checked, so neither
/// silence nor a byte at a time holds the keeper for longer than the limit.
#[test]
fn a_caller_that_does_not_finish_the_handshake_is_let_go() {
    let config = credentials("link-b5", "node-b", "storage")
        .keeper()
        .unwrap();
    for drips in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut caller = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut tcp, _) = listener.accept().unwrap();
        let mut tls = ServerConnection::new(config.clone()).unwrap();
        let dripping = thread::spawn(move || {
            // A handshake record of 512 bytes, which never comes whole.
            let record = [22, 3, 1, 2, 0].into_iter().chain([0; 512]);
            for byte in record.take(if drips { 517 } else { 0 }) {
                if io::Write::write_all(&mut caller, &[byte]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
            thread::sleep(Duration::from_secs(2));
        });
        let began = Instant::now();
        let ended = handshake(&mut tls, &mut tcp, Duration::from_millis(300));
        assert!(ended.is_err());
        assert!(began.elapsed() < Duration::from_secs(2), "{drips}");
        drop(tcp);
        dripping.join().unwrap();
    }
}

#[test]
fn a_caller_is_the_name_its_certificate_carries() {
    let chain = fs::read(testdata().join("node-a.pem")).unwrap();
    let leaf = CertificateDer::pem_slice_iter(&chain)
        .next()
        .unwrap()
        .unwrap();
    let caller = Caller::from_checked(leaf);
    assert!(caller.is("node-a"));
    assert!(!caller.is("node-b"));
    assert!(!caller.is("node-a.example"));
    assert!(!caller.is("not a name"));
}

#[test]
fn files_that_are_missing_or_hold_nothing_are_refused() {
    let dir = machine("link-files", "node-a");
    let root = testdata().join("storage-root.pem");
    assert!(Credentials::load(&dir, &root).is_ok());
    assert!(matches!(
        Credentials::load(&dir, &dir.join("absent.pem")),
        Err(LinkError::Io(_))
    ));
    fs::write(dir.join("empty.pem"), b"").unwrap();
    assert!(matches!(
        Credentials::load(&dir, &dir.join("empty.pem")),
        Err(LinkError::Pem(_))
    ));
    fs::write(dir.join("big.pem"), vec![b'a'; 17 * 1024]).unwrap();
    assert!(matches!(
        Credentials::load(&dir, &dir.join("big.pem")),
        Err(LinkError::Io(_))
    ));
    fs::write(dir.join("peer.key"), b"not a key").unwrap();
    assert!(matches!(
        Credentials::load(&dir, &root),
        Err(LinkError::Pem(_))
    ));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn the_trust_file_follows_the_installed_generation() {
    let data = crate::copy::tests::dir("link-trust");
    fs::create_dir_all(data.join("trust")).unwrap();
    assert_eq!(trust_file(&data), data.join("trust/storage.pem"));
    fs::create_dir_all(data.join("trust/g2")).unwrap();
    std::os::unix::fs::symlink("g2", data.join("trust/current")).unwrap();
    assert_eq!(trust_file(&data), data.join("trust/current/storage.pem"));
    assert_eq!(
        credentials_dir(&data),
        data.join("credentials/storage-replicated")
    );
    fs::remove_dir_all(data).unwrap();
}
