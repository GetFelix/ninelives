#![allow(clippy::unwrap_used, clippy::arithmetic_side_effects)]

use std::collections::BTreeMap;
use std::fs;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;

use nl_storage_replicated::link::{Credentials, connect};
use nl_storage_replicated::peer::PeerSession;
use nl_storage_replicated::store::Store;
use nl_volume_copies::Record;

use super::*;

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../storage-replicated/src/link/testdata")
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nl-replicated-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A machine's data directory as the join leaves it, for `node`.
fn data(name: &str, node: &str) -> PathBuf {
    let data = scratch(name);
    let creds = link::credentials_dir(&data);
    fs::create_dir_all(&creds).unwrap();
    fs::create_dir_all(data.join("trust")).unwrap();
    fs::copy(
        testdata().join(format!("{node}.pem")),
        creds.join("peer.pem"),
    )
    .unwrap();
    fs::copy(
        testdata().join(format!("{node}.key")),
        creds.join("peer.key"),
    )
    .unwrap();
    fs::copy(
        testdata().join("storage-root.pem"),
        data.join("trust/storage.pem"),
    )
    .unwrap();
    data
}

fn record(holder: &str, epoch: u64) -> Record {
    Record {
        holder: Some(holder.to_owned()),
        epoch,
        ..Record::default()
    }
}

/// node-b keeps v1; node-a, the holder its record names, opens a session at
/// the record's epoch, and nobody else, at no other epoch, does.
#[test]
fn only_the_records_holder_at_its_epoch_gets_a_session() {
    let keeper_data = data("keeper", "node-b");
    let holder_data = data("holder", "node-a");
    let holders = Arc::new(Holders::default());
    let named = holders.clone();
    let authorize = Box::new(move |v: &str, t, c: &dyn Caller| named.authorize(v, t, c));
    let store = Arc::new(Store::open(&scratch("copies"), &BTreeMap::new(), authorize).unwrap());
    let copy = store.make("v1", 1 << 20).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (d, s) = (keeper_data.clone(), store.clone());
    std::thread::spawn(move || serve(&listener, &d, s));
    let holder = Credentials::load(
        &link::credentials_dir(&holder_data),
        &link::trust_file(&holder_data),
    )
    .unwrap()
    .holder()
    .unwrap();
    let open = |epoch: u64, session: u64| {
        let tcp = TcpStream::connect(address).unwrap();
        let stream = connect(holder.clone(), "node-b", tcp).unwrap();
        PeerSession::open(stream, "v1", &copy, Ticket { epoch, session }).map(drop)
    };
    // Before the record is read, and for another holder: turned away.
    assert!(open(1, 1).is_err());
    holders.read("v1", Some(&record("node-c", 1)));
    assert!(open(1, 2).is_err());
    holders.read("v1", Some(&record("node-a", 1)));
    open(1, 3).unwrap();
    assert!(open(2, 4).is_err());
    // A deleted volume's holder is forgotten.
    holders.read("v1", None);
    assert!(open(1, 5).is_err());
    // A connection that is no storage peer's is let go of.
    let mut tcp = TcpStream::connect(address).unwrap();
    std::io::Write::write_all(&mut tcp, b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let mut rest = Vec::new();
    let _ = std::io::Read::read_to_end(&mut tcp, &mut rest);
    holders.read("v1", Some(&record("node-a", 1)));
    open(1, 6).unwrap();
    for dir in [keeper_data, holder_data] {
        let _ = fs::remove_dir_all(dir);
    }
}

#[test]
fn a_record_with_no_holder_names_none() {
    let holders = Holders::default();
    holders.read("v1", Some(&record("node-a", 3)));
    holders.read("v1", Some(&Record::default()));
    assert!(holders.map().is_empty());
}
