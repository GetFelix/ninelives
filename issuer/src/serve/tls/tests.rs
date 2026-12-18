//! The issuer's port over loopback TLS, with the join's own client on the
//! other end.
#![allow(clippy::arithmetic_side_effects)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::SystemTime;

use ninelives_join::config::{JoinConfig, Roots, TokenSecret};
use ninelives_join::exchange::{Local, Outcome, exchange};
use ninelives_join::state::{Data, ISSUED, Reason, Role, Stop as JoinStop};
use ninelives_join::tls as join_tls;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::cert::tests::{CaSpec, DAY, Key, NOW as NOW_S, ca_cert, server_leaf};
use crate::join::RETRY;
use crate::serve::tests::{Lab, secret, token_id};

const NAME: &str = "issuer.lab.example";

/// `$DATA` in memory, for the join's side.
#[derive(Default)]
struct MemData(RefCell<BTreeMap<String, Vec<u8>>>);

impl Data for MemData {
    fn exists(&self, path: &str) -> io::Result<bool> {
        Ok(self.0.borrow().contains_key(path))
    }

    fn read(&self, path: &str, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
        match self.0.borrow().get(path) {
            Some(b) if b.len() <= limit => Ok(Zeroizing::new(b.clone())),
            Some(_) => Err(io::Error::from(io::ErrorKind::FileTooLarge)),
            None => Err(io::Error::from(io::ErrorKind::NotFound)),
        }
    }

    fn write(&self, path: &str, bytes: &[u8], _mode: u32) -> io::Result<()> {
        self.0.borrow_mut().insert(path.into(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, path: &str) -> io::Result<()> {
        self.0.borrow_mut().remove(path);
        Ok(())
    }

    fn make_dir(&self, _path: &str, _mode: u32) -> io::Result<()> {
        Ok(())
    }

    fn remove_dir(&self, _path: &str) -> io::Result<()> {
        Ok(())
    }

    fn list(&self, _path: &str) -> io::Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn sync(&self) -> io::Result<()> {
        Ok(())
    }
}

/// The issuer's TLS identity: its root's pin and `server.pem`'s settings.
/// TLS checks certificates against the real clock, so these are valid
/// now, whatever the registry's clock says.
fn identity(lab: &Lab) -> ([u8; 32], Arc<ServerConfig>) {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let root_key = Key::new();
    let root_name = "issuer root";
    let root = ca_cert(&CaSpec {
        subject: root_name,
        key: &root_key,
        issuer: root_name,
        signer: &root_key,
        not_before: now - DAY,
        not_after: now + 365 * DAY,
        ski: Some(&[9; 20]),
        ca: true,
    });
    let server_key = Key::new();
    let leaf = server_leaf(
        root_name,
        &root_key,
        &server_key,
        NAME,
        now - DAY,
        now + DAY,
    );
    let config = server_config(
        vec![leaf.into(), root.into()],
        PrivateKeyDer::Pkcs8(server_key.pkcs8.clone().into()),
        &[lab.cluster_root.clone().into()],
    )
    .unwrap();
    (Sha256::digest(&root_key.spki).into(), Arc::new(config))
}

/// Serves `lab` on a loopback port.
fn serving(lab: &Lab, config: Arc<ServerConfig>) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = lab.shared.clone();
    let log: Arc<Log> = Arc::new(|_, _| {});
    thread::spawn(move || run(shared, listener, config, log));
    addr
}

fn join_config(lab: &Lab, n: u8, s: [u8; 32], pin: [u8; 32]) -> Box<JoinConfig> {
    JoinConfig::new(
        token_id(n),
        TokenSecret::new(s),
        // Not dialled: the test connects to the loopback port itself.
        vec!["192.0.2.1:7443".parse().unwrap()],
        NAME.into(),
        Roots {
            issuer: pin,
            cluster: lab.roots.cluster,
            internal: lab.roots.internal,
            raft: lab.roots.raft,
        },
    )
    .unwrap()
}

fn join(
    addr: SocketAddr,
    pin: [u8; 32],
    config: &JoinConfig,
    data: &MemData,
) -> Result<Outcome, JoinStop> {
    let client = Arc::new(join_tls::client_config(NAME, pin).unwrap());
    let mut session = join_tls::connect(&[addr], client, NAME)?;
    let now = || Duration::from_secs(NOW_S);
    let local = Local {
        join_env: &["FELIXD_NODE_ID", "FELIX_BROKERS"],
        now: &now,
    };
    exchange(&mut session, data, config, &local)
}

#[test]
fn the_join_s_own_client_joins_over_tls() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let outcome = join(addr, pin, &join_config(&lab, 1, secret(1), pin), &data).unwrap();
    assert!(matches!(outcome, Outcome::Saved), "{outcome:?}");
    assert!(data.exists(ISSUED).unwrap());
    assert!(lab.joined("node-1"));
}

#[test]
fn a_wrong_secret_is_refused_for_good_over_tls() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let stop = join(addr, pin, &join_config(&lab, 1, secret(2), pin), &data).unwrap_err();
    assert_eq!(stop, JoinStop::Permanent(Reason::TokenRefused));
    assert!(!lab.joined("node-1"));
}

#[test]
fn an_unsynchronized_issuer_asks_the_join_to_retry() {
    let lab = Lab::new();
    lab.token(1, Role::Storage, "node-1");
    lab.clock.sync(false);
    let (pin, config) = identity(&lab);
    let addr = serving(&lab, config);
    let data = MemData::default();
    let outcome = join(addr, pin, &join_config(&lab, 1, secret(1), pin), &data).unwrap();
    assert!(matches!(outcome, Outcome::RetryAfter(d) if d == RETRY));
    assert!(!lab.joined("node-1"));
}

#[test]
fn a_quiet_client_is_given_up_on_at_the_deadline() {
    let lab = Lab::new();
    let (pin, config) = identity(&lab);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut link = accept(sock, config).unwrap();
        assert!(link.client_certificate().is_none());
        let started = Instant::now();
        let got = link.receive(Duration::from_millis(300));
        (got.map(|_| ()).map_err(|e| e.kind()), started.elapsed())
    });
    let client = Arc::new(join_tls::client_config(NAME, pin).unwrap());
    // Handshakes, then sends nothing.
    let session = join_tls::connect(&[addr], client, NAME).unwrap();
    let (got, took) = server.join().unwrap();
    assert_eq!(got, Err(io::ErrorKind::TimedOut));
    assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(5));
    drop(session);
}
