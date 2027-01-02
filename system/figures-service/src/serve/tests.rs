#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nl_figures::report::Report;
use nl_figures::{Figure, Figures};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;

use super::*;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/serve/testdata")
        .join(name)
}

fn mtls_get(addr: SocketAddr, client_name: Option<&str>, path: &str) -> Result<(u16, Value)> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(testdata("ca.pem"))? {
        roots.add(cert?)?;
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots);
    let config = match client_name {
        Some(name) => {
            let chain: Vec<CertificateDer<'static>> =
                CertificateDer::pem_file_iter(testdata(&format!("{name}.pem")))?
                    .collect::<std::result::Result<_, _>>()?;
            let key = PrivateKeyDer::from_pem_file(testdata(&format!("{name}.key")))?;
            builder.with_client_auth_cert(chain, key)?
        }
        None => builder.with_no_client_auth(),
    };
    let server_name = ServerName::try_from("localhost".to_owned())?;
    let tcp = TcpStream::connect(addr)?;
    tcp.set_read_timeout(Some(Duration::from_secs(5)))?;
    tcp.set_write_timeout(Some(Duration::from_secs(5)))?;
    let conn = ClientConnection::new(Arc::new(config), server_name)?;
    let mut tls = StreamOwned::new(conn, tcp);
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes())?;
    tls.flush()?;

    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp)?;
    let sep = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("incomplete HTTP response"))?;
    let head = std::str::from_utf8(&resp[..sep])?;
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()?;
    let body: Value = serde_json::from_slice(&resp[sep + 4..])?;
    Ok((status, body))
}

fn populated_store() -> CollectorStore {
    let store = CollectorStore::new();
    store.set_vm_owner("shop", "p:alice");
    store.set_vm_owner("billing", "p:bob");

    let mk_figs = |cpu: u64, mem: u64, rd: u64, wr: u64, rx: u64, tx: u64| {
        let mut f = Figures::default();
        f.set(Figure::Cpu, Some(cpu));
        f.set(Figure::Mem, Some(mem));
        f.set(Figure::MemKib, Some(4_194_304));
        f.set(Figure::Rd, Some(rd));
        f.set(Figure::Wr, Some(wr));
        f.set(Figure::Rx, Some(rx));
        f.set(Figure::Tx, Some(tx));
        f
    };

    for step in 0..3u64 {
        let mut vms = BTreeMap::new();
        vms.insert(
            "shop".to_owned(),
            mk_figs(300 + step * 50, 520, 12_000, 24_000, 8_000, 6_000),
        );
        vms.insert(
            "billing".to_owned(),
            mk_figs(120 + step * 10, 400, 4_000, 8_000, 2_000, 1_500),
        );
        let report = Report {
            machine: "worker-1".to_owned(),
            incarnation: "0f1e2d3c4b5a69788796a5b4c3d2e1f0".to_owned(),
            boot: "boot-1".to_owned(),
            up_ms: 100_000 + step * 10_000,
            span_ms: 10_000,
            ago_ms: 0,
            node: mk_figs(410 + step * 20, 640, 50_000, 90_000, 25_000, 18_000),
            vms,
            services: BTreeMap::from([(
                "felixd".to_owned(),
                BTreeMap::from([("up".to_owned(), 1), ("held".to_owned(), 4)]),
            )]),
        };
        store.record(&report, 1_798_146_000_000 + step * 10_000);
    }
    store
}

#[test]
fn mtls_enforces_client_certs_and_grants_for_machines_and_vms() {
    let tls = ServerTls::from_files(
        &testdata("ca.pem"),
        &testdata("server.pem"),
        &testdata("server.key"),
    )
    .unwrap();
    let store = populated_store();
    let auth = GrantAuthorizer::new(vec![
        Grant::new("p:operator", GRANT_NODE_VIEW, "node/*"),
        Grant::new("p:operator", GRANT_FIGURES_READ, "*"),
        Grant::new("p:alice", GRANT_FIGURES_READ, "vm/p:alice/*"),
    ]);
    let server = CollectorServer::start("127.0.0.1:0".parse().unwrap(), &tls, store, auth).unwrap();
    let addr = server.addr();

    // 1. Client without a client cert is rejected during mTLS handshake.
    assert!(mtls_get(addr, None, "/v1/machines").is_err());

    // 2. Authenticated client with NO grants gets 403 on machines and VMs.
    let (st, body) = mtls_get(addr, Some("ungranted"), "/v1/machines").unwrap();
    assert_eq!(st, 403);
    assert_eq!(body["error"], "forbidden");
    let (st, _) = mtls_get(addr, Some("ungranted"), "/v1/vms").unwrap();
    assert_eq!(st, 403);
    let (st, _) = mtls_get(addr, Some("ungranted"), "/v1/vms/shop/series").unwrap();
    assert_eq!(st, 403);

    // 3. Tenant Alice can read her own VM (`shop`), cannot read Bob's (`billing`) or host (`worker-1`).
    let (st, body) = mtls_get(addr, Some("tenant-alice"), "/v1/vms").unwrap();
    assert_eq!(st, 200);
    let vms = body["vms"].as_array().unwrap();
    assert_eq!(vms.len(), 1);
    assert_eq!(vms[0]["vm"], "shop");

    let (st, body) = mtls_get(addr, Some("tenant-alice"), "/v1/vms/shop/series").unwrap();
    assert_eq!(st, 200);
    assert_eq!(body["kind"], "vm");
    assert_eq!(body["name"], "shop");
    let samples = body["samples"].as_array().unwrap();
    assert_eq!(samples.len(), 3);
    assert_eq!(samples[0]["cpu"], 300);
    assert_eq!(samples[2]["cpu"], 400);
    assert_eq!(samples[2]["rd"], 12_000);
    assert_eq!(samples[2]["tx"], 6_000);

    let (st, _) = mtls_get(addr, Some("tenant-alice"), "/v1/vms/billing/series").unwrap();
    assert_eq!(st, 403);
    let (st, _) = mtls_get(addr, Some("tenant-alice"), "/v1/machines/worker-1/series").unwrap();
    assert_eq!(st, 403);

    // 4. Operator reads both machine and all VM time-series over mTLS.
    let (st, body) = mtls_get(addr, Some("operator"), "/v1/machines").unwrap();
    assert_eq!(st, 200);
    assert_eq!(body["machines"].as_array().unwrap().len(), 1);

    let (st, body) = mtls_get(addr, Some("operator"), "/v1/machines/worker-1/series").unwrap();
    assert_eq!(st, 200);
    assert_eq!(body["kind"], "machine");
    assert_eq!(body["samples"].as_array().unwrap().len(), 3);
    assert_eq!(body["services"]["felixd"]["held"], 4);

    let (st, body) = mtls_get(addr, Some("operator"), "/v1/vms").unwrap();
    assert_eq!(st, 200);
    assert_eq!(body["vms"].as_array().unwrap().len(), 2);

    let (st, body) = mtls_get(addr, Some("operator"), "/v1/health").unwrap();
    assert_eq!(st, 200);
    assert_eq!(body["ok"], true);
    assert_eq!(body["machines"], 1);
    assert_eq!(body["vms"], 2);

    server.stop();
}
