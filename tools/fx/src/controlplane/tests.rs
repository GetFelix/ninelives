use std::net::TcpListener;
use std::path::Path;
use std::thread;

use super::*;

#[test]
fn principal_ids_are_felix_s() {
    // sha256("issuer.cluster.example|nl/worker-2/abab…ab/felixd")
    let sub = format!("nl/worker-2/{}/felixd", "ab".repeat(16));
    assert_eq!(
        principal_id("issuer.cluster.example", &sub),
        "fb1bdac068480f30a4f13a68a93dbd8f1495ea7ceaf9bf4eecdbd779ea5677e1"
    );
}

#[test]
fn answers_are_read_by_length_or_to_the_end() {
    let a = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"revoked\":2}trailing";
    assert_eq!(parse_answer(a).unwrap(), (200, b"{\"revoked\":2}".to_vec()));
    let a = b"HTTP/1.1 409 Conflict\r\n\r\nolder member";
    assert_eq!(parse_answer(a).unwrap(), (409, b"older member".to_vec()));
    assert!(parse_answer(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").is_err());
    assert!(
        parse_answer(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
            .unwrap_err()
            .contains("chunked")
    );
    assert!(parse_answer(b"SSH-2.0-x\r\n\r\n").is_err());
    assert!(parse_answer(b"HTTP/1.1 200 OK").is_err());
}

#[test]
fn a_revoke_answer_means_what_felix_says() {
    assert_eq!(revoked(200, b"{\"revoked\":3}"), Ok(Revoked::Ended(3)));
    assert_eq!(revoked(409, b""), Ok(Revoked::Partly));
    assert!(revoked(200, b"{}").is_err());
    assert!(revoked(403, b"").unwrap_err().contains("tenant.manage"));
    let odd = revoked(500, b"bad\x1b[2J").unwrap_err();
    assert!(odd.contains("500") && !odd.contains('\u{1b}'));
}

fn testdata(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/controlplane/testdata")
        .join(name)
}

/// One TLS connection on localhost: hands back the request it read and
/// answers with `answer`.
fn serve_once(answer: &'static [u8]) -> (u16, thread::JoinHandle<Vec<u8>>) {
    serve_once_as("server", answer)
}

/// [`serve_once`] with `<name>.pem` and `<name>.key` from the testdata.
fn serve_once_as(name: &str, answer: &'static [u8]) -> (u16, thread::JoinHandle<Vec<u8>>) {
    let chain = CertificateDer::pem_file_iter(testdata(&format!("{name}.pem")))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(testdata(&format!("{name}.key"))).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let server = rustls::ServerConnection::new(config).unwrap();
        let mut tls = rustls::StreamOwned::new(server, tcp);
        let mut request = Vec::new();
        let mut buf = [0u8; 4096];
        // Read the head, then the body by its length.
        loop {
            let n = tls.read(&mut buf).unwrap();
            request.extend_from_slice(&buf[..n]);
            if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&request[..end]).to_string();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .unwrap()
                    .parse()
                    .unwrap();
                if request.len() >= end.saturating_add(4).saturating_add(length) {
                    break;
                }
            }
        }
        tls.write_all(answer).unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        request
    });
    (port, handle)
}

fn conn(port: u16, token_file: &Path) -> CpConn {
    CpConn {
        address: format!("localhost:{port}"),
        tenant: "cluster".to_owned(),
        token_file: Some(token_file.to_owned()),
        ca_file: testdata("ca.pem"),
        identity: None,
        timeout: Duration::from_secs(10),
    }
}

fn token_file(dir: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("fx-cp-{dir}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("token");
    std::fs::write(&path, "operator-token\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

#[test]
fn an_address_nothing_listens_on_does_not_hide_the_next() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let live = listener.local_addr().unwrap();
    let gone = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = gone.local_addr().unwrap();
    drop(gone);
    let timeout = Duration::from_secs(10);
    let tcp = connect([dead, live], timeout).unwrap();
    assert_eq!(tcp.peer_addr().unwrap(), live);
    assert!(
        connect([dead], timeout)
            .unwrap_err()
            .starts_with("could not reach the control plane")
    );
    assert!(
        connect([], timeout)
            .unwrap_err()
            .contains("resolves to nothing")
    );
}

#[test]
fn a_revoke_is_one_post_with_the_bearer_token_over_verified_tls() {
    let (port, server) = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"revoked\":2}",
    );
    let token = token_file("post");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert_eq!(cp.revoke("abc123"), Ok(Revoked::Ended(2)));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/refresh-tokens/revoke HTTP/1.1\r\n"));
    assert!(request.contains("\r\nAuthorization: Bearer operator-token\r\n"));
    assert!(request.ends_with("\r\n\r\n{\"principal_id\":\"abc123\"}"));
}

#[test]
fn a_control_plane_the_ca_did_not_sign_is_refused() {
    let (port, _server) = serve_once(b"HTTP/1.1 200 OK\r\n\r\n{\"revoked\":0}");
    let token = token_file("ca");
    let mut c = conn(port, &token);
    // The server's own certificate is not a CA.
    c.ca_file = testdata("server.pem");
    let mut cp = Https::new(&c).unwrap();
    assert!(cp.revoke("abc123").is_err());
}

/// What a fake control plane was sent, in order, and which call it refuses.
#[derive(Default)]
struct FakeGrants {
    sent: Vec<String>,
    logs: Vec<DriverLog>,
    refuse_logs: bool,
    refuse_rules: bool,
    refuse_groupings: bool,
    /// How many groupings come before this member has the rule.
    behind: u32,
}

impl Grants for FakeGrants {
    fn make_log(&mut self, log: &DriverLog) -> Result<(), String> {
        if self.refuse_logs {
            return Err("run fx cluster init first".to_owned());
        }
        assert!(self.sent.is_empty(), "the log comes first");
        self.logs.push(log.clone());
        Ok(())
    }

    fn add_rule(&mut self, rule: &Policy) -> Result<(), String> {
        if self.refuse_rules {
            return added(403, b"", "rbac.policy.manage");
        }
        self.sent.push(rule.json().to_string());
        Ok(())
    }

    fn add_grouping(&mut self, grouping: &Grouping) -> Result<(), String> {
        if self.refuse_groupings {
            return added(403, b"", "rbac.assignment.manage");
        }
        if let Some(left) = self.behind.checked_sub(1) {
            self.behind = left;
            let body = br#"{"code":"forbidden","message":"role has no policies"}"#;
            return added(403, body, "rbac.assignment.manage");
        }
        self.sent.push(grouping.json().to_string());
        Ok(())
    }
}

#[test]
fn a_node_grant_is_one_rule_for_its_own_role_and_that_roles_grouping() {
    let g = NodeGrant::new("issuer.cluster.example", "store-3");
    assert_eq!(
        g.rules,
        [Policy {
            subject: "role:node-store-3".to_owned(),
            object: "node:store-3".to_owned(),
            action: "node.manage".to_owned(),
        }]
    );
    assert_eq!(
        g.grouping,
        Grouping {
            user: "group:issuer.cluster.example#node-store-3".to_owned(),
            role: "role:node-store-3".to_owned(),
        }
    );
}

#[test]
fn a_workers_services_get_their_own_machine_and_no_other() {
    let grants = NodeGrant::for_token(Role::Worker, "iss", Some("cluster"), "w1").unwrap();
    let [vms, disks, copies, boxes, console] = &grants[..] else {
        panic!("{grants:?}")
    };
    let drivers: [(_, _, &[&str]); 4] = [
        (vms, "vm-qemu", &["vm-qemu"]),
        // The backups' steps are done by the program that has the volumes.
        (disks, "storage-local", &["storage-local", "vm-backup"]),
        (copies, "storage-replicated", &["storage-replicated"]),
        (boxes, "storage-box", &["storage-box"]),
    ];
    for (g, service, plugins) in drivers {
        let role = format!("role:{service}-node-w1");
        assert_eq!(g.grouping.user, format!("group:iss#{service}-node-w1"));
        assert_eq!(g.grouping.role, role);
        let mut said: Vec<(String, &str)> = g
            .rules
            .iter()
            .map(|r| (r.object.clone(), r.action.as_str()))
            .collect();
        said.sort();
        let mut own: Vec<(String, &str)> = plugins
            .iter()
            .flat_map(|plugin| {
                let of = |cache: &str| format!("cache:cluster/default/{cache}/w1.{plugin}");
                [
                    (of("driver-host-epochs"), "cache.read"),
                    (of("driver-host-epochs"), "cache.write"),
                    (of("driver-hosts"), "cache.read"),
                    (of("driver-hosts"), "cache.write"),
                ]
            })
            .collect();
        own.sort();
        assert_eq!(said, own);
        assert!(g.rules.iter().all(|r| r.subject == role));
    }
    // And the streams of its VMs' consoles (vm-console.md).
    let of = |stream: &str| format!("stream:cluster/system-consoles/plg.vm.console.{stream}");
    let said = console
        .rules
        .iter()
        .map(|r| (r.object.clone(), r.action.as_str()));
    assert!(said.eq([
        (of("*.in"), "stream.subscribe"),
        (of("*.out"), "stream.publish"),
        (of("sessions"), "stream.publish"),
        (of("sessions"), "stream.subscribe"),
    ]));
    let role = "role:vm-console-node-w1";
    assert_eq!(console.grouping.user, "group:iss#vm-console-node-w1");
    assert_eq!(console.grouping.role, role);
    assert!(console.rules.iter().all(|r| r.subject == role));
    assert_eq!(
        grant_text(&grants[..1]),
        "granted cache.read and cache.write over cache:cluster/default/driver-hosts/w1.vm-qemu \
         and cache:cluster/default/driver-host-epochs/w1.vm-qemu to role:vm-qemu-node-w1, and \
         role:vm-qemu-node-w1 to group:iss#vm-qemu-node-w1, with its stream \
         drv.w1.vm-qemu.actions at the control plane\n"
    );
    assert!(grant_text(&grants[1..2]).ends_with(
        ", with its streams drv.w1.storage-local.actions and drv.w1.vm-backup.actions at the \
         control plane\n"
    ));
    // Before a control plane is named the tenant isn't known.
    let shown = NodeGrant::for_token(Role::Worker, "iss", None, "w1").unwrap();
    assert!(preview_grant(&shown, None).contains("cache:<tenant>/default/driver-hosts/w1.vm-qemu"));
    // The others' brokers get theirs, and no driver's.
    for role in [Role::Core, Role::Storage] {
        assert_eq!(
            NodeGrant::for_token(role, "iss", Some("cluster"), "s1").unwrap(),
            [NodeGrant::new("iss", "s1")]
        );
    }
}

#[test]
fn a_grant_writes_exactly_the_rule_then_the_grouping() {
    let mut g = FakeGrants::default();
    assert_eq!(grant(&mut g, &NodeGrant::new("iss", "store-3")), Ok(()));
    let sent: Vec<serde_json::Value> = g
        .sent
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(
        sent,
        vec![
            serde_json::json!({
                "subject": "role:node-store-3",
                "object": "node:store-3",
                "action": "node.manage",
            }),
            serde_json::json!({ "user": "group:iss#node-store-3", "role": "role:node-store-3" }),
        ]
    );
    // Nothing over the cluster, another node, a tenant or another role.
    for s in &g.sent {
        assert!(!s.contains("cluster:") && !s.contains("tenant:") && !s.contains("store-4"));
    }
}

#[test]
fn a_drivers_log_is_made_before_its_grant() {
    let grants = NodeGrant::for_token(Role::Worker, "iss", Some("cluster"), "w1").unwrap();
    for (g, (_, plugins)) in grants.iter().zip(DRIVERS) {
        let mut fake = FakeGrants::default();
        assert_eq!(grant(&mut fake, g), Ok(()));
        let logs = plugins.iter().map(|plugin| DriverLog {
            stream: format!("drv.w1.{plugin}.actions"),
            like: format!("obs.{plugin}"),
        });
        assert!(fake.logs.iter().cloned().eq(logs));
        assert_eq!(fake.sent.len(), plugins.len() * 4 + 1);

        let mut fake = FakeGrants {
            refuse_logs: true,
            ..FakeGrants::default()
        };
        assert!(grant(&mut fake, g).unwrap_err().contains("fx cluster init"));
        assert!(fake.sent.is_empty());
    }
    assert_eq!(NodeGrant::new("iss", "s1").logs, []);
}

/// As Felix 0.8.1 answers for a stream that `felixd init` made.
#[test]
fn a_log_is_kept_as_the_plugins_events_are() {
    let log = DriverLog {
        stream: "drv.w1.vm-qemu.actions".to_owned(),
        like: "obs.vm-qemu".to_owned(),
    };
    let like = br#"{"tenant_id":"cluster","namespace":"default","stream":"obs.vm-qemu","kind":"Stream","shards":1,"replication_factor":3,"retention":{"max_age_seconds":null,"max_size_bytes":null},"consistency":"Quorum","delivery":"AtLeastOnce","durable":true,"routing":"jump_hash","incarnation":1798269414877056}"#;
    let for_good = What::Stream(Kept::ForGood);
    let asked = request(&log.stream, &log.like, for_good, like).unwrap();
    let asked: serde_json::Value = serde_json::from_str(&asked).unwrap();
    assert_eq!(
        asked,
        serde_json::json!({
            "stream": "drv.w1.vm-qemu.actions",
            "kind": "Stream",
            "shards": 1,
            "replication_factor": 3,
            "retention": {"max_age_seconds": null, "max_size_bytes": null},
            "consistency": "Quorum",
            "delivery": "AtLeastOnce",
            "durable": true,
        })
    );
    assert!(request(&log.stream, &log.like, for_good, b"no").is_err());

    let token = token_file("log");
    let (port, server) = serve_once(b"HTTP/1.1 404 Not Found\r\n\r\n");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    let error = cp.make_log(&log).unwrap_err();
    assert!(error.contains("run fx cluster init first"), "{error}");
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    let line = "GET /v1/tenants/cluster/namespaces/default/streams/obs.vm-qemu HTTP/1.1\r\n";
    assert!(request.starts_with(line), "{request}");
}

#[test]
fn a_refused_rule_writes_no_grouping_and_a_refused_grouping_says_so() {
    let mut g = FakeGrants {
        refuse_rules: true,
        ..FakeGrants::default()
    };
    let e = grant(&mut g, &NodeGrant::new("iss", "store-3")).unwrap_err();
    assert!(e.contains("rbac.policy.manage over what it grants"), "{e}");
    assert!(g.sent.is_empty());

    let mut g = FakeGrants {
        refuse_groupings: true,
        ..FakeGrants::default()
    };
    let e = grant(&mut g, &NodeGrant::new("iss", "store-3")).unwrap_err();
    assert!(
        e.contains("rbac.assignment.manage over what it grants"),
        "{e}"
    );
    assert!(e.contains("node.manage over node:store-3 for role:node-store-3 was written"));
    assert_eq!(g.sent.len(), 1);
}

/// The rule is written through the leader, and the member that fx asks may apply
/// it a moment after it answered.
#[test]
fn a_grouping_waits_for_the_member_that_has_not_seen_its_rule() {
    let mut g = FakeGrants {
        behind: 3,
        ..FakeGrants::default()
    };
    grant(&mut g, &NodeGrant::new("iss", "store-3")).unwrap();
    assert_eq!((g.behind, g.sent.len()), (0, 2));
}

#[test]
fn an_add_means_what_felix_says() {
    assert_eq!(added(204, b"", "rbac.policy.manage"), Ok(()));
    assert!(
        added(403, b"", "rbac.policy.manage")
            .unwrap_err()
            .contains("rbac.policy.manage")
    );
    assert!(
        added(401, b"", "rbac.assignment.manage")
            .unwrap_err()
            .contains("rbac.assignment.manage")
    );
    assert!(
        added(404, b"", "rbac.policy.manage")
            .unwrap_err()
            .contains("tenant")
    );
    assert!(
        added(500, b"no\x1b", "rbac.policy.manage")
            .unwrap_err()
            .contains("500")
    );
}

#[test]
fn the_preview_names_the_grant_and_what_a_run_needs() {
    let g = [NodeGrant::new("iss", "store-3")];
    let none = preview_grant(&g, None);
    assert!(none.contains("needs --control-plane") && none.contains("makes no token"));
    let token = token_file("preview");
    let with = preview_grant(&g, Some(&conn(7443, &token)));
    assert!(with.contains("localhost:7443 in tenant cluster"));
    assert!(with.contains(
        "grant node.manage over node:store-3 to role:node-store-3, and role:node-store-3 to group:iss#node-store-3"
    ));
    assert_eq!(
        grant_text(&g),
        "granted node.manage over node:store-3 to role:node-store-3, and role:node-store-3 to \
         group:iss#node-store-3 at the control plane\n"
    );
    let j = with_grant_json(r#"{"done":"made token"}"#);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&j).unwrap()["grant"],
        "written"
    );
}

#[test]
fn a_grant_posts_the_rule_and_the_grouping() {
    let g = NodeGrant::new("iss", "store-3");
    let token = token_file("grant");
    let (port, server) = serve_once(b"HTTP/1.1 204 No Content\r\n\r\n");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert_eq!(cp.add_rule(&g.rules[0]), Ok(()));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/rbac/policies HTTP/1.1\r\n"));
    let body = request.rsplit("\r\n\r\n").next().unwrap();
    let sent: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(sent["subject"], "role:node-store-3");
    assert_eq!(sent["object"], "node:store-3");
    assert_eq!(sent["action"], "node.manage");

    let (port, server) = serve_once(b"HTTP/1.1 204 No Content\r\n\r\n");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert_eq!(cp.add_grouping(&g.grouping), Ok(()));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/rbac/groupings HTTP/1.1\r\n"));
    let body = request.rsplit("\r\n\r\n").next().unwrap();
    let sent: serde_json::Value = serde_json::from_str(body).unwrap();
    assert_eq!(sent["user"], "group:iss#node-store-3");
    assert_eq!(sent["role"], "role:node-store-3");

    let (port, server) = serve_once(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert!(
        cp.add_grouping(&g.grouping)
            .unwrap_err()
            .contains("rbac.assignment.manage")
    );
    server.join().unwrap();
}

#[test]
fn an_exchange_carries_the_assertion_and_a_refresh_no_bearer() {
    use crate::tokens::{Audience, Felix};
    let (port, server) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let mut minting = conn(port, Path::new("/nowhere"));
    minting.token_file = None;
    let mut cp = Https::new(&minting).unwrap();
    let answer = cp.exchange(b"aa.bb.cc", Audience::ControlPlane).unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 200 OK"));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/token/exchange HTTP/1.1\r\n"));
    assert!(request.contains("\r\nAuthorization: Bearer aa.bb.cc\r\n"));
    assert!(request.ends_with("\r\n\r\n{\"audience\":\"felix-controlplane\"}"));

    let (port, server) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
    let mut minting = conn(port, Path::new("/nowhere"));
    minting.token_file = None;
    let mut cp = Https::new(&minting).unwrap();
    cp.refresh(b"id.secret", Audience::Broker).unwrap();
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("POST /v1/tenants/cluster/token/refresh HTTP/1.1\r\n"));
    assert!(!request.contains("Authorization"));
    assert!(
        request
            .ends_with("\r\n\r\n{\"refresh_token\":\"id.secret\",\"audience\":\"felix-broker\"}")
    );
    // The calls that need a bearer refuse to go without one.
    assert!(cp.revoke("abc").unwrap_err().contains("--token-file"));
}

#[test]
fn a_control_plane_nobody_answers_on_was_never_sent_to() {
    use crate::tokens::{Audience, Felix};
    let gone = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = gone.local_addr().unwrap().port();
    drop(gone);
    let mut minting = conn(port, Path::new("/nowhere"));
    minting.token_file = None;
    let mut cp = Https::new(&minting).unwrap();
    let failed = cp.refresh(b"id.secret", Audience::Broker).unwrap_err();
    assert!(!failed.sent, "{failed:?}");
}

fn given(address: &str) -> Result<Option<CpConn>, String> {
    let given = [
        ("--control-plane", address.to_owned()),
        ("--tenant", "cluster".to_owned()),
        ("--token-file", "/t".to_owned()),
        ("--ca-file", "/ca.pem".to_owned()),
    ];
    settings(&given, &|_| None)
}

#[test]
fn the_control_plane_is_a_name_or_an_address() {
    for ok in [
        "cp.example:8443",
        "localhost:8443",
        "10.77.0.2:8443",
        "[fd00::11]:8443",
        "[::1]:8443",
    ] {
        assert_eq!(given(ok).unwrap().unwrap().address, ok);
    }
    for bad in [
        ":8443",
        "cp.example",
        "cp.example:port",
        "cp.example:70000",
        "fd00::11:8443",
        "[fd00::11]",
        "[10.77.0.2]:8443",
        "[fd00::11:8443",
        "[]:8443",
    ] {
        assert_eq!(
            given(bad).unwrap_err(),
            "--control-plane is host:port, the host a name or an address on its certificate (an \
             IPv6 address in brackets)",
            "{bad}"
        );
    }
}

#[test]
fn an_address_is_checked_against_the_certificates_addresses_and_a_name_against_its_names() {
    assert_eq!(
        server_name("10.77.0.2").unwrap(),
        ServerName::IpAddress(IpAddr::V4(Ipv4Addr::from([10, 77, 0, 2])))
    );
    assert_eq!(
        server_name("[fd00::11]").unwrap(),
        ServerName::IpAddress(IpAddr::V6(Ipv6Addr::from([0xfd00, 0, 0, 0, 0, 0, 0, 0x11])))
    );
    assert_eq!(
        server_name("cp.example").unwrap(),
        ServerName::try_from("cp.example").unwrap()
    );
    assert!(matches!(
        server_name("cp.example").unwrap(),
        ServerName::DnsName(_)
    ));
    for bad in ["[cp.example]", "fd00::11", "cp example", ""] {
        assert!(server_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn a_control_plane_by_address_is_verified_against_that_address() {
    // ip-server.pem names 127.0.0.1 and ::1, and no DNS name.
    let (port, server) = serve_once_as(
        "ip-server",
        b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\n{\"revoked\":1}",
    );
    let token = token_file("by-address");
    let mut c = conn(port, &token);
    c.address = format!("127.0.0.1:{port}");
    c.ca_file = testdata("ip-ca.pem");
    let mut cp = Https::new(&c).unwrap();
    assert_eq!(cp.revoke("abc123"), Ok(Revoked::Ended(1)));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.contains(&format!("\r\nHost: 127.0.0.1:{port}\r\n")));
}

#[test]
fn an_address_the_certificate_does_not_name_is_refused() {
    // server.pem names localhost alone: by its address it is refused, and
    // nothing is sent.
    let (port, _server) = serve_once(b"HTTP/1.1 200 OK\r\n\r\n{\"revoked\":0}");
    let token = token_file("not-named");
    let mut c = conn(port, &token);
    c.address = format!("127.0.0.1:{port}");
    let cp = Https::new(&c).unwrap();
    let failed = cp.send("POST", "/", None, b"{}").unwrap_err();
    assert!(!failed.sent, "{failed:?}");
    assert!(
        failed.message.contains("TLS handshake"),
        "{}",
        failed.message
    );
    assert!(
        failed.message.contains("not valid for"),
        "{}",
        failed.message
    );

    // And a certificate that names only addresses is refused by a name.
    let (port, _server) = serve_once_as("ip-server", b"HTTP/1.1 200 OK\r\n\r\n{\"revoked\":0}");
    let mut c = conn(port, &token);
    c.ca_file = testdata("ip-ca.pem");
    let failed = Https::new(&c)
        .unwrap()
        .send("POST", "/", None, b"{}")
        .unwrap_err();
    assert!(
        !failed.sent && failed.message.contains("not valid for"),
        "{failed:?}"
    );
}

#[test]
fn an_ipv6_address_is_checked_against_the_certificates_ipv6_addresses() {
    // No socket: IPv6 may not be up where the tests run. The verifier fx's
    // connection uses, with the name fx gives it.
    use rustls::client::danger::ServerCertVerifier as _;
    let roots = felix_client::root_store_from_pem_file(testdata("ip-ca.pem")).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .unwrap();
    let leaf = CertificateDer::from_pem_file(testdata("ip-server.pem")).unwrap();
    let now = rustls_pki_types::UnixTime::now();
    let check =
        |host: &str| verifier.verify_server_cert(&leaf, &[], &server_name(host).unwrap(), &[], now);
    assert!(check("[::1]").is_ok());
    assert!(check("127.0.0.1").is_ok());
    assert!(check("[::2]").is_err());
    assert!(check("[fd00::11]").is_err());
    assert!(check("127.0.0.2").is_err());
}

#[test]
fn a_fleet_feature_is_turned_on_by_its_name() {
    let file = token_file("feature");
    let (port, server) = serve_once(b"HTTP/1.1 200 OK\r\n\r\n{\"enabled\":true}");
    let mut cp = Https::new(&conn(port, &file)).unwrap();
    cp.finalize("publisher_principal").unwrap();
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    let line = "POST /v1/fleet/features/publisher_principal/finalize HTTP/1.1\r\n";
    assert!(request.starts_with(line), "{request}");
    assert!(request.contains("Authorization: Bearer operator-token\r\n"));

    let (port, _server) = serve_once(b"HTTP/1.1 409 Conflict\r\n\r\nno broker is serving");
    let mut cp = Https::new(&conn(port, &file)).unwrap();
    let error = cp.finalize("publisher_principal").unwrap_err();
    assert!(error.contains("409: no broker is serving"), "{error}");
}

#[test]
fn a_rule_is_removed_by_one_delete_naming_it_whole() {
    let (port, server) = serve_once(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
    let token = token_file("delete");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    let rule = Policy {
        subject: "role:web".to_owned(),
        object: "stream:cluster/system.sys/ask.vm.create=web-.*".to_owned(),
        action: "stream.publish".to_owned(),
    };
    assert_eq!(Rbac::remove(&mut cp, &rule), Ok(()));
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("DELETE /v1/tenants/cluster/rbac/policies HTTP/1.1\r\n"));
    assert!(request.contains("\r\nAuthorization: Bearer operator-token\r\n"));
    assert!(request.ends_with(
        "\r\n\r\n{\"action\":\"stream.publish\",\"object\":\"stream:cluster/system.sys/ask.vm.create=web-.*\",\"subject\":\"role:web\"}"
    ));
}

#[test]
fn the_rules_are_read_whole_with_no_page() {
    let (port, server) = serve_once(
        b"HTTP/1.1 200 OK\r\nContent-Length: 69\r\nConnection: close\r\n\r\n[{\"subject\":\"role:a\",\"object\":\"tenant:cluster\",\"action\":\"rbac.view\"}]",
    );
    let token = token_file("list");
    let mut cp = Https::new(&conn(port, &token)).unwrap();
    assert_eq!(
        Rbac::rules(&mut cp),
        Ok(vec![Policy {
            subject: "role:a".to_owned(),
            object: "tenant:cluster".to_owned(),
            action: "rbac.view".to_owned(),
        }])
    );
    let request = String::from_utf8(server.join().unwrap()).unwrap();
    assert!(request.starts_with("GET /v1/tenants/cluster/rbac/policies HTTP/1.1\r\n"));
}

#[test]
fn rbac_answers_say_who_may_change_rules() {
    assert_eq!(rbac_answer(204, b"", "add a rule"), Ok(Vec::new()));
    assert_eq!(rbac_answer(200, b"[]", "list"), Ok(b"[]".to_vec()));
    let refused = rbac_answer(403, b"insufficient scope", "add a rule").unwrap_err();
    assert!(refused.contains("only an operator may"));
    assert!(refused.contains("fx cluster token --audience controlplane"));
    assert!(
        rbac_answer(401, b"", "add a rule")
            .unwrap_err()
            .contains("ran out")
    );
    assert!(
        rbac_answer(404, b"", "remove a rule")
            .unwrap_err()
            .contains("no such rule")
    );
    let odd = rbac_answer(500, b"bad\x1b[2J", "add a rule").unwrap_err();
    assert!(odd.contains("500") && !odd.contains('\u{1b}'));
}

#[test]
fn listings_are_read_or_refused_whole() {
    assert_eq!(
        groupings_of(br#"[{"user":"abc","role":"role:web"}]"#),
        Ok(vec![Grouping {
            user: "abc".to_owned(),
            role: "role:web".to_owned(),
        }])
    );
    assert!(groupings_of(br#"[{"user":"abc"}]"#).is_err());
    assert!(rules_of(br#"{"items":[]}"#).is_err());
    assert!(rules_of(br#"[{"subject":"a","object":"b"}]"#).is_err());
    assert_eq!(rules_of(b"[]"), Ok(Vec::new()));
}

#[test]
fn what_the_services_keep_is_kept_as_their_documents_say() {
    let made = |name: &str, what: What, like: &str| -> serde_json::Value {
        serde_json::from_str(&request(name, "like", what, like.as_bytes()).unwrap()).unwrap()
    };
    let stream = r#"{"tenant_id":"cluster","namespace":"system","stream":"obs.vm-qemu","kind":"Stream","shards":1,"replication_factor":3,"retention":{"max_age_seconds":null,"max_size_bytes":null},"consistency":"Quorum","delivery":"AtLeastOnce","durable":true,"routing":"jump_hash","incarnation":7}"#;
    let hour = made(
        "plg.credentials.ask",
        What::Stream(Kept::Seconds(3600)),
        stream,
    );
    assert_eq!(hour["retention"]["max_age_seconds"], 3600);
    assert_eq!(
        (&hour["durable"], &hour["replication_factor"]),
        (&true.into(), &3.into())
    );

    // One copy, or Felix would wait for others that it doesn't have.
    let memory = made(
        "plg.vm.images.links.reply",
        What::Stream(Kept::InMemory(60)),
        stream,
    );
    assert_eq!(memory["retention"]["max_age_seconds"], 60);
    assert_eq!(
        (&memory["durable"], &memory["consistency"]),
        (&false.into(), &"Leader".into())
    );
    assert_eq!(memory["replication_factor"], 1);

    let cache = r#"{"tenant_id":"cluster","namespace":"system","cache":"chunks","display_name":"chunks","shards":1,"replication_factor":3,"consistency":"Quorum","incarnation":9}"#;
    assert_eq!(
        made("credentials", What::Cache, cache),
        serde_json::json!({
            "cache": "credentials",
            "display_name": "credentials",
            "shards": 1,
            "replication_factor": 3,
            "consistency": "Quorum",
        })
    );
}
