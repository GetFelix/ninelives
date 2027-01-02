//! Integration tests for `nl-web` local `*.localhost` dev mode, `--routes-file`
//! startup and live hot-reload, chunked VM upstream decoding, and 404/502/503
//! handling.

#![deny(unsafe_code)]
#![allow(
    deprecated,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nl_web_gateway::routes_file::{RoutesWatcher, load_routes_file, merge_vm_leases};
use nl_web_gateway::{Gateway, GatewayConfig, InMemoryCallLog};
use nl_web_routes::WebState;
use serde_json::json;

struct MockHttpServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl MockHttpServer {
    fn start(response: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        if let Ok(n) = stream.read(&mut buf) {
                            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                            seen_bg.lock().unwrap().push(req);
                            let _ = stream.write_all(response.as_bytes());
                            let _ = stream.flush();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            seen,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for MockHttpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

fn send_raw_http(addr: SocketAddr, request: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("response must have header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line.split(' ').nth(1).unwrap().parse().unwrap();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
        }
    }
    let body = raw[split + 4..].to_vec();
    (status, headers, body)
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn temp_dir(prefix: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn localhost_port_stripping_chunked_proxy_and_404_502_503_in_dev_mode() {
    let openbao = MockHttpServer::start(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/html\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n\
         7\r\nopenbao\r\n3\r\n-ui\r\n0\r\n\r\n",
    );
    let forgejo = MockHttpServer::start(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         Content-Length: 12\r\n\
         Connection: close\r\n\r\n\
         forgejo-home",
    );

    // Reserve and immediately drop a port so we have a deterministic unreachable address for 502.
    let dead_addr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };

    let tmp = temp_dir("nl-web-dev-mode");
    let routes_path = tmp.join("routes.json");
    let initial = json!({
        "routes": {
            "openbao.localhost": {
                "app": "openbao",
                "pages": {"to": "vault", "port": 8200},
                "who": "anyone",
                "recorded": false
            },
            "forgejo.localhost": {
                "app": "repo",
                "pages": {"to": "forgejo", "port": 3000},
                "who": "anyone",
                "recorded": false
            },
            "dead.localhost": {
                "app": "dead",
                "pages": {"to": "app", "port": 9000},
                "who": "anyone",
                "recorded": false
            },
            "booting.localhost": {
                "app": "booting",
                "pages": {"to": "app", "port": 9001},
                "who": "anyone",
                "recorded": false
            }
        },
        "vm_leases": {
            "openbao-vault:8200": openbao.addr.to_string(),
            "repo-forgejo:3000": forgejo.addr.to_string(),
            "dead-app:9000": dead_addr.to_string()
        }
    });
    fs::write(
        &routes_path,
        serde_json::to_string_pretty(&initial).unwrap(),
    )
    .unwrap();

    let snap = load_routes_file(&routes_path).unwrap();
    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(snap.state)),
        certs: Arc::new(nl_web_gateway::CertStore::new()),
        call_log: InMemoryCallLog::new(),
        session_key: None,
        jwks: None,
        sign_in_host: None,
        allow_http_origin: true,
        clock: None,
    });
    gw.set_dev_mode(true);
    gw.replace_vm_leases(snap.vm_leases);

    let handle = gw.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let gw_addr = handle.local_addr();

    // 1. Mixed-case *.localhost:8080 routes cleanly to OpenBao, decodes chunked body,
    //    preserves :8080 on Host/X-Forwarded-Host, sets x-forwarded-proto: http, and omits HSTS.
    let (st, hdrs, body) = send_raw_http(
        gw_addr,
        "GET /ui/ HTTP/1.1\r\nHost: OpenBao.Localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"openbao-ui");
    assert_eq!(header_val(&hdrs, "x-ninelives-recorded"), Some("false"));
    assert_eq!(header_val(&hdrs, "strict-transport-security"), None);
    let seen_bao = openbao.seen.lock().unwrap();
    assert_eq!(seen_bao.len(), 1);
    assert!(seen_bao[0].contains("host: openbao.localhost:8080\r\n"));
    assert!(seen_bao[0].contains("x-forwarded-host: openbao.localhost:8080\r\n"));
    assert!(seen_bao[0].contains("x-forwarded-proto: http\r\n"));

    // 2. Forgejo routes cleanly on forgejo.localhost:8080.
    let (st, _, body) = send_raw_http(
        gw_addr,
        "GET / HTTP/1.1\r\nHost: forgejo.localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"forgejo-home");

    // 3. Unknown host gets 404 listing active *.localhost hosts in dev mode.
    let (st, _, body) = send_raw_http(
        gw_addr,
        "GET / HTTP/1.1\r\nHost: unknown.localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 404);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("openbao.localhost"), "got: {text}");
    assert!(text.contains("forgejo.localhost"), "got: {text}");

    // 4. In production mode (dev_mode = false), 404 must NOT enumerate open hosts.
    gw.set_dev_mode(false);
    let (st, _, body) = send_raw_http(
        gw_addr,
        "GET / HTTP/1.1\r\nHost: unknown.localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 404);
    let prod_text = String::from_utf8_lossy(&body);
    assert!(
        !prod_text.contains("openbao.localhost"),
        "leaked hosts: {prod_text}"
    );
    gw.set_dev_mode(true);

    // 5. Unreachable VM backend returns 502 with Retry-After in dev mode.
    let (st, hdrs, _) = send_raw_http(
        gw_addr,
        "GET / HTTP/1.1\r\nHost: dead.localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 502);
    assert_eq!(header_val(&hdrs, "retry-after"), Some("2"));

    // 6. Unleased/booting VM returns 503 with Retry-After in dev mode.
    let (st, hdrs, body) = send_raw_http(
        gw_addr,
        "GET / HTTP/1.1\r\nHost: booting.localhost:8080\r\n\r\n",
    );
    assert_eq!(st, 503);
    assert_eq!(header_val(&hdrs, "retry-after"), Some("2"));
    assert!(String::from_utf8_lossy(&body).contains("booting"));

    handle.shutdown();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn routes_file_watcher_hot_reloads_and_survives_invalid_json() {
    let backend1 = MockHttpServer::start(
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\napp1",
    );
    let backend2 = MockHttpServer::start(
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\napp2",
    );

    let tmp = temp_dir("nl-web-hot-reload");
    let routes_path = tmp.join("routes.json");
    let v1 = json!({
        "routes": {
            "app1.localhost": {
                "app": "app1",
                "pages": {"to": "web", "port": 80},
                "who": "anyone",
                "recorded": false
            }
        },
        "vm_leases": {
            "app1-web:80": backend1.addr.to_string()
        }
    });
    fs::write(&routes_path, serde_json::to_string(&v1).unwrap()).unwrap();

    let snap = load_routes_file(&routes_path).unwrap();
    let gw = Gateway::new(GatewayConfig {
        state: Arc::new(RwLock::new(snap.state)),
        certs: Arc::new(nl_web_gateway::CertStore::new()),
        call_log: InMemoryCallLog::new(),
        session_key: None,
        jwks: None,
        sign_in_host: None,
        allow_http_origin: true,
        clock: None,
    });
    gw.set_dev_mode(true);
    let base_leases: BTreeMap<(String, u16), SocketAddr> = BTreeMap::new();
    gw.replace_vm_leases(merge_vm_leases(&base_leases, &snap.vm_leases));

    let watcher = RoutesWatcher::spawn(
        routes_path.clone(),
        Arc::clone(&gw),
        base_leases,
        Duration::from_millis(50),
    );
    let handle = gw.spawn_plain_app("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = handle.local_addr();

    // Initial route works, app2 is 404.
    let (st, _, body) = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: app1.localhost:8080\r\n\r\n");
    assert_eq!((st, body), (200, b"app1".to_vec()));
    let (st, _, _) = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: app2.localhost:8080\r\n\r\n");
    assert_eq!(st, 404);

    // Corrupt JSON write is ignored; app1 stays up.
    fs::write(&routes_path, "{ not valid json").unwrap();
    thread::sleep(Duration::from_millis(120));
    let (st, _, body) = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: app1.localhost:8080\r\n\r\n");
    assert_eq!((st, body), (200, b"app1".to_vec()));

    // Atomic update adds app2 and removes app1.
    let v2 = json!({
        "routes": {
            "app2.localhost": {
                "app": "app2",
                "pages": {"to": "web", "port": 8080},
                "who": "anyone",
                "recorded": false
            }
        },
        "vm_leases": {
            "app2-web:8080": backend2.addr.to_string()
        }
    });
    let tmp_file = routes_path.with_extension("json.tmp");
    fs::write(&tmp_file, serde_json::to_string(&v2).unwrap()).unwrap();
    fs::rename(&tmp_file, &routes_path).unwrap();

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let (st, _, body) =
            send_raw_http(addr, "GET / HTTP/1.1\r\nHost: app2.localhost:8080\r\n\r\n");
        if st == 200 && body == b"app2" {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "hot reload did not apply v2 in time"
        );
        thread::sleep(Duration::from_millis(50));
    }
    let (st, _, _) = send_raw_http(addr, "GET / HTTP/1.1\r\nHost: app1.localhost:8080\r\n\r\n");
    assert_eq!(st, 404);

    watcher.shutdown();
    handle.shutdown();
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn nl_web_binary_dev_http_cli_routes_requests_end_to_end() {
    let bin = env!("CARGO_BIN_EXE_nl-web");

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).starts_with("nl-web "));

    let backend = MockHttpServer::start(
        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello-nlwb",
    );

    // Pick a free ephemeral port for nl-web --dev-http.
    let free_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let listen_addr: SocketAddr = format!("127.0.0.1:{free_port}").parse().unwrap();

    let tmp = temp_dir("nl-web-bin");
    let routes_path = tmp.join("routes.json");
    let doc = json!({
        "routes": {
            "caddy.localhost": {
                "app": "web",
                "pages": {"to": "caddy", "port": 80},
                "who": "anyone",
                "recorded": false
            }
        },
        "vm_leases": {
            "web-caddy:80": backend.addr.to_string()
        }
    });
    fs::write(&routes_path, serde_json::to_string(&doc).unwrap()).unwrap();

    let mut child = Command::new(bin)
        .args([
            "--dev-http",
            &listen_addr.to_string(),
            "--routes-file",
            routes_path.to_str().unwrap(),
            "--reload-ms",
            "50",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Wait for nl-web to bind.
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut ready = false;
    while Instant::now() < deadline {
        if TcpStream::connect(listen_addr).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "nl-web did not start listening on {listen_addr}");

    let (st, hdrs, body) = send_raw_http(
        listen_addr,
        &format!("GET / HTTP/1.1\r\nHost: caddy.localhost:{free_port}\r\n\r\n"),
    );
    assert_eq!(st, 200);
    assert_eq!(body, b"hello-nlwb");
    assert_eq!(header_val(&hdrs, "x-ninelives-recorded"), Some("false"));

    let _ = child.kill();
    let _ = child.wait();
    let _ = fs::remove_dir_all(&tmp);
    // Keep WebState imported check quiet.
    assert!(WebState::new().is_empty());
}
