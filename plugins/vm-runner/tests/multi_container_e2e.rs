//! Multi-container (PostgreSQL + web application) description, volume safety
//! (R3), secret isolation, HTTP health check, and restart-backoff E2E tests
//! for `nl-runner` (#508).

#![deny(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::FileExt;
use std::thread;
use std::time::Duration;

use nl_runner::blank::{SPAN, is_blank};
use nl_runner::description::Description;
use nl_runner::http::{Request, health_check, send};
use nl_runner::plan::{DEVICES, Mount, READ_ONLY, plan};
use nl_runner::restart::{Next, Restarts};

const POSTGRES_WEB_APP: &str = r#"{
  "format": 1,
  "containers": [
    {
      "name": "postgres",
      "disk": "c0",
      "args": ["docker-entrypoint.sh", "postgres"],
      "env": {
        "POSTGRES_DB": "notes",
        "POSTGRES_USER": "notes",
        "POSTGRES_PASSWORD_FILE": "/run/secrets/db-password"
      },
      "user": "postgres",
      "dir": "/var/lib/postgresql",
      "volumes": {
        "pgdata": "/var/lib/postgresql/data"
      }
    },
    {
      "name": "web",
      "disk": "c1",
      "args": ["/usr/local/bin/notes-web", "--listen", "0.0.0.0:8080"],
      "env": {
        "DATABASE_HOST": "127.0.0.1",
        "DATABASE_PORT": "5432",
        "DATABASE_PASSWORD_FILE": "/run/secrets/db-password"
      },
      "user": "1000:1000",
      "dir": "/srv/web",
      "volumes": {
        "uploads": "/var/lib/notes/uploads"
      },
      "check": {
        "http": 8080,
        "path": "/healthz",
        "every_s": 10
      }
    }
  ],
  "volumes": ["pgdata", "uploads"],
  "generate": [
    {
      "name": "db-password",
      "bytes": 32,
      "file": "/run/secrets/db-password",
      "for": ["postgres", "web"]
    },
    {
      "name": "web-cookie-key",
      "bytes": 32,
      "file": "/run/secrets/cookie-key",
      "for": ["web"]
    }
  ],
  "answers": [
    {
      "what": "web/status@1",
      "container": "web",
      "method": "GET",
      "port": 8080,
      "path": "/healthz",
      "within_ms": 2000
    },
    {
      "what": "web/note@1",
      "container": "web",
      "method": "POST",
      "port": 8080,
      "path": "/api/notes/{key}",
      "within_ms": 5000
    }
  ]
}"#;

#[test]
fn postgres_and_web_app_description_plan_isolates_volumes_and_secrets() {
    // Pad as the VM driver's description disk does (zeros after canonical JSON).
    let mut disk = POSTGRES_WEB_APP.as_bytes().to_vec();
    disk.resize(16 * 1024, 0);
    let desc = Description::read(&disk).unwrap();
    assert_eq!(desc.containers.len(), 2);
    assert_eq!(desc.serials(), ["c0", "c1", "v-pgdata", "v-uploads"]);

    let p = plan(&desc);
    assert_eq!(
        p.mounts,
        vec![
            Mount::Image {
                device: "/dev/disk/by-id/virtio-c0".into(),
                at: "/run/nl/images/postgres".into(),
            },
            Mount::Image {
                device: "/dev/disk/by-id/virtio-c1".into(),
                at: "/run/nl/images/web".into(),
            },
            Mount::Volume {
                device: "/dev/disk/by-id/virtio-v-pgdata".into(),
                at: "/run/nl/volumes/pgdata".into(),
            },
            Mount::Volume {
                device: "/dev/disk/by-id/virtio-v-uploads".into(),
                at: "/run/nl/volumes/uploads".into(),
            },
        ]
    );

    // Generated values live beside the first volume's `data` dir, outside every
    // container's volume mount, and are only bound read-only into listed `for`
    // containers.
    let pg = &p.launches[0];
    let web = &p.launches[1];
    assert_eq!(pg.name, "postgres");
    assert_eq!(web.name, "web");
    assert!(pg.no_new_privs);
    assert!(web.no_new_privs);

    assert!(
        pg.binds
            .iter()
            .any(|b| b.to == "/var/lib/postgresql/data" && !b.read_only)
    );
    assert!(
        pg.binds
            .iter()
            .any(|b| b.to == "/run/secrets/db-password" && b.read_only)
    );
    assert!(
        !pg.binds.iter().any(|b| b.to == "/run/secrets/cookie-key"),
        "web-only secret must not be bound into postgres"
    );
    assert!(
        web.binds
            .iter()
            .any(|b| b.to == "/run/secrets/db-password" && b.read_only)
    );
    assert!(
        web.binds
            .iter()
            .any(|b| b.to == "/run/secrets/cookie-key" && b.read_only)
    );
    assert!(
        !web.binds
            .iter()
            .any(|b| b.from.contains("/volumes/pgdata/data")),
        "web must not mount postgres data volume"
    );

    // R8: no virtio-serial or block devices in container /dev, /sys & /proc/sys RO.
    assert!(
        !DEVICES
            .iter()
            .any(|d| d.contains("vport") || d.contains("vd"))
    );
    assert!(READ_ONLY.contains(&"/sys"));
    assert!(READ_ONLY.contains(&"/proc/sys"));
}

#[test]
fn non_blank_volume_is_never_formatted_r3() {
    struct MemVol(Vec<u8>);
    impl FileExt for MemVol {
        fn read_at(&self, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
            let start = usize::try_from(offset).unwrap_or(self.0.len());
            let avail = self.0.get(start..).unwrap_or(&[]);
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            Ok(n)
        }
        fn write_at(&self, _buf: &[u8], _offset: u64) -> std::io::Result<usize> {
            Err(std::io::Error::other("read-only test volume"))
        }
    }

    let len = usize::try_from(SPAN * 3).unwrap();
    let blank_vol = MemVol(vec![0u8; len]);
    assert!(is_blank(&blank_vol, len as u64).unwrap());

    // Single non-zero byte in first MiB -> refused as non-blank (R3).
    let mut dirty_start = vec![0u8; len];
    dirty_start[1024] = 0x53;
    assert!(!is_blank(&MemVol(dirty_start), len as u64).unwrap());

    // Single non-zero byte in last MiB -> refused as non-blank (R3).
    let mut dirty_end = vec![0u8; len];
    dirty_end[len - 512] = 0xEF;
    assert!(!is_blank(&MemVol(dirty_end), len as u64).unwrap());
}

#[test]
fn loopback_http_health_check_and_idempotent_answer_route_work_end_to_end() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        // 1. First health check returns 503 (starting up), second returns 200 (well).
        for (idx, status_line, body) in [
            (0, "HTTP/1.1 503 Service Unavailable", r#"{"ready":false}"#),
            (1, "HTTP/1.1 200 OK", r#"{"ready":true}"#),
            (2, "HTTP/1.1 201 Created", r#"{"saved":"note-42"}"#),
        ] {
            let (mut conn, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 2048];
            let n = conn.read(&mut req_buf).unwrap();
            let text = String::from_utf8_lossy(&req_buf[..n]);
            if idx == 2 {
                assert!(text.starts_with("POST /api/notes/note-42 HTTP/1.1\r\n"));
                assert!(text.contains("Idempotency-Key: call-9#1\r\n"));
            }
            let resp = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            conn.write_all(resp.as_bytes()).unwrap();
        }
    });

    assert!(!health_check(port, "/healthz", Duration::from_secs(2)));
    assert!(health_check(port, "/healthz", Duration::from_secs(2)));

    let resp = send(&Request {
        method: "POST",
        port,
        path: "/api/notes/note-42",
        idempotency_key: Some("call-9#1"),
        content_type: Some("application/json"),
        body: br#"{"text":"hello"}"#,
        timeout: Duration::from_secs(2),
    })
    .unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(resp.content_type, "application/json");
    assert_eq!(resp.body, br#"{"saved":"note-42"}"#);

    server.join().unwrap();

    // Verify crash-loop backoff hits Failed on 5th crash in 10 minutes.
    let mut restarts = Restarts::new();
    assert_eq!(restarts.ended(1_000), Next::StartIn(1_000));
    assert_eq!(restarts.ended(5_000), Next::StartIn(2_000));
    assert_eq!(restarts.ended(10_000), Next::StartIn(4_000));
    assert_eq!(restarts.ended(20_000), Next::StartIn(8_000));
    assert_eq!(restarts.ended(30_000), Next::Failed);
    assert!(restarts.failed());
}
