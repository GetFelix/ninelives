#![allow(clippy::unwrap_used)]

use super::*;

fn web() -> Figures {
    Figures {
        vm: "web-1".to_owned(),
        slot: 4,
        vcpus: Some(2),
        disks: Some((1024, 200)),
        network: Some((300, 40)),
    }
}

/// The text `nl-figures` reads: each name with a label `vm`, and a VM with
/// a figure missing left out of that name alone.
#[test]
fn the_text_has_each_vms_figures_by_name() {
    let adopted = Figures {
        vm: "db".to_owned(),
        slot: 7,
        vcpus: None,
        disks: None,
        network: None,
    };
    let text = render(&[web(), adopted]);
    for line in [
        "nl_vm_slot{vm=\"web-1\"} 4",
        "nl_vm_slot{vm=\"db\"} 7",
        "nl_vm_vcpus{vm=\"web-1\"} 2",
        "nl_vm_disk_read_bytes_total{vm=\"web-1\"} 1024",
        "nl_vm_disk_written_bytes_total{vm=\"web-1\"} 200",
        "nl_vm_network_in_bytes_total{vm=\"web-1\"} 300",
        "nl_vm_network_out_bytes_total{vm=\"web-1\"} 40",
        "# TYPE nl_vm_disk_read_bytes_total counter",
    ] {
        assert!(text.lines().any(|l| l == line), "{line}\n{text}");
    }
    assert!(!text.contains("vcpus{vm=\"db\"}"), "{text}");
    assert!(!text.contains("bytes_total{vm=\"db\"}"), "{text}");
    assert!(render(&[]).lines().all(|l| l.starts_with("# TYPE")));
}

#[test]
fn only_get_metrics_is_answered() {
    assert_eq!(
        ask(b"GET /metrics HTTP/1.0\r\nHost: x\r\n\r\n"),
        Ask::Metrics
    );
    assert_eq!(ask(b"GET /metrics HTTP/1.1\r\n\r\n"), Ask::Metrics);
    for other in [
        &b"POST /metrics HTTP/1.0\r\n\r\n"[..],
        b"GET / HTTP/1.0\r\n\r\n",
        b"GET /metrics\r\n\r\n",
        b"GET /metrics HTTP/1.0 x\r\n\r\n",
        b"",
    ] {
        assert_eq!(ask(other), Ask::Other);
    }
    let whole = String::from_utf8(answer(&Ask::Metrics, "a 1\n")).unwrap();
    assert!(whole.starts_with("HTTP/1.0 200 OK\r\n"), "{whole}");
    assert!(whole.ends_with("\r\n\r\na 1\n"), "{whole}");
    assert!(whole.contains("Content-Length: 4\r\n"));
    let none = String::from_utf8(answer(&Ask::Other, "")).unwrap();
    assert!(none.starts_with("HTTP/1.0 404"));
}

/// Over a real socket, as `nl-figures` asks: HTTP/1.0, the body to the end.
#[tokio::test]
async fn the_port_answers_over_tcp() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    // A free port on loopback, then let go for the server to take.
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    tokio::spawn(serve(addr, || async { vec![web()] }));
    let mut tries = 0;
    let mut stream = loop {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => break s,
            Err(_) if tries < 100 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(e) => panic!("{e}"),
        }
    };
    stream
        .write_all(b"GET /metrics HTTP/1.0\r\nHost: 127.0.0.1\r\nAccept: text/plain\r\n\r\n")
        .await
        .unwrap();
    let mut got = String::new();
    stream.read_to_string(&mut got).await.unwrap();
    assert!(got.starts_with("HTTP/1.0 200 OK"), "{got}");
    assert!(got.contains("nl_vm_slot{vm=\"web-1\"} 4\n"), "{got}");
}
