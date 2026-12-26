use std::time::Instant;

use tokio::net::TcpListener;

use super::*;

/// A port that answers every connection with `answer`, then closes it.
pub(crate) async fn answering(answer: String) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut asked = [0; 512];
            let n = stream.read(&mut asked).await.unwrap();
            assert!(asked[..n].starts_with(b"GET /metrics HTTP/1.0\r\n"));
            // The other side may have heard enough.
            let _ = stream.write_all(answer.as_bytes()).await;
        }
    });
    addr
}

pub(crate) fn ok(body: &str) -> String {
    let long = body.len();
    format!("HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {long}\r\n\r\n{body}")
}

async fn got(answer: String) -> Option<String> {
    text(answering(answer).await).await
}

#[tokio::test]
async fn a_whole_answer() {
    assert_eq!(got(ok("a 1\n")).await.as_deref(), Some("a 1\n"));
    let bare = "HTTP/1.0 200 OK\r\n\r\na 1\n\r\n\r\nb 2\n";
    let body = got(bare.to_owned()).await;
    assert_eq!(body.as_deref(), Some("a 1\n\r\n\r\nb 2\n"));
}

#[tokio::test]
async fn what_is_not_taken() {
    let most = "x".repeat(MAX);
    for answer in [
        String::new(),
        "felix_up 1\n".to_owned(),
        ok("a 1\n").replace("200", "500"),
        ok("a 1\n").replace("200", "2000"),
        ok("a 12").replace("a 12", "a 1"),
        ok("a 1\n").replace("HTTP", "SSH"),
        "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\na 1\n\r\n0\r\n\r\n".to_owned(),
        "HTTP/1.1 200 OK\r\na 1\n".to_owned(),
        ok(&most),
    ] {
        let start: String = answer.chars().take(60).collect();
        assert_eq!(got(answer).await, None, "{start}");
    }
}

#[tokio::test]
async fn a_port_that_nobody_has() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert_eq!(text(addr).await, None);
}

#[tokio::test]
async fn a_port_that_never_ends() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let start = Instant::now();
    assert_eq!(text(addr).await, None);
    assert!(start.elapsed() < WITHIN * 3);
}
