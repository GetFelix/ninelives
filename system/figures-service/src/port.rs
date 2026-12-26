//! A service's metrics port on loopback.

use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// The most text that is read from a port.
const MAX: usize = 1 << 20;
/// How long a port may take for all of it.
const WITHIN: Duration = Duration::from_secs(2);

/// The text at `addr`, or `None` when it doesn't answer in time, with a 200 and
/// in whole.
pub async fn text(addr: SocketAddr) -> Option<String> {
    tokio::time::timeout(WITHIN, fetch(addr)).await.ok()?
}

async fn fetch(addr: SocketAddr) -> Option<String> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    // 1.0, so that the answer has no chunks and ends with the connection.
    let ask = format!("GET /metrics HTTP/1.0\r\nHost: {addr}\r\nAccept: text/plain\r\n\r\n");
    stream.write_all(ask.as_bytes()).await.ok()?;
    let mut raw = Vec::new();
    // One more than allowed, to tell a long answer from one that just fits.
    let most = u64::try_from(MAX).ok()?.checked_add(1)?;
    stream.take(most).read_to_end(&mut raw).await.ok()?;
    match raw.len() <= MAX {
        true => body(&raw),
        false => None,
    }
}

/// The body of a whole answer with status 200.
fn body(raw: &[u8]) -> Option<String> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, body) = raw.split_at_checked(end)?;
    let body = body.get(4..)?;
    let head = std::str::from_utf8(head).ok()?;
    let mut lines = head.split("\r\n");
    let mut status = lines.next()?.split(' ');
    if !status.next()?.starts_with("HTTP/1.") || status.next()? != "200" {
        return None;
    }
    for line in lines {
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") && value.parse() != Ok(body.len()) {
            return None;
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return None;
        }
    }
    Some(String::from_utf8_lossy(body).into_owned())
}

#[cfg(test)]
pub(crate) mod tests;
