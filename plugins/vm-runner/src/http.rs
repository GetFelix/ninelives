//! Loopback HTTP/1.1 client for container health checks and `answers`
//! questions (`app-runner.md`, "The channel" & "In the guest").
//!
//! Connects exclusively to `127.0.0.1:<port>` inside the guest's shared network
//! namespace, enforces per-request deadlines and [`MAX_BODY_BYTES`], and sends
//! `Idempotency-Key` on questions.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream};
use std::time::{Duration, Instant};

use crate::channel::{MAX_BODY_BYTES, NotReason};

/// Maximum response header block accepted from a container.
const MAX_HEADER_BYTES: usize = 32 * 1024;

/// One HTTP request to a container on `127.0.0.1`.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub method: &'a str,
    pub port: u16,
    pub path: &'a str,
    pub idempotency_key: Option<&'a str>,
    pub content_type: Option<&'a str>,
    pub body: &'a [u8],
    pub timeout: Duration,
}

/// One bounded HTTP response from a container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

/// Performs a container HTTP GET health check (`200..300` = healthy).
pub fn health_check(port: u16, path: &str, timeout: Duration) -> bool {
    let req = Request {
        method: "GET",
        port,
        path,
        idempotency_key: None,
        content_type: None,
        body: &[],
        timeout,
    };
    matches!(send(&req), Ok(resp) if (200..300).contains(&resp.status))
}

/// Sends one HTTP/1.1 request to `127.0.0.1:<port>` with strict deadline and
/// response size caps.
pub fn send(req: &Request<'_>) -> Result<Response, NotReason> {
    let deadline = Instant::now()
        .checked_add(req.timeout)
        .unwrap_or_else(Instant::now);
    let addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, req.port));
    let mut stream = TcpStream::connect_timeout(&addr, req.timeout).map_err(|e| {
        if e.kind() == io::ErrorKind::TimedOut {
            NotReason::Timeout
        } else {
            NotReason::NoConnection
        }
    })?;
    let remain = || {
        let now = Instant::now();
        if now >= deadline {
            None
        } else {
            Some(deadline.saturating_duration_since(now))
        }
    };
    let Some(t) = remain() else {
        return Err(NotReason::Timeout);
    };
    let _ = stream.set_write_timeout(Some(t));
    let _ = stream.set_read_timeout(Some(t));

    // Reject CR/LF in header values to prevent header injection.
    let safe_hdr = |v: &str| !v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0);

    let mut head = String::with_capacity(256);
    head.push_str(req.method);
    head.push(' ');
    head.push_str(req.path);
    head.push_str(" HTTP/1.1\r\nHost: 127.0.0.1:");
    head.push_str(&req.port.to_string());
    head.push_str("\r\nConnection: close\r\n");
    if let Some(key) = req.idempotency_key.filter(|k| !k.is_empty() && safe_hdr(k)) {
        head.push_str("Idempotency-Key: ");
        head.push_str(key);
        head.push_str("\r\n");
    }
    if let Some(ct) = req.content_type.filter(|c| !c.is_empty() && safe_hdr(c)) {
        head.push_str("Content-Type: ");
        head.push_str(ct);
        head.push_str("\r\n");
    }
    if !req.body.is_empty() {
        head.push_str("Content-Length: ");
        head.push_str(&req.body.len().to_string());
        head.push_str("\r\n");
    }
    head.push_str("\r\n");

    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(req.body))
        .and_then(|()| stream.flush())
        .map_err(classify_io)?;

    let Some(t) = remain() else {
        return Err(NotReason::Timeout);
    };
    let _ = stream.set_read_timeout(Some(t));

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = read_bounded_line(&mut reader, &mut status_line, 4096).map_err(classify_io)?;
    if n == 0 {
        return Err(NotReason::NoConnection);
    }
    let status = parse_status(&status_line).ok_or(NotReason::NoConnection)?;

    let mut content_type = String::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_bytes = n;
    loop {
        let mut line = String::new();
        let read = read_bounded_line(&mut reader, &mut line, 8192).map_err(classify_io)?;
        if read == 0 {
            break;
        }
        header_bytes = header_bytes.saturating_add(read);
        if header_bytes > MAX_HEADER_BYTES {
            return Err(NotReason::TooLarge);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let v = v.trim();
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.to_owned();
            } else if k.eq_ignore_ascii_case("content-length") {
                content_length = v.parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let body = if chunked {
        read_chunked(&mut reader, MAX_BODY_BYTES)?
    } else if let Some(cl) = content_length {
        if cl > MAX_BODY_BYTES {
            return Err(NotReason::TooLarge);
        }
        let mut buf = vec![0u8; cl];
        reader.read_exact(&mut buf).map_err(classify_io)?;
        buf
    } else {
        read_until_eof(&mut reader, MAX_BODY_BYTES)?
    };

    Ok(Response {
        status,
        content_type,
        body,
    })
}

fn classify_io(e: io::Error) -> NotReason {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => NotReason::Timeout,
        _ => NotReason::NoConnection,
    }
}

fn parse_status(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

fn read_bounded_line<R: BufRead>(r: &mut R, out: &mut String, max: usize) -> io::Result<usize> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let avail = r.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|b| *b == b'\n') {
            let take = pos.saturating_add(1);
            if total.saturating_add(take) > max {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
            }
            buf.extend_from_slice(avail.get(..take).unwrap_or_default());
            r.consume(take);
            total = total.saturating_add(take);
            break;
        }
        let len = avail.len();
        if total.saturating_add(len) > max {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(avail);
        r.consume(len);
        total = total.saturating_add(len);
    }
    out.push_str(&String::from_utf8_lossy(&buf));
    Ok(total)
}

fn read_until_eof<R: Read>(r: &mut R, max: usize) -> Result<Vec<u8>, NotReason> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = r.read(&mut chunk).map_err(classify_io)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(n) > max {
            return Err(NotReason::TooLarge);
        }
        out.extend_from_slice(chunk.get(..n).unwrap_or_default());
    }
}

fn read_chunked<R: BufRead>(r: &mut R, max: usize) -> Result<Vec<u8>, NotReason> {
    let mut out = Vec::new();
    loop {
        let mut line = String::new();
        let n = read_bounded_line(r, &mut line, 1024).map_err(classify_io)?;
        if n == 0 {
            return Err(NotReason::NoConnection);
        }
        let hex = line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(hex, 16).map_err(|_| NotReason::NoConnection)?;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > max {
            return Err(NotReason::TooLarge);
        }
        let start = out.len();
        out.resize(start.saturating_add(size), 0);
        let dst = out.get_mut(start..).ok_or(NotReason::TooLarge)?;
        r.read_exact(dst).map_err(classify_io)?;
        let mut crlf = [0u8; 2];
        r.read_exact(&mut crlf).map_err(classify_io)?;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn health_check_and_question_proxy_work_against_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /healthz") {
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .unwrap();
                } else {
                    assert!(req.contains("Idempotency-Key: k-42"));
                    s.write_all(
                        b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\nB\r\n{\"done\":12}\r\n0\r\n\r\n",
                    )
                    .unwrap();
                }
            }
        });

        assert!(health_check(port, "/healthz", Duration::from_secs(2)));
        let resp = send(&Request {
            method: "POST",
            port,
            path: "/v1/run",
            idempotency_key: Some("k-42"),
            content_type: Some("application/json"),
            body: b"{\"a\":1}",
            timeout: Duration::from_secs(2),
        })
        .unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.content_type, "application/json");
        assert_eq!(resp.body, b"{\"done\":12}");
        srv.join().unwrap();
    }
}
