//! The metrics port (figures.md, "Where the figures come from"): each
//! running VM's slot, vCPUs, disk and network bytes, as text that
//! `nl-figures` reads every 10 seconds on loopback. One answer per
//! connection, `GET /metrics` only, over HTTP/1.0 so the body ends with the
//! connection.

use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::qemu::Figures;

/// The names, each with a label `vm`, as `nl-figures` reads them
/// (figures-service's `reader::driver`).
pub const SLOT: &str = "nl_vm_slot";
pub const VCPUS: &str = "nl_vm_vcpus";
pub const READ: &str = "nl_vm_disk_read_bytes_total";
pub const WRITTEN: &str = "nl_vm_disk_written_bytes_total";
pub const IN: &str = "nl_vm_network_in_bytes_total";
pub const OUT: &str = "nl_vm_network_out_bytes_total";

/// The most a request may be: a request line and a few headers.
const MAX_ASK: usize = 4096;
/// How long a reader may take to ask, and to take the answer.
const WITHIN: Duration = Duration::from_secs(5);
/// Answers at once: the one reader, and room for a second while one is slow.
const AT_ONCE: usize = 2;

/// The text of `figures`, one sample per line. A VM's name is checked by
/// the spec, so it needs no escaping in a label.
#[must_use]
pub fn render(figures: &[Figures]) -> String {
    let mut out = String::new();
    let mut gauge = |name: &str, kind: &str, values: &[(&str, u64)]| {
        let _ = writeln!(out, "# TYPE {name} {kind}");
        for (vm, value) in values {
            let _ = writeln!(out, "{name}{{vm=\"{vm}\"}} {value}");
        }
    };
    let each = |f: &dyn Fn(&Figures) -> Option<u64>| -> Vec<(&str, u64)> {
        figures
            .iter()
            .filter_map(|v| f(v).map(|n| (v.vm.as_str(), n)))
            .collect()
    };
    gauge(SLOT, "gauge", &each(&|v| Some(u64::from(v.slot))));
    gauge(VCPUS, "gauge", &each(&|v| v.vcpus.map(u64::from)));
    gauge(READ, "counter", &each(&|v| v.disks.map(|d| d.0)));
    gauge(WRITTEN, "counter", &each(&|v| v.disks.map(|d| d.1)));
    gauge(IN, "counter", &each(&|v| v.network.map(|n| n.0)));
    gauge(OUT, "counter", &each(&|v| v.network.map(|n| n.1)));
    out
}

/// What a request is: the figures, or anything else.
#[derive(Debug, PartialEq, Eq)]
pub enum Ask {
    Metrics,
    Other,
}

/// Reads a whole request head from `head`, which ends at its blank line.
#[must_use]
pub fn ask(head: &[u8]) -> Ask {
    let Some(line) = head.split(|b| *b == b'\n').next() else {
        return Ask::Other;
    };
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.split(|b| *b == b' ');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(b"GET"), Some(b"/metrics"), Some(v), None) if v.starts_with(b"HTTP/1.") => {
            Ask::Metrics
        }
        _ => Ask::Other,
    }
}

/// The answer to `ask`, whole.
#[must_use]
pub fn answer(ask: &Ask, body: &str) -> Vec<u8> {
    match ask {
        Ask::Metrics => format!(
            "HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
        Ask::Other => b"HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
    }
}

/// Serves the port at `addr`, which is on loopback, with what `figures`
/// gives at each request. Returns only if it can't listen.
pub async fn serve<F, Fut>(addr: SocketAddr, figures: F) -> std::io::Result<()>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Vec<Figures>> + Send,
{
    let listener = TcpListener::bind(addr).await?;
    let figures = Arc::new(figures);
    let room = Arc::new(Semaphore::new(AT_ONCE));
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            // Out of descriptors, say, which lasts longer than a moment.
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        // Past the room, a connection is closed unanswered: the reader
        // counts the port down for that round, which says enough.
        let Ok(permit) = room.clone().try_acquire_owned() else {
            continue;
        };
        let figures = figures.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(WITHIN, async {
                let head = read_head(&mut stream).await?;
                let ask = ask(&head);
                let body = match ask {
                    Ask::Metrics => render(&figures().await),
                    Ask::Other => String::new(),
                };
                stream.write_all(&answer(&ask, &body)).await?;
                stream.shutdown().await
            })
            .await;
        });
    }
}

/// The request's head, up to its blank line, or an error past [`MAX_ASK`].
async fn read_head(stream: &mut tokio::net::TcpStream) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut buf = [0u8; 512];
    loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(head);
        }
        head.extend_from_slice(buf.get(..n).unwrap_or_default());
        if head.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(head);
        }
        if head.len() > MAX_ASK {
            return Err(std::io::Error::other("a request head over 4 KiB"));
        }
    }
}

/// Where a tap's counters are.
#[must_use]
pub fn sys_net() -> PathBuf {
    PathBuf::from("/sys/class/net")
}

#[cfg(test)]
mod tests;
