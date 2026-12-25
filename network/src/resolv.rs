//! `/run/resolv/resolv.conf` (network.md): the DNS servers of one lease,
//! as `nameserver` lines and nothing else, written whole by a rename so a
//! reader never sees half a file.

#[cfg(test)]
mod tests;

use std::fs;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;

/// The file's contents for `dns`: at most three servers, no search list,
/// no options.
pub fn render(dns: &[Ipv4Addr]) -> String {
    let mut s =
        String::from("# nl-network: the DNS servers of the lease whose default route wins\n");
    for d in dns.iter().take(crate::wire::MAX_DNS) {
        s.push_str("nameserver ");
        s.push_str(&d.to_string());
        s.push('\n');
    }
    s
}

/// Writes `contents` to `path` through a temporary file beside it, synced,
/// then renamed over.
pub fn write(path: &Path, contents: &str) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = Path::new(&tmp);
    {
        let mut f = fs::File::create(tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(tmp, path)
}
