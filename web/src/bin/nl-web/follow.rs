//! Admission's decisions, read from the start of its output stream and then
//! as they come, opening and closing the gateway's addresses.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, Instant};

use felixd_core::output;
use nl_web::opened::{Addresses, Change};
use nl_web::serve::Gateway;
use nl_web::site::Site;

use crate::felix::Felix;
use crate::say;

/// How long to wait when there is nothing new, and before trying a missing
/// site again.
const QUIET: Duration = Duration::from_secs(1);
const SITES_AGAIN: Duration = Duration::from_secs(30);

pub(crate) fn follow(felix: &Felix, gateway: &Gateway<'_, Felix>, sites: &Path) {
    let mut addresses = Addresses::default();
    let mut next = 0;
    // Open with calls but without their files, until the tar is there.
    let mut missing: BTreeSet<String> = BTreeSet::new();
    let mut tried = Instant::now();
    loop {
        let page = match felix.decisions(next) {
            Ok(page) => page,
            Err(why) => {
                say(&format!("reading admission's decisions at {next}: {why:#}"));
                std::thread::sleep(QUIET);
                continue;
            }
        };
        let none = page.records.is_empty();
        for (offset, payload) in page.records {
            next = offset.saturating_add(1);
            let Ok(output::Record::Output(_, addressed)) = output::decode(&payload) else {
                continue;
            };
            match addresses.decided(addressed.payload) {
                Some(Change::Opened(host)) => {
                    missing.remove(&host);
                    if !open(gateway, &addresses, &host, sites) {
                        missing.insert(host);
                    }
                }
                Some(Change::Closed(host)) => {
                    missing.remove(&host);
                    gateway.close(&host);
                }
                Some(Change::Unread { host, why }) => {
                    missing.remove(&host);
                    gateway.close(&host);
                    say(&format!(
                        "{host} is kept closed: its address doesn't read here: {why}"
                    ));
                }
                None => {}
            }
        }
        next = next.max(page.next);
        if tried.elapsed() > SITES_AGAIN {
            tried = Instant::now();
            missing.retain(|host| !open(gateway, &addresses, host, sites));
        }
        if none {
            std::thread::sleep(QUIET);
        }
    }
}

/// Opens `host` as admission let it, with its site if the tar is here and is
/// the one it names. `false` when the site isn't (yet).
fn open(gateway: &Gateway<'_, Felix>, addresses: &Addresses, host: &str, sites: &Path) -> bool {
    let Some(opened) = addresses.get(host) else {
        return true;
    };
    let Some(hash) = &opened.site else {
        gateway.open(opened.address.clone(), None);
        return true;
    };
    let hex = hash.strip_prefix("sha256:").unwrap_or_default();
    let site = std::fs::read(sites.join(format!("{hex}.tar")))
        .map_err(|e| e.to_string())
        .and_then(|tar| Site::fetched(&tar, hex).map_err(|e| e.to_string()));
    match site {
        Ok(site) => {
            gateway.open(opened.address.clone(), Some(site));
            true
        }
        Err(why) => {
            gateway.open(opened.address.clone(), None);
            say(&format!("{host}'s site {hash} isn't served yet: {why}"));
            false
        }
    }
}
