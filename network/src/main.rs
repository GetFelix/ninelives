//! `nl-network`, the network service's two programs (network.md):
//!
//! ```text
//! nl-network apply --nic any [--nic ...] --parser PATH --resolv PATH
//! nl-network parse --listen PATH --caller UID
//! ```
//!
//! Neither returns while it works. Exit 2 is a usage error, 1 a failure the
//! init restarts it after.

#![deny(unsafe_code)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use nl_network::apply::{Apply, Netlink};
use nl_network::nics::Selector;
use nl_network::service::{Applier, listen_at, serve};

const USAGE: &str = "usage: nl-network apply --nic any|name:NAME|mac:MAC [--nic ...] --parser PATH --resolv PATH\n       nl-network parse --listen PATH --caller UID";

/// The values of each `--flag VALUE` pair, refusing anything else.
fn flags<'a>(args: &'a [String], allowed: &[&'static str]) -> Option<Vec<(&'static str, &'a str)>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        let value = it.next()?;
        let name = allowed.iter().find(|a| **a == flag.as_str())?;
        out.push((*name, value.as_str()));
    }
    Some(out)
}

fn one<'a>(f: &[(&str, &'a str)], name: &str) -> Option<&'a str> {
    let mut values = f.iter().filter(|(n, _)| *n == name).map(|(_, v)| *v);
    let v = values.next()?;
    values.next().is_none().then_some(v)
}

fn usage() -> ExitCode {
    let _ = writeln!(io::stderr(), "{USAGE}");
    ExitCode::from(2)
}

fn fail(what: &str, e: &dyn std::fmt::Display) -> ExitCode {
    let _ = writeln!(io::stderr(), "nl-network: {what}: {e}");
    ExitCode::from(1)
}

fn apply(args: &[String]) -> ExitCode {
    let Some(f) = flags(args, &["--nic", "--parser", "--resolv"]) else {
        return usage();
    };
    let (Some(parser), Some(resolv)) = (one(&f, "--parser"), one(&f, "--resolv")) else {
        return usage();
    };
    let nics = f.iter().filter(|(n, _)| *n == "--nic").map(|(_, v)| *v);
    let nics = match Selector::new(nics) {
        Ok(s) => s,
        Err(e) => return fail("--nic", &e.0),
    };
    let netlink = match Netlink::new() {
        Ok(n) => n,
        Err(e) => return fail("netlink", &e),
    };
    let applier = Applier::start(
        netlink,
        &nics,
        |n| n.links(),
        |n, index| n.call(nl_network::rtnl::link_up(0, index)),
        &PathBuf::from(parser),
        &PathBuf::from(resolv),
        Box::new(io::stdout()),
    );
    let mut applier = match applier {
        Ok(a) => a,
        Err(e) => return fail("start", &e),
    };
    loop {
        if let Err(e) = applier.turn(Duration::from_secs(60)) {
            return fail("turn", &e);
        }
    }
}

fn parse(args: &[String]) -> ExitCode {
    let Some(f) = flags(args, &["--listen", "--caller"]) else {
        return usage();
    };
    let (Some(listen), Some(caller)) = (one(&f, "--listen"), one(&f, "--caller")) else {
        return usage();
    };
    let Ok(caller) = caller.parse::<u32>() else {
        return usage();
    };
    let listener = match listen_at(&PathBuf::from(listen)) {
        Ok(l) => l,
        Err(e) => return fail("listen", &e),
    };
    match serve(&listener, caller, &mut io::stdout()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail("serve", &e),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((cmd, rest)) if cmd == "apply" => apply(rest),
        Some((cmd, rest)) if cmd == "parse" => parse(rest),
        _ => usage(),
    }
}

// Keeps the trait in scope for `Netlink`'s methods above.
#[allow(dead_code)]
fn _uses(_: &dyn Apply) {}
