//! `init probe planted <file> <NAME,...> <program> [arg ...]`: start a
//! program with a few environment values a test host planted on the data
//! partition before the boot ([`super::Probe::Planted`]).
//!
//! A multi-machine test (#265) runs one image on every machine, so what
//! differs between them, a node id or an advertised address, cannot be in
//! the image's config. Production gets such values from the join
//! (`join_env`); the test image has no join, so its host writes them into
//! a service's state directory instead, and this probe adds them to the
//! service's environment and `execve`s the program. The names it takes are
//! the ones its arguments list, held to the rules `join_env` names are
//! ([`crate::config::writable_env_name`]), and none may replace a value the
//! config already gave. Without the file it changes nothing and waits like
//! a long-running service, so a boot whose host planted nothing, as every
//! other qemu test's, sees an idle service and no failure.
//!
//! A service whose config sets [`WAIT_VAR`] to a comma-separated list of
//! `address:port` first waits until each accepts a TCP connection, then
//! [`SETTLE`] more, and starts the program without that variable. The smoke
//! test's brokers wait so for every control-plane member's Raft port: a
//! Felix 0.8 control plane that has not yet heard from every member since it
//! started stores a registering broker without its fleet features, and the
//! broker reports them again only when it next registers, so the features
//! could not be finalized.
//!
//! The rules are here, where they are unit tested; [`run`] reads the file
//! and `execve`s.

use std::ffi::OsString;

/// The most a planted file may hold: a few short lines.
pub(crate) const MAX_BYTES: usize = 4096;

/// The config's variable naming the addresses to wait for before starting.
pub(crate) const WAIT_VAR: &str = "NL_PLANTED_WAIT_TCP";

/// How long to wait once every address in [`WAIT_VAR`] accepts.
pub(crate) const SETTLE: std::time::Duration = std::time::Duration::from_secs(5);

/// The addresses in a [`WAIT_VAR`] value, or None if any is not an
/// `address:port`. An empty value waits for nothing.
pub(crate) fn wait_list(value: &str) -> Option<Vec<std::net::SocketAddr>> {
    value
        .split(',')
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| a.parse().ok())
        .collect()
}

/// The probe's arguments: the planted file, the names it may set, and the
/// program and its arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Planted {
    pub(crate) file: String,
    pub(crate) names: Vec<String>,
    pub(crate) program: Vec<String>,
}

/// The arguments after `planted`, or None for a usage error: an absolute
/// file, a comma-separated list of names each given once and each a name
/// [`crate::config::writable_env_name`] allows, and an absolute program.
pub(crate) fn parse(args: &[OsString]) -> Option<Planted> {
    let [file, names, program @ ..] = args else {
        return None;
    };
    let file = file.to_str().filter(|f| f.starts_with('/'))?.to_owned();
    let mut list: Vec<String> = Vec::new();
    for name in names.to_str()?.split(',') {
        if !crate::config::writable_env_name(name) || list.iter().any(|n| n == name) {
            return None;
        }
        list.push(name.to_owned());
    }
    let program = program
        .iter()
        .map(|a| a.to_str().map(str::to_owned))
        .collect::<Option<Vec<String>>>()?;
    if !program.first().is_some_and(|p| p.starts_with('/')) {
        return None;
    }
    Some(Planted {
        file,
        names: list,
        program,
    })
}

/// The `NAME=VALUE` lines of a planted file, or what is wrong with it.
/// Blank lines and lines that start with `#` are skipped. Every name must
/// be one of `names`, given once, and not one `present` says the
/// environment already holds; a value may be empty but holds no NUL.
pub(crate) fn values(
    text: &str,
    names: &[String],
    present: impl Fn(&str) -> bool,
) -> Result<Vec<(String, String)>, String> {
    if text.len() > MAX_BYTES {
        return Err(format!("larger than {MAX_BYTES} bytes"));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let n = i.saturating_add(1);
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, value)) = line.split_once('=') else {
            return Err(format!("line {n} is not NAME=VALUE"));
        };
        if !names.iter().any(|allowed| allowed == name) {
            return Err(format!("line {n} sets `{name}`, which is not listed"));
        }
        if out.iter().any(|(seen, _)| seen == name) {
            return Err(format!("line {n} sets `{name}` again"));
        }
        if present(name) {
            return Err(format!(
                "line {n} sets `{name}`, which the config already gives"
            ));
        }
        if value.contains('\0') {
            return Err(format!("line {n} holds a NUL"));
        }
        out.push((name.to_owned(), value.to_owned()));
    }
    Ok(out)
}

/// Reads the planted file and `execve`s the program with its values added.
/// Returns 1 if the file is unreadable or wrong or the `execve` fails;
/// never returns otherwise.
#[cfg(all(target_os = "linux", not(test)))]
#[allow(clippy::print_stdout)]
pub(crate) fn run(p: &Planted) -> i32 {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::process::CommandExt as _;

    // O_NOFOLLOW: a link in the state directory is not followed out of it.
    let opened = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(&p.file);
    let mut file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!(
                "init probe planted: {} is not there, nothing to start",
                p.file
            );
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
        Err(e) => {
            println!("init probe planted: opening {}: {e}", p.file);
            return 1;
        }
    };
    let mut text = String::new();
    let limit = u64::try_from(MAX_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    if let Err(e) = (&mut file).take(limit).read_to_string(&mut text) {
        println!("init probe planted: reading {}: {e}", p.file);
        return 1;
    }
    let vars = match values(&text, &p.names, |n| std::env::var_os(n).is_some()) {
        Ok(v) => v,
        Err(e) => {
            println!("init probe planted: {}: {e}", p.file);
            return 1;
        }
    };
    let Some((program, args)) = p.program.split_first() else {
        return 1;
    };
    if let Some(raw) = std::env::var_os(WAIT_VAR) {
        let Some(addrs) = raw.to_str().and_then(wait_list) else {
            println!("init probe planted: {WAIT_VAR} is not a list of address:port");
            return 1;
        };
        let mut said = false;
        for addr in &addrs {
            while std::net::TcpStream::connect_timeout(addr, std::time::Duration::from_secs(1))
                .is_err()
            {
                if !said {
                    println!("init probe planted: waiting for {addr}");
                    said = true;
                }
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        if !addrs.is_empty() {
            println!(
                "init probe planted: {} answer; starting in {} s",
                addrs.len(),
                SETTLE.as_secs()
            );
            std::thread::sleep(SETTLE);
        }
    }
    let names: Vec<&str> = vars.iter().map(|(n, _)| n.as_str()).collect();
    println!(
        "init probe planted: starting {program} with {}",
        if names.is_empty() {
            "nothing planted".to_owned()
        } else {
            names.join(", ")
        }
    );
    let e = std::process::Command::new(program)
        .args(args)
        .envs(vars)
        .env_remove(WAIT_VAR)
        .exec();
    println!("init probe planted: execve {program}: {e}");
    1
}

#[cfg(test)]
mod tests;
