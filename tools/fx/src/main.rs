//! `fx`: asks a NineLives cluster's log why a record exists, what a
//! workload held after an input, and what another module would have decided.
//!
//! A client run by a person on their own computer, with their own
//! credentials (decision 0011). The design is docs/components/fx.md.

#![deny(unsafe_code)]

mod at;
mod config;
mod felix;
mod path;
mod records;
mod render;
mod walk;
mod whatif;

use std::io::Write;
use std::process::ExitCode;

use config::Command;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let env = |var: &str| std::env::var(var).ok();
    let command = match config::parse(&args, &env) {
        Ok(command) => command,
        Err(error) => return fail(&error),
    };
    match command {
        Command::Help => out(config::USAGE, ExitCode::SUCCESS),
        Command::Version => out(
            &format!(
                "fx {} (felixd {} record formats; fx at replays as felixd {})\n",
                env!("CARGO_PKG_VERSION"),
                records::releases(),
                at::LINKED
            ),
            ExitCode::SUCCESS,
        ),
        Command::Why { record, json, conn } => {
            let start = match path::parse_at(&record) {
                Ok(at) => at,
                Err(error) => return fail(&error.to_string()),
            };
            if let Err(error) = config::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let walk = walk::why(&felix, start, walk::Limits::default()).await;
                let text = if json {
                    let mut j = render::json(&walk);
                    j.push('\n');
                    j
                } else {
                    render::text(&walk)
                };
                let code = if walk.end.complete() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
                out(&text, code)
            })
        }
        Command::At {
            position,
            path,
            from_start,
            max_inputs,
            json,
            conn,
        } => {
            let target = match path::parse_position(&position) {
                Ok(target) => target,
                Err(error) => return fail(&error.to_string()),
            };
            let id = match path::parse_workload(&path) {
                Ok(id) => id,
                Err(error) => return fail(&error.to_string()),
            };
            if let Err(error) = config::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let options = at::Options {
                    target,
                    from_start,
                    max_inputs,
                };
                match at::at(&felix, &id, options).await {
                    Ok(replayed) => {
                        let text = if json {
                            let mut j = render::at_json(&replayed);
                            j.push('\n');
                            j
                        } else {
                            render::at_text(&replayed)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => stopped("at", &format!("{error:#}"), json),
                }
            })
        }
        Command::WhatIf {
            module,
            path,
            from,
            to,
            max_inputs,
            json,
            conn,
        } => {
            let position = |given: Option<String>| match given {
                None => Ok(None),
                Some(text) => path::parse_position(&text).map(Some),
            };
            let from = match position(from) {
                Ok(from) => from.unwrap_or(at::Target::Offset(0)),
                Err(error) => return fail(&format!("--from: {error}")),
            };
            let to = match position(to) {
                Ok(to) => to,
                Err(error) => return fail(&format!("--to: {error}")),
            };
            let id = match path::parse_workload(&path) {
                Ok(id) => id,
                Err(error) => return fail(&error.to_string()),
            };
            // A file is read before connecting, so a wrong path costs nothing.
            let file = if whatif::is_hash(&module) {
                None
            } else {
                match whatif::read_file(&module) {
                    Ok(file) => Some(file),
                    Err(error) => return fail(&format!("{error:#}")),
                }
            };
            if let Err(error) = config::check_files(&conn) {
                return fail(&error);
            }
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => return fail(&format!("start: {error}")),
            };
            runtime.block_on(async {
                let felix = match felix::Felix::connect(&conn).await {
                    Ok(felix) => felix,
                    Err(error) => return fail(&format!("{error:#}")),
                };
                let candidate = match file {
                    Some(file) => file,
                    None => match whatif::candidate(&felix, &module).await {
                        Ok(candidate) => candidate,
                        Err(error) => return stopped("what-if", &format!("{error:#}"), json),
                    },
                };
                let options = whatif::Options {
                    from,
                    to,
                    max_inputs,
                };
                match whatif::what_if(&felix, &id, candidate, options).await {
                    Ok(compared) => {
                        let text = if json {
                            let mut j = render::whatif_json(&compared, &module);
                            j.push('\n');
                            j
                        } else {
                            render::whatif_text(&compared, &module)
                        };
                        out(&text, ExitCode::SUCCESS)
                    }
                    Err(error) => stopped("what-if", &format!("{error:#}"), json),
                }
            })
        }
    }
}

/// Prints why `fx <command>` stopped, escaped, and exits 1.
fn stopped(command: &str, error: &str, json: bool) -> ExitCode {
    if json {
        let mut j = render::stopped_json(error);
        j.push('\n');
        let code = out(&j, ExitCode::from(1));
        return code;
    }
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(
        stderr,
        "fx {command}: stopped: {}",
        render::escape(error.as_bytes())
    );
    ExitCode::from(1)
}

fn out(text: &str, code: ExitCode) -> ExitCode {
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::from(2);
    }
    code
}

/// Prints an error, escaped, and exits 2.
fn fail(error: &str) -> ExitCode {
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "fx: {}", render::escape(error.as_bytes()));
    ExitCode::from(2)
}
