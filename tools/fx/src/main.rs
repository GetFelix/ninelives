//! `fx`: asks a NineLives cluster's log why a record exists.
//!
//! A client run by a person on their own computer, with their own
//! credentials (decision 0011). The design is docs/components/fx.md.

#![deny(unsafe_code)]

mod config;
mod felix;
mod path;
mod records;
mod render;
mod walk;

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
                "fx {} (felixd {} record formats)\n",
                env!("CARGO_PKG_VERSION"),
                records::releases()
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
    }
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
