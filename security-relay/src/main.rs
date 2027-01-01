//! `nl-security-relay` production service binary (docs/components/security-log.md).

#![deny(unsafe_code)]

use std::io::Write as _;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use nl_machine_felix::log_line;
use nl_security_relay::config::{Config, USAGE, read_log_key};
use nl_security_relay::felix_streams::FelixStreams;
use nl_security_relay::issuer_client::TlsIssuer;
use nl_security_relay::relay::Relay;

fn main() -> ExitCode {
    let config = match Config::from(std::env::args().skip(1), |key| std::env::var(key).ok()) {
        Ok(cfg) => cfg,
        Err(why) => {
            say(&format!("{why}\n\n{USAGE}"));
            return ExitCode::from(2);
        }
    };
    let log_key = match read_log_key(&config.log_key_path()) {
        Ok(k) => k,
        Err(why) => {
            say(&format!("cannot read log key: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let mut issuer = match TlsIssuer::from_config(&config) {
        Ok(i) => i,
        Err(why) => {
            say(&format!("cannot configure issuer client: {why}"));
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(why) => {
            say(&format!("cannot start runtime: {why}"));
            return ExitCode::FAILURE;
        }
    };

    let mut streams = FelixStreams::new(config.felix.clone(), rt.handle().clone());
    let mut relay = Relay::new(log_key, config.issuer_name.clone());
    let mut last_problem: Option<String> = None;

    say(&format!(
        "starting for issuer {} into tenant {} namespace {}",
        config.issuer_name, config.felix.tenant, config.felix.namespace
    ));

    loop {
        let now_ms = now_unix_ms();
        let report = relay.round(&mut issuer, &mut streams, now_ms);
        if report.published > 0 || report.head {
            say(&format!(
                "round ok: published={} already={} head={}",
                report.published, report.already, report.head
            ));
        }
        match report.problem {
            Some(problem) => {
                let text = problem.to_string();
                if last_problem.as_deref() != Some(text.as_str()) {
                    say(&format!("round stopped: {text}"));
                    last_problem = Some(text);
                }
            }
            None => {
                if last_problem.take().is_some() {
                    say("relay recovered");
                }
            }
        }
        let stop = rt.block_on(async {
            tokio::select! {
                () = tokio::time::sleep(config.interval) => false,
                _ = shutdown_signal() => true,
            }
        });
        if stop {
            say("shutting down");
            return ExitCode::SUCCESS;
        }
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! {
                _ = term.recv() => {},
                _ = tokio::signal::ctrl_c() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn say(line: &str) {
    let _ = std::io::stderr().write_all(log_line("nl-security-relay", line).as_bytes());
}
