//! `nl-credential-file` (docs/components/credentials.md, "On the machine";
//! `#613` item 6): materializes one named credential into an in-memory
//! (`tmpfs`/`ramfs`) file with `0600` permissions for services such as
//! `felixd-http`, rotates it on version changes, and removes it on end or stop.

#![deny(unsafe_code)]

use std::process::ExitCode;

use nl_credentials_service::secret_file::{
    HELPER_LOG, HelperConfig, MemoryDir, SecretFile, follow, usage,
};
use tokio::sync::watch;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = HelperConfig::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let config = match config {
        Ok(config) => config,
        Err(why) => {
            HELPER_LOG.say(&format!("{why}\n\n{}", usage()));
            return ExitCode::from(2);
        }
    };
    let dir = match MemoryDir::open(&config.dir) {
        Ok(dir) => dir,
        Err(why) => {
            HELPER_LOG.say(&format!("cannot use memory directory: {why}"));
            return ExitCode::from(1);
        }
    };
    let mut file = match SecretFile::new(dir, &config.name) {
        Ok(file) => file,
        Err(why) => {
            HELPER_LOG.say(&format!("invalid credential file: {why}"));
            return ExitCode::from(2);
        }
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        wait_for_stop().await;
        let _ = stop_tx.send(true);
    });

    let mut trouble = HELPER_LOG.trouble("credential file waits");
    loop {
        if *stop_rx.borrow() {
            let _ = file.clear();
            return ExitCode::SUCCESS;
        }
        match follow(&config, &mut file, &mut trouble, stop_rx.clone()).await {
            Ok(()) => return ExitCode::SUCCESS,
            Err(why) => {
                let wait = trouble.wait(&why);
                let mut wait_stop = stop_rx.clone();
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = wait_stop.changed() => {
                        let _ = file.clear();
                        return ExitCode::SUCCESS;
                    }
                }
            }
        }
    }
}

async fn wait_for_stop() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).ok();
        let mut int = signal(SignalKind::interrupt()).ok();
        match (term.as_mut(), int.as_mut()) {
            (Some(term), Some(int)) => {
                tokio::select! {
                    _ = term.recv() => {}
                    _ = int.recv() => {}
                }
            }
            (Some(term), None) => {
                let _ = term.recv().await;
            }
            (None, Some(int)) => {
                let _ = int.recv().await;
            }
            (None, None) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
