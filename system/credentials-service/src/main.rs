//! `nl-credentials` (docs/components/credentials.md). See the library.

#![deny(unsafe_code)]

use std::process::ExitCode;

use nl_credentials_service::LOG;
use nl_credentials_service::config::{Config, usage};
use nl_credentials_service::keeper::Keeper;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let config = match config {
        Ok(config) => config,
        Err(why) => {
            LOG.say(&format!("{why}\n\n{}", usage()));
            return ExitCode::from(2);
        }
    };
    let mut trouble = LOG.trouble("credentials wait");
    // Its token comes a moment after the machine's first start.
    let mut keeper = loop {
        match Keeper::start(&config).await {
            Ok(keeper) => break keeper,
            Err(why) => tokio::time::sleep(trouble.wait(&why)).await,
        }
    };
    loop {
        if let Err(why) = keeper.work(&mut trouble).await {
            tokio::time::sleep(trouble.wait(&why)).await;
        }
    }
}
