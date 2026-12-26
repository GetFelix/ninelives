//! `nl-tunnel` (docs/components/tunnel.md). See the library.

#![deny(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result};
use nl_tunnel::bridge::NetBridge;
use nl_tunnel::config::{Config, usage};
use nl_tunnel::list::Lists;
use nl_tunnel::trouble::{Trouble, say};
use nl_tunnel::{hand, own};
use nl_tunnel_list::machines::Machines;
use nl_tunnel_list::report::{EVERY_MS, Report};
use nl_tunnel_list::{Key, Place};
use tokio::sync::watch;

/// How long one report may take, a new connection included.
const WITHIN: Duration = Duration::from_secs(10);

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let config = match config {
        Ok(config) => config,
        Err(why) => {
            say(&format!("{why}\n\n{}", usage()));
            return ExitCode::from(2);
        }
    };
    // Each goes on whatever happens to the others: a machine that can't read
    // the list still says where it is, and one whose Felix is away still
    // finishes the list it has.
    let hands = NetBridge(config.net_bridge.clone());
    let (key, keys) = watch::channel(None);
    let (list, lists) = watch::channel(None);
    tokio::join!(
        report(&config, key),
        read(&config, list),
        hand::over(&config.machine, &hands, keys, lists)
    );
    ExitCode::FAILURE
}

/// Says every half minute that this machine is there, with its key.
async fn report(config: &Config, key: watch::Sender<Option<Key>>) {
    let bridge = NetBridge(config.net_bridge.clone());
    let mut client = None;
    let mut trouble = Trouble::new("this machine is not in the tunnel");
    loop {
        let said = async {
            let own = bridge.key().await?;
            key.send_if_modified(|key| key.replace(own) != Some(own));
            let report = Report {
                machine: config.machine.clone(),
                incarnation: config.incarnation.clone(),
                place: Place {
                    key: own,
                    address: own::address(&config.felix.brokers).await?,
                },
            };
            let client = match &mut client {
                Some(open) => open,
                closed => closed.insert(config.felix.connect().await?),
            };
            own::say(client, &config.felix, &report).await
        };
        let said = tokio::time::timeout(WITHIN, said).await;
        let wait = match said.context("it took too long").flatten() {
            Ok(()) => {
                trouble.over();
                Duration::from_millis(EVERY_MS)
            }
            Err(why) => {
                client = None;
                trouble.wait(&why)
            }
        };
        tokio::time::sleep(wait).await;
    }
}

/// Follows the list of all machines.
async fn read(config: &Config, list: watch::Sender<Option<Machines>>) {
    let mut next = None;
    let mut trouble = Trouble::new("the list of machines stays as it is");
    loop {
        let followed: Result<()> = async {
            let client = Arc::new(config.felix.connect().await?);
            let mut lists = Lists::open(client, &config.felix, next).await?;
            loop {
                let raw = lists.next().await?;
                trouble.over();
                next = Some(lists.next_offset());
                match Machines::read(&raw) {
                    Some(machines) => {
                        list.send_replace(Some(machines));
                    }
                    // By a later build of the workload, whose lists this one
                    // doesn't know. Who was in the last one stays.
                    None => say("a list of machines can't be read, and is left out"),
                }
            }
        }
        .await;
        if let Err(why) = followed {
            tokio::time::sleep(trouble.wait(&why)).await;
        }
    }
}
