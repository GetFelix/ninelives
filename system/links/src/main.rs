//! `nl-links` (docs/components/vm-images.md, "Signed links"). See the library.

#![deny(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use nl_links::answer::{Links, Waiting};
use nl_links::ask::Ask;
use nl_links::config::{Config, Keys, usage};
use nl_links::felix::{Bus, decision_in};
use nl_links::keys;
use nl_links::steps::StepAsk;
use nl_machine_felix::log::{Log, Trouble};
use nl_vm_backup::asks;
use nl_vm_backup::links::Signer;
use nl_vm_images::links::REPLY;
use ring::rand::SystemRandom;
use tokio::sync::{Semaphore, watch};

const LOG: Log = Log("nl-links");

/// How many answers are on their way at a time, for each of the two streams.
/// Those that wait for a record would otherwise hold up everybody's.
const AT_ONCE: usize = 32;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let signer = config.and_then(|config| {
        let signer = match &config.keys {
            Keys::Files(bucket) => Some(Arc::new(Keys::from_files(bucket)?)),
            Keys::Stored(_) => None,
        };
        Ok((watch::channel(signer), config))
    });
    let ((to, signer), config) = match signer {
        Ok(both) => both,
        Err(why) => {
            LOG.say(&format!("{why}\n\n{}", usage()));
            return ExitCode::from(2);
        }
    };
    let links = Arc::new(Links {
        signer,
        random: SystemRandom::new(),
        now,
        waiting: Waiting::default(),
    });
    // Each goes on whatever happens to the other.
    tokio::join!(
        serve(&config, &links, From::People),
        serve(&config, &links, From::Machines),
        serve(&config, &links, From::Steps),
        stored(&config, &to)
    );
    ExitCode::FAILURE
}

/// Gets the keys and keeps them up to date, if they are stored in the cluster.
async fn stored(config: &Config, to: &watch::Sender<Option<Arc<Signer>>>) {
    let Keys::Stored(asks) = &config.keys else {
        return;
    };
    let mut trouble = LOG.trouble("the newest keys to sign links with aren't here");
    let mut has = None;
    loop {
        let ended = keys::follow(&config.felix, asks, &mut has, to, &mut trouble).await;
        if let Err(why) = ended {
            tokio::time::sleep(trouble.wait(&why)).await;
        }
    }
}

/// Whose requests.
#[derive(Clone, Copy)]
enum From {
    People,
    Machines,
    /// Steps of backups, on the machines.
    Steps,
}

/// One request.
enum Asked {
    Image(Ask),
    Step(Box<StepAsk>),
}

async fn serve(config: &Config, links: &Arc<Links>, from: From) {
    let mut trouble = LOG.trouble(match from {
        From::People => "nobody gets links to upload or delete an image",
        From::Machines => "no machine gets links to read an image",
        From::Steps => "no machine gets links for a backup or a restore",
    });
    let mut next = None;
    loop {
        let served = follow(config, links, from, &mut next, &mut trouble).await;
        let why = served
            .err()
            .unwrap_or_else(|| anyhow::anyhow!("the stream ended"));
        tokio::time::sleep(trouble.wait(&why)).await;
    }
}

/// Answers over one connection, until it fails.
async fn follow(
    config: &Config,
    links: &Arc<Links>,
    from: From,
    next: &mut Option<u64>,
    trouble: &mut Trouble,
) -> Result<()> {
    let client = match from {
        From::People | From::Machines => config.felix.connect().await?,
        From::Steps => config.felix.connect_told_who().await?,
    };
    let bus = Arc::new(Bus {
        client: Arc::new(client),
        felix: config.felix.clone(),
    });
    // What was asked in the last two minutes is answered then.
    let mut signer = links.signer.clone();
    signer.wait_for(Option::is_some).await?;
    let mut requests = match from {
        From::People => bus.decisions(*next).await?,
        From::Machines => bus.machines().await?,
        From::Steps => bus.steps().await?,
    };
    let room = Arc::new(Semaphore::new(AT_ONCE));
    trouble.over();
    while let Some(event) = requests.next_event().await? {
        *next = event.offset.and_then(|offset| offset.checked_add(1));
        let asked = match from {
            From::People => decision_in(&event.payload)
                .and_then(|decision| Ask::of_decision(&decision))
                .map(Asked::Image),
            From::Machines => Ask::of_machine(&event.payload).map(Asked::Image),
            From::Steps => StepAsk::read(&event.payload, event.publisher.as_deref())
                .map(Box::new)
                .map(Asked::Step),
        };
        let Some(asked) = asked else { continue };
        let place = room.clone().acquire_owned().await.context("no more room")?;
        let (bus, links, issuer) = (bus.clone(), links.clone(), config.issuer.clone());
        tokio::spawn(async move {
            let _place = place;
            let answered = async {
                let (to, answer) = match asked {
                    Asked::Image(ask) => (REPLY, links.answer(&*bus, &ask).await?),
                    Asked::Step(ask) => {
                        let issuer = issuer.context("NINELIVES_ISSUER_NAME is not set")?;
                        (asks::REPLY, links.answer_step(&*bus, &issuer, &ask).await?)
                    }
                };
                bus.reply(to, answer).await
            };
            if let Err(why) = answered.await {
                LOG.say(&format!("a request has no answer: {why:#}"));
            }
        });
    }
    Ok(())
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
