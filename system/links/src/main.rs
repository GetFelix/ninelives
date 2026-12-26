//! `nl-links` (docs/components/vm-images.md, "Signed links"). See the library.

#![deny(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use nl_links::answer::{Links, Waiting};
use nl_links::ask::Ask;
use nl_links::config::{Config, usage};
use nl_links::felix::{Bus, decision_in};
use nl_machine_felix::trouble::{Trouble, say};
use ring::rand::SystemRandom;
use tokio::sync::Semaphore;

const NAME: &str = "nl-links";

/// How many answers are on their way at a time, for each of the two streams.
/// Those that wait for a record would otherwise hold up everybody's.
const AT_ONCE: usize = 32;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let config = Config::from(std::env::args().skip(1), |key| std::env::var(key).ok());
    let signer = config.and_then(|config| Ok((config.signer()?, config)));
    let (signer, config) = match signer {
        Ok(both) => both,
        Err(why) => {
            say(NAME, &format!("{why}\n\n{}", usage()));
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
        serve(&config, &links, From::Machines)
    );
    ExitCode::FAILURE
}

/// Whose requests.
#[derive(Clone, Copy)]
enum From {
    People,
    Machines,
}

async fn serve(config: &Config, links: &Arc<Links>, from: From) {
    let mut trouble = Trouble::new(
        NAME,
        match from {
            From::People => "nobody gets links to upload or delete an image",
            From::Machines => "no machine gets links to read an image",
        },
    );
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
    let bus = Arc::new(Bus {
        client: Arc::new(config.felix.connect().await?),
        felix: config.felix.clone(),
    });
    let mut requests = match from {
        From::People => bus.decisions(*next).await?,
        From::Machines => bus.machines().await?,
    };
    let room = Arc::new(Semaphore::new(AT_ONCE));
    trouble.over();
    while let Some(event) = requests.next_event().await? {
        *next = event.offset.and_then(|offset| offset.checked_add(1));
        let ask = match from {
            From::People => {
                decision_in(&event.payload).and_then(|decision| Ask::of_decision(&decision))
            }
            From::Machines => Ask::of_machine(&event.payload),
        };
        let Some(ask) = ask else { continue };
        let place = room.clone().acquire_owned().await.context("no more room")?;
        let (bus, links) = (bus.clone(), links.clone());
        tokio::spawn(async move {
            let _place = place;
            let answered = async { bus.reply(links.answer(&*bus, &ask).await?).await };
            if let Err(why) = answered.await {
                say(NAME, &format!("a request has no answer: {why:#}"));
            }
        });
    }
    Ok(())
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}
