//! What goes from the list to net-bridge.

use nl_tunnel_list::machines::Machines;
use nl_tunnel_list::{Key, Place};
use tokio::sync::watch;

use crate::bridge::NetBridge;
use crate::trouble::{Trouble, say};

/// Hands net-bridge the other machines, each time they change.
pub async fn over(
    machine: &str,
    bridge: &NetBridge,
    mut keys: watch::Receiver<Option<Key>>,
    mut lists: watch::Receiver<Option<Machines>>,
) {
    // Those that net-bridge has. It keeps them itself, so after a start of this
    // service the first list is handed over whatever it says.
    let mut has: Option<Vec<Place>> = None;
    let mut trouble = Trouble::new("net-bridge doesn't have the newest list");
    loop {
        let key = *keys.borrow_and_update();
        let others = {
            let list = lists.borrow_and_update();
            key.zip(list.as_ref())
                .and_then(|(key, list)| list.others(machine, key))
        };
        if let Some(others) = others.filter(|others| has.as_ref() != Some(others)) {
            match bridge.reach(&others).await {
                Ok(()) => {
                    trouble.over();
                    say(&format!("guest networks go to {} machines", others.len()));
                    has = Some(others);
                }
                Err(why) => {
                    has = None;
                    tokio::time::sleep(trouble.wait(&why)).await;
                    continue;
                }
            }
        }
        let changed = async {
            tokio::select! {
                changed = keys.changed() => changed,
                changed = lists.changed() => changed,
            }
        };
        if changed.await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests;
