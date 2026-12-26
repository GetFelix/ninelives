#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use nl_net_bridge::taps::wire::{Reason, Reply, Request};

use super::*;
use crate::bridge::tests::{answers, place};

fn list(of: &[u8]) -> Option<Machines> {
    let of = of.iter().map(|n| (format!("m{n}"), place(*n)));
    Some(Machines(of.collect()))
}

/// The machines that net-bridge was asked to reach, by their number.
fn numbers(request: Request) -> Vec<u8> {
    match request {
        Request::Machines(of) => of
            .iter()
            .map(|m| m.address.octets().into_iter().last().unwrap())
            .collect(),
        other => panic!("{other:?}"),
    }
}

/// Only once the list has this machine with its own key, once for each change,
/// and again until net-bridge has it.
#[tokio::test]
async fn each_change_reaches_net_bridge() {
    let (bridge, asked) = answers(vec![
        Some(Reply::Reached),
        Some(Reply::Refused(Reason::Failed)),
        Some(Reply::Reached),
        Some(Reply::Reached),
    ]);
    let (key, keys) = watch::channel(None);
    let (lists, seen) = watch::channel(None);
    let task = tokio::spawn(async move { over("m1", &bridge, keys, seen).await });
    let settle = || tokio::time::sleep(Duration::from_millis(50));

    // Nothing without a key, nor from a list of before this boot.
    lists.send_replace(list(&[1, 2]));
    settle().await;
    key.send_replace(Some(place(9).key));
    settle().await;
    assert!(asked.try_recv().is_err());
    key.send_replace(Some(place(1).key));
    settle().await;
    assert_eq!(numbers(asked.try_recv().unwrap()), [2]);
    // The same again is no news.
    lists.send_replace(list(&[1, 2]));
    settle().await;
    assert!(asked.try_recv().is_err());
    // One that failed is tried again by itself.
    lists.send_replace(list(&[1, 2, 3]));
    settle().await;
    assert_eq!(numbers(asked.try_recv().unwrap()), [2, 3]);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(numbers(asked.try_recv().unwrap()), [2, 3]);
    // A list that lost this machine cuts nobody off; one without the others does.
    lists.send_replace(list(&[3]));
    settle().await;
    assert!(asked.try_recv().is_err());
    lists.send_replace(list(&[1]));
    settle().await;
    assert!(numbers(asked.try_recv().unwrap()).is_empty());
    drop(lists);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
}
