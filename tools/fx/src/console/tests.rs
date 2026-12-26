#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Mutex;

use super::*;

fn args(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| (*s).to_owned()).collect()
}

fn settings(var: &str) -> Option<String> {
    match var {
        "FX_BROKERS" => Some("10.0.0.2:5000".to_owned()),
        "FX_SERVER_NAME" => Some("felix.example".to_owned()),
        "FX_TENANT" => Some("t1".to_owned()),
        "FX_TOKEN_FILE" => Some("/home/ana/.fx/token".to_owned()),
        "FX_CA_FILE" => Some("/home/ana/.fx/ca.pem".to_owned()),
        _ => None,
    }
}

#[test]
fn it_takes_a_vm_and_the_screen_with_its_port() {
    let ask = parse(&args(&["web-1"]), &settings).unwrap();
    assert_eq!((ask.vm.as_str(), ask.screen), ("web-1", None));
    assert_eq!(ask.conn.tenant, "t1");
    let ask = parse(&args(&["web-1", "--screen"]), &settings).unwrap();
    assert_eq!(ask.screen, Some(0));
    let ask = parse(&args(&["--screen", "--port", "5999", "web-1"]), &settings).unwrap();
    assert_eq!(ask.screen, Some(5999));
    let ask = parse(&args(&["web-1", "--tenant", "t2"]), &settings).unwrap();
    assert_eq!(ask.conn.tenant, "t2");

    let refused = |a: &[&str]| parse(&args(a), &settings).unwrap_err();
    assert!(refused(&[]).contains("give fx vm console <name>"));
    assert!(refused(&["web-1", "web-2"]).contains("give fx vm console <name>"));
    assert!(refused(&["Web_1"]).contains("not a VM's name"));
    assert!(refused(&["../x"]).contains("not a VM's name"));
    assert!(refused(&["web-1", "--port", "5999"]).contains("--port is for --screen"));
    assert!(refused(&["web-1", "--screen", "--port", "80"]).contains("1024 to 65535"));
    assert!(refused(&["web-1", "--screen", "--port"]).contains("needs a value"));
    assert!(refused(&["web-1", "--listen", "0.0.0.0"]).contains("unknown flag"));
    assert!(refused(&["web-1", "--tenant", "a", "--tenant", "b"]).contains("twice"));
    let none = |_: &str| None;
    assert!(
        parse(&args(&["web-1"]), &none)
            .unwrap_err()
            .contains("required")
    );
}

#[test]
fn it_is_fx_vm_console_in_the_command_table() {
    let a = args(&["vm", "console", "web-1"]);
    let Ok(crate::config::Command::VmConsole(ask)) = crate::config::parse(&a, &settings) else {
        panic!("not a console");
    };
    assert_eq!(ask.vm, "web-1");
    // vm import is still vm import.
    let a = args(&["vm", "import", "x.vma", "--dry-run"]);
    assert!(matches!(
        crate::config::parse(&a, &settings),
        Ok(crate::config::Command::Import(_))
    ));
}

/// Felix's `in` stream, faked: what was sent, and a refusal if asked for.
#[derive(Default)]
struct Sent {
    messages: Mutex<Vec<In>>,
    refuse: Option<String>,
}

impl Sent {
    fn messages(&self) -> Vec<In> {
        self.messages.lock().unwrap().clone()
    }
}

impl ConsoleInput for Sent {
    async fn send_console(&self, message: Vec<u8>) -> Result<(), String> {
        if let Some(why) = &self.refuse {
            return Err(why.clone());
        }
        self.messages
            .lock()
            .unwrap()
            .push(In::decode(&message).unwrap());
        Ok(())
    }
}

const S: SessionId = [3; 16];
const OTHER: SessionId = [4; 16];

fn out(message: Out) -> Vec<u8> {
    message.encode()
}

#[tokio::test(start_paused = true)]
async fn open_sends_open_and_waits_for_its_own_answer() {
    let sent = Sent::default();
    let (tx, mut outs) = mpsc::channel(8);
    // Someone else's session first: not ours.
    tx.send(out(Out::Opened { session: OTHER })).await.unwrap();
    tx.send(out(Out::Data {
        session: OTHER,
        bytes: b"x".to_vec(),
    }))
    .await
    .unwrap();
    tx.send(b"not a message".to_vec()).await.unwrap();
    tx.send(out(Out::Opened { session: S })).await.unwrap();
    open("web-1", &sent, &mut outs, S, Which::Serial, OPEN_WITHIN)
        .await
        .unwrap();
    assert_eq!(
        sent.messages(),
        [In::Open {
            session: S,
            which: Which::Serial
        }]
    );
}

#[tokio::test(start_paused = true)]
async fn open_says_why_the_proxy_refused() {
    let sent = Sent::default();
    let (tx, mut outs) = mpsc::channel(8);
    tx.send(out(Out::Closed {
        session: S,
        why: Ended::Busy,
    }))
    .await
    .unwrap();
    let Err(Stopped::Refused(why)) =
        open("web-1", &sent, &mut outs, S, Which::Serial, OPEN_WITHIN).await
    else {
        panic!("opened");
    };
    assert!(why.contains("busy"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn open_gives_up_when_nothing_answers() {
    let sent = Sent::default();
    let (_tx, mut outs) = mpsc::channel(8);
    let Err(Stopped::Refused(why)) =
        open("web-1", &sent, &mut outs, S, Which::Screen, OPEN_WITHIN).await
    else {
        panic!("opened");
    };
    assert!(why.contains("nothing answered in 30 s"), "{why}");
    assert!(why.contains("web-1 may not be running"), "{why}");
    // Each of the first ones may have been too early for the proxy.
    let open = In::Open {
        session: S,
        which: Which::Screen,
    };
    let opens = sent.messages();
    assert!(opens.len() >= 10, "{}", opens.len());
    assert!(opens.iter().all(|m| *m == open));
}

#[tokio::test(start_paused = true)]
async fn felix_refusing_the_open_names_the_grant() {
    let sent = Sent {
        refuse: Some("forbidden: stream.publish".to_owned()),
        ..Sent::default()
    };
    let (_tx, mut outs) = mpsc::channel(8);
    let Err(Stopped::Refused(why)) =
        open("web-1", &sent, &mut outs, S, Which::Serial, OPEN_WITHIN).await
    else {
        panic!("opened");
    };
    assert!(why.contains("forbidden: stream.publish"), "{why}");
    assert!(
        why.contains("vm.console on web-1, which is publish on plg.vm.console.*.web-1.in"),
        "{why}"
    );
}

#[test]
fn ctrl_close_bracket_cuts_the_input() {
    assert_eq!(before_escape(b"ls\r"), (&b"ls\r"[..], false));
    assert_eq!(before_escape(b"ls\x1dmore"), (&b"ls"[..], true));
    assert_eq!(before_escape(b"\x1d"), (&b""[..], true));
}

/// The ends of a carried session, for a test to drive.
struct Ends {
    outs: mpsc::Sender<Vec<u8>>,
    keys: mpsc::Sender<Vec<u8>>,
    shown: mpsc::Receiver<Vec<u8>>,
}

async fn carried(
    sent: &Sent,
    escape: bool,
    stop: impl Future<Output = ()>,
    drive: impl AsyncFnOnce(Ends),
) -> Result<Ending, Stopped> {
    let (outs_tx, mut outs) = mpsc::channel(8);
    let (keys_tx, mut keys) = mpsc::channel(8);
    let (shown_tx, shown) = mpsc::channel(8);
    // Felix's subscription stays up for as long as the session runs.
    let _following = outs_tx.clone();
    let ends = Ends {
        outs: outs_tx,
        keys: keys_tx,
        shown,
    };
    let session = carry(
        "web-1", sent, &mut outs, &mut keys, &shown_tx, S, escape, stop,
    );
    let ((), result) = tokio::join!(drive(ends), session);
    result
}

#[tokio::test(start_paused = true)]
async fn keys_go_out_as_data_and_the_vms_bytes_come_back() {
    let sent = Sent::default();
    let result = carried(&sent, true, std::future::pending(), async |mut ends| {
        ends.keys.send(b"root\r".to_vec()).await.unwrap();
        // Ours is shown, another session's is not.
        ends.outs
            .send(out(Out::Data {
                session: OTHER,
                bytes: b"theirs".to_vec(),
            }))
            .await
            .unwrap();
        ends.outs
            .send(out(Out::Data {
                session: S,
                bytes: b"login: ".to_vec(),
            }))
            .await
            .unwrap();
        assert_eq!(ends.shown.recv().await.unwrap(), b"login: ");
        // A paste longer than one message goes as several.
        ends.keys.send(vec![b'a'; MAX_DATA + 10]).await.unwrap();
        // Ctrl-]: what came before it goes, then close, and nothing after.
        ends.keys.send(b"ls\x1dreboot\r".to_vec()).await.unwrap();
        let _ = ends.keys.send(b"never".to_vec()).await;
    })
    .await;
    assert_eq!(result, Ok(Ending::Left));
    assert_eq!(
        sent.messages(),
        [
            In::Data {
                session: S,
                bytes: b"root\r".to_vec()
            },
            In::Data {
                session: S,
                bytes: vec![b'a'; MAX_DATA]
            },
            In::Data {
                session: S,
                bytes: vec![b'a'; 10]
            },
            In::Data {
                session: S,
                bytes: b"ls".to_vec()
            },
            In::Close { session: S },
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_screen_carries_the_escape_byte_as_any_other() {
    let sent = Sent::default();
    let result = carried(&sent, false, std::future::pending(), async |ends| {
        ends.keys.send(b"\x1d\x00".to_vec()).await.unwrap();
        // The viewer went away.
        drop(ends.keys);
    })
    .await;
    assert_eq!(result, Ok(Ending::Left));
    assert_eq!(
        sent.messages(),
        [
            In::Data {
                session: S,
                bytes: b"\x1d\x00".to_vec()
            },
            In::Close { session: S },
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn an_open_session_says_it_is_alive_every_30_s() {
    let sent = Sent::default();
    let result = carried(
        &sent,
        true,
        tokio::time::sleep(Duration::from_secs(65)),
        async |ends| {
            // Held open, not sent.
            tokio::time::sleep(Duration::from_secs(70)).await;
            drop(ends);
        },
    )
    .await;
    assert_eq!(result, Ok(Ending::Left));
    assert_eq!(
        sent.messages(),
        [
            In::Alive { session: S },
            In::Alive { session: S },
            In::Close { session: S },
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn the_proxy_closing_the_session_ends_it_with_its_reason() {
    let sent = Sent::default();
    let result = carried(&sent, true, std::future::pending(), async |ends| {
        ends.outs
            .send(out(Out::Closed {
                session: OTHER,
                why: Ended::Idle,
            }))
            .await
            .unwrap();
        ends.outs
            .send(out(Out::Closed {
                session: S,
                why: Ended::Moved,
            }))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(ends);
    })
    .await;
    assert_eq!(result, Ok(Ending::Ended(Ended::Moved)));
    // Nothing is sent for a session the proxy already closed.
    assert_eq!(sent.messages(), []);
    assert!(why("web-1", Ended::Moved).contains("web-1 stopped or left"));
}

#[tokio::test(start_paused = true)]
async fn a_refused_write_mid_session_stops_it() {
    let sent = Sent {
        refuse: Some("token revoked".to_owned()),
        ..Sent::default()
    };
    let result = carried(&sent, true, std::future::pending(), async |ends| {
        ends.keys.send(b"x".to_vec()).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(ends);
    })
    .await;
    let Err(Stopped::Failed(why)) = result else {
        panic!("{result:?}");
    };
    assert!(why.contains("token revoked"), "{why}");
}

#[tokio::test(start_paused = true)]
async fn felix_ending_the_subscription_stops_it() {
    let sent = Sent::default();
    let (outs_tx, mut outs) = mpsc::channel::<Vec<u8>>(8);
    let (_keys_tx, mut keys) = mpsc::channel(8);
    let (shown, _to_show) = mpsc::channel(8);
    drop(outs_tx);
    let result = carry(
        "web-1",
        &sent,
        &mut outs,
        &mut keys,
        &shown,
        S,
        true,
        std::future::pending(),
    )
    .await;
    assert!(matches!(result, Err(Stopped::Failed(_))), "{result:?}");
}

/// The code of a source file, without its tests.
fn code(source: &str) -> String {
    source
        .split("#[cfg(test)]")
        .next()
        .unwrap()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

#[test]
fn i13_the_console_writes_only_on_its_vms_in_stream() {
    let code = code(include_str!("link.rs"));
    let calls: Vec<&str> = code
        .match_indices("self.client.")
        .map(|(i, _)| {
            let rest = &code[i + "self.client.".len()..];
            &rest[..rest.find('(').unwrap()]
        })
        .collect();
    assert_eq!(calls, ["subscribe", "publish"]);
    assert_eq!(code.matches("client.").count(), calls.len());
    assert!(code.contains("self.client.subscribe(&self.tenant,NAMESPACE,&stream)"));
    assert!(code.contains("letstream=out_stream(&self.host,&self.vm);letsubscribed"));
    assert!(code.contains(".publish(&self.tenant,NAMESPACE,&stream,message,AckMode::PerMessage"));
    assert!(code.contains("letstream=in_stream(&self.host,&self.vm);letpublish"));
    for other in ["publish_", "commit", "cache_", "trim", "lease"] {
        assert!(!code.contains(other), "link.rs names {other}");
    }
    // Only console.rs sends, and it sends only session messages.
    let console = code_of_console();
    assert_eq!(
        console.matches(".send_console(").count(),
        3,
        "open, carry's send and the close after a terminal that would not go raw"
    );
}

fn code_of_console() -> String {
    code(&include_str!("../console.rs").replace("#[cfg(test)]\nmod tests;", ""))
}
