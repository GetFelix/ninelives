//! The record: per volume, who holds it, at which epoch, and which copies are
//! current. One mutex stands in for the log's order. In NineLives a
//! deterministic controller would fold these requests from a stream.

use std::collections::{BTreeSet, HashMap};
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default, Clone, Debug)]
pub struct Record {
    pub epoch: u64,
    /// Moves with every accepted request, so one that arrives late is refused.
    pub generation: u64,
    pub holder: String,
    pub clean: bool,
    pub current: BTreeSet<String>,
}

pub enum No {
    /// Another holder has the volume, or this machine's copy is not current.
    Fenced(String),
    /// The record moved since the request was made; the caller looks again.
    Stale(Record),
    Unreachable,
}

impl Record {
    fn line(&self) -> String {
        let c: Vec<_> = self.current.iter().cloned().collect();
        format!(
            "{} {} {} {} {}",
            self.epoch,
            self.generation,
            if self.holder.is_empty() {
                "-"
            } else {
                &self.holder
            },
            self.clean,
            c.join(",")
        )
    }
    fn parse(w: &[&str]) -> Option<Self> {
        Some(Self {
            epoch: w.first()?.parse().ok()?,
            generation: w.get(1)?.parse().ok()?,
            holder: w.get(2)?.to_string(),
            clean: *w.get(3)? == "true",
            current: w.get(4)?.split(',').map(Into::into).collect(),
        })
    }

    /// The whole decision: the same request on the same record always ends the same way.
    fn decide(
        &mut self,
        op: &str,
        node: &str,
        epoch: u64,
        generation: u64,
        arg: &str,
    ) -> Result<(), &'static str> {
        if op == "open" {
            if !self.current.contains(node) {
                return Err("fenced");
            }
            self.epoch += 1;
            // After an unclean end the copies may differ in writes nobody was
            // told were safe, so only the opener's counts until it has compared.
            if !self.clean {
                self.current = [node.to_owned()].into();
            }
            self.holder = node.into();
            self.clean = false;
        } else {
            if self.holder != node || self.epoch != epoch {
                return Err("fenced");
            }
            if self.generation != generation {
                return Err("stale");
            }
            match op {
                "drop" => drop(self.current.remove(arg)),
                "add" => drop(self.current.insert(arg.into())),
                "close" => self.clean = true,
                _ => return Err("what"),
            }
        }
        self.generation += 1;
        Ok(())
    }
}

pub fn serve(l: TcpListener) {
    let all: Arc<Mutex<HashMap<String, Record>>> = Arc::default();
    for c in l.incoming().flatten() {
        let all = all.clone();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = BufReader::new(&c).read_line(&mut line);
            let w: Vec<&str> = line.split_whitespace().collect();
            let mut all = all.lock().unwrap();
            let out = match w[..] {
                ["create", v, copies] => {
                    let r = Record {
                        clean: true,
                        current: copies.split(',').map(Into::into).collect(),
                        ..Default::default()
                    };
                    let out = format!("ok {}", r.line());
                    all.insert(v.into(), r);
                    out
                }
                ["get", v] => all
                    .get(v)
                    .map_or("no missing".into(), |r| format!("ok {}", r.line())),
                [op, v, node, e, g, arg] => match all.get_mut(v) {
                    None => "no missing".into(),
                    Some(r) => {
                        match r.decide(op, node, e.parse().unwrap(), g.parse().unwrap(), arg) {
                            Ok(()) => format!("ok {}", r.line()),
                            Err(e) => format!("no {e} {}", r.line()),
                        }
                    }
                },
                _ => "no what".into(),
            };
            println!("{} -> {out}", line.trim());
            let _ = writeln!(&c, "{out}");
        });
    }
}

pub fn ask(
    at: SocketAddr,
    op: &str,
    vol: &str,
    node: &str,
    epoch: u64,
    generation: u64,
    arg: &str,
) -> Result<Record, No> {
    let go = || -> std::io::Result<String> {
        let mut c = TcpStream::connect_timeout(&at, Duration::from_millis(500))?;
        c.set_read_timeout(Some(Duration::from_millis(1000)))?;
        writeln!(c, "{op} {vol} {node} {epoch} {generation} {arg}")?;
        let mut s = String::new();
        BufReader::new(c).read_line(&mut s)?;
        Ok(s)
    };
    let s = go().map_err(|_| No::Unreachable)?;
    let w: Vec<&str> = s.split_whitespace().collect();
    match w[..] {
        ["ok", ..] => Record::parse(&w[1..]).ok_or(No::Unreachable),
        ["no", "stale", ..] => {
            Record::parse(&w[2..]).map_or(Err(No::Unreachable), |r| Err(No::Stale(r)))
        }
        ["no", ..] => Err(No::Fenced(s.trim().into())),
        _ => Err(No::Unreachable),
    }
}
