//! `fx shop`: a sample shop, which sends made-up orders to an order fraud
//! check that was started from the library, and says what became of each
//! (docs/components/fx.md). The orders and the sending are
//! `ninelives-start`'s, which mission control uses too.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Result, bail};
use felixd_core::{names, output};
use ninelives_reader::conn::Conn;
use ninelives_reader::path::StreamRef;
use ninelives_reader::settings::Setting as Connection;
use ninelives_reader::walk::Log;
use ninelives_start::Unpublished;
use ninelives_start::shop::{ENTRY, Order, Orders, Shop, order_id, send};
use serde_json::Value;

use crate::at;
use crate::config::{Command, conn};
use crate::render::escape;

/// How long an order may take to be sent and decided before the shop gives up.
/// A machine that dies is noticed and replaced well within it.
const PATIENCE: Duration = Duration::from_secs(120);
/// How often the shop looks for decisions.
const LOOK: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// Orders one after another: how many, or until it is stopped, and how
    /// long between two.
    Open {
        orders: Option<u64>,
        every: Duration,
    },
    /// One order, with these fields instead of the suspicious one's.
    Order(BTreeMap<String, String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Visit {
    pub(crate) id: String,
    pub(crate) ask: Ask,
    pub(crate) conn: Box<Conn>,
}

const FIELDS: [&str; 6] = [
    "--customer",
    "--items",
    "--total",
    "--card",
    "--card-country",
    "--ship-to",
];

/// Parses the words after `fx shop`.
pub(crate) fn parse(
    args: &[String],
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Command, String> {
    let mut words: Vec<&str> = Vec::new();
    let mut given: Vec<(&str, String)> = Vec::new();
    let mut fields = BTreeMap::new();
    let (mut orders, mut every) = (None, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if !arg.starts_with('-') {
            words.push(arg);
            continue;
        }
        let value = args.next().ok_or_else(|| format!("{arg} needs a value"))?;
        let known = Connection::ALL.iter().map(|s| s.flag()).find(|f| f == arg);
        let twice = match (arg.as_str(), known) {
            ("--orders", _) => {
                let n = value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (1..=100_000).contains(n));
                orders
                    .replace(n.ok_or("--orders is 1 to 100000")?)
                    .is_some()
            }
            ("--every", _) => {
                let ms = value
                    .parse::<u64>()
                    .ok()
                    .filter(|n| (50..=60_000).contains(n));
                let ms = ms.ok_or("--every is 50 to 60000 milliseconds")?;
                every.replace(Duration::from_millis(ms)).is_some()
            }
            (field, _) if FIELDS.contains(&field) => fields
                .insert(field.trim_start_matches('-').to_owned(), value.clone())
                .is_some(),
            (_, Some(flag)) => {
                let twice = given.iter().any(|(f, _)| *f == flag);
                given.push((flag, value.clone()));
                twice
            }
            _ => return Err(format!("unknown flag {:?}", escape(arg.as_bytes()))),
        };
        if twice {
            return Err(format!("{arg} given twice"));
        }
    }
    let (ask, path) = match words.as_slice() {
        ["open", path] if fields.is_empty() => {
            let every = every.unwrap_or(Duration::from_secs(1));
            (Ask::Open { orders, every }, *path)
        }
        ["order", path] if orders.is_none() && every.is_none() => {
            of(&fields, String::new())?;
            (Ask::Order(fields), *path)
        }
        _ => {
            return Err(
                "give fx shop open /proc/<id> [--orders <n>] [--every <ms>], or fx shop \
                        order /proc/<id> [--total <dollars>] [--customer|--items|--card|\
                        --card-country|--ship-to <text>]"
                    .to_owned(),
            );
        }
    };
    let id = at::parse_workload(path)
        .map_err(|_| "give the fraud check as /proc/<id>, such as /proc/order-check")?;
    let conn = conn(&given, env)?;
    Ok(Command::Shop(Box::new(Visit { id, ask, conn })))
}

/// The suspicious order with `fields` in place of its own.
fn of(fields: &BTreeMap<String, String>, id: String) -> Result<Order, String> {
    let mut order = Order::suspicious(id);
    for (field, value) in fields {
        let slot = match field.as_str() {
            "customer" => &mut order.customer,
            "items" => &mut order.items,
            "card" => &mut order.card,
            "card-country" => &mut order.card_country,
            "ship-to" => &mut order.ship_to,
            _ => {
                order.cents = cents(value).ok_or("--total is dollars, such as 84.50")?;
                continue;
            }
        };
        slot.clone_from(value);
    }
    Ok(order)
}

/// `84.5` as 8450.
fn cents(text: &str) -> Option<u64> {
    let (whole, part) = text.split_once('.').unwrap_or((text, "0"));
    let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !digits(part) || whole.len() > 9 || part.len() > 2 {
        return None;
    }
    let part = format!("{part:0<2}").parse::<u64>().ok()?;
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(part)
}

/// What became of the orders that were sent.
#[derive(Default)]
struct Told {
    /// Each order that waits: when it was made, and its total.
    waits: BTreeMap<String, (Instant, u64)>,
    /// How many decisions each order has.
    decided: BTreeMap<String, u64>,
    approved: u64,
    held: u64,
    held_cents: u64,
}

impl Told {
    /// Takes a record of the program's output at `offset`; what it says of one
    /// of our orders, if it does.
    fn take(&mut self, id: &str, offset: u64, record: &[u8]) -> Option<String> {
        let (_, output) = output::decode(record).ok()?.output()?;
        if output.name != "decision" {
            return None;
        }
        let said: Value = serde_json::from_slice(output.payload).ok()?;
        let text = |field: &str| said.get(field).and_then(Value::as_str).unwrap_or_default();
        let order = text("order").to_owned();
        let seen = self.decided.get(&order).copied().unwrap_or(0);
        let waited = self.waits.remove(&order);
        if waited.is_none() && seen == 0 {
            // Somebody else's order.
            return None;
        }
        self.decided.insert(order.clone(), seen.saturating_add(1));
        let name = escape(order.as_bytes());
        if seen > 0 {
            return Some(format!("{name}  DECIDED TWICE, at /proc/{id}@{offset}"));
        }
        let cents = waited.map_or(0, |(_, cents)| cents);
        if text("decision") != "held" {
            self.approved = self.approved.saturating_add(1);
            return Some(format!("{name}  approved"));
        }
        self.held = self.held.saturating_add(1);
        self.held_cents = self.held_cents.saturating_add(cents);
        let mut line = format!("{name}  HELD      {}", escape(text("why").as_bytes()));
        let _ = write!(line, "\n             fx why /proc/{id}@{offset}");
        Some(line)
    }

    fn text(&self) -> String {
        let decided = self.decided.len();
        let twice = self.decided.values().filter(|n| **n > 1).count();
        let mut out = format!(
            "{decided} orders decided, {twice} of them twice: {} approved, {} held (${}.{:02})",
            self.approved,
            self.held,
            self.held_cents / 100,
            self.held_cents % 100
        );
        if !self.waits.is_empty() {
            let _ = write!(out, "; {} still wait", self.waits.len());
        }
        out
    }
}

/// Runs `visit`, saying each thing as it happens. `true` when every order was
/// decided exactly once.
pub(crate) async fn visit<L: Log, O: Orders>(
    log: &L,
    to: &O,
    visit: &Visit,
    say: &mut dyn FnMut(&str),
) -> Result<bool> {
    let id = &visit.id;
    let spec = at::open(log, id).await?;
    if spec.labels.get("library.entry").map(String::as_str) != Some(ENTRY) {
        bail!(
            "/proc/{id} is not an order fraud check from the library, and the shop sends its \
             made-up orders to nothing else; start one with fx library start \
             getfelix/order-check --as order"
        );
    }
    let out = StreamRef::named(&names::output_stream(id));
    let mut next = at::tail(log, &out).await?;
    let mut told = Told::default();
    let (count, every) = match &visit.ask {
        Ask::Open { orders, every } => (*orders, *every),
        Ask::Order(_) => (Some(1), LOOK),
    };
    let mut shop = Shop::default();
    let mut sent: u64 = 0;
    let mut due = Instant::now();
    loop {
        if count.is_none_or(|count| sent < count) && Instant::now() >= due {
            let new = order_id(millis());
            let order = match &visit.ask {
                Ask::Open { .. } => shop.next(new),
                Ask::Order(fields) => of(fields, new).map_err(anyhow::Error::msg)?,
            };
            told.waits
                .insert(order.id.clone(), (Instant::now(), order.cents));
            post(to, id, &order, say).await?;
            sent = sent.saturating_add(1);
            due = Instant::now().checked_add(every).unwrap_or(due);
        }
        let mut lost = false;
        // A read that fails while a broker or a machine is replaced is read again.
        match at::tail(log, &out).await {
            Ok(end) if end > next => match at::read_range(log, &out, next, end).await {
                Ok(records) => {
                    for record in records {
                        if let Some(line) = told.take(id, record.offset, &record.payload) {
                            say(&line);
                        }
                    }
                    next = end;
                }
                Err(_) => lost = true,
            },
            Ok(_) => {}
            Err(_) => lost = true,
        }
        let oldest = told.waits.values().map(|(since, _)| since.elapsed()).max();
        let over = oldest.is_some_and(|waited| waited > PATIENCE);
        if over || (told.waits.is_empty() && count.is_some_and(|count| sent >= count)) {
            if count != Some(1) || over {
                say(&told.text());
            }
            let once = told.decided.values().all(|n| *n == 1);
            return Ok(!over && once);
        }
        let rest = if lost {
            LOOK
        } else {
            LOOK.min(due.saturating_duration_since(Instant::now()))
        };
        let rest = if count.is_some_and(|count| sent >= count) {
            LOOK
        } else {
            rest
        };
        tokio::time::sleep(rest).await;
    }
}

/// Sends `order`, again when no answer came: the program decides an order once,
/// however often it arrives.
async fn post<O: Orders>(to: &O, id: &str, order: &Order, say: &mut dyn FnMut(&str)) -> Result<()> {
    let since = Instant::now();
    loop {
        let why = match send(to, id, order).await {
            Ok(_) => {
                let Order {
                    customer,
                    items,
                    cents,
                    ..
                } = order;
                let line = format!(
                    "{}  ${}.{:02}  {items}, {customer}",
                    order.id,
                    cents / 100,
                    cents % 100
                );
                say(&escape(line.as_bytes()));
                return Ok(());
            }
            Err(Unpublished::Not(why) | Unpublished::Maybe { why, .. }) => why,
        };
        if since.elapsed() > Duration::from_secs(30) {
            return Err(why.context(format!("send order {} to {id}", order.id)));
        }
        say(&format!("{}  no answer, sent again", order.id));
        tokio::time::sleep(LOOK).await;
    }
}

fn millis() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dollars_are_cents() {
        assert_eq!(cents("84.5"), Some(8450));
        assert_eq!(cents("1450"), Some(145_000));
        for bad in ["", "-1", "1.234", "1e3", ".5", "$5"] {
            assert_eq!(cents(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_order_is_counted_once_and_a_second_decision_is_said() {
        let record = |order: &str, decision: &str| {
            let header = output::OutputHeader {
                input_offset: 1,
                index: 0,
            };
            let said =
                serde_json::json!({"order": order, "decision": decision, "why": "It is large."});
            let said = said.to_string();
            let output = output::Addressed {
                name: "decision",
                key: None,
                payload: said.as_bytes(),
            };
            output::encode_addressed(header, 1, output).unwrap()
        };
        let mut told = Told::default();
        told.waits
            .insert("A-1".to_owned(), (Instant::now(), 145_000));
        assert_eq!(
            told.take("order-check", 4, &record("B-1", "approved")),
            None
        );
        let held = told.take("order-check", 5, &record("A-1", "held")).unwrap();
        assert!(
            held.contains("It is large.") && held.contains("/proc/order-check@5"),
            "{held}"
        );
        assert!(
            told.text()
                .starts_with("1 orders decided, 0 of them twice: 0 approved, 1 held ($1450.00)")
        );
        let twice = told.take("order-check", 6, &record("A-1", "held")).unwrap();
        assert!(twice.contains("TWICE"));
    }
}
