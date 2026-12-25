//! The comparisons an entry may write. There is no other expression, so a
//! client can evaluate an entry's rules without running anything of the
//! entry's.

use crate::text::seconds;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Less,
    AtMost,
    More,
    AtLeast,
    Is,
}

impl Op {
    fn of(text: &str) -> Option<Op> {
        Some(match text {
            "<" => Op::Less,
            "<=" => Op::AtMost,
            ">" => Op::More,
            ">=" => Op::AtLeast,
            "=" => Op::Is,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Op::Less => "<",
            Op::AtMost => "<=",
            Op::More => ">",
            Op::AtLeast => ">=",
            Op::Is => "=",
        }
    }

    pub fn holds(self, found: f64, limit: f64) -> bool {
        match self {
            Op::Less => found < limit,
            Op::AtMost => found <= limit,
            Op::More => found > limit,
            Op::AtLeast => found >= limit,
            Op::Is => found == limit,
        }
    }
}

/// `> 0`: a comparison with a number.
pub fn limit(text: &str) -> Option<(Op, f64)> {
    let mut words = text.split(' ');
    let op = Op::of(words.next()?)?;
    let number = number(words.next()?)?;
    words.next().is_none().then_some((op, number))
}

/// A finite number, written as digits, with a sign or a point.
pub(crate) fn number(text: &str) -> Option<f64> {
    let plain = text
        .bytes()
        .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-'));
    let number: f64 = plain.then(|| text.parse().ok())??;
    number.is_finite().then_some(number)
}

/// `over > 0`: a figure, compared.
#[derive(Clone, Debug, PartialEq)]
pub struct When {
    pub figure: String,
    pub op: Op,
    pub limit: f64,
}

impl When {
    pub fn read(text: &str) -> Option<When> {
        let (figure, rest) = text.split_once(' ')?;
        let (op, limit) = limit(rest)?;
        Some(When {
            figure: figure.to_owned(),
            op,
            limit,
        })
    }
}

/// When a run is healthy: every comparison given holds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Healthy {
    /// The records it has not read yet.
    pub behind: Option<(Op, f64)>,
    /// Seconds since the last record it read.
    pub last_input: Option<(Op, f64)>,
}

impl Healthy {
    /// `behind < 100 and last-input < 5m`: each at most once, either order.
    pub fn read(text: &str) -> Option<Healthy> {
        let mut healthy = Healthy::default();
        for part in text.split(" and ") {
            let (what, rest) = part.split_once(' ')?;
            let (op, value) = rest.split_once(' ')?;
            let op = Op::of(op)?;
            let slot = match what {
                "behind" => (&mut healthy.behind, number(value)?),
                "last-input" => (&mut healthy.last_input, to_number(seconds(value)?)),
                _ => return None,
            };
            if slot.0.replace((op, slot.1)).is_some() {
                return None;
            }
        }
        Some(healthy)
    }

    /// Whether it holds for a run that is `behind` records behind and read its
    /// last one `last_input` seconds ago. One that never read any (`None`) is
    /// not healthy by a rule about its last input.
    pub fn holds(&self, behind: u64, last_input: Option<u64>) -> bool {
        self.behind
            .is_none_or(|(op, limit)| op.holds(to_number(behind), limit))
            && self.last_input.is_none_or(|(op, limit)| {
                last_input.is_some_and(|seconds| op.holds(to_number(seconds), limit))
            })
    }
}

/// `n` for a comparison. A count above 2^53 is rounded, which no limit an
/// entry writes can tell.
#[allow(clippy::cast_precision_loss)]
fn to_number(n: u64) -> f64 {
    n as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_is_a_comparison_and_a_number_and_nothing_else() {
        assert_eq!(limit("> 0"), Some((Op::More, 0.0)));
        assert_eq!(limit("<= -1.5"), Some((Op::AtMost, -1.5)));
        for bad in [
            "", ">", "> x", "> 0 0", ">0", "> 1e9", "> inf", "> NaN", "!= 1", " > 0", "> 0 ",
        ] {
            assert_eq!(limit(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn healthy_reads_each_measure_once_in_either_order() {
        let both = Healthy::read("behind < 100 and last-input < 5m").unwrap();
        assert_eq!(
            both,
            Healthy::read("last-input < 5m and behind < 100").unwrap()
        );
        assert!(both.holds(99, Some(299)));
        assert!(!both.holds(100, Some(1)));
        assert!(!both.holds(0, Some(300)));
        assert!(!both.holds(0, None), "it never read a record");
        assert!(Healthy::read("behind < 5").unwrap().holds(4, None));
        for bad in [
            "",
            "behind",
            "behind < 5m",
            "last-input < 5",
            "behind < 1 and behind < 2",
            "behind < 1 or last-input < 5m",
            "cpu < 5",
            "behind < 1 and ",
        ] {
            assert_eq!(Healthy::read(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn an_alert_compares_a_figure() {
        let when = When::read("over > 0").unwrap();
        assert_eq!((when.figure.as_str(), when.op), ("over", Op::More));
        assert_eq!(When::read("over"), None);
        assert_eq!(When::read("over > under"), None);
    }
}
