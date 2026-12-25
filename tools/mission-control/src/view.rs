//! A table's view (filter, sort, columns, grouping) as one string in the
//! page's address, so a view is a link that can be bookmarked or sent, and
//! nothing is stored (decision 0016, item 7; invariant I11).
//!
//! The form uses only characters an address carries unchanged (letters,
//! digits, `-`, `_` and `.`), so the router's own encoding never touches it:
//! parts joined by `_`, each a key, `-` and a value. `q` is the filter text
//! as hex, `sort` a column then `-asc` or `-desc`, `cols` the shown columns
//! joined by `.`, and `group`. Anything not understood is dropped and the
//! default used, since an address can come from anywhere.

use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

/// The machines table's columns, in their default order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Col {
    State,
    Machine,
    Role,
    Cpu,
    Memory,
    Disk,
    Leases,
    Report,
}

impl Col {
    pub(crate) const ALL: [Col; 8] = [
        Col::State,
        Col::Machine,
        Col::Role,
        Col::Cpu,
        Col::Memory,
        Col::Disk,
        Col::Leases,
        Col::Report,
    ];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Col::State => "state",
            Col::Machine => "machine",
            Col::Role => "role",
            Col::Cpu => "cpu",
            Col::Memory => "memory",
            Col::Disk => "disk",
            Col::Leases => "leases",
            Col::Report => "report",
        }
    }

    pub(crate) fn title(self) -> &'static str {
        match self {
            Col::State => "State",
            Col::Machine => "Machine",
            Col::Role => "Role",
            Col::Cpu => "CPU",
            Col::Memory => "Memory",
            Col::Disk => "Disk",
            Col::Leases => "Leases",
            Col::Report => "Last report",
        }
    }

    /// Columns a phone keeps when the table is narrow.
    pub(crate) fn essential(self) -> bool {
        matches!(self, Col::State | Col::Machine | Col::Cpu)
    }

    fn from_id(id: &str) -> Option<Col> {
        Col::ALL.into_iter().find(|c| c.id() == id)
    }
}

/// How rows are grouped.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Group {
    Role,
    State,
    Flat,
}

impl Group {
    pub(crate) const ALL: [Group; 3] = [Group::Role, Group::State, Group::Flat];

    pub(crate) fn id(self) -> &'static str {
        match self {
            Group::Role => "role",
            Group::State => "state",
            Group::Flat => "none",
        }
    }

    pub(crate) fn title(self) -> &'static str {
        match self {
            Group::Role => "By role",
            Group::State => "By state",
            Group::Flat => "No groups",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct View {
    pub(crate) filter: String,
    pub(crate) sort: Col,
    pub(crate) desc: bool,
    pub(crate) cols: Vec<Col>,
    pub(crate) group: Group,
}

impl Default for View {
    fn default() -> View {
        View {
            filter: String::new(),
            sort: Col::Machine,
            desc: false,
            cols: Col::ALL.to_vec(),
            group: Group::Role,
        }
    }
}

impl View {
    pub(crate) fn encode(&self) -> String {
        let cols: Vec<&str> = self.cols.iter().map(|c| c.id()).collect();
        let mut parts = Vec::new();
        if !self.filter.is_empty() {
            parts.push(format!("q-{}", hex(&self.filter)));
        }
        parts.push(format!(
            "sort-{}-{}",
            self.sort.id(),
            if self.desc { "desc" } else { "asc" }
        ));
        parts.push(format!("cols-{}", cols.join(".")));
        parts.push(format!("group-{}", self.group.id()));
        parts.join("_")
    }

    pub(crate) fn decode(text: &str) -> View {
        let mut view = View::default();
        for part in text.split('_') {
            let Some((key, value)) = part.split_once('-') else {
                continue;
            };
            match key {
                "q" => view.filter = unhex(value).unwrap_or_default(),
                "sort" => {
                    if let Some((col, dir)) = value.rsplit_once('-')
                        && let Some(col) = Col::from_id(col)
                        && (dir == "asc" || dir == "desc")
                    {
                        view.sort = col;
                        view.desc = dir == "desc";
                    }
                }
                "cols" => {
                    let mut cols: Vec<Col> = Vec::new();
                    for c in value.split('.').filter_map(Col::from_id) {
                        if !cols.contains(&c) {
                            cols.push(c);
                        }
                    }
                    // A table always shows which machine a row is.
                    if !cols.contains(&Col::Machine) {
                        cols.insert(0, Col::Machine);
                    }
                    view.cols = cols;
                }
                "group" => {
                    if let Some(g) = Group::ALL.into_iter().find(|g| g.id() == value) {
                        view.group = g;
                    }
                }
                _ => {}
            }
        }
        view
    }
}

/// The route carries a view as its query argument.
impl FromStr for View {
    type Err = Infallible;

    fn from_str(s: &str) -> Result<View, Infallible> {
        Ok(View::decode(s))
    }
}

impl fmt::Display for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

/// Text as hex, which an address carries unchanged.
pub(crate) fn hex(text: &str) -> String {
    text.bytes().map(|b| format!("{b:02x}")).collect()
}

/// Hex back to text; `None` for an odd length, a non-hex digit or bytes
/// that are not UTF-8.
pub(crate) fn unhex(s: &str) -> Option<String> {
    let digits: Vec<u32> = s.chars().map(|c| c.to_digit(16)).collect::<Option<_>>()?;
    let bytes = digits
        .chunks(2)
        .map(|pair| match pair {
            [hi, lo] => u8::try_from(hi.checked_mul(16)?.checked_add(*lo)?).ok(),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()?;
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// I11: a view survives its own address.
    #[test]
    fn round_trip() {
        let views = [
            View::default(),
            View {
                filter: "worker state:lost ünïcode; a=b%".into(),
                sort: Col::Cpu,
                desc: true,
                cols: vec![Col::Machine, Col::Cpu, Col::State],
                group: Group::State,
            },
        ];
        for v in views {
            assert_eq!(View::decode(&v.encode()), v);
        }
    }

    #[test]
    fn junk_falls_back_to_defaults() {
        assert_eq!(View::decode(""), View::default());
        assert_eq!(View::decode("sort-nope-asc_group-x_zz"), View::default());
        let v = View::decode("q-zz_sort-cpu-sideways_cols-cpu.cpu.bogus");
        assert_eq!(v.filter, "");
        assert_eq!(v.sort, Col::Machine);
        // Duplicates dropped, and the machine column always kept.
        assert_eq!(v.cols, [Col::Machine, Col::Cpu]);
    }

    #[test]
    fn encoding_is_address_safe() {
        let v = View {
            filter: "a b;c=d&e/f?#".into(),
            ..View::default()
        };
        let e = v.encode();
        assert!(
            e.chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')),
            "{e}"
        );
        assert_eq!(e.parse::<View>(), Ok(v));
        // An odd number of hex digits is junk, not half a character.
        assert_eq!(View::decode("q-616").filter, "");
    }
}
