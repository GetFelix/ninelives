//! How many rows of a long list are drawn: the first hundred, and a hundred
//! more at each press.

use dioxus::prelude::*;

use crate::data::thousands;

pub(crate) const PAGE: usize = 100;

/// The rows to draw of `all`, when `asked` were asked for.
pub(crate) fn drawn(all: usize, asked: usize) -> usize {
    all.min(asked)
}

/// The rows asked for by a press when `shown` are drawn.
pub(crate) fn after(shown: usize) -> usize {
    shown.saturating_add(PAGE)
}

fn said(shown: usize, all: usize) -> String {
    let number = |n: usize| thousands(u64::try_from(n).unwrap_or(u64::MAX));
    format!("{} of {} shown", number(shown), number(all))
}

fn label(shown: usize, all: usize) -> String {
    format!("Show {} more", PAGE.min(all.saturating_sub(shown)))
}

/// Under a list that was cut. Nothing when every row is drawn.
#[component]
pub(crate) fn ShowMore(shown: usize, all: usize, onmore: EventHandler<()>) -> Element {
    if shown >= all {
        return rsx! {};
    }
    rsx! {
        div { class: "actions", style: "padding:var(--space-3)",
            button { class: "btn", onclick: move |_| onmore.call(()), {label(shown, all)} }
            span { class: "muted xs", role: "status", {said(shown, all)} }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_list_is_drawn_a_hundred_at_a_time() {
        assert_eq!(drawn(7, PAGE), 7);
        assert_eq!(drawn(5_000, PAGE), 100);
        assert_eq!(drawn(5_000, after(100)), 200);
        assert_eq!(said(100, 5_000), "100 of 5,000 shown");
        assert_eq!(label(100, 5_000), "Show 100 more");
        assert_eq!(label(100, 140), "Show 40 more");
    }
}
