//! The shop's orders, all made up. A card is a name such as `card-mara-0`, as
//! a payment service gives a shop, and never a number.

use serde_json::{Value, json};

const PEOPLE: [(&str, &str); 12] = [
    ("Mara", "US"),
    ("Tomas", "US"),
    ("Ruth", "GB"),
    ("Owen", "CA"),
    ("Sofia", "IT"),
    ("Jonas", "US"),
    ("Ines", "ES"),
    ("Kai", "US"),
    ("Lena", "DE"),
    ("Eli", "US"),
    ("Priya", "US"),
    ("Noah", "US"),
];

const ITEMS: [(&str, f64); 7] = [
    ("1 desk lamp", 84.5),
    ("1 cast iron pan", 54.0),
    ("1 wool blanket", 118.0),
    ("2 notebooks", 24.0),
    ("1 tea kettle", 72.0),
    ("1 coffee grinder", 69.0),
    ("4 candles", 26.0),
];

/// The shop's order number `n`, under `id`. Most are ordinary, and one in
/// eight is of a kind that a rule of the check holds.
pub fn order(n: usize, id: &str) -> Value {
    let person = PEOPLE.iter().cycle().nth(n % PEOPLE.len());
    let item = ITEMS.iter().cycle().nth(n % ITEMS.len());
    let (Some((name, country)), Some((items, total))) = (person, item) else {
        return large(id, 1450.0);
    };
    match n % 16 {
        5 => large(id, 1450.0),
        // Paid with a card from one country, and sent to another.
        13 => json!({
            "order": id, "customer": "Vera", "items": "1 camera", "total": 419.0,
            "card": format!("card-{id}"), "card-country": "US", "ship-to": "BR",
        }),
        _ => json!({
            "order": id, "customer": name, "items": items, "total": total,
            // A new card now and then, so no card gets too many orders.
            "card": format!("card-{}-{}", name.to_lowercase(), n / PEOPLE.len()),
            "card-country": country, "ship-to": country,
        }),
    }
}

/// The first order on a new card, for `total` dollars.
pub fn large(id: &str, total: f64) -> Value {
    json!({
        "order": id, "customer": "Theo", "items": "2 espresso machines", "total": total,
        "card": format!("card-{id}"), "card-country": "US", "ship-to": "US",
    })
}
