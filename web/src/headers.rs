//! The headers that every answer carries, whoever wrote its body.

/// On every answer. A program's own answer can't replace them.
pub const ALWAYS: [(&str, &str); 3] = [
    // A year. Not for the names below this one: they may belong to others.
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "same-origin"),
];

/// For what isn't a file: no other site may put it in a frame.
pub const POLICY: (&str, &str) = ("content-security-policy", "frame-ancestors 'none'");

/// For files: a page loads from its own address and sends to it, and to no
/// other. Scripts and styles come from files, not from inside the page.
/// `base-uri` and `form-action` don't follow `default-src`, so they are named.
pub const FILE_POLICY: (&str, &str) = (
    "content-security-policy",
    "default-src 'self'; base-uri 'self'; form-action 'self'; object-src 'none'; \
     frame-ancestors 'none'",
);
