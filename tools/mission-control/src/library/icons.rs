//! Product brand icons and custom durable-app icons for library catalog entries.
//!
//! Every shipped entry has a bespoke inline SVG mark and brand accent color so
//! the catalog works cleanly offline in both desktop and web builds and adapts
//! to light and dark themes.

use dioxus::prelude::*;
use nl_library::Entry;

/// Visual styling metadata for a library entry's icon badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Badge {
    /// Entry slug (`entry.id.name`) this badge is tailored for, or `"default"`.
    pub(crate) key: &'static str,
    /// Primary brand/accent hex color.
    pub(crate) color: &'static str,
    /// Soft translucent fill for the rounded badge container.
    pub(crate) tint: &'static str,
    /// Subtle border tint for the badge container.
    pub(crate) border: &'static str,
}

/// Returns the brand badge metadata for `entry_name`, falling back to a neutral
/// badge for custom/third-party entries.
pub(crate) fn badge(entry_name: &str) -> Badge {
    match entry_name {
        // --- IaaS / self-hosted product entries ---
        "forgejo" => Badge {
            key: "forgejo",
            color: "#ea580c",
            tint: "rgba(234, 88, 12, 0.13)",
            border: "rgba(234, 88, 12, 0.30)",
        },
        "openbao" => Badge {
            key: "openbao",
            color: "#2563eb",
            tint: "rgba(37, 99, 235, 0.13)",
            border: "rgba(37, 99, 235, 0.30)",
        },
        "caddy" => Badge {
            key: "caddy",
            color: "#16a34a",
            tint: "rgba(22, 163, 74, 0.13)",
            border: "rgba(22, 163, 74, 0.30)",
        },
        "postgres" => Badge {
            key: "postgres",
            color: "#336791",
            tint: "rgba(51, 103, 145, 0.15)",
            border: "rgba(51, 103, 145, 0.32)",
        },
        // --- NineLives durable Wasm app entries ---
        "check-records" => Badge {
            key: "check-records",
            color: "#059669",
            tint: "rgba(5, 150, 105, 0.12)",
            border: "rgba(5, 150, 105, 0.28)",
        },
        "filter-and-route" => Badge {
            key: "filter-and-route",
            color: "#7c3aed",
            tint: "rgba(124, 58, 237, 0.12)",
            border: "rgba(124, 58, 237, 0.28)",
        },
        "join-streams" => Badge {
            key: "join-streams",
            color: "#0891b2",
            tint: "rgba(8, 145, 178, 0.12)",
            border: "rgba(8, 145, 178, 0.28)",
        },
        "latest-value" => Badge {
            key: "latest-value",
            color: "#d97706",
            tint: "rgba(217, 119, 6, 0.12)",
            border: "rgba(217, 119, 6, 0.28)",
        },
        "mask-fields" => Badge {
            key: "mask-fields",
            color: "#e11d48",
            tint: "rgba(225, 29, 72, 0.12)",
            border: "rgba(225, 29, 72, 0.28)",
        },
        "only-changes" => Badge {
            key: "only-changes",
            color: "#0d9488",
            tint: "rgba(13, 148, 136, 0.12)",
            border: "rgba(13, 148, 136, 0.28)",
        },
        "order-check" => Badge {
            key: "order-check",
            color: "#4f46e5",
            tint: "rgba(79, 70, 229, 0.12)",
            border: "rgba(79, 70, 229, 0.28)",
        },
        "remove-duplicates" => Badge {
            key: "remove-duplicates",
            color: "#c026d3",
            tint: "rgba(192, 38, 211, 0.12)",
            border: "rgba(192, 38, 211, 0.28)",
        },
        "rolling-summary" => Badge {
            key: "rolling-summary",
            color: "#0284c7",
            tint: "rgba(2, 132, 199, 0.12)",
            border: "rgba(2, 132, 199, 0.28)",
        },
        "threshold-alert" => Badge {
            key: "threshold-alert",
            color: "#ea580c",
            tint: "rgba(234, 88, 12, 0.12)",
            border: "rgba(234, 88, 12, 0.28)",
        },
        // --- Industrial & IoT sensor durable Wasm suite ---
        "calibrate-scale" => Badge {
            key: "calibrate-scale",
            color: "#0284c7",
            tint: "rgba(2, 132, 199, 0.12)",
            border: "rgba(2, 132, 199, 0.28)",
        },
        "counter-totalizer" => Badge {
            key: "counter-totalizer",
            color: "#6366f1",
            tint: "rgba(99, 102, 241, 0.12)",
            border: "rgba(99, 102, 241, 0.28)",
        },
        "excursion-budget" => Badge {
            key: "excursion-budget",
            color: "#dc2626",
            tint: "rgba(220, 38, 38, 0.12)",
            border: "rgba(220, 38, 38, 0.28)",
        },
        "heartbeat-watch" => Badge {
            key: "heartbeat-watch",
            color: "#16a34a",
            tint: "rgba(22, 163, 74, 0.12)",
            border: "rgba(22, 163, 74, 0.28)",
        },
        "machine-state" => Badge {
            key: "machine-state",
            color: "#0f766e",
            tint: "rgba(15, 118, 110, 0.12)",
            border: "rgba(15, 118, 110, 0.28)",
        },
        "mqtt-normalize" => Badge {
            key: "mqtt-normalize",
            color: "#0891b2",
            tint: "rgba(8, 145, 178, 0.12)",
            border: "rgba(8, 145, 178, 0.28)",
        },
        "rate-of-change" => Badge {
            key: "rate-of-change",
            color: "#d97706",
            tint: "rgba(217, 119, 6, 0.12)",
            border: "rgba(217, 119, 6, 0.28)",
        },
        "sensor-correlate" => Badge {
            key: "sensor-correlate",
            color: "#9333ea",
            tint: "rgba(147, 51, 234, 0.12)",
            border: "rgba(147, 51, 234, 0.28)",
        },
        "sensor-quality" => Badge {
            key: "sensor-quality",
            color: "#059669",
            tint: "rgba(5, 150, 105, 0.12)",
            border: "rgba(5, 150, 105, 0.28)",
        },
        "smooth-signal" => Badge {
            key: "smooth-signal",
            color: "#0284c7",
            tint: "rgba(2, 132, 199, 0.12)",
            border: "rgba(2, 132, 199, 0.28)",
        },
        _ => Badge {
            key: "default",
            color: "var(--accent)",
            tint: "var(--surface-2)",
            border: "var(--card-line)",
        },
    }
}

/// Whether `entry_name` has a dedicated custom icon (used in tests to verify
/// every shipped entry has tailored artwork).
#[cfg(test)]
pub(crate) fn has_custom_icon(entry_name: &str) -> bool {
    badge(entry_name).key != "default"
}

/// Rounded icon badge for a library entry, rendered on catalog cards (`large = false`)
/// and entry/start page headers (`large = true`).
#[component]
pub(crate) fn EntryIcon(entry: Entry, #[props(default = false)] large: bool) -> Element {
    let b = badge(&entry.id.name);
    let cls = if large { "entry-icon lg" } else { "entry-icon" };
    let style = format!(
        "color:{};background:{};border-color:{};",
        b.color, b.tint, b.border
    );
    rsx! {
        span { class: cls, style: "{style}", "aria-hidden": "true",
            {glyph(b.key)}
        }
    }
}

/// Inline 24x24 SVG mark for each catalog entry.
fn glyph(key: &str) -> Element {
    match key {
        // Forgejo: signature orange-red curved branching mark with three nodes.
        "forgejo" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "2.1",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                // Main stem rising from bottom node and curving to upper-right branch
                path { d: "M7 17V9.5C7 6.5 9.2 5 12.2 5H15", stroke: "#d40000" }
                // Secondary orange forge branch curving into middle-right node
                path { d: "M7 15.5C7 12.5 9.2 11 12.2 11H15", stroke: "#fb923c" }
                circle { cx: "17", cy: "5", r: "2", fill: "#d40000", stroke: "#d40000" }
                circle { cx: "17", cy: "11", r: "2", fill: "#fb923c", stroke: "#fb923c" }
                circle { cx: "7", cy: "18.5", r: "2", fill: "#d40000", stroke: "#d40000" }
            }
        },
        // OpenBao: geometric blue vault shield / faceted triangle with keyhole core.
        "openbao" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M12 2.5L21 7.2V16.8L12 21.5L3 16.8V7.2L12 2.5Z" }
                path { d: "M12 2.5V8.5", stroke: "#38bdf8" }
                path { d: "M21 7.2L15.2 10.5", stroke: "#38bdf8" }
                path { d: "M3 7.2L8.8 10.5", stroke: "#38bdf8" }
                circle { cx: "12", cy: "11.5", r: "2.2", fill: "currentColor" }
                path { d: "M12 13.7V16.8", stroke_width: "2.1" }
            }
        },
        // Caddy: automatic HTTPS padlock inside a shield-framed badge.
        "caddy" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "2",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M8 10V7.5a4 4 0 0 1 8 0V10", stroke: "#1f88c0" }
                rect { x: "5", y: "10", width: "14", height: "10.5", rx: "2.5" }
                circle { cx: "12", cy: "14.6", r: "1.4", fill: "currentColor" }
                path { d: "M12 16v2.2" }
            }
        },
        // PostgreSQL: iconic Slonik elephant head silhouette.
        "postgres" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.85",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                // Crown & sweeping right ear
                path { d: "M6.5 9.5C6.5 5.8 9.2 3.8 12.6 4C16.8 4.2 19.5 6.8 19.5 10.6C19.5 13.8 17.8 16.3 15.6 16.6C14.7 16.7 14 15.9 14 14.8V12.5" }
                // Left ear & curved trunk
                path { d: "M6.5 9.5C4.5 9.7 3.8 11.4 4.3 13.4C4.7 14.8 5.9 15.5 7.2 15.2" }
                path { d: "M9.2 13.8V18.2C9.2 19.6 10.2 20.5 11.4 20.5C12.4 20.5 13 19.8 13 18.8" }
                // Tusk & eye
                path { d: "M7.6 14.6C8.1 15.9 8.7 16.4 9.2 16.5" }
                circle { cx: "11.2", cy: "8.8", r: "1", fill: "currentColor", stroke: "none" }
            }
        },
        // --- NineLives durable Wasm apps ---
        // Check records: document card with verified checkmark.
        "check-records" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                rect { x: "4", y: "3.5", width: "16", height: "17", rx: "2.5" }
                path { d: "M8 8.5h8" }
                path { d: "M8 12.2h4" }
                path { d: "M9.2 16.2l2 2 4.3-4.3", stroke_width: "2.1" }
            }
        },
        // Filter and route: incoming stream splitting through a filter node into two outputs.
        "filter-and-route" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 12h5.5" }
                circle { cx: "10.8", cy: "12", r: "2" }
                path { d: "M12.6 10.8L19.5 6.5" }
                path { d: "M16.5 6h3.2v3.2" }
                path { d: "M12.6 13.2L19.5 17.5" }
                path { d: "M16.5 18h3.2v-3.2" }
            }
        },
        // Join streams: two input streams converging into one enriched output stream.
        "join-streams" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M4 6.5h4.2c2.2 0 3.3 1.5 4.3 5.5" }
                path { d: "M4 17.5h4.2c2.2 0 3.3-1.5 4.3-5.5" }
                path { d: "M12.5 12h7.5" }
                path { d: "M17 9l3 3-3 3" }
            }
        },
        // Latest value: stream timeline with highlighted newest pin/dot.
        "latest-value" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 16.5h17" }
                circle { cx: "6.5", cy: "16.5", r: "1.6", fill: "currentColor", opacity: "0.35" }
                circle { cx: "11.5", cy: "16.5", r: "1.6", fill: "currentColor", opacity: "0.55" }
                path { d: "M17.5 6.5v5.5" }
                circle { cx: "17.5", cy: "16.5", r: "2.6", fill: "currentColor" }
                path { d: "M14.5 9l3-3 3 3" }
            }
        },
        // Mask fields: shield/redacted field bars with privacy slash.
        "mask-fields" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3 12s3.5-6 9-6 9 6 9 6-3.5 6-9 6-9-6-9-6Z" }
                circle { cx: "12", cy: "12", r: "2.6" }
                path { d: "M4.5 4.5l15 15", stroke_width: "2.1" }
            }
        },
        // Only changes: step-function signal highlighting state transitions (delta).
        "only-changes" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "2",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 16.5H9V8.5h6V13h5.5" }
                circle { cx: "9", cy: "8.5", r: "2", fill: "currentColor" }
                circle { cx: "15", cy: "13", r: "2", fill: "currentColor" }
            }
        },
        // Order check: ordered sequence bars with directional check.
        "order-check" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M4.5 6.5h6" }
                path { d: "M4.5 12h9" }
                path { d: "M4.5 17.5h12" }
                path { d: "M15 7l2 2 3.5-3.5", stroke_width: "2.1" }
            }
        },
        // Remove duplicates: stacked duplicate cards collapsing to one clean card.
        "remove-duplicates" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                rect { x: "8.5", y: "4", width: "11.5", height: "12.5", rx: "2" }
                path { d: "M6 8H5a1.5 1.5 0 0 0-1.5 1.5v9A1.5 1.5 0 0 0 5 20h8.5a1.5 1.5 0 0 0 1.5-1.5v-1", stroke_dasharray: "2.5 2.5" }
                path { d: "M11.5 10.5l2 2 3.8-3.8", stroke_width: "2" }
            }
        },
        // Rolling summary: sliding window bracket over bar-chart buckets.
        "rolling-summary" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                rect { x: "3.5", y: "4.5", width: "17", height: "15", rx: "2.5" }
                path { d: "M7.5 15.5v-3.5" }
                path { d: "M12 15.5V8.5" }
                path { d: "M16.5 15.5v-5.2" }
            }
        },
        // Threshold alert: dashed limit line crossed by a spiking metric with alert dot.
        "threshold-alert" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 9.5h17", stroke_dasharray: "2.5 2.5", opacity: "0.6" }
                path { d: "M3.5 17.5l4.2-3 3.5 1.5 4.3-9.5 4.5 7.5" }
                circle { cx: "15.5", cy: "6.5", r: "2", fill: "currentColor" }
            }
        },
        // Calibrate and scale: precision calibration sliders / unit conversion ticks.
        "calibrate-scale" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M4 7h16" }
                circle { cx: "9.5", cy: "7", r: "2.2", fill: "currentColor" }
                path { d: "M4 12h16" }
                circle { cx: "15.5", cy: "12", r: "2.2", fill: "currentColor" }
                path { d: "M4 17h16" }
                circle { cx: "11", cy: "17", r: "2.2", fill: "currentColor" }
            }
        },
        // Counter and totalizer: cumulative area-under-curve integration with sigma counter bar.
        "counter-totalizer" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M4 18.5h16" }
                path { d: "M5 18.5V13l4.5-3.5L14 11l5-5.5v13", fill: "currentColor", fill_opacity: "0.18" }
                path { d: "M5 13l4.5-3.5L14 11l5-5.5" }
                circle { cx: "19", cy: "5.5", r: "1.8", fill: "currentColor" }
            }
        },
        // Excursion budget: cold-chain thermometer paired with cumulative budget arc.
        "excursion-budget" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M9 4.5a2 2 0 0 1 2 2v6.6a3.5 3.5 0 1 1-4 0V6.5a2 2 0 0 1 2-2Z" }
                circle { cx: "9", cy: "16", r: "1.4", fill: "currentColor" }
                path { d: "M15.5 7.5a4.5 4.5 0 1 1-1 8.8" }
                path { d: "M15.5 9.5V12l1.8 1.2" }
            }
        },
        // Heartbeat watch: live ECG pulse wave with active indicator dot.
        "heartbeat-watch" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3 12.5h3.8l2-5.5 3.1 10 2.3-6 1.8 1.5H21" }
                circle { cx: "19.5", cy: "6.5", r: "2", fill: "currentColor" }
            }
        },
        // Machine state tracker: equipment gear hub with active cycle pulse ring.
        "machine-state" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                circle { cx: "12", cy: "12", r: "3.2" }
                path { d: "M12 3.5v2.3M12 18.2v2.3M3.5 12h2.3M18.2 12h2.3" }
                path { d: "M6 6l1.7 1.7M16.3 16.3L18 18M18 6l-1.7 1.7M7.7 16.3L6 18" }
                circle { cx: "12", cy: "12", r: "1.1", fill: "currentColor" }
            }
        },
        // MQTT normalize: incoming broadcast arcs feeding clean flat record lines.
        "mqtt-normalize" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M4.5 9a5 5 0 0 1 5-5" }
                path { d: "M4.5 13a9 9 0 0 1 9-9" }
                circle { cx: "5.5", cy: "17.5", r: "1.8", fill: "currentColor" }
                path { d: "M11.5 12.5h8.5" }
                path { d: "M11.5 16.5h8.5" }
                path { d: "M11.5 20h6" }
            }
        },
        // Rate of change: steep rising slope curve with tangent alert marker.
        "rate-of-change" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 18.5h17", opacity: "0.45" }
                path { d: "M4 16.5c3.5 0 5.5-.5 7.5-3.5l5.5-7" }
                path { d: "M13.5 6h3.8v3.8" }
                circle { cx: "11.5", cy: "13", r: "1.8", fill: "currentColor" }
            }
        },
        // Sensor correlation: dual sensor tracks converging on a fault comparator node.
        "sensor-correlate" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                circle { cx: "5.5", cy: "7", r: "2" }
                circle { cx: "5.5", cy: "17", r: "2" }
                path { d: "M7.5 7h4.2l2.8 5" }
                path { d: "M7.5 17h4.2l2.8-5" }
                circle { cx: "17.5", cy: "12", r: "2.6", fill: "currentColor" }
            }
        },
        // Sensor quality: protective shield enclosing a verified pulse check.
        "sensor-quality" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M12 3l7.5 3.2v5.3c0 4.6-3.1 8-7.5 9.5-4.4-1.5-7.5-4.9-7.5-9.5V6.2L12 3Z" }
                path { d: "M8.8 12.2l2.1 2.2 4.4-4.6", stroke_width: "2.1" }
            }
        },
        // Smooth signal: jagged dashed raw signal calmed into a smooth curve.
        "smooth-signal" => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.95",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M3.5 15l2.5-6 3 9 3.5-11 3 8 2.5-4 2.5 2", stroke_dasharray: "2 2.5", opacity: "0.45" }
                path { d: "M3.5 14.5C7 14.5 9 9.5 12 9.5s5 4 8.5 4", stroke_width: "2.2" }
            }
        },
        // Generic fallback for any future or user-supplied library entry.
        _ => rsx! {
            svg {
                view_box: "0 0 24 24",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.9",
                stroke_linecap: "round",
                stroke_linejoin: "round",
                path { d: "M12 3L20 7.5V16.5L12 21L4 16.5V7.5L12 3Z" }
                path { d: "M12 12L20 7.5" }
                path { d: "M12 12V21" }
                path { d: "M12 12L4 7.5" }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::library;

    #[test]
    fn every_shipped_entry_has_a_custom_icon() {
        let entries = library::sample();
        assert!(!entries.is_empty());
        for entry in &entries {
            assert!(
                has_custom_icon(&entry.id.name),
                "shipped catalog entry {} ({}) is missing a custom icon in library::icons",
                entry.name,
                entry.id
            );
        }
    }

    #[test]
    fn unknown_entries_fall_back_gracefully() {
        let b = badge("some-future-custom-app");
        assert_eq!(b.key, "default");
        assert!(!has_custom_icon("some-future-custom-app"));
    }
}
