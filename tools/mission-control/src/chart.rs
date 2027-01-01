//! Chart geometry as plain strings for SVG attributes. Kept apart from the
//! components so it can be tested without a renderer.

/// Points for a sparkline in a 100 × 32 box, 4 units from top and bottom.
pub(crate) fn spark(values: &[f64]) -> String {
    let (lo, hi) = bounds(values);
    let span = if hi > lo { hi - lo } else { 1.0 };
    let last = values.len().saturating_sub(1).max(1) as f64;
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            format!(
                "{:.1},{:.1}",
                i as f64 * 100.0 / last,
                28.0 - (v - lo) / span * 24.0
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Polygon points closing [`spark`] along the bottom edge (`y = 32`) for soft
/// gradient area fills.
pub(crate) fn spark_area(values: &[f64]) -> String {
    if values.is_empty() {
        return String::new();
    }
    let pts = spark(values);
    let end_x = if values.len() <= 1 { 0.0 } else { 100.0 };
    format!("0.0,32.0 {pts} {end_x:.1},32.0")
}

/// Terminal `(x, y)` coordinate of [`spark`] for the glowing end dot.
pub(crate) fn spark_end(values: &[f64]) -> Option<(f64, f64)> {
    let last_val = *values.last()?;
    let (lo, hi) = bounds(values);
    let span = if hi > lo { hi - lo } else { 1.0 };
    let x = if values.len() <= 1 { 0.0 } else { 100.0 };
    let y = 28.0 - (last_val - lo) / span * 24.0;
    Some((x, y))
}

/// The width a series of `len` readings takes on an axis of `slots`
/// readings that is `w` wide: all of it when the series fills the axis, the
/// share up to its last reading when it stops short.
pub(crate) fn span(len: usize, slots: Option<usize>, w: f64) -> f64 {
    match slots {
        Some(n) if n > len && n > 1 => {
            len.saturating_sub(1) as f64 * w / n.saturating_sub(1) as f64
        }
        _ => w,
    }
}

/// Points for a line in a `w` × `h` box on a fixed scale `lo..=hi`,
/// leaving 10 units at the top and bottom.
fn coords(values: &[f64], w: f64, h: f64, lo: f64, hi: f64) -> Vec<(f64, f64)> {
    let span = if hi > lo { hi - lo } else { 1.0 };
    let last = values.len().saturating_sub(1).max(1) as f64;
    values
        .iter()
        .enumerate()
        .map(|(i, v)| {
            (
                i as f64 * w / last,
                (h - 10.0) - (v - lo) / span * (h - 20.0),
            )
        })
        .collect()
}

/// Coordinate `(x, y, value)` for a single reading at `idx`, for hover
/// crosshairs and glowing terminal points.
pub(crate) fn point(
    values: &[f64],
    idx: usize,
    w: f64,
    h: f64,
    lo: f64,
    hi: f64,
) -> Option<(f64, f64, f64)> {
    let v = *values.get(idx)?;
    let span = if hi > lo { hi - lo } else { 1.0 };
    let last = values.len().saturating_sub(1).max(1) as f64;
    let x = idx as f64 * w / last;
    let y = (h - 10.0) - (v - lo) / span * (h - 20.0);
    Some((x, y, v))
}

/// Coordinate `(x, y)` for a reading at `idx` inside an `Option<f64>` series,
/// matching [`segments`] clamping and layout.
pub(crate) fn opt_point(
    values: &[Option<f64>],
    idx: usize,
    w: f64,
    h: f64,
    lo: f64,
    hi: f64,
) -> Option<(f64, f64)> {
    let v = (*values.get(idx)?)?;
    let span_y = if hi > lo { hi - lo } else { 1.0 };
    let last = values.len().saturating_sub(1).max(1) as f64;
    let x = idx as f64 * w / last;
    let y = (h - 10.0) - ((v - lo) / span_y).clamp(0.0, 1.0) * (h - 20.0);
    Some((x, y))
}

/// That line as a smooth path, the way the specimen draws its charts.
/// Tangents use the harmonic mean of the slopes on each side, so the curve
/// never swings past a point it passes through.
pub(crate) fn smooth(values: &[f64], w: f64, h: f64, lo: f64, hi: f64) -> String {
    let p = coords(values, w, h, lo, hi);
    let Some(&(x0, y0)) = p.first() else {
        return String::new();
    };
    let slopes: Vec<f64> = p
        .windows(2)
        .map(|s| match s {
            [a, b] if b.0 > a.0 => (b.1 - a.1) / (b.0 - a.0),
            _ => 0.0,
        })
        .collect();
    let inner = slopes.windows(2).map(|s| match s {
        [a, b] if a * b > 0.0 => 2.0 / (1.0 / a + 1.0 / b),
        _ => 0.0,
    });
    let tangents: Vec<f64> = slopes
        .first()
        .copied()
        .into_iter()
        .chain(inner)
        .chain(slopes.last().copied())
        .collect();
    let mut d = format!("M{x0:.1},{y0:.1}");
    for (pts, ms) in p.windows(2).zip(tangents.windows(2)) {
        if let ([a, b], [ma, mb]) = (pts, ms) {
            let third = (b.0 - a.0) / 3.0;
            d.push_str(&format!(
                " C{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
                a.0 + third,
                a.1 + ma * third,
                b.0 - third,
                b.1 - mb * third,
                b.0,
                b.1
            ));
        }
    }
    d
}

/// [`smooth`] closed along the bottom edge, for the filled area under it.
pub(crate) fn smooth_area(values: &[f64], w: f64, h: f64, lo: f64, hi: f64) -> String {
    format!("{} L{w},{h} L0,{h} Z", smooth(values, w, h, lo, hi))
}

/// Gap-aware smooth line and filled-area SVG path pairs for an optional series
/// (F3: `None` gaps break the curve rather than drawing zero).
pub(crate) fn segments(
    values: &[Option<f64>],
    w: f64,
    h: f64,
    lo: f64,
    hi: f64,
) -> Vec<(String, String)> {
    if values.is_empty() {
        return Vec::new();
    }
    let span_y = if hi > lo { hi - lo } else { 1.0 };
    let last = values.len().saturating_sub(1).max(1) as f64;
    let mut out = Vec::new();
    let mut run: Vec<(f64, f64)> = Vec::new();

    let flush = |pts: &[(f64, f64)], out: &mut Vec<(String, String)>| {
        let Some(&(x0, y0)) = pts.first() else {
            return;
        };
        let Some(&(xn, _)) = pts.last() else {
            return;
        };
        if pts.len() == 1 {
            let line = format!("M{x0:.1},{y0:.1} L{:.1},{y0:.1}", x0 + 0.5);
            let area = format!("{line} L{:.1},{h} L{x0:.1},{h} Z", x0 + 0.5);
            out.push((line, area));
            return;
        }
        let slopes: Vec<f64> = pts
            .windows(2)
            .map(|s| match s {
                [a, b] if b.0 > a.0 => (b.1 - a.1) / (b.0 - a.0),
                _ => 0.0,
            })
            .collect();
        let inner = slopes.windows(2).map(|s| match s {
            [a, b] if a * b > 0.0 => 2.0 / (1.0 / a + 1.0 / b),
            _ => 0.0,
        });
        let tangents: Vec<f64> = slopes
            .first()
            .copied()
            .into_iter()
            .chain(inner)
            .chain(slopes.last().copied())
            .collect();
        let mut line = format!("M{x0:.1},{y0:.1}");
        for (pair, ms) in pts.windows(2).zip(tangents.windows(2)) {
            if let ([a, b], [ma, mb]) = (pair, ms) {
                let third = (b.0 - a.0) / 3.0;
                line.push_str(&format!(
                    " C{:.1},{:.1} {:.1},{:.1} {:.1},{:.1}",
                    a.0 + third,
                    a.1 + ma * third,
                    b.0 - third,
                    b.1 - mb * third,
                    b.0,
                    b.1
                ));
            }
        }
        let area = format!("{line} L{xn:.1},{h} L{x0:.1},{h} Z");
        out.push((line, area));
    };

    for (i, val) in values.iter().enumerate() {
        if let Some(v) = val {
            let x = i as f64 * w / last;
            let y = (h - 10.0) - ((*v - lo) / span_y).clamp(0.0, 1.0) * (h - 20.0);
            run.push((x, y));
        } else if !run.is_empty() {
            flush(&run, &mut out);
            run.clear();
        }
    }
    if !run.is_empty() {
        flush(&run, &mut out);
    }
    out
}

/// Where the highest value sits on the line, and the value.
pub(crate) fn peak(values: &[f64], w: f64, h: f64, lo: f64, hi: f64) -> Option<(f64, f64, f64)> {
    coords(values, w, h, lo, hi)
        .into_iter()
        .zip(values.iter().copied())
        .fold(
            None,
            |best: Option<((f64, f64), f64)>, (pt, v)| match best {
                Some((_, b)) if b >= v => best,
                _ => Some((pt, v)),
            },
        )
        .map(|((x, y), v)| (x, y, v))
}

fn bounds(values: &[f64]) -> (f64, f64) {
    values
        .iter()
        .fold((f64::INFINITY, f64::NEG_INFINITY), |(lo, hi), v| {
            (lo.min(*v), hi.max(*v))
        })
}

/// The 240° gauge arc in a 120 × 100 box, radius 50.
pub(crate) const GAUGE_ARC: &str = "M16.70,85.00 A50,50 0 1 1 103.30,85.00";
const GAUGE_LEN: f64 = 209.44;

/// `stroke-dasharray` for a gauge at `pct` percent.
pub(crate) fn gauge_dash(pct: f64) -> String {
    format!(
        "{:.2} {GAUGE_LEN:.2}",
        pct.clamp(0.0, 100.0) / 100.0 * GAUGE_LEN
    )
}

const DONUT_LEN: f64 = 251.33;

/// (`stroke-dasharray`, `stroke-dashoffset`) for each part of a donut of
/// radius 40, with a 2-unit gap after each part.
pub(crate) fn donut(parts: &[f64]) -> Vec<(String, String)> {
    let total: f64 = parts.iter().sum();
    let total = if total > 0.0 { total } else { 1.0 };
    let mut start = 0.0;
    parts
        .iter()
        .map(|p| {
            let len = p / total * DONUT_LEN;
            let seg = (
                format!("{:.2} {DONUT_LEN:.2}", (len - 2.0).max(0.0)),
                format!("{:.2}", -start),
            );
            start += len;
            seg
        })
        .collect()
}

/// A made-up network trace for the sample: 51 points in a 100 × 24 box on a
/// 0 to 50 MB/s scale.
pub(crate) fn wave(seed: f64, base: f64, amp: f64) -> String {
    (0..=50)
        .map(|i| {
            let i = f64::from(i);
            let v =
                (base + amp * (i / 4.0 + seed).sin() + amp * 0.5 * (i / 1.7 + seed * 3.0).sin())
                    .max(0.0);
            format!("{},{:.1}", i * 2.0, 24.0 - (v / 50.0 * 24.0).min(24.0))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The sample's pseudo-random numbers in `0.0..1.0`, the same sequence the
/// mockup used, so the Stats heatmap matches it.
pub(crate) struct Lcg(u32);

impl Lcg {
    pub(crate) fn new(seed: u32) -> Self {
        Self(seed)
    }

    /// The next number in `0.0..1.0`.
    pub(crate) fn sample(&mut self) -> f64 {
        // Stays below 2^32: the state is under 233,280 before the multiply.
        self.0 = self.0.wrapping_mul(9301).wrapping_add(49297) % 233_280;
        f64::from(self.0) / 233_280.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_series_takes_only_its_share_of_the_axis() {
        assert!((span(48, Some(48), 600.0) - 600.0).abs() < 1e-9);
        assert!((span(48, None, 600.0) - 600.0).abs() < 1e-9);
        // 37 readings of 48: up to the 37th slot, 36 / 47 of the width.
        assert!((span(37, Some(48), 600.0) - 36.0 * 600.0 / 47.0).abs() < 1e-9);
    }

    #[test]
    fn spark_spans_the_box() {
        let p = spark(&[1.0, 2.0, 3.0]);
        assert_eq!(p, "0.0,28.0 50.0,16.0 100.0,4.0");
    }

    #[test]
    fn spark_of_a_flat_line_stays_inside() {
        assert_eq!(spark(&[5.0, 5.0]), "0.0,28.0 100.0,28.0");
        assert_eq!(spark(&[]), "");
    }

    #[test]
    fn gauge_matches_the_mockup() {
        assert_eq!(gauge_dash(39.0), "81.68 209.44");
        assert_eq!(gauge_dash(81.0), "169.65 209.44");
        assert_eq!(gauge_dash(140.0), "209.44 209.44");
    }

    #[test]
    fn donut_matches_the_mockup() {
        let d = donut(&[7.0, 2.0, 1.0]);
        assert_eq!(d.first().map(|s| s.0.as_str()), Some("173.93 251.33"));
        assert_eq!(d.get(1).map(|s| s.1.as_str()), Some("-175.93"));
        assert_eq!(d.get(2).map(|s| s.0.as_str()), Some("23.13 251.33"));
    }

    #[test]
    fn line_uses_the_fixed_scale() {
        // The effect-time chart: 0.8 s at the bottom, 1.7 s at the top.
        assert_eq!(
            coords(&[0.8, 1.7], 600.0, 160.0, 0.8, 1.7),
            vec![(0.0, 150.0), (600.0, 10.0)]
        );
    }

    #[test]
    fn lcg_stays_in_range() {
        let mut r = Lcg::new(7);
        assert!((0..1000).all(|_| (0.0..1.0).contains(&r.sample())));
    }

    #[test]
    fn smooth_passes_through_every_point() {
        let d = smooth(&[0.0, 10.0, 5.0], 200.0, 120.0, 0.0, 10.0);
        assert!(d.starts_with("M0.0,110.0 C"));
        assert!(d.contains(" 100.0,10.0 C"));
        assert!(d.ends_with(" 200.0,60.0"));
    }

    #[test]
    fn smooth_is_flat_at_a_turning_point() {
        // The middle point is the top, so both handles beside it are level.
        let d = smooth(&[0.0, 10.0, 0.0], 300.0, 120.0, 0.0, 10.0);
        assert!(d.contains("100.0,10.0 150.0,10.0 C200.0,10.0"));
    }

    #[test]
    fn peak_finds_the_first_highest_value() {
        assert_eq!(
            peak(&[1.0, 3.0, 3.0, 2.0], 300.0, 120.0, 0.0, 4.0),
            Some((100.0, 35.0, 3.0))
        );
        assert_eq!(peak(&[], 300.0, 120.0, 0.0, 4.0), None);
    }
}
