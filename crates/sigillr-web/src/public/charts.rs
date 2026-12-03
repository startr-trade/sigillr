//! FTR-034: the organisation pages' charts, as inline SVG built from numbers. Pure functions:
//! each returns an SVG string with a `viewBox`, `role="img"`, a `<title>` and a `<desc>`, no
//! `style` attribute and no script; colours come from `currentColor` and a hatch `<pattern>`, so
//! colour is never the only cue. Every chart has a table of the same numbers behind it
//! ([`Table`]), rendered by `partials/chart_table.html`. Counts below [`AGGREGATE_MIN`] read
//! "fewer than 3" and draw a fixed hatched stub, never their true length.

use std::fmt::Write as _;

use time::{Date, OffsetDateTime};

/// Aggregates below this read "fewer than 3". The one place the threshold lives.
pub(crate) const AGGREGATE_MIN: u32 = 3;
/// The length of a softened bar, in SVG units.
const STUB: u32 = 12;
/// Row height of a bar chart.
const ROW: u32 = 24;
/// The label column of a bar chart and of a span chart.
const LABEL: u32 = 140;
/// The count column of a bar chart.
const COUNT: u32 = 100;

/// "fewer than 3" when `n` is below [`AGGREGATE_MIN`], else the number.
pub(crate) fn count_text(n: u32) -> String {
    if n < AGGREGATE_MIN {
        "fewer than 3".to_owned()
    } else {
        n.to_string()
    }
}

/// Text for an SVG text node or attribute value.
pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// One row of a bar chart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Bar {
    pub(crate) label: String,
    pub(crate) count: u32,
    /// Where the row links (the next level of the drill-down).
    pub(crate) href: Option<String>,
    /// Draw a stub reading "fewer than 3" instead of the true length.
    pub(crate) suppressed: bool,
}

/// A table of the numbers a chart draws.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    pub(crate) caption: String,
    pub(crate) head: Vec<String>,
    pub(crate) rows: Vec<Vec<String>>,
}

fn open(width: u32, height: u32, title: &str, desc: &str, out: &mut String) {
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" \
         width=\"100%\" role=\"img\" class=\"ui-chart\"><title>{}</title>\
         <desc>{}</desc><defs><pattern id=\"hatch\" width=\"4\" height=\"4\" \
         patternUnits=\"userSpaceOnUse\" patternTransform=\"rotate(45)\">\
         <line x1=\"0\" y1=\"0\" x2=\"0\" y2=\"4\" stroke=\"currentColor\" stroke-width=\"2\"/>\
         </pattern></defs>",
        xml_escape(title),
        xml_escape(desc)
    );
}

/// The shown text of a bar's count.
fn bar_text(b: &Bar) -> String {
    if b.suppressed {
        count_text(b.count.min(AGGREGATE_MIN - 1))
    } else {
        b.count.to_string()
    }
}

/// Horizontal bars, one row per entry, length = count / the largest count; a suppressed entry
/// is a fixed hatched stub reading "fewer than 3".
pub(crate) fn bar_chart(rows: &[Bar], width: u32, title: &str) -> String {
    let width = width.max(LABEL + COUNT + 40);
    let area = width - LABEL - COUNT;
    let height = ROW * u32::try_from(rows.len()).unwrap_or(u32::MAX).max(1);
    let max = rows
        .iter()
        .filter(|b| !b.suppressed)
        .map(|b| b.count)
        .max()
        .unwrap_or(0)
        .max(1);
    let mut out = String::new();
    open(
        width,
        height,
        title,
        &format!(
            "{} rows; the table below holds the same numbers",
            rows.len()
        ),
        &mut out,
    );
    for (n, b) in rows.iter().enumerate() {
        let y = ROW * u32::try_from(n).unwrap_or(0);
        let (len, fill) = if b.suppressed {
            (STUB, "url(#hatch)")
        } else {
            (
                u32::try_from(u64::from(area) * u64::from(b.count) / u64::from(max))
                    .unwrap_or(area),
                "currentColor",
            )
        };
        let text = bar_text(b);
        let row = format!(
            "<g><title>{label}: {text}</title><text x=\"0\" y=\"{ty}\" fill=\"currentColor\">{label}</text>\
             <rect x=\"{LABEL}\" y=\"{ry}\" width=\"{len}\" height=\"{h}\" fill=\"{fill}\" stroke=\"currentColor\"/>\
             <text x=\"{tx}\" y=\"{ty}\" fill=\"currentColor\">{text}</text></g>",
            label = xml_escape(&b.label),
            text = xml_escape(&text),
            ty = y + 16,
            ry = y + 4,
            h = ROW - 8,
            tx = LABEL + len + 6,
        );
        match &b.href {
            Some(h) => {
                let _ = write!(out, "<a href=\"{}\">{row}</a>", xml_escape(h));
            }
            None => out.push_str(&row),
        }
    }
    out.push_str("</svg>");
    out
}

/// The table behind [`bar_chart`].
pub(crate) fn bar_table(rows: &[Bar], caption: &str, label: &str) -> Table {
    Table {
        caption: caption.to_owned(),
        head: vec![label.to_owned(), "Count".to_owned()],
        rows: rows
            .iter()
            .map(|b| vec![b.label.clone(), bar_text(b)])
            .collect(),
    }
}

/// Joins and endings of one month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MonthPoint {
    /// The month's first day (UTC).
    pub(crate) month: Date,
    pub(crate) joins: u32,
    pub(crate) endings: u32,
}

fn month_label(d: Date) -> String {
    format!("{}-{:02}", d.year(), u8::from(d.month()))
}

/// Two bar series per month: joins above the axis (solid), endings below (hatched); a month's
/// count below [`AGGREGATE_MIN`] is a stub reading "fewer than 3".
pub(crate) fn two_series_months(series: &[MonthPoint], width: u32) -> String {
    let n = u32::try_from(series.len()).unwrap_or(1).max(1);
    let col = (width / n).max(4);
    let width = col * n;
    let half = 60u32;
    let height = half * 2 + 20;
    let max = series
        .iter()
        .flat_map(|p| [p.joins, p.endings])
        .filter(|c| *c >= AGGREGATE_MIN)
        .max()
        .unwrap_or(AGGREGATE_MIN)
        .max(1);
    let len = |c: u32| -> u32 {
        if c < AGGREGATE_MIN {
            STUB.min(half)
        } else {
            u32::try_from(u64::from(half) * u64::from(c) / u64::from(max)).unwrap_or(half)
        }
    };
    let mut out = String::new();
    open(
        width,
        height,
        "Joins and endings per month",
        "Joins above the line, endings below it, hatched; the table below holds the same numbers",
        &mut out,
    );
    let _ = write!(
        out,
        "<line x1=\"0\" y1=\"{half}\" x2=\"{width}\" y2=\"{half}\" stroke=\"currentColor\"/>"
    );
    for (i, p) in series.iter().enumerate() {
        let x = col * u32::try_from(i).unwrap_or(0) + 1;
        let w = col.saturating_sub(2).max(1);
        let (j, e) = (len(p.joins), len(p.endings));
        let jf = if p.joins < AGGREGATE_MIN {
            "url(#hatch)"
        } else {
            "currentColor"
        };
        let _ = write!(
            out,
            "<g><title>{m}: {jt} joined, {et} ended</title>\
             <rect x=\"{x}\" y=\"{jy}\" width=\"{w}\" height=\"{j}\" fill=\"{jf}\"/>\
             <rect x=\"{x}\" y=\"{half}\" width=\"{w}\" height=\"{e}\" fill=\"url(#hatch)\" stroke=\"currentColor\"/></g>",
            m = month_label(p.month),
            jt = count_text(p.joins),
            et = count_text(p.endings),
            jy = half - j,
        );
    }
    out.push_str("</svg>");
    out
}

/// The table behind [`two_series_months`].
pub(crate) fn months_table(series: &[MonthPoint]) -> Table {
    Table {
        caption: "Joins and endings per month (UTC)".to_owned(),
        head: vec!["Month".to_owned(), "Joined".to_owned(), "Ended".to_owned()],
        rows: series
            .iter()
            .map(|p| {
                vec![
                    month_label(p.month),
                    count_text(p.joins),
                    count_text(p.endings),
                ]
            })
            .collect(),
    }
}

/// One membership on a person's timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SpanRow {
    pub(crate) org: String,
    pub(crate) from: OffsetDateTime,
    /// `None` while current: the bar runs to now and ends in an open notch.
    pub(crate) to: Option<OffsetDateTime>,
    /// "left", "removed by an admin" or "identity ended"; empty while current.
    pub(crate) how: String,
}

fn day(t: OffsetDateTime) -> String {
    let d = t.date();
    format!("{}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
}

/// One row per organisation, a bar from `from` to `to` on a scale from the earliest start to
/// `now`; an open span is dashed and ends in a notch.
pub(crate) fn span_chart(spans: &[SpanRow], now: OffsetDateTime, width: u32) -> String {
    let width = width.max(LABEL + 60);
    let area = i64::from(width - LABEL - 10);
    let start = spans.iter().map(|s| s.from).min().unwrap_or(now);
    let total = (now - start).whole_seconds().max(1);
    let x = |t: OffsetDateTime| -> i64 {
        i64::from(LABEL) + ((t - start).whole_seconds().clamp(0, total) * area / total)
    };
    let height = ROW * u32::try_from(spans.len()).unwrap_or(1).max(1);
    let mut out = String::new();
    open(
        width,
        height,
        "Memberships over time",
        "One row per organisation; a dashed bar is a current membership; the table below holds the same dates",
        &mut out,
    );
    for (n, s) in spans.iter().enumerate() {
        let y = ROW * u32::try_from(n).unwrap_or(0);
        let (x0, x1) = (x(s.from), x(s.to.unwrap_or(now)));
        let w = (x1 - x0).max(2);
        let to = s.to.map_or_else(|| "now".to_owned(), day);
        let open_span = s.to.is_none();
        let _ = write!(
            out,
            "<g><title>{org}: {from} to {to}</title><text x=\"0\" y=\"{ty}\" fill=\"currentColor\">{org}</text>\
             <rect x=\"{x0}\" y=\"{ry}\" width=\"{w}\" height=\"{h}\" fill=\"{fill}\" stroke=\"currentColor\"{dash}/>{notch}</g>",
            org = xml_escape(&s.org),
            from = day(s.from),
            ty = y + 16,
            ry = y + 4,
            h = ROW - 8,
            fill = if open_span { "none" } else { "currentColor" },
            dash = if open_span {
                " stroke-dasharray=\"4 2\""
            } else {
                ""
            },
            notch = if open_span {
                format!(
                    "<path d=\"M{a} {b} L{c} {d} L{a} {e}\" fill=\"none\" stroke=\"currentColor\"/>",
                    a = x0 + w,
                    b = y + 4,
                    c = x0 + w + 6,
                    d = y + ROW / 2,
                    e = y + ROW - 4
                )
            } else {
                String::new()
            },
        );
    }
    out.push_str("</svg>");
    out
}

/// The table behind [`span_chart`].
pub(crate) fn spans_table(spans: &[SpanRow]) -> Table {
    Table {
        caption: "Memberships (UTC)".to_owned(),
        head: vec![
            "Organisation".to_owned(),
            "From".to_owned(),
            "To".to_owned(),
            "How it ended".to_owned(),
        ],
        rows: spans
            .iter()
            .map(|s| {
                vec![
                    s.org.clone(),
                    day(s.from),
                    s.to.map_or_else(|| "current".to_owned(), day),
                    s.how.clone(),
                ]
            })
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use time::Duration;
    use time::macros::{date, datetime};

    use super::*;

    fn bar(label: &str, count: u32, suppressed: bool) -> Bar {
        Bar {
            label: label.to_owned(),
            count,
            href: Some(format!("/o/acme/former/{label}")),
            suppressed,
        }
    }

    /// Every chart: an image with a title and a description, no style attribute, no script.
    fn well_formed(svg: &str) {
        assert!(svg.starts_with("<svg") && svg.ends_with("</svg>"), "{svg}");
        assert!(svg.contains("role=\"img\""), "{svg}");
        assert!(svg.contains("viewBox=\""), "{svg}");
        assert!(svg.contains("<title>") && svg.contains("<desc>"), "{svg}");
        assert!(!svg.contains("style="), "{svg}");
        assert!(!svg.contains("<script"), "{svg}");
    }

    fn widths(svg: &str) -> Vec<u32> {
        svg.split("<rect ")
            .skip(1)
            .filter_map(|r| r.split("width=\"").nth(1)?.split('"').next()?.parse().ok())
            .collect()
    }

    /// FTR-034 R-8.
    #[test]
    fn small_month_counts_read_fewer_than_3() {
        for n in 0..3 {
            assert_eq!(count_text(n), "fewer than 3");
        }
        assert_eq!(count_text(3), "3");
        let svg = bar_chart(&[bar("01", 2, true), bar("02", 40, false)], 600, "Months");
        well_formed(&svg);
        assert!(svg.contains(">fewer than 3<"), "{svg}");
        assert!(svg.contains("fill=\"url(#hatch)\""), "{svg}");
        assert_eq!(widths(&svg)[0], STUB);
        // The table says the same.
        let t = bar_table(
            &[bar("01", 2, true), bar("02", 40, false)],
            "Months",
            "Month",
        );
        assert_eq!(t.rows[0], vec!["01".to_owned(), "fewer than 3".to_owned()]);
        assert_eq!(t.rows[1][1], "40");
    }

    /// FTR-034 R-8.
    #[test]
    fn year_bars_scale_to_the_largest_count() {
        let rows = [
            bar("2026", 120, false),
            bar("2025", 30, false),
            bar("2024", 2, false),
        ];
        let svg = bar_chart(&rows, 600, "Years <&>");
        well_formed(&svg);
        assert!(svg.contains("Years &lt;&amp;&gt;"), "{svg}");
        let w = widths(&svg);
        let area = 600 - LABEL - COUNT;
        assert_eq!(w[0], area);
        assert_eq!(w[1], area / 4);
        assert_eq!(w[2], area * 2 / 120);
        // A year total is exact.
        assert!(svg.contains(">2<"), "{svg}");
        assert!(svg.contains("href=\"/o/acme/former/2026\""), "{svg}");
    }

    fn series() -> Vec<MonthPoint> {
        (0..24)
            .map(|i| MonthPoint {
                month: date!(2025 - 01 - 01) + Duration::days(31 * i),
                joins: u32::try_from(i).unwrap_or(0),
                endings: 1,
            })
            .collect()
    }

    /// FTR-034 R-10.
    #[test]
    fn timeline_svg_scales_months_to_width() {
        let svg = two_series_months(&series(), 480);
        well_formed(&svg);
        assert!(svg.contains("viewBox=\"0 0 480 "), "{svg}");
        let xs: Vec<u32> = svg
            .split("<rect x=\"")
            .skip(1)
            .filter_map(|r| r.split('"').next()?.parse().ok())
            .collect();
        assert_eq!(xs.len(), 48);
        assert!(xs.iter().all(|x| *x < 480), "{xs:?}");
        assert_eq!(xs[46], 23 * 20 + 1);
    }

    /// FTR-034 R-10.
    #[test]
    fn timeline_months_below_3_read_fewer_than_3() {
        let svg = two_series_months(&series(), 480);
        assert!(
            svg.contains("2025-01: fewer than 3 joined, fewer than 3 ended"),
            "{svg}"
        );
        assert!(svg.contains("joined, fewer than 3 ended"));
        let t = months_table(&series());
        assert_eq!(t.rows.len(), 24);
        assert_eq!(t.rows[0][1], "fewer than 3");
        assert_eq!(t.rows[23][1], "23");
    }

    /// FTR-034 R-10: each chart has a title, a description and a table of the same numbers.
    #[test]
    fn timeline_svg_has_a_table_behind_it() {
        let now = datetime!(2026-12-01 00:00 UTC);
        let spans = vec![
            SpanRow {
                org: "acme".into(),
                from: datetime!(2025-01-01 00:00 UTC),
                to: None,
                how: String::new(),
            },
            SpanRow {
                org: "beta <b>".into(),
                from: datetime!(2025-06-01 00:00 UTC),
                to: Some(datetime!(2026-01-01 00:00 UTC)),
                how: "left".into(),
            },
        ];
        let svg = span_chart(&spans, now, 600);
        well_formed(&svg);
        assert!(
            svg.contains(" stroke-dasharray=\"4 2\""),
            "an open span: {svg}"
        );
        assert!(svg.contains("beta &lt;b&gt;"), "{svg}");
        let t = spans_table(&spans);
        assert_eq!(t.rows[0], vec!["acme", "2025-01-01", "current", ""]);
        assert_eq!(
            t.rows[1],
            vec!["beta <b>", "2025-06-01", "2026-01-01", "left"]
        );
        let months = two_series_months(&series(), 480);
        well_formed(&months);
        assert_eq!(months_table(&series()).head.len(), 3);
    }
}
