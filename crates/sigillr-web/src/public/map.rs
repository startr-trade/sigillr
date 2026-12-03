//! FTR-035: the world map of the directory, drawn as inline SVG from the committed shape file
//! `data/world.txt` (Natural Earth 1:110m, public domain; see `tools/world-map`). The map carries
//! no script and no `style` attribute: shading is a utility class per step, so the public CSP
//! (`default-src 'self'`) holds unchanged. The table beside it, not the colour, carries the
//! numbers.

use std::fmt::Write as _;
use std::sync::OnceLock;

/// The shapes: `<ISO 3166-1 alpha-2> <SVG path data>` per line, `#` for comments.
const WORLD: &str = include_str!("../../data/world.txt");

/// One shaded country of the map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MapCountry {
    /// The upper-case ISO 3166-1 alpha-2 code.
    pub(crate) code: String,
    /// The English short name.
    pub(crate) name: String,
    /// The listed identities carrying its tag.
    pub(crate) count: u64,
    /// The shade, 1 to 5.
    pub(crate) step: u8,
    /// The country's tag page.
    pub(crate) href: String,
}

fn shapes() -> &'static [(&'static str, &'static str)] {
    static S: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    S.get_or_init(|| {
        WORLD
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .filter_map(|l| l.split_once(' '))
            .collect()
    })
}

/// The country codes of `world.txt`, in file order.
#[cfg(test)]
pub(crate) fn shape_codes() -> Vec<&'static str> {
    shapes().iter().map(|(c, _)| *c).collect()
}

/// The size of the shape file, in bytes.
#[cfg(test)]
pub(crate) fn world_len() -> usize {
    WORLD.len()
}

/// Step of `n` between `min` and `max` on a log scale of five steps: 1 for the least, 5 for the
/// most, 3 when they are equal. The same scale as the tag cloud.
pub(crate) fn map_step(n: u64, min: u64, max: u64) -> u8 {
    super::directory::size_step(n, min, max)
}

/// The fill class of a step: five lightnesses of the link colour, light to dark.
pub(crate) fn fill_class(step: u8) -> &'static str {
    match step {
        1 => "fill-seal/20",
        2 => "fill-seal/40",
        3 => "fill-seal/60",
        4 => "fill-seal/80",
        _ => "fill-seal",
    }
}

/// The swatch of a step in the legend (the same lightness as `fill_class`).
pub(crate) fn swatch_class(step: u8) -> &'static str {
    match step {
        1 => "bg-seal/20",
        2 => "bg-seal/40",
        3 => "bg-seal/60",
        4 => "bg-seal/80",
        _ => "bg-seal",
    }
}

fn esc(s: &str) -> String {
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

/// The SVG: every shape of `world.txt` as a neutral outline, each country of `countries` filled
/// in its step and wrapped in a link to its tag page, with a title "<name>: <count> identities".
pub(crate) fn world_svg(countries: &[MapCountry]) -> String {
    let mut svg = String::with_capacity(WORLD.len() + 4096);
    svg.push_str(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 1000 500\" role=\"img\" \
         aria-labelledby=\"map-title map-desc\" class=\"h-auto w-full\">\
         <title id=\"map-title\">Where listed identities are</title>\
         <desc id=\"map-desc\">A world map. Countries with at least 10 listed identities are \
         shaded in five steps; the table below gives each country's number.</desc>",
    );
    for (code, d) in shapes() {
        let shaded = countries.iter().find(|c| c.code == *code);
        match shaded {
            None => {
                let _ = write!(
                    svg,
                    "<path d=\"{d}\" class=\"fill-sunken stroke-line\" stroke-width=\"0.5\"/>"
                );
            }
            Some(c) => {
                let _ = write!(
                    svg,
                    "<a href=\"{}\"><title>{}: {} identities</title>\
                     <path d=\"{d}\" class=\"{} stroke-line\" stroke-width=\"0.5\"/></a>",
                    esc(&c.href),
                    esc(&c.name),
                    c.count,
                    fill_class(c.step),
                );
            }
        }
    }
    svg.push_str("</svg>");
    svg
}

#[cfg(test)]
mod tests {
    use sigillr_account::profile::geography_list;

    use super::*;

    fn country(code: &str, count: u64, step: u8) -> MapCountry {
        MapCountry {
            code: code.to_owned(),
            name: format!("Name of {code}"),
            count,
            step,
            href: format!("/tags/geo%3A{}", code.to_lowercase()),
        }
    }

    #[test]
    fn map_shades_five_steps_above_the_threshold() {
        assert_eq!(map_step(10, 10, 1000), 1);
        assert_eq!(map_step(1000, 10, 1000), 5);
        assert_eq!(map_step(105, 10, 1000), 3);
        assert_eq!(map_step(40, 10, 1000), 2);
        assert_eq!(map_step(400, 10, 1000), 4);
        assert_eq!(map_step(12, 12, 12), 3);
        let shaded: Vec<MapCountry> = [("DE", 1), ("FR", 2), ("IN", 3), ("US", 4), ("JP", 5)]
            .into_iter()
            .map(|(c, s)| country(c, 10, s))
            .collect();
        let svg = world_svg(&shaded);
        for (class, n) in [
            ("fill-seal/20", 1),
            ("fill-seal/40", 1),
            ("fill-seal/60", 1),
            ("fill-seal/80", 1),
        ] {
            assert_eq!(
                svg.matches(&format!("class=\"{class} ")).count(),
                n,
                "{class}"
            );
        }
        assert_eq!(svg.matches("class=\"fill-seal stroke-line").count(), 1);
        // Everything else keeps the neutral outline; there is no script and no style attribute.
        assert_eq!(
            svg.matches("fill-sunken").count(),
            shape_codes().len() - 5,
            "unshaded shapes"
        );
        assert!(svg.starts_with("<svg ") && svg.ends_with("</svg>"));
        assert!(svg.contains("role=\"img\"") && svg.contains("<title id=\"map-title\">"));
        for banned in [
            "<script", "style=", " onclick", " onload", " onerror", " onmouse",
        ] {
            assert!(!svg.contains(banned), "{banned}");
        }
    }

    #[test]
    fn map_country_links_to_its_tag_page() {
        let svg = world_svg(&[country("DE", 14, 5)]);
        assert!(
            svg.contains("<a href=\"/tags/geo%3Ade\"><title>Name of DE: 14 identities</title>"),
            "{svg}"
        );
        // A name is escaped.
        let mut c = country("FR", 12, 1);
        c.name = "A <b> & \"c\"".to_owned();
        let svg = world_svg(&[c]);
        assert!(svg.contains("A &lt;b&gt; &amp; &quot;c&quot;: 12 identities"));
        assert!(!svg.contains("<b>"));
        // No country shaded: no link at all.
        assert!(!world_svg(&[]).contains("<a "));
    }

    #[test]
    fn world_shapes_are_known_country_codes() {
        let known: Vec<&str> = geography_list().iter().map(|(c, _)| *c).collect();
        let codes = shape_codes();
        assert!(codes.len() > 150, "{}", codes.len());
        for c in &codes {
            assert!(known.contains(c), "{c} is not in the country list");
        }
        let mut sorted = codes.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), codes.len(), "a code appears twice");
        assert!(world_len() < 80 * 1024, "{} bytes", world_len());
    }
}
