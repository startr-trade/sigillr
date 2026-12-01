//! FEAT-047 R-3: the generated icon is deterministic from the user_id.

use sigillr_web::identicon::{ICON_VERSION, identicon_svg};

/// The icon of `ada-lovelace`, computed independently of this crate from the Design's algorithm.
const GOLDEN_ADA: &str = concat!(
    r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 7 7" role="img" aria-label="Icon for ada-lovelace">"#,
    r#"<rect width="7" height="7" fill="hsl(345,25%,94%)"/><g fill="hsl(345,60%,28%)">"#,
    r#"<rect x="2" y="1" width="1" height="1"/><rect x="3" y="1" width="1" height="1"/><rect x="4" y="1" width="1" height="1"/>"#,
    r#"<rect x="1" y="2" width="1" height="1"/><rect x="3" y="2" width="1" height="1"/><rect x="5" y="2" width="1" height="1"/>"#,
    r#"<rect x="2" y="3" width="1" height="1"/><rect x="3" y="3" width="1" height="1"/><rect x="4" y="3" width="1" height="1"/>"#,
    r#"<rect x="2" y="4" width="1" height="1"/><rect x="4" y="4" width="1" height="1"/>"#,
    r#"<rect x="1" y="5" width="1" height="1"/><rect x="2" y="5" width="1" height="1"/><rect x="3" y="5" width="1" height="1"/>"#,
    r#"<rect x="4" y="5" width="1" height="1"/><rect x="5" y="5" width="1" height="1"/></g></svg>"#,
);

/// A user_id whose digest has its 15 grid bits all zero (found by search, checked below).
const ZERO_BITS_ID: &str = "zero-18542";

/// The cells `(x, y)` an icon draws.
fn cells(svg: &str) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for part in svg.split(r#"<rect x=""#).skip(1) {
        let x: u32 = part.split('"').next().unwrap().parse().unwrap();
        let y: u32 = part
            .split(r#"y=""#)
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .parse()
            .unwrap();
        out.push((x, y));
    }
    out
}

#[test]
fn identicon_deterministic_from_user_id() {
    assert_eq!(ICON_VERSION, "v1");
    // Byte-identical twice.
    assert_eq!(identicon_svg("ada-lovelace"), identicon_svg("ada-lovelace"));
    // Equal to the golden SVG.
    assert_eq!(identicon_svg("ada-lovelace"), GOLDEN_ADA);
    // Two ids differ.
    assert_ne!(identicon_svg("ada-lovelace"), identicon_svg("grace-hopper"));
    // The grid is mirrored: column 4-c draws when column c draws, for many ids.
    for i in 0..200 {
        let id = format!("user-{i}");
        let cs = cells(&identicon_svg(&id));
        assert!(!cs.is_empty(), "{id} draws nothing");
        for &(x, y) in &cs {
            assert!((1..=5).contains(&x) && (1..=5).contains(&y));
            let mirror = 6 - x;
            assert!(cs.contains(&(mirror, y)), "{id}: ({x},{y}) not mirrored");
        }
    }
    // An all-zero grid draws the whole centre column, and nothing else.
    let mut zero = cells(&identicon_svg(ZERO_BITS_ID));
    zero.sort_unstable();
    assert_eq!(zero, vec![(3, 1), (3, 2), (3, 3), (3, 4), (3, 5)]);
    // The label is escaped.
    assert!(identicon_svg("a\"<b>").contains("Icon for a&quot;&lt;b&gt;\""));
}

/// sRGB relative luminance of `hsl(h, s, l)` (CSS Color 4 conversion, WCAG 2.1 luminance).
fn luminance(h: f64, s: f64, l: f64) -> f64 {
    let f = |n: f64| {
        let k = (n + h / 30.0) % 12.0;
        let a = s * l.min(1.0 - l);
        l - a * (-1.0f64).max((k - 3.0).min(9.0 - k).min(1.0))
    };
    let lin = |c: f64| {
        if c <= 0.04045 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(f(0.0)) + 0.7152 * lin(f(8.0)) + 0.0722 * lin(f(4.0))
}

#[test]
fn identicon_contrast_all_hues() {
    // The icon uses exactly these two colours.
    let svg = identicon_svg("ada-lovelace");
    assert!(svg.contains(",25%,94%)") && svg.contains(",60%,28%)"));
    let mut worst = f64::MAX;
    for hue in 0..360 {
        let h = f64::from(hue);
        let bg = luminance(h, 0.25, 0.94);
        let fg = luminance(h, 0.60, 0.28);
        let ratio = (bg + 0.05) / (fg + 0.05);
        worst = worst.min(ratio);
        assert!(ratio >= 4.5, "hue {hue}: contrast {ratio:.3} under 4.5:1");
    }
    assert!(worst >= 4.5);
}
