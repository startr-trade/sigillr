//! FTR-027: the site's tokens, components and templates meet WCAG 2.1 AA in the light and the
//! dark theme. These tests read the theme input, the committed stylesheet, the scripts and the
//! templates as files; none starts a server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const INPUT: &str = include_str!("../tailwind/input.css");
const APP_CSS: &str = include_str!("../assets/app.css");

/// The backgrounds a text or control may sit on when its own element sets none.
const PAGE_BGS: [&str; 3] = ["canvas", "surface", "sunken"];
/// The backgrounds a control may sit on: the page backgrounds and the state washes.
const CONTROL_BGS: [&str; 6] = [
    "canvas",
    "surface",
    "sunken",
    "ok-bg",
    "warn-bg",
    "danger-bg",
];
/// The text tokens the children of a tile or alert use.
const WASH_CHILD_TEXT: [&str; 4] = ["ink", "muted", "heading", "seal"];
/// The components whose border is a control boundary (WCAG 1.4.11).
const CONTROL_UTILITIES: [&str; 5] = [
    "ui-control",
    "ui-check",
    "ui-btn-secondary",
    "ui-btn-danger",
    "ui-theme-switch",
];
/// The logo's indigo (the unchanged brand asset).
const LOGO_INDIGO: &str = "#26317E";

// ---------------------------------------------------------------------------------------------
// Reading the theme input
// ---------------------------------------------------------------------------------------------

/// `css` without `/* … */` comments.
fn without_comments(css: &str) -> String {
    let mut out = String::new();
    let mut rest = css;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        match rest[i..].find("*/") {
            Some(j) => rest = &rest[i + j + 2..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// The body between the braces of the first block whose header starts with `header`.
fn block<'a>(css: &'a str, header: &str) -> Option<&'a str> {
    let at = css.find(header)?;
    let open = at + css[at..].find('{')?;
    let mut depth = 0usize;
    for (k, c) in css[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&css[open + 1..open + k]);
                }
            }
            _ => {}
        }
    }
    None
}

/// The `--color-<name>: #rrggbb` declarations directly in `body` (nested blocks included).
fn colour_tokens(body: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for decl in body.split([';', '{', '}']) {
        let decl = decl.trim();
        if let Some(rest) = decl.strip_prefix("--color-")
            && let Some((name, value)) = rest.split_once(':')
        {
            let name = name.trim();
            if name.contains('*') {
                continue;
            }
            out.insert(name.to_owned(), value.trim().to_ascii_uppercase());
        }
    }
    out
}

/// The light values: the colour tokens of `@theme`.
fn light(css: &str) -> BTreeMap<String, String> {
    colour_tokens(block(css, "@theme").expect("@theme"))
}

/// The two dark blocks: the system-setting one and the switch's one.
fn dark_blocks(css: &str) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let media = block(css, ":root:not([data-theme=light])").expect("the system dark block");
    let switch = block(css, ":root[data-theme=dark]").expect("the switch's dark block");
    (colour_tokens(media), colour_tokens(switch))
}

/// Every `@utility <name> { … }` of `css`.
fn utilities(css: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = css;
    while let Some(i) = rest.find("@utility ") {
        let after = &rest[i + 9..];
        let name: String = after
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '{')
            .collect();
        let body = block(after, &name).unwrap_or("").to_owned();
        out.push((name, body));
        rest = &after[1..];
    }
    out
}

/// The classes of the `@apply` rules of `body`.
fn applied(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("@apply ") {
        let after = &rest[i + 7..];
        let end = after.find(';').unwrap_or(after.len());
        out.extend(after[..end].split_whitespace().map(str::to_owned));
        rest = &after[end..];
    }
    out
}

/// `class` split into its variant prefix and its utility (`hover:bg-x` → (`hover:`, `bg-x`)),
/// the split taken at the last `:` outside brackets.
fn split_variant(class: &str) -> (&str, &str) {
    let mut depth = 0i32;
    let mut cut = None;
    for (k, c) in class.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            ':' if depth == 0 => cut = Some(k),
            _ => {}
        }
    }
    match cut {
        Some(k) => (&class[..=k], &class[k + 1..]),
        None => ("", class),
    }
}

/// What a component sets: its text colours, its backgrounds (with whether any is unconditional)
/// and its border colours, all as token names.
#[derive(Default, Debug)]
struct Sets {
    text: Vec<String>,
    bg: Vec<String>,
    base_bg: bool,
    border: Vec<String>,
}

fn sets(body: &str, tokens: &BTreeMap<String, String>) -> Sets {
    let mut s = Sets::default();
    for class in applied(body) {
        let (variant, utility) = split_variant(&class);
        let token = |prefix: &str| {
            utility
                .strip_prefix(prefix)
                .filter(|t| tokens.contains_key(*t))
                .map(str::to_owned)
        };
        if let Some(t) = token("text-") {
            s.text.push(t);
        } else if let Some(t) = token("bg-") {
            s.base_bg |= variant.is_empty();
            s.bg.push(t);
        } else if let Some(t) = ["border-", "border-t-", "border-b-", "accent-", "outline-"]
            .iter()
            .find_map(|p| token(p))
        {
            s.border.push(t);
        }
    }
    // raw declarations: `color: var(--color-x)` and the like
    let mut rest = body;
    while let Some(i) = rest.find("var(--color-") {
        let name: String = rest[i + 12..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let start = rest[..i].rfind([';', '{', '}']).map_or(0, |k| k + 1);
        let property = rest[start..i].split(':').next().unwrap_or("").trim();
        match property {
            "color" => s.text.push(name),
            "background-color" => {
                s.base_bg = true;
                s.bg.push(name);
            }
            "border-color" | "border-top-color" => s.border.push(name),
            _ => {}
        }
        rest = &rest[i + 12..];
    }
    s
}

// ---------------------------------------------------------------------------------------------
// Contrast
// ---------------------------------------------------------------------------------------------

/// WCAG 2.1 relative luminance of `#rrggbb`.
fn luminance(hex: &str) -> f64 {
    let channel = |i: usize| {
        let c = f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()) / 255.0;
        if c <= 0.039_28 {
            c / 12.92
        } else {
            ((c + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
}

/// WCAG 2.1 contrast ratio of two `#rrggbb` colours.
fn contrast(a: &str, b: &str) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// One pair to check: foreground token, background token, the minimum ratio, and why.
type Pair = (String, String, f64, String);

/// Every pair the components of `css` make: text on its background (or on each page
/// background when it sets none unconditionally), the washes with their children's text, the
/// control borders on every background a control sits on, and the focus ring.
fn component_pairs(css: &str) -> Vec<Pair> {
    let tokens = light(css);
    let mut pairs = Vec::new();
    for (name, body) in utilities(css) {
        let s = sets(&body, &tokens);
        let mut bgs: Vec<String> = s.bg.clone();
        if !s.base_bg {
            bgs.extend(PAGE_BGS.iter().map(|b| (*b).to_owned()));
        }
        for t in &s.text {
            for b in &bgs {
                pairs.push((t.clone(), b.clone(), 4.5, format!("{name}: text")));
            }
        }
        if (name.starts_with("ui-tile-") || name.starts_with("ui-alert-")) && !s.bg.is_empty() {
            for t in WASH_CHILD_TEXT {
                for b in &s.bg {
                    pairs.push((t.to_owned(), b.clone(), 4.5, format!("{name}: child text")));
                }
            }
        }
        if CONTROL_UTILITIES.contains(&name.as_str()) {
            assert!(!s.border.is_empty(), "{name} has no boundary colour");
            for t in s.border.iter().filter(|t| *t != "transparent") {
                for b in CONTROL_BGS {
                    pairs.push((t.clone(), b.to_owned(), 3.0, format!("{name}: boundary")));
                }
            }
        }
    }
    for b in PAGE_BGS {
        pairs.push(("focus".into(), b.into(), 3.0, "focus ring".into()));
    }
    pairs
}

/// The pairs of `pairs` that fail in a theme, as messages.
fn failures(pairs: &[Pair], theme: &str, values: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (fg, bg, min, why) in pairs {
        let (Some(f), Some(b)) = (values.get(fg), values.get(bg)) else {
            out.push(format!("{theme}: {why}: unknown token {fg} or {bg}"));
            continue;
        };
        let c = contrast(f, b);
        if c < *min {
            out.push(format!(
                "{theme}: {why}: {fg} on {bg} is {c:.2}, needs {min}"
            ));
        }
    }
    out
}

/// Every failing pair of `css` in both themes, the logo on its plate included.
fn theme_failures(input: &str) -> Vec<String> {
    let css = without_comments(input);
    let pairs = component_pairs(&css);
    let light = light(&css);
    let (dark, _) = dark_blocks(&css);
    let mut out = failures(&pairs, "light", &light);
    out.extend(failures(&pairs, "dark", &dark));
    for (theme, values) in [("light", &light), ("dark", &dark)] {
        let plate = values.get("plate").expect("plate");
        let c = contrast(LOGO_INDIGO, plate);
        if c < 4.5 {
            out.push(format!("{theme}: the logo on its plate is {c:.2}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Templates
// ---------------------------------------------------------------------------------------------

fn crate_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every file under `dir` with the extension `ext`, with its text.
fn files(dir: &Path, ext: &str) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == ext) {
                let text = std::fs::read_to_string(&p).unwrap();
                out.push((p, text));
            }
        }
    }
    out.sort();
    out
}

fn templates() -> Vec<(PathBuf, String)> {
    files(&crate_dir().join("templates"), "html")
}

/// The class tokens of every `class="…"` attribute in `html`; askama code is kept as text, so
/// the classes inside `{% if %}` branches are seen too.
fn class_tokens(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("class=\"") {
        rest = &rest[i + 7..];
        let end = rest.find('"').unwrap_or(rest.len());
        out.extend(
            rest[..end]
                .split_whitespace()
                .filter(|t| !t.contains(['{', '}', '%']))
                .map(str::to_owned),
        );
        rest = &rest[end..];
    }
    out
}

// ---------------------------------------------------------------------------------------------
// R-2
// ---------------------------------------------------------------------------------------------

/// R-2: every text, boundary and focus pair the components make meets AA in both themes, and
/// the logo meets 4.5:1 on its plate. The pairs are derived from the `@utility` rules, so a new
/// component's pair is checked without editing this test.
#[test]
fn token_pairs_meet_wcag_aa() {
    let failed = theme_failures(INPUT);
    assert!(failed.is_empty(), "{failed:#?}");
    let pairs = component_pairs(&without_comments(INPUT));
    assert!(pairs.len() > 100, "{}", pairs.len());
    // the pairs named in the Design are among those derived
    for (fg, bg) in [
        ("on-primary", "primary"),
        ("on-primary", "primary-hover"),
        ("seal", "seal-tint"),
        ("warn", "warn-bg"),
        ("muted", "danger-bg"),
        ("field", "sunken"),
        ("field", "warn-bg"),
        ("danger", "canvas"),
    ] {
        assert!(
            pairs.iter().any(|(f, b, _, _)| f == fg && b == bg),
            "{fg} on {bg} not derived"
        );
    }
    // the check itself: a dark muted grey that fails, and a new component with a failing pair
    let dimmed = INPUT.replacen("--color-muted: #9DA3C2;", "--color-muted: #5A6080;", 1);
    assert!(!theme_failures(&dimmed).is_empty());
    let added = format!("{INPUT}\n@utility ui-probe {{ @apply bg-surface text-line; }}\n");
    assert!(
        theme_failures(&added)
            .iter()
            .any(|f| f.contains("ui-probe")),
        "a new component's pair is checked"
    );
    // the measure itself: black on white is 21:1
    assert!((contrast("#000000", "#FFFFFF") - 21.0).abs() < 1e-9);
}

/// R-2: every colour token has a dark value, the same in both dark blocks, and no dark block
/// sets a token the light theme lacks.
#[test]
fn theme_tokens_have_both_values() {
    fn check(input: &str) -> Vec<String> {
        let css = without_comments(input);
        let light = light(&css);
        let (media, switch) = dark_blocks(&css);
        let mut out = Vec::new();
        for name in light.keys() {
            match (media.get(name), switch.get(name)) {
                (Some(a), Some(b)) if a == b => {}
                (a, b) => out.push(format!("{name}: system {a:?}, switch {b:?}")),
            }
        }
        for name in media.keys().chain(switch.keys()) {
            if !light.contains_key(name) {
                out.push(format!("{name}: dark only"));
            }
        }
        for (name, v) in light.iter().chain(media.iter()).chain(switch.iter()) {
            let hex =
                v.len() == 7 && v.starts_with('#') && v[1..].chars().all(|c| c.is_ascii_hexdigit());
            if !hex {
                out.push(format!("{name}: {v} is not #rrggbb"));
            }
        }
        out
    }
    let problems = check(INPUT);
    assert!(problems.is_empty(), "{problems:#?}");
    assert!(light(&without_comments(INPUT)).len() >= 27);
    // the check itself: a token added to the light theme only
    let added = INPUT.replacen("@theme {", "@theme {\n  --color-probe: #123456;", 1);
    assert!(check(&added).iter().any(|p| p.starts_with("probe")));
}

// ---------------------------------------------------------------------------------------------
// R-3, R-7, size
// ---------------------------------------------------------------------------------------------

/// Every class string the site's markup is built from: templates and the components.
fn all_classes() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (path, html) in templates() {
        for t in class_tokens(&html) {
            out.push((path.display().to_string(), t));
        }
    }
    for (name, body) in utilities(&without_comments(INPUT)) {
        for t in applied(&body) {
            out.push((name.clone(), t));
        }
    }
    out
}

/// R-3: one focus rule for every focusable element, 2 px in the focus token; nothing removes
/// it; the focus token is at least 3:1 on every page background in both themes.
#[test]
fn every_focusable_element_shows_focus() {
    let css = without_comments(INPUT);
    let rule = block(&css, ":focus-visible").expect("the focus rule");
    let rule: String = rule.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        rule.contains("outline: 2px solid var(--color-focus);"),
        "{rule}"
    );
    assert!(rule.contains("outline-offset: 2px;"), "{rule}");
    let removes = |t: &str| {
        let (_, u) = split_variant(t);
        matches!(u, "outline-none" | "outline-hidden" | "outline-0")
    };
    let bad: Vec<_> = all_classes()
        .into_iter()
        .filter(|(_, t)| removes(t))
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(removes("focus:outline-none"));
    let light = light(&css);
    let (dark, _) = dark_blocks(&css);
    for values in [&light, &dark] {
        for bg in PAGE_BGS {
            let c = contrast(&values["focus"], &values[bg]);
            assert!(c >= 3.0, "focus on {bg}: {c:.2}");
        }
    }
}

/// R-7: the reduced-motion rule exists, and no template or component animates outside
/// `motion-safe:`.
#[test]
fn motion_respects_reduced_motion() {
    let css = without_comments(INPUT);
    let rule = block(&css, "@media (prefers-reduced-motion: reduce)").expect("the rule");
    for p in [
        "transition-duration: 0.01ms !important",
        "animation-duration: 0.01ms !important",
        "scroll-behavior: auto !important",
    ] {
        assert!(rule.contains(p), "{p}");
    }
    let moves = |t: &str| {
        let (variant, u) = split_variant(t);
        (u.starts_with("transition") || u.starts_with("animate-") || u.starts_with("duration-"))
            && !variant.contains("motion-safe:")
    };
    let bad: Vec<_> = all_classes()
        .into_iter()
        .filter(|(_, t)| moves(t))
        .collect();
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(moves("transition-all"));
    assert!(!moves("motion-safe:transition-colors"));
}

/// The stylesheet stays small, and was regenerated after the theme changed (`make css`).
#[test]
fn app_css_stays_small() {
    assert!(APP_CSS.len() <= 24 * 1024, "{} bytes", APP_CSS.len());
    assert!(APP_CSS.contains("[data-theme=dark]"), "run `make css`");
    assert!(APP_CSS.contains("prefers-reduced-motion"), "run `make css`");
    assert!(APP_CSS.contains(":focus-visible"), "run `make css`");
}
