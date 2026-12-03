//! FTR-027: the site's tokens, components and templates meet WCAG 2.1 AA in the light and the
//! dark theme. These tests read the theme input, the committed stylesheet, the scripts and the
//! templates as files; none starts a server.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const INPUT: &str = include_str!("../../tailwind/input.css");
const APP_CSS: &str = include_str!("../../assets/app.css");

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

/// `value` with each askama expression, tag or comment replaced by a space.
fn without_template_code(value: &str) -> String {
    let mut out = String::new();
    let mut rest = value;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let close = match rest.as_bytes().get(i + 1) {
            Some(b'{') => "}}",
            Some(b'%') => "%}",
            Some(b'#') => "#}",
            _ => {
                out.push('{');
                rest = &rest[i + 1..];
                continue;
            }
        };
        out.push(' ');
        match rest[i + 2..].find(close) {
            Some(j) => rest = &rest[i + 2 + j + close.len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// The class tokens of every `class="…"` attribute in `html`; the classes in each branch of
/// an askama `{% if %}` are all kept, the askama code itself left out.
fn class_tokens(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("class=\"") {
        rest = &rest[i + 7..];
        let end = value_end(rest);
        out.extend(
            without_template_code(&rest[..end])
                .split_whitespace()
                .map(str::to_owned),
        );
        rest = &rest[end..];
    }
    out
}

/// The end of an attribute value that starts at `rest`: the first `"` outside askama code.
fn value_end(rest: &str) -> usize {
    let mut k = 0;
    while k < rest.len() {
        let r = &rest[k..];
        if r.starts_with("{%") || r.starts_with("{{") {
            let close = if r.starts_with("{%") { "%}" } else { "}}" };
            k += r.find(close).map_or(r.len(), |j| j + 2);
        } else if r.starts_with('"') {
            return k;
        } else {
            k += r.chars().next().map_or(1, char::len_utf8);
        }
    }
    rest.len()
}

/// One element of a template: its tag, its raw attributes, its classes, its parent and the
/// text directly after its start tag.
#[derive(Debug)]
struct El {
    tag: String,
    attrs: String,
    classes: Vec<String>,
    parent: Option<usize>,
    text: String,
}

impl El {
    /// The value of the attribute `name`, askama code kept.
    fn attr(&self, name: &str) -> Option<&str> {
        let needle = format!(" {name}=\"");
        let i = self.attrs.find(&needle)? + needle.len();
        let rest = &self.attrs[i..];
        Some(&rest[..value_end(rest)])
    }
    fn has(&self, class: &str) -> bool {
        self.classes.iter().any(|c| c == class)
    }
}

const VOID: [&str; 9] = [
    "input", "br", "img", "meta", "link", "hr", "source", "area", "wbr",
];

/// The elements of `html`, with their nesting; askama code is skipped, both branches of an
/// `{% if %}` are read as written.
fn elements(html: &str) -> Vec<El> {
    let mut out: Vec<El> = Vec::new();
    let mut stack: Vec<usize> = Vec::new();
    let mut k = 0;
    while let Some(i) = html[k..].find('<').map(|i| k + i) {
        let rest = &html[i + 1..];
        if let Some(close) = rest.strip_prefix('/') {
            let name: String = close
                .chars()
                .take_while(char::is_ascii_alphanumeric)
                .collect();
            if let Some(pos) = stack.iter().rposition(|e| out[*e].tag == name) {
                stack.truncate(pos);
            }
            k = i + 2;
            continue;
        }
        if !rest.starts_with(|c: char| c.is_ascii_alphabetic()) {
            k = i + 1;
            continue;
        }
        let end = i + 1 + value_end_tag(rest);
        let inner = &html[i + 1..end];
        let tag: String = inner
            .chars()
            .take_while(char::is_ascii_alphanumeric)
            .collect();
        let attrs = inner[tag.len()..].to_owned();
        let classes = class_tokens(&attrs);
        let text_end = html[end..].find('<').map_or(html.len(), |j| end + j);
        let text = html.get(end + 1..text_end).unwrap_or("").to_owned();
        out.push(El {
            tag: tag.clone(),
            attrs,
            classes,
            parent: stack.last().copied(),
            text,
        });
        if !VOID.contains(&tag.as_str()) && !inner.ends_with('/') {
            stack.push(out.len() - 1);
        }
        k = end;
    }
    out
}

/// The offset of a start tag's closing `>` in `rest` (which starts after `<`), skipping
/// askama code.
fn value_end_tag(rest: &str) -> usize {
    let mut k = 0;
    let mut quoted = false;
    while k < rest.len() {
        let r = &rest[k..];
        if r.starts_with("{%") || r.starts_with("{{") {
            let close = if r.starts_with("{%") { "%}" } else { "}}" };
            k += r.find(close).map_or(r.len(), |j| j + 2);
            continue;
        }
        let c = r.chars().next().unwrap();
        if c == '"' {
            quoted = !quoted;
        } else if c == '>' && !quoted {
            return k;
        }
        k += c.len_utf8();
    }
    rest.len()
}

/// The ancestors of element `i`, nearest first, itself included.
fn lineage(els: &[El], i: usize) -> Vec<usize> {
    let mut out = vec![i];
    let mut at = els[i].parent;
    while let Some(p) = at {
        out.push(p);
        at = els[p].parent;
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
    for t in applied(&without_comments(INPUT)) {
        out.push(("input.css".to_owned(), t));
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

/// The stylesheet stays small, and was regenerated after the theme changed (`make css`). The
/// budget is 26 KiB since the public directory's map and tag cloud (FTR-035) added their fill and
/// size classes (25,775 bytes); it was 24 KiB before.
#[test]
fn app_css_stays_small() {
    assert!(APP_CSS.len() <= 26 * 1024, "{} bytes", APP_CSS.len());
    assert!(APP_CSS.contains("[data-theme=dark]"), "run `make css`");
    assert!(APP_CSS.contains("prefers-reduced-motion"), "run `make css`");
    assert!(APP_CSS.contains(":focus-visible"), "run `make css`");
}

// ---------------------------------------------------------------------------------------------
// R-5, R-11, R-13
// ---------------------------------------------------------------------------------------------

const LAYOUT: &str = include_str!("../../templates/layout.html");
const THEME_JS: &str = include_str!("../../assets/theme.js");
const SWITCH: &str = include_str!("../../templates/partials/theme_switch.html");

/// The heading levels of `html`, in order.
fn heading_levels(html: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(i) = rest.find("<h") {
        let after = &rest[i + 2..];
        if let Some(d) = after.chars().next().and_then(|c| c.to_digit(10))
            && after[1..].starts_with([' ', '>'])
        {
            out.push(u8::try_from(d).unwrap());
        }
        rest = after;
    }
    out
}

/// The problems of one page template: not extending the layout, not exactly one `h1`, a
/// skipped heading level.
fn heading_problems(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    if !html.contains(r#"{% extends "layout.html" %}"#) {
        out.push("does not extend layout.html".into());
    }
    let levels = heading_levels(html);
    if levels.iter().filter(|l| **l == 1).count() != 1 {
        out.push(format!("h1 count, levels {levels:?}"));
    }
    let mut deepest = 0u8;
    for l in levels {
        if l > deepest + 1 {
            out.push(format!("h{l} after h{deepest}"));
        }
        deepest = deepest.max(l);
    }
    out
}

/// The problems of the layout: the skip link first in `body`, one `header`, `main id="main"`,
/// a `footer`.
fn layout_problems(layout: &str) -> Vec<String> {
    let mut out = Vec::new();
    let body = layout.find("<body").map(|i| {
        let open = i + layout[i..].find('>').unwrap() + 1;
        layout[open..].trim_start()
    });
    if !body.is_some_and(|b| b.starts_with(r##"<a class="ui-skip" href="#main">"##)) {
        out.push("the skip link is not body's first element".into());
    }
    if layout.matches("<header").count() != 1 {
        out.push("one header".into());
    }
    if !layout.contains(r#"<main id="main""#) {
        out.push("main id".into());
    }
    if layout.matches("<footer").count() != 1 {
        out.push("one footer".into());
    }
    out
}

/// R-5: one `h1` per page and no skipped level; the layout's skip link, header, main and
/// footer; every `nav` labelled; both navigations mark the current page.
#[test]
fn pages_have_one_h1_skip_link_and_landmarks() {
    let mut problems = Vec::new();
    let mut pages = 0;
    for (path, html) in templates() {
        let partial = path.components().any(|c| c.as_os_str() == "partials");
        if !partial && !path.ends_with("layout.html") {
            pages += 1;
            for p in heading_problems(&html) {
                problems.push(format!("{}: {p}", path.display()));
            }
        }
        let mut rest = html.as_str();
        while let Some(i) = rest.find("<nav") {
            let end = rest[i..].find('>').unwrap();
            if !rest[i..i + end].contains("aria-label=") {
                problems.push(format!("{}: nav without aria-label", path.display()));
            }
            rest = &rest[i + end..];
        }
    }
    problems.extend(layout_problems(LAYOUT));
    for nav in [
        include_str!("../../templates/partials/account_nav.html"),
        include_str!("../../templates/partials/public_nav.html"),
    ] {
        if !nav.contains(r#" aria-current="page""#) || !nav.contains("{% if current ==") {
            problems.push("a navigation does not mark the current page".into());
        }
    }
    assert!(pages > 30, "{pages}");
    assert!(problems.is_empty(), "{problems:#?}");
    // the checks themselves
    let moved = LAYOUT.replacen(
        r##"<a class="ui-skip" href="#main">Skip to content</a>"##,
        "",
        1,
    );
    let moved = moved.replacen(
        "</header>",
        r##"</header><a class="ui-skip" href="#main">Skip to content</a>"##,
        1,
    );
    assert!(!layout_problems(&moved).is_empty());
    assert!(!heading_problems(r#"{% extends "layout.html" %}<h1>a</h1><h3>b</h3>"#).is_empty());
    assert!(!heading_problems(r#"{% extends "layout.html" %}<h1>a</h1><h1>b</h1>"#).is_empty());
    assert!(
        heading_problems(r#"{% extends "layout.html" %}<h1>a</h1><h2>b</h2><h3>c</h3><h2>d</h2>"#)
            .is_empty()
    );
}

/// The values after each `needle` in `text`, up to the next quote, parenthesis or space.
fn values_after<'a>(text: &'a str, needle: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(i) = rest.find(needle) {
        let v = rest[i + needle.len()..].trim_start_matches(['"', '\'', ' ']);
        let end = v
            .find(['"', '\'', ')', ' ', ';', '>', ','])
            .unwrap_or(v.len());
        out.push(&v[..end]);
        rest = &rest[i + needle.len()..];
    }
    out
}

/// What in `text` loads something from another host.
fn remote_loads(text: &str) -> Vec<String> {
    let remote = |v: &str| {
        let v = v.to_ascii_lowercase();
        v.starts_with("http:") || v.starts_with("https:") || v.starts_with("//")
    };
    let mut out = Vec::new();
    for needle in ["src=", "url(", "@import "] {
        for v in values_after(text, needle) {
            if remote(v) {
                out.push(format!("{needle}{v}"));
            }
        }
    }
    let mut rest = text;
    while let Some(i) = rest.find("<link") {
        let end = rest[i..].find('>').unwrap_or(rest.len() - i);
        for v in values_after(&rest[i..i + end], "href=") {
            if remote(v) {
                out.push(format!("<link href={v}"));
            }
        }
        rest = &rest[i + 5..];
    }
    out
}

/// R-11: no page loads an asset, a font or a script from another host; a link (`<a href>`)
/// loads nothing and is allowed.
#[test]
fn pages_load_nothing_from_other_hosts() {
    let mut sources: Vec<(String, String)> = templates()
        .into_iter()
        .map(|(p, t)| (p.display().to_string(), t))
        .collect();
    sources.push(("input.css".into(), INPUT.into()));
    sources.push(("app.css".into(), APP_CSS.into()));
    for (p, t) in files(&crate_dir().join("assets"), "js") {
        sources.push((p.display().to_string(), t));
    }
    let mut found = Vec::new();
    for (name, text) in &sources {
        for r in remote_loads(text) {
            found.push(format!("{name}: {r}"));
        }
    }
    assert!(sources.len() > 40, "{}", sources.len());
    assert!(found.is_empty(), "{found:#?}");
    // the check itself
    assert!(!remote_loads(r#"@import url("https://fonts.example/css");"#).is_empty());
    assert!(!remote_loads(r#"<script src="//cdn.example/x.js">"#).is_empty());
    assert!(
        !remote_loads(r#"<link rel="stylesheet" href="https://cdn.example/x.css">"#).is_empty()
    );
    assert!(
        remote_loads(r#"<a class="ui-link" href="https://github.com/startr-trade/sigillr">"#)
            .is_empty()
    );
}

/// The problems of the theme's wiring in a layout, a switch partial and a script.
fn wiring_problems(layout: &str, switch: &str, js: &str) -> Vec<String> {
    let mut out = Vec::new();
    let head = &layout[..layout.find("</head>").unwrap_or(0)];
    let script = head.find(r#"<script src="/assets/theme.js"></script>"#);
    let sheet = head.find(r#"<link rel="stylesheet" href="/assets/app.css">"#);
    match (script, sheet) {
        (Some(a), Some(b)) if a < b => {}
        _ => out.push("theme.js is not in head before the stylesheet".into()),
    }
    if !head.contains(r#"<meta name="color-scheme" content="light dark">"#) {
        out.push("no color-scheme meta".into());
    }
    if !layout.contains(r#"{% include "partials/theme_switch.html" %}"#) {
        out.push("the switch is not in the layout".into());
    }
    let open = &switch[switch.find("<div").unwrap_or(0)..];
    let open = &open[..open.find('>').unwrap_or(0)];
    for want in [
        r#"role="group""#,
        r#"aria-label="Colour theme""#,
        "data-theme-switch",
        " hidden",
    ] {
        if !open.contains(want) {
            out.push(format!("the switch lacks {want}"));
        }
    }
    for choice in ["system", "light", "dark"] {
        let b = format!(r#"<button type="button" data-theme-choice="{choice}" aria-pressed="#);
        if !switch.contains(&b) {
            out.push(format!("the switch lacks {choice}"));
        }
    }
    if !js.contains(r#"var KEY = "sigillr-theme";"#) {
        out.push("the storage key".into());
    }
    for call in ["getItem(", "setItem(", "removeItem("] {
        for v in values_after(js, call) {
            if v != "KEY" {
                out.push(format!("{call}{v}"));
            }
        }
    }
    if !js.contains(r#""data-theme""#) {
        out.push("the attribute".into());
    }
    for banned in [
        "fetch",
        "XMLHttpRequest",
        "sendBeacon",
        "document.cookie",
        "eval(",
        "innerHTML",
        "new Function",
        "document.write",
    ] {
        if js.contains(banned) {
            out.push(format!("theme.js names {banned}"));
        }
    }
    out
}

/// R-13: the theme script runs in `head` before the stylesheet; the switch is a labelled group
/// of three pressed-state buttons, hidden until the script runs; both dark blocks exist; the
/// script keeps one word under one key in local storage and sends nothing.
#[test]
fn theme_switch_is_wired() {
    let problems = wiring_problems(LAYOUT, SWITCH, THEME_JS);
    assert!(problems.is_empty(), "{problems:#?}");
    let css = without_comments(INPUT);
    assert!(block(&css, "@media (prefers-color-scheme: dark)").is_some());
    let _ = dark_blocks(&css);
    // the checks themselves: the script moved to the end of body, a cookie written
    let moved = LAYOUT
        .replacen(r#"<script src="/assets/theme.js"></script>"#, "", 1)
        .replacen(
            "</body>",
            r#"<script src="/assets/theme.js"></script></body>"#,
            1,
        );
    assert!(!wiring_problems(&moved, SWITCH, THEME_JS).is_empty());
    let cookie = THEME_JS.replacen(
        "apply(stored());",
        "apply(stored()); document.cookie = 't=1';",
        1,
    );
    assert!(!wiring_problems(LAYOUT, SWITCH, &cookie).is_empty());
}

/// The sha256 of the header's logo, `sigillr-lockup-compact.svg`, as released: the logo is
/// placed on a plate, never recoloured.
const LOGO_SHA256: &str = "46c2a53a07d933936bf6495cbcab886ec0ad7fea90139ce296c1bbf58e5459a3";

/// R-13: the logo link has no plate (the dark lockup exists); the plate token stays white in
/// both themes (the QR code keeps it); the light logo file is unchanged and its indigo is the one the contrast check uses.
#[test]
fn logo_has_no_plate_and_the_plate_token_stays_white() {
    use sha2::Digest as _;
    fn plate_problems(input: &str, layout: &str) -> Vec<String> {
        let mut out = Vec::new();
        let link = layout
            .find(r#"<img src="/assets/sigillr-lockup-compact.svg""#)
            .and_then(|i| layout[..i].rfind("<a "))
            .map(|i| &layout[i..layout[i..].find('>').map_or(i, |e| i + e)]);
        // FTR-027: the lockups come in a light and a dark form, so no plate sits behind them
        if link.is_some_and(|l| l.contains("bg-plate")) {
            out.push("the logo link has a bg-plate".into());
        }
        let css = without_comments(input);
        let (media, switch) = dark_blocks(&css);
        for (theme, values) in [
            ("light", light(&css)),
            ("system dark", media),
            ("dark", switch),
        ] {
            if values.get("plate").map(String::as_str) != Some("#FFFFFF") {
                out.push(format!("{theme}: plate is not #FFFFFF"));
            }
        }
        out
    }
    let problems = plate_problems(INPUT, LAYOUT);
    assert!(problems.is_empty(), "{problems:#?}");
    let logo = include_bytes!("../../assets/brand/sigillr-lockup-compact.svg");
    let sha = sha2::Sha256::digest(logo);
    let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, LOGO_SHA256, "the logo file changed");
    assert!(std::str::from_utf8(logo).unwrap().contains(LOGO_INDIGO));
    // the check itself: a dark plate set to the night colour
    let at = INPUT.find(":root[data-theme=dark]").unwrap();
    let night = format!(
        "{}{}",
        &INPUT[..at],
        INPUT[at..].replacen("--color-plate: #FFFFFF;", "--color-plate: #0F1117;", 1)
    );
    assert_ne!(night, INPUT);
    assert!(!plate_problems(&night, LAYOUT).is_empty());
}

// ---------------------------------------------------------------------------------------------
// R-1, R-2 (templates), R-4, R-6, R-12
// ---------------------------------------------------------------------------------------------

/// The colour tokens of the Design's palette: the only colours a template may name.
const TOKENS: [&str; 27] = [
    "canvas",
    "surface",
    "sunken",
    "line",
    "field",
    "ink",
    "heading",
    "muted",
    "seal",
    "seal-hover",
    "on-seal",
    "seal-tint",
    "primary",
    "primary-hover",
    "on-primary",
    "saffron",
    "focus",
    "plate",
    "ok",
    "ok-bg",
    "ok-line",
    "warn",
    "warn-bg",
    "warn-line",
    "danger",
    "danger-bg",
    "danger-line",
];

/// The prefixes of a utility that may name a colour, longest first.
const COLOUR_PREFIXES: [&str; 19] = [
    "border-t-",
    "border-b-",
    "border-l-",
    "border-r-",
    "border-x-",
    "border-y-",
    "divide-x-",
    "divide-y-",
    "decoration-",
    "outline-",
    "divide-",
    "border-",
    "accent-",
    "stroke-",
    "text-",
    "ring-",
    "fill-",
    "bg-",
    "from-",
];

/// The suffixes after a colour prefix that name no colour.
const NON_COLOUR: [&str; 40] = [
    "xs",
    "sm",
    "base",
    "md",
    "lg",
    "xl",
    "2xl",
    "3xl",
    "4xl",
    "5xl",
    "6xl",
    "7xl",
    "8xl",
    "9xl",
    "x",
    "y",
    "t",
    "r",
    "b",
    "l",
    "left",
    "center",
    "right",
    "justify",
    "start",
    "end",
    "wrap",
    "nowrap",
    "balance",
    "pretty",
    "clip",
    "ellipsis",
    "solid",
    "dashed",
    "dotted",
    "none",
    "transparent",
    "current",
    "inherit",
    "collapse",
];

/// The colour a class names, if it names one (`hover:bg-seal` → `seal`; `text-sm` → none).
fn colour_of(class: &str) -> Option<&str> {
    let (_, u) = split_variant(class);
    let u = u.trim_start_matches('!');
    let prefix = COLOUR_PREFIXES.iter().find(|p| u.starts_with(**p))?;
    let suffix = &u[prefix.len()..];
    let suffix = suffix.split('/').next().unwrap_or(suffix);
    let non_colour = NON_COLOUR.contains(&suffix)
        || suffix == "separate"
        || suffix.starts_with('[')
        || suffix.starts_with("offset-")
        || suffix.parse::<u32>().is_ok_and(|n| n <= 8);
    (!non_colour).then_some(suffix)
}

/// The string literals of a Rust source (plain and raw), roughly: enough to find class strings.
fn string_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let b = src.as_bytes();
    let mut k = 0;
    while k < b.len() {
        if src[k..].starts_with("r#\"") {
            let end = src[k + 3..].find("\"#").map_or(src.len(), |j| k + 3 + j);
            out.push(src[k + 3..end].to_owned());
            k = end + 2;
        } else if b[k] == b'"' && (k == 0 || b[k - 1] != b'\'') {
            let mut j = k + 1;
            while j < b.len() && b[j] != b'"' {
                j += if b[j] == b'\\' { 2 } else { 1 };
            }
            out.push(src[k + 1..j.min(b.len())].replace("\\\"", "\""));
            k = j + 1;
        } else if b[k] == b'/' && b.get(k + 1) == Some(&b'/') {
            k = src[k..].find('\n').map_or(b.len(), |j| k + j);
        } else {
            k += 1;
        }
    }
    out
}

/// The class strings a Rust source holds: the values of `class="…"` in its literals, and the
/// literals made only of class-like words with a component or colour class among them.
fn rs_classes(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for lit in string_literals(src) {
        if lit.contains("class=\"") {
            out.extend(class_tokens(&lit));
            continue;
        }
        let words: Vec<&str> = lit.split_whitespace().collect();
        let class_like = !words.is_empty()
            && words.iter().all(|w| {
                w.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || "-:[]&_=./!".contains(c)
                })
            });
        if class_like
            && words
                .iter()
                .any(|w| w.starts_with("ui-") || colour_of(w).is_some())
        {
            out.extend(words.iter().map(|w| (*w).to_owned()));
        }
    }
    out
}

/// The colour classes of `classes` that name no token.
fn foreign_colours<'a>(classes: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    classes
        .into_iter()
        .filter(|c| colour_of(c).is_some_and(|t| !TOKENS.contains(&t)))
        .cloned()
        .collect()
}

/// R-1: the theme declares only the palette's tokens and removes Tailwind's default colours;
/// no template and no class string of the crate's code names another colour.
#[test]
fn theme_has_only_brand_tokens() {
    let css = without_comments(INPUT);
    let theme = block(&css, "@theme").unwrap();
    assert!(
        theme.contains("--color-*: initial;"),
        "the default colours are removed"
    );
    let declared = light(&css);
    let names: Vec<&String> = declared.keys().collect();
    for n in &names {
        assert!(
            TOKENS.contains(&n.as_str()),
            "--color-{n} is not a token of the palette"
        );
    }
    assert_eq!(names.len(), TOKENS.len());
    let mut found = Vec::new();
    for (path, html) in templates() {
        for c in foreign_colours(&class_tokens(&html)) {
            found.push(format!("{}: {c}", path.display()));
        }
    }
    let mut rs = 0;
    for (path, src) in files(&crate_dir().join("src"), "rs") {
        let classes = rs_classes(&src);
        rs += usize::from(!classes.is_empty());
        for c in foreign_colours(&classes) {
            found.push(format!("{}: {c}", path.display()));
        }
    }
    assert!(rs >= 2, "class strings found in {rs} source files");
    assert!(found.is_empty(), "{found:#?}");
    // the check itself
    let probe = class_tokens(
        r#"<p class="text-gray-500 text-foo text-sm text-seal border-t-4 hover:bg-primary-hover">"#,
    );
    assert_eq!(foreign_colours(&probe), ["text-gray-500", "text-foo"]);
    assert_eq!(
        foreign_colours(&rs_classes(
            r#"const X: &str = "rounded-full border-2 border-amber-600";"#
        )),
        ["border-amber-600"]
    );
}

/// The background tokens a component sets unconditionally, and the text tokens it sets.
fn component_colours() -> BTreeMap<String, (Vec<String>, Vec<String>)> {
    let css = without_comments(INPUT);
    let tokens = light(&css);
    utilities(&css)
        .into_iter()
        .map(|(name, body)| {
            let s = sets(&body, &tokens);
            let bg = if s.base_bg { s.bg } else { Vec::new() };
            (name, (bg, s.text))
        })
        .collect()
}

/// Every text and control-border pair of one template, resolved against the nearest own or
/// ancestor background (a `bg-` class or a component's), else the page backgrounds.
fn template_pairs(html: &str, comps: &BTreeMap<String, (Vec<String>, Vec<String>)>) -> Vec<Pair> {
    let els = elements(html);
    let bg_of = |e: &El| -> Vec<String> {
        let mut out = Vec::new();
        for c in &e.classes {
            let (variant, u) = split_variant(c);
            if !variant.is_empty() {
                continue;
            }
            if let Some(t) = u.strip_prefix("bg-").filter(|t| TOKENS.contains(t)) {
                out.push(t.to_owned());
            }
            if let Some((bg, _)) = comps.get(u) {
                out.extend(bg.iter().cloned());
            }
        }
        out
    };
    let mut pairs = Vec::new();
    for i in 0..els.len() {
        let e = &els[i];
        let bgs = lineage(&els, i)
            .into_iter()
            .map(|a| bg_of(&els[a]))
            .find(|b| !b.is_empty())
            .unwrap_or_else(|| PAGE_BGS.iter().map(|b| (*b).to_owned()).collect());
        let mut texts = Vec::new();
        let mut borders = Vec::new();
        for c in &e.classes {
            let (variant, u) = split_variant(c);
            if !variant.is_empty() {
                continue;
            }
            if let Some(t) = u.strip_prefix("text-").filter(|t| TOKENS.contains(t)) {
                texts.push(t.to_owned());
            }
            if let Some(t) = u.strip_prefix("border-").filter(|t| TOKENS.contains(t)) {
                borders.push(t.to_owned());
            }
            if let Some((_, text)) = comps.get(u) {
                texts.extend(text.iter().cloned());
            }
        }
        let control = matches!(e.tag.as_str(), "input" | "select" | "textarea" | "button")
            || e.classes
                .iter()
                .any(|c| c.starts_with("ui-btn-") || c == "ui-control");
        for t in &texts {
            for b in &bgs {
                pairs.push((
                    t.clone(),
                    b.clone(),
                    4.5,
                    format!("<{} class=…{t}…> on {b}", e.tag),
                ));
            }
        }
        if control {
            for t in &borders {
                for b in &bgs {
                    pairs.push((
                        t.clone(),
                        b.clone(),
                        3.0,
                        format!("<{}> border {t} on {b}", e.tag),
                    ));
                }
            }
        }
    }
    pairs
}

/// R-2: every text colour a template sets meets 4.5:1, and every control border it sets
/// 3:1, against the background it actually sits on, in both themes.
#[test]
fn template_colour_pairs_meet_wcag_aa() {
    let css = without_comments(INPUT);
    let light = light(&css);
    let (dark, _) = dark_blocks(&css);
    let comps = component_colours();
    let check = |html: &str| {
        let pairs = template_pairs(html, &comps);
        let mut f = failures(&pairs, "light", &light);
        f.extend(failures(&pairs, "dark", &dark));
        (pairs.len(), f)
    };
    let mut total = 0;
    let mut found = Vec::new();
    for (path, html) in templates() {
        let (n, f) = check(&html);
        total += n;
        found.extend(f.into_iter().map(|f| format!("{}: {f}", path.display())));
    }
    assert!(total > 200, "{total}");
    assert!(found.is_empty(), "{found:#?}");
    // the check itself: a faint text inside a warning tile, a hint inside an alert
    assert!(
        !check(r#"<li class="ui-tile ui-tile-warn"><p class="text-line">x</p></li>"#)
            .1
            .is_empty()
    );
    let (n, f) = check(r#"<div class="ui-alert-warn"><p class="ui-hint">x</p></div>"#);
    assert!(f.is_empty() && n > 0);
}

/// The labelling problems of one template.
fn label_problems(html: &str) -> Vec<String> {
    let els = elements(html);
    let mut out = Vec::new();
    let fors: Vec<&str> = els
        .iter()
        .filter(|e| e.tag == "label")
        .filter_map(|e| e.attr("for"))
        .collect();
    let described: String = els
        .iter()
        .filter_map(|e| e.attr("aria-describedby"))
        .collect::<Vec<_>>()
        .join(" ");
    for (i, e) in els.iter().enumerate() {
        let field = matches!(e.tag.as_str(), "select" | "textarea")
            || (e.tag == "input" && e.attr("type") != Some("hidden"));
        if field {
            let by_for = e.attr("id").is_some_and(|id| fors.contains(&id));
            let inside = lineage(&els, i).iter().any(|a| els[*a].tag == "label");
            if !by_for && !inside {
                out.push(format!(
                    "<{} name={:?}> has no label",
                    e.tag,
                    e.attr("name")
                ));
            }
        }
        if e.has("ui-hint")
            && let Some(id) = e.attr("id")
            && !without_template_code(&described)
                .split_whitespace()
                .any(|d| d == id)
        {
            out.push(format!("the hint {id} is not tied to a field"));
        }
    }
    if html.contains(r#"id="form-error""#) {
        let tied = els.iter().any(|e| {
            let cond = e.attrs.find("{% if error.is_some() %}");
            let invalid = e.attrs.find(r#"aria-invalid="true""#);
            matches!((cond, invalid), (Some(c), Some(i)) if c < i)
                && e.attr("aria-describedby")
                    .is_some_and(|d| d.contains("form-error"))
        });
        if !tied {
            out.push("the error is not tied to a field".into());
        }
    }
    out
}

/// R-4: every control has a label, every hint with an id is tied to its field, and a form
/// that shows an error marks its fields invalid and ties the error to them.
#[test]
fn form_fields_are_labelled_and_described() {
    let mut found = Vec::new();
    let mut fields = 0;
    for (path, html) in templates() {
        fields += html.matches("<input").count() + html.matches("<textarea").count();
        for p in label_problems(&html) {
            found.push(format!("{}: {p}", path.display()));
        }
    }
    assert!(fields > 30, "{fields}");
    assert!(found.is_empty(), "{found:#?}");
    // the check itself: the User ID label loses its `for`
    let signup = include_str!("../../templates/signup.html");
    let broken = signup.replacen(
        r#"<label for="user_id" class="ui-label">"#,
        r#"<label class="ui-label">"#,
        1,
    );
    assert_ne!(broken, signup);
    assert!(!label_problems(&broken).is_empty());
}

/// The reflow problems of one template or component.
fn reflow_problems(html: &str) -> Vec<String> {
    let els = elements(html);
    let mut out = Vec::new();
    for (i, e) in els.iter().enumerate() {
        for c in &e.classes {
            let (_, u) = split_variant(c);
            let width = u.strip_prefix("w-").or_else(|| u.strip_prefix("min-w-"));
            let px = width.and_then(|w| {
                if let Some(arb) = w.strip_prefix('[').and_then(|w| w.strip_suffix(']')) {
                    arb.strip_suffix("px")
                        .and_then(|n| n.parse::<f64>().ok())
                        .or_else(|| {
                            arb.strip_suffix("rem")
                                .and_then(|n| n.parse::<f64>().ok())
                                .map(|r| r * 16.0)
                        })
                } else {
                    w.parse::<f64>().ok().map(|n| n * 4.0)
                }
            });
            if px.is_some_and(|px| px >= 288.0) && !e.has("max-w-full") {
                out.push(format!(
                    "<{} class=…{c}…> is wider than 320 px allows",
                    e.tag
                ));
            }
        }
        if e.tag == "table" {
            let wrap = e.parent.map(|p| &els[p]).filter(|p| {
                p.has("ui-table-wrap")
                    && p.attr("tabindex") == Some("0")
                    && p.attr("role") == Some("region")
                    && p.attr("aria-label").is_some()
            });
            if wrap.is_none() {
                out.push("a table outside a labelled, focusable ui-table-wrap region".into());
            }
        }
        let shows_full = ["fingerprint }}", "full }}", "fingerprint_full }}"]
            .iter()
            .any(|v| e.text.trim_end().ends_with(v) && e.text.trim_start().starts_with("{{"));
        if shows_full && e.tag != "a" && !lineage(&els, i).iter().any(|a| els[*a].has("break-all"))
        {
            out.push(format!(
                "<{}>{}: a fingerprint without break-all",
                e.tag, e.text
            ));
        }
    }
    out
}

/// R-6: nothing is wider than a 320 px window allows; a table scrolls in its own labelled,
/// focusable region; a full fingerprint breaks anywhere.
#[test]
fn pages_reflow_at_320() {
    let mut found = Vec::new();
    for (path, html) in templates() {
        for p in reflow_problems(&html) {
            found.push(format!("{}: {p}", path.display()));
        }
    }
    let css = without_comments(INPUT);
    let applied_html = format!("<div class=\"{}\"></div>", applied(&css).join(" "));
    found.extend(reflow_problems(&applied_html));
    assert!(found.is_empty(), "{found:#?}");
    // the checks themselves
    assert!(!reflow_problems("<div><table><tr><td>x</td></tr></table></div>").is_empty());
    assert!(!reflow_problems(r#"<div class="w-96">x</div>"#).is_empty());
    assert!(!reflow_problems(r#"<div class="min-w-[400px]">x</div>"#).is_empty());
    assert!(!reflow_problems("<code class=\"font-mono\">{{ k.fingerprint }}</code>").is_empty());
    assert!(reflow_problems(r#"<div class="ui-table-wrap" tabindex="0" role="region" aria-label="x"><table></table></div>"#).is_empty());
}

/// The `@apply` classes of the rule or utility whose header starts with `header`.
fn rule_classes(css: &str, header: &str) -> Vec<String> {
    block(css, header).map(applied).unwrap_or_default()
}

/// The target-size problems of a theme input and a set of templates.
fn target_problems(input: &str, pages: &[(PathBuf, String)]) -> Vec<String> {
    let css = without_comments(input);
    let mut out = Vec::new();
    for (header, want) in [
        ("[class*=\"ui-btn-\"]", "min-h-10"),
        ("@utility ui-btn-sm", "min-h-8"),
        ("@utility ui-check", "min-h-11"),
        ("@utility ui-theme-switch", "[&_button]:min-h-8"),
    ] {
        if !rule_classes(&css, header).iter().any(|c| c == want) {
            out.push(format!("{header} lacks {want}"));
        }
    }
    for (path, html) in pages {
        let els = elements(html);
        for (i, e) in els.iter().enumerate() {
            let up = lineage(&els, i);
            let button =
                e.tag == "button" || (e.tag == "input" && e.attr("type") == Some("submit"));
            if button
                && !e.classes.iter().any(|c| c.starts_with("ui-btn-"))
                && !up.iter().any(|a| els[*a].has("ui-theme-switch"))
            {
                out.push(format!("{}: a button without ui-btn-*", path.display()));
            }
            let choice = e.tag == "input" && matches!(e.attr("type"), Some("radio" | "checkbox"));
            if choice
                && !up
                    .iter()
                    .any(|a| els[*a].tag == "label" && els[*a].has("ui-check"))
            {
                out.push(format!(
                    "{}: a radio or checkbox outside a ui-check label",
                    path.display()
                ));
            }
        }
    }
    out
}

/// R-6: buttons are at least 40 px high (32 px small), option rows 44 px, the theme switch's
/// buttons 32 px, and every button and option uses those components.
#[test]
fn controls_meet_target_size() {
    let pages = templates();
    let found = target_problems(INPUT, &pages);
    assert!(found.is_empty(), "{found:#?}");
    // the checks themselves
    let bare = vec![(
        PathBuf::from("probe.html"),
        r#"<button class="rounded-md">x</button>"#.to_owned(),
    )];
    assert!(!target_problems(INPUT, &bare).is_empty());
    let small = INPUT.replacen(
        "@apply min-h-8 px-3 text-sm;",
        "@apply min-h-6 px-3 text-sm;",
        1,
    );
    assert_ne!(small, INPUT);
    assert!(!target_problems(&small, &[]).is_empty());
}

/// The problems of one template against the shared components.
fn component_problems(html: &str) -> Vec<String> {
    let mut out = Vec::new();
    for copy in [
        "rounded-md bg-seal",
        "border border-red-300 bg-red-50",
        "rounded-md border border-field px-3",
    ] {
        if html.contains(copy) {
            out.push(format!("a copy of {copy}"));
        }
    }
    let els = elements(html);
    for (i, e) in els.iter().enumerate() {
        let ui = e.classes.iter().any(|c| c.starts_with("ui-"));
        let up = lineage(&els, i);
        let in_ui_label = up.iter().any(|a| {
            els[*a].tag == "label" && els[*a].classes.iter().any(|c| c.starts_with("ui-"))
        });
        let in_switch = up.iter().any(|a| els[*a].has("ui-theme-switch"));
        let control = matches!(e.tag.as_str(), "button" | "select" | "textarea")
            || (e.tag == "input" && e.attr("type") != Some("hidden"));
        if control && !ui && !in_ui_label && !in_switch {
            out.push(format!(
                "<{} name={:?}> without a ui-* class",
                e.tag,
                e.attr("name")
            ));
        }
        if matches!(e.attr("role"), Some("alert" | "status"))
            && !e.classes.iter().any(|c| c.starts_with("ui-alert-"))
        {
            out.push(format!(
                "<{} role={:?}> is not a ui-alert-*",
                e.tag,
                e.attr("role")
            ));
        }
    }
    out
}

/// R-12: pages are built from the shared components, not from copies of their classes.
#[test]
fn pages_use_shared_components() {
    let mut found = Vec::new();
    for (path, html) in templates() {
        for p in component_problems(&html) {
            found.push(format!("{}: {p}", path.display()));
        }
    }
    assert!(found.is_empty(), "{found:#?}");
    // the checks themselves
    assert!(
        !component_problems(r#"<button class="rounded-md bg-seal px-4">x</button>"#).is_empty()
    );
    assert!(!component_problems(r#"<p class="mt-4" role="alert">x</p>"#).is_empty());
    assert!(component_problems(r#"<p class="ui-alert-danger" role="alert">x</p>"#).is_empty());
}

// ---------------------------------------------------------------------------------------------
// R-11: the dashboard reads no activity
// ---------------------------------------------------------------------------------------------

/// The activity records `src` names, of those the dashboard must not read.
fn activity_named(src: &str) -> Vec<&'static str> {
    [
        "last_used_at",
        "consented_at",
        "audit",
        "AuditSink",
        "metrics",
    ]
    .into_iter()
    .filter(|n| src.contains(n))
    .collect()
}

/// R-11: the dashboard is built from the identity's keys, its second factor and a count of live
/// grants, and names no activity record; the theme script sends nothing.
#[test]
fn dashboard_reads_no_activity() {
    let dashboard = include_str!("../../src/pages/dashboard.rs");
    assert!(dashboard.contains("pub(crate) fn build("));
    let named = activity_named(dashboard);
    assert!(named.is_empty(), "{named:?}");
    for banned in ["fetch", "XMLHttpRequest", "sendBeacon", "document.cookie"] {
        assert!(!THEME_JS.contains(banned), "{banned}");
    }
    // the check itself
    assert_eq!(activity_named("let t = g.last_used_at;"), ["last_used_at"]);
}

// ---------------------------------------------------------------------------------------------
// FTR-027 T9: brand lockups by theme
// ---------------------------------------------------------------------------------------------

/// The web copies of the brand's lockups equal the brand assets; the compact forms drop only
/// the brand line.
#[test]
fn web_lockups_match_brand_assets() {
    let web = crate_dir().join("assets/brand");
    let brand = crate_dir().join("../../assets/brand");
    for name in ["sigillr-lockup-light.svg", "sigillr-lockup-dark.svg"] {
        let a = std::fs::read(web.join(name)).expect(name);
        let b = std::fs::read(brand.join(name)).expect(name);
        assert_eq!(a, b, "{name} differs from the brand asset");
    }
    let full = std::fs::read_to_string(web.join("sigillr-lockup-dark.svg")).unwrap();
    let compact = std::fs::read_to_string(web.join("sigillr-lockup-compact-dark.svg")).unwrap();
    assert!(compact.contains(r#"viewBox="0 0 720 172""#));
    assert!(full.contains("#7C82A0") && !compact.contains("#7C82A0"));
    assert!(compact.contains("#AEB6E8") && !compact.contains("#26317E"));
}

/// The header carries both forms of both lockups, the full one from the large breakpoint and the
/// compact one below it, each with a dark twin shown by the theme's CSS hook, announced once.
#[test]
fn layout_logo_follows_theme() {
    for file in [
        "sigillr-lockup-light.svg",
        "sigillr-lockup-dark.svg",
        "sigillr-lockup-compact.svg",
        "sigillr-lockup-compact-dark.svg",
    ] {
        let at = LAYOUT
            .find(&format!(r#"src="/assets/{file}""#))
            .expect(file);
        let tag = &LAYOUT[at..LAYOUT[at..].find('>').map(|e| at + e).unwrap()];
        assert!(tag.contains("width=") && tag.contains("height="), "{file}");
        assert!(tag.contains(r#"alt="Sigillr""#), "{file}");
    }
    assert!(!LAYOUT.contains("bg-plate"));
    let span_of = |file: &str| {
        let at = LAYOUT
            .find(&format!(r#"src="/assets/{file}""#))
            .expect(file);
        let open = LAYOUT[..at].rfind("<span").expect(file);
        &LAYOUT[open..at]
    };
    assert!(span_of("sigillr-lockup-light.svg").contains("hidden lg:inline"));
    assert!(span_of("sigillr-lockup-compact.svg").contains("lg:hidden"));
    let css = without_comments(INPUT);
    // the hook follows the system preference unless the switch says light, and the switch's dark
    assert!(css.contains(":root:not([data-theme=light]) .logo-on-light"));
    assert!(css.contains(":root[data-theme=dark] .logo-on-light"));
    assert!(css.contains(":root[data-theme=dark] .logo-on-dark"));
    assert!(APP_CSS.contains(".logo-on-dark"), "run `make css`");
}

/// DEF-036 R-1: the home page shows the brand logo once: the layout's header carries it, and the
/// page itself has no second logo image.
#[test]
fn home_page_shows_the_logo_once() {
    let home = include_str!("../../templates/public/home.html");
    assert!(!home.contains("lockup"), "the home page repeats the logo");
    assert!(!home.contains("logo-on-"), "the home page repeats the logo");
    assert!(!home.contains("<img"), "the home page repeats the logo");
    assert!(home.starts_with(r#"{% extends "layout.html" %}"#));
    assert!(
        LAYOUT.contains("sigillr-lockup-light.svg"),
        "the header keeps the logo"
    );
}

/// DEF-036 R-2: the account header keeps the theme switch on the header line at desktop width:
/// the header row does not wrap from `lg` up, the logo and the switch do not shrink, the switch is
/// in that same row, and the stylesheet has the classes.
#[test]
fn account_header_keeps_the_theme_switch_on_its_line() {
    let header = LAYOUT
        .split("<header")
        .nth(1)
        .and_then(|h| h.split("</header>").next())
        .unwrap();
    let row = header.lines().find(|l| l.contains("<div")).unwrap();
    assert!(
        row.contains("lg:flex-nowrap"),
        "the header row wraps at desktop width"
    );
    assert!(
        row.contains("max-w-7xl"),
        "the header row is too narrow for the full lockup"
    );
    let logo = header
        .lines()
        .find(|l| l.contains(r#"<a href="/""#))
        .unwrap();
    assert!(logo.contains("shrink-0"), "the logo may shrink");
    assert!(header.contains(r#"{% include "partials/theme_switch.html" %}"#));
    let switch = include_str!("../../templates/partials/theme_switch.html");
    assert!(switch.contains("ui-theme-switch"));
    let css = without_comments(INPUT);
    let switch_rule = css.split("@utility ui-theme-switch").nth(1).unwrap();
    let switch_rule = switch_rule.split("@utility").next().unwrap();
    assert!(switch_rule.contains("shrink-0"), "the switch may shrink");
    for class in ["lg\\:flex-nowrap", "max-w-7xl", "shrink-0"] {
        assert!(
            APP_CSS.contains(class),
            "{class} is not in app.css: run `make css`"
        );
    }
}

/// DOC-009 R-1: every page extends the layout, the layout's footer links to `/help`, and no
/// page replaces the footer, so every page shows the Help link.
#[test]
fn every_page_links_to_getting_help() {
    let mut problems = Vec::new();
    for (path, html) in templates() {
        if path.ends_with("layout.html") {
            let footer = html
                .split("<footer")
                .nth(1)
                .and_then(|f| f.split("</footer>").next())
                .unwrap_or("");
            if !footer.contains(r#"<a class="ui-link" href="/help">Help</a>"#) {
                problems.push("the layout's footer has no Help link".to_owned());
            }
        } else if html.contains("block footer") {
            problems.push(format!("{} replaces the footer", path.display()));
        } else if !path.components().any(|c| c.as_os_str() == "partials")
            && !html.contains(r#"{% extends "layout.html" %}"#)
        {
            problems.push(format!("{} does not extend the layout", path.display()));
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
}
