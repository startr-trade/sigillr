//! The certificate instructions (FEAT-038): eight Markdown files under `content/signup`, rendered
//! once into HTML for the `/certificates` page and, as the same files, included into the guide.
//! The renderer writes its own HTML from the Markdown events, so no raw HTML in a file reaches a
//! page, and each element carries its classes from [`CLASSES`], which Tailwind reads as a source.

use std::fmt::Write as _;
use std::sync::OnceLock;

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};

/// The classes of each element: token and shared-component classes only (FTR-027), so a page
/// built from rendered content follows the theme in light and dark.
pub(crate) const CLASSES: &[(&str, &str)] = &[
    ("section", "mt-8"),
    ("h2", "ui-h2 mt-10"),
    ("h3", "ui-h3 mt-6"),
    ("p", "mt-3"),
    ("ul", "mt-3 list-disc pl-6"),
    ("ol", "mt-3 list-decimal pl-6"),
    (
        "pre",
        "mt-3 overflow-x-auto rounded-lg border border-line bg-sunken p-3 text-sm",
    ),
    ("code", "font-mono"),
    ("table", "ui-table mt-3"),
    ("th", "px-2"),
    ("td", "px-2"),
    ("a", "ui-link"),
];

/// The marker pair around the short text of `safekeeping.md`.
const SHORT_OPEN: &str = "<!-- short -->";
const SHORT_CLOSE: &str = "<!-- /short -->";

/// The eight files rendered once. `html` still holds the literal `{{host}}`.
pub struct SignupContent {
    /// Every file, in order, as HTML.
    pub html: String,
    /// The three-bullet summary of `safekeeping.md`, as an HTML list.
    pub safekeeping_short: String,
}

impl SignupContent {
    /// `html` with every `{{host}}` replaced by `host` (HTML-escaped).
    #[must_use]
    pub fn html_for(&self, host: &str) -> String {
        self.html.replace("{{host}}", &escape(host))
    }
}

fn class_of(element: &str) -> &'static str {
    CLASSES
        .iter()
        .find(|(e, _)| *e == element)
        .map_or("", |(_, c)| c)
}

fn open(out: &mut String, element: &str, extra: &str) {
    let class = class_of(element);
    if class.is_empty() {
        let _ = write!(out, "<{element}{extra}>");
    } else {
        let _ = write!(out, "<{element} class=\"{class}\"{extra}>");
    }
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

fn heading(level: HeadingLevel) -> &'static str {
    match level {
        HeadingLevel::H1 => "h1",
        HeadingLevel::H2 => "h2",
        HeadingLevel::H3 => "h3",
        HeadingLevel::H4 => "h4",
        HeadingLevel::H5 => "h5",
        HeadingLevel::H6 => "h6",
    }
}

/// Writes `markdown` as HTML: raw HTML events are dropped, text is escaped, heading ids are kept.
fn write_html(out: &mut String, markdown: &str) {
    let options = Options::ENABLE_HEADING_ATTRIBUTES | Options::ENABLE_TABLES;
    let mut in_head = false;
    let mut in_code_block = false;
    for event in Parser::new_ext(markdown, options) {
        match event {
            Event::Start(tag) => match tag {
                Tag::Heading { level, id, .. } => {
                    let extra = id
                        .map(|i| format!(" id=\"{}\"", escape(&i)))
                        .unwrap_or_default();
                    open(out, heading(level), &extra);
                }
                Tag::Paragraph => open(out, "p", ""),
                Tag::List(None) => open(out, "ul", ""),
                Tag::List(Some(_)) => open(out, "ol", ""),
                Tag::Item => out.push_str("<li>"),
                Tag::CodeBlock(kind) => {
                    in_code_block = true;
                    open(out, "pre", "");
                    let lang = match kind {
                        CodeBlockKind::Fenced(l) => l.split_whitespace().next().map(str::to_owned),
                        CodeBlockKind::Indented => None,
                    };
                    match lang {
                        Some(l) if !l.is_empty() => {
                            let _ = write!(
                                out,
                                "<code class=\"{}\" data-lang=\"{}\">",
                                class_of("code"),
                                escape(&l)
                            );
                        }
                        _ => open(out, "code", ""),
                    }
                }
                Tag::Table(_) => open(out, "table", ""),
                Tag::TableHead => {
                    in_head = true;
                    out.push_str("<thead><tr>");
                }
                Tag::TableRow => out.push_str("<tr>"),
                Tag::TableCell => open(out, if in_head { "th" } else { "td" }, ""),
                Tag::Emphasis => out.push_str("<em>"),
                Tag::Strong => out.push_str("<strong>"),
                Tag::Link { dest_url, .. } => {
                    open(out, "a", &format!(" href=\"{}\"", escape(&dest_url)));
                }
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Heading(level) => {
                    let _ = write!(out, "</{}>", heading(level));
                }
                TagEnd::Paragraph => out.push_str("</p>"),
                TagEnd::List(false) => out.push_str("</ul>"),
                TagEnd::List(true) => out.push_str("</ol>"),
                TagEnd::Item => out.push_str("</li>"),
                TagEnd::CodeBlock => {
                    in_code_block = false;
                    out.push_str("</code></pre>");
                }
                TagEnd::Table => out.push_str("</tbody></table>"),
                TagEnd::TableHead => {
                    in_head = false;
                    out.push_str("</tr></thead><tbody>");
                }
                TagEnd::TableRow => out.push_str("</tr>"),
                TagEnd::TableCell => out.push_str(if in_head { "</th>" } else { "</td>" }),
                TagEnd::Emphasis => out.push_str("</em>"),
                TagEnd::Strong => out.push_str("</strong>"),
                TagEnd::Link => out.push_str("</a>"),
                _ => {}
            },
            Event::Text(t) => out.push_str(&escape(&t)),
            Event::Code(t) => {
                open(out, "code", "");
                out.push_str(&escape(&t));
                out.push_str("</code>");
            }
            Event::SoftBreak => out.push(if in_code_block { '\n' } else { ' ' }),
            Event::HardBreak => out.push_str("<br>"),
            // raw HTML in a content file never reaches a page
            Event::Html(_) | Event::InlineHtml(_) => {}
            _ => {}
        }
    }
}

/// Renders `files` (name, Markdown) in the order given. Raw HTML events are dropped; heading ids
/// are kept. The marked short text of a file is cut out of its Markdown and rendered on its own.
///
/// # Panics
///
/// When a file has a short-text open marker without its close marker, which the unit tests and
/// the archtest catch; never at request time, since the content is compiled in.
#[must_use]
pub fn render(files: &[(&str, &str)]) -> SignupContent {
    let mut html = String::new();
    let mut safekeeping_short = String::new();
    for (name, text) in files {
        let mut body = (*text).to_owned();
        if let Some(start) = body.find(SHORT_OPEN) {
            let end = body[start..]
                .find(SHORT_CLOSE)
                .unwrap_or_else(|| panic!("{name}: `{SHORT_OPEN}` without `{SHORT_CLOSE}`"))
                + start;
            write_html(&mut safekeeping_short, &body[start + SHORT_OPEN.len()..end]);
            body.replace_range(start..end + SHORT_CLOSE.len(), "");
        }
        open(&mut html, "section", "");
        write_html(&mut html, &body);
        html.push_str("</section>");
    }
    SignupContent {
        html,
        safekeeping_short,
    }
}

/// The eight compiled-in files, in the order intro, linux, macos, windows, import, check,
/// which-key, safekeeping, rendered once per process.
pub fn signup_content() -> &'static SignupContent {
    static CONTENT: OnceLock<SignupContent> = OnceLock::new();
    CONTENT.get_or_init(|| {
        render(&[
            ("intro.md", include_str!("../content/signup/intro.md")),
            ("linux.md", include_str!("../content/signup/linux.md")),
            ("macos.md", include_str!("../content/signup/macos.md")),
            ("windows.md", include_str!("../content/signup/windows.md")),
            ("import.md", include_str!("../content/signup/import.md")),
            ("check.md", include_str!("../content/signup/check.md")),
            (
                "which-key.md",
                include_str!("../content/signup/which-key.md"),
            ),
            (
                "safekeeping.md",
                include_str!("../content/signup/safekeeping.md"),
            ),
        ])
    })
}

/// The three-bullet summary, for the screens that show a secret once; it contains no `<code>`
/// element, so the tests that split a screen on `<code class="font-mono">` count only codes.
pub fn safekeeping_short() -> &'static str {
    &signup_content().safekeeping_short
}

/// The host a page names in its commands: `origin` without its scheme and trailing `/`, such as
/// `login.sigillr.example.org` or `login.sigillr.localhost:8443`.
#[must_use]
pub fn host_of(origin: &str) -> &str {
    let rest = origin.split_once("://").map_or(origin, |(_, r)| r);
    rest.trim_end_matches('/')
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FEAT-038 R-1: raw HTML never reaches a page, the host is replaced and escaped, and a
    /// heading's id is kept.
    #[test]
    fn render_drops_raw_html_and_replaces_host() {
        let c = render(&[(
            "t.md",
            "## Linux {#linux}\n\n<script>alert(1)</script>\n\nOpen `https://{{host}}/`.\n\nInline <b>x</b> end.\n",
        )]);
        assert!(!c.html.contains("<script"), "{}", c.html);
        assert!(!c.html.contains("<b>"), "{}", c.html);
        assert!(c.html.contains("id=\"linux\""), "{}", c.html);
        assert!(c.html.contains("{{host}}"));
        let page = c.html_for("login.example.test:8443");
        assert!(page.contains("https://login.example.test:8443/"), "{page}");
        assert!(!page.contains("{{host}}"));
        let hostile = c.html_for("a\"><script>x</script>");
        assert!(!hostile.contains("<script"), "{hostile}");
        assert!(hostile.contains("&lt;script&gt;"), "{hostile}");
    }

    #[test]
    fn short_text_is_cut_out_and_rendered_alone() {
        let c = render(&[(
            "s.md",
            "## Keep {#keep}\n\n<!-- short -->\n- one\n- two\n<!-- /short -->\n\nBody.\n",
        )]);
        assert!(
            c.safekeeping_short.starts_with("<ul"),
            "{}",
            c.safekeeping_short
        );
        assert!(c.safekeeping_short.contains("<li>one</li>"));
        assert!(!c.html.contains("one"), "{}", c.html);
        assert!(!c.html.contains("short"), "{}", c.html);
        assert!(c.html.contains("Body."));
    }

    #[test]
    fn the_compiled_in_content_is_whole() {
        let c = signup_content();
        for id in [
            "intro",
            "linux",
            "macos",
            "windows",
            "import",
            "check",
            "safekeeping",
            "private-key",
            "totp-qr",
            "recovery-codes",
        ] {
            assert!(c.html.contains(&format!("id=\"{id}\"")), "missing #{id}");
        }
        assert!(
            !safekeeping_short().contains("<code"),
            "{}",
            safekeeping_short()
        );
        assert!(safekeeping_short().matches("<li>").count() == 3);
    }

    #[test]
    fn host_of_strips_scheme_and_slash() {
        assert_eq!(
            host_of("https://login.sigillr.example.org"),
            "login.sigillr.example.org"
        );
        assert_eq!(
            host_of("https://login.sigillr.localhost:8443/"),
            "login.sigillr.localhost:8443"
        );
        assert_eq!(host_of("plain"), "plain");
    }

    #[test]
    fn classes_are_tokens_only() {
        const OUTSIDE: &[&str] = &[
            "gray-", "slate-", "blue-", "red-", "green-", "white", "black", "zinc-",
        ];
        for (element, classes) in CLASSES {
            for class in classes.split_whitespace() {
                assert!(
                    !OUTSIDE.iter().any(|c| class.contains(c)),
                    "{element}: {class} is not a token class"
                );
            }
        }
    }
}
