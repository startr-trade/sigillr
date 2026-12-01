//! The states every tile, badge and alert of the site shows (FTR-027). A state is never shown by
//! colour alone: each has a word and an icon shape of its own. The class names here are
//! component classes of `tailwind/input.css`, which reads this file as a source.

/// A circle with a check mark: "In order".
pub const ICON_OK: &str = r#"<svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="8"/><path d="M6.5 10.5l2.5 2.5 4.5-5"/></svg>"#;
/// A clock: "Due soon".
pub const ICON_WARN: &str = r#"<svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="10" r="8"/><path d="M10 5.5V10l3 2"/></svg>"#;
/// A triangle with an exclamation mark: "Needs action".
pub const ICON_DANGER: &str = r#"<svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.5l8 14H2z"/><path d="M10 8v4"/><path d="M10 14.5v.5"/></svg>"#;
/// A dashed circle: "None".
pub const ICON_NONE: &str = r#"<svg aria-hidden="true" width="20" height="20" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-dasharray="3 3"><circle cx="10" cy="10" r="8"/></svg>"#;

/// The four states a tile, badge or alert shows. Never shown by colour alone: each has a word
/// and an icon shape of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// In order.
    Ok,
    /// Due soon.
    DueSoon,
    /// Needs action.
    NeedsAction,
    /// Nothing to show.
    None,
}

impl State {
    /// Every state.
    pub const ALL: [State; 4] = [State::Ok, State::DueSoon, State::NeedsAction, State::None];

    /// "In order", "Due soon", "Needs action", "None".
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            State::Ok => "In order",
            State::DueSoon => "Due soon",
            State::NeedsAction => "Needs action",
            State::None => "None",
        }
    }

    /// The state's icon: inline SVG, 20 × 20, `aria-hidden="true"`, `currentColor`.
    #[must_use]
    pub fn icon(self) -> &'static str {
        match self {
            State::Ok => ICON_OK,
            State::DueSoon => ICON_WARN,
            State::NeedsAction => ICON_DANGER,
            State::None => ICON_NONE,
        }
    }

    /// The tile classes: `ui-tile` and its state's wash.
    #[must_use]
    pub fn tile(self) -> &'static str {
        match self {
            State::Ok => "ui-tile ui-tile-ok",
            State::DueSoon => "ui-tile ui-tile-warn",
            State::NeedsAction => "ui-tile ui-tile-danger",
            State::None => "ui-tile ui-tile-none",
        }
    }

    /// The badge class.
    #[must_use]
    pub fn badge(self) -> &'static str {
        match self {
            State::Ok => "ui-badge-ok",
            State::DueSoon => "ui-badge-warn",
            State::NeedsAction => "ui-badge-danger",
            State::None => "ui-badge-neutral",
        }
    }
}

#[cfg(test)]
mod tests {
    use askama::Template;

    use super::State;

    #[derive(Template)]
    #[template(
        source = r#"<p>{{ s.icon()|safe }}<span>{{ s.word() }}</span></p>"#,
        ext = "html"
    )]
    struct Probe {
        s: State,
    }

    /// A method returning a `&'static str` renders as raw markup through `|safe`, so the icons
    /// reach the page as SVG and not as escaped text.
    #[test]
    fn state_icon_renders_raw() {
        for s in State::ALL {
            let html = Probe { s }.render().unwrap();
            assert!(html.contains("<svg aria-hidden=\"true\""), "{html}");
            assert!(!html.contains("&lt;svg"), "{html}");
            assert!(html.contains(s.word()), "{html}");
        }
    }

    #[derive(Template)]
    #[template(
        source = r#"{% extends "layout.html" %}{% block title %}Probe{% endblock %}{% block nav %}{% let current = "passkeys" %}{% include "partials/account_nav.html" %}{% endblock %}{% block content %}<h1>Probe</h1>{% endblock %}"#,
        ext = "html"
    )]
    struct NavProbe;

    /// A `current` set in a template's nav block reaches the navigation it includes: the
    /// current page, and only it, is marked.
    #[test]
    fn nav_marks_current_page() {
        let html = NavProbe.render().unwrap();
        assert_eq!(html.matches("aria-current=\"page\"").count(), 1, "{html}");
        assert!(
            html.contains(r#"<a class="ui-nav-link" aria-current="page" href="/me/passkeys">"#),
            "{html}"
        );
        assert!(html.contains(r#"<a class="ui-nav-link" href="/me">Account</a>"#));
    }

    #[test]
    fn states_are_distinct() {
        for (i, a) in State::ALL.iter().enumerate() {
            for b in &State::ALL[i + 1..] {
                assert_ne!(a.word(), b.word());
                assert_ne!(a.icon(), b.icon());
                assert_ne!(a.tile(), b.tile());
                assert_ne!(a.badge(), b.badge());
            }
        }
    }
}
