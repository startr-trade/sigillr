//! The fixed set of screens: which page, as which certificate, at which width.

use anyhow::{Result, bail};

/// Which certificate the browser holds for a screen. The order is the order the tool runs them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Persona {
    /// The quickstart's own certificate, bound to the test identity.
    Registered,
    /// A certificate made by `capture.sh` that is never registered.
    Newcomer,
    /// No certificate at all.
    None,
}

impl Persona {
    /// The name `grid/persona.sh` takes.
    pub fn name(self) -> &'static str {
        match self {
            Persona::Registered => "registered",
            Persona::Newcomer => "newcomer",
            Persona::None => "none",
        }
    }
}

/// What the tool does on the page after loading it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Load,
    /// Fill `field`, tick the acknowledgement box and press the submit button.
    Submit {
        field: &'static str,
        value: &'static str,
    },
    /// Click the element and wait for the page to change.
    Click(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub struct Screen {
    pub file: &'static str,
    pub page: &'static str,
    pub route: &'static str,
    pub persona: Persona,
    /// 1280 or 390.
    pub width: u32,
    /// A CSS selector scrolled to the top of the viewport.
    pub scroll_to: Option<&'static str>,
    /// A CSS selector the image is cut to: the band of the page from 16 pixels above that element to
    /// 16 below it, at the full width, so the file keeps the screen's width.
    pub crop: Option<&'static str>,
    /// Needs `SHOTS_FORMS=on` (read by the tests and by anyone filtering the table).
    #[allow(dead_code)]
    pub forms: bool,
    pub action: Action,
    /// What the page title must start with; `{user_id}` stands for the quickstart's user id. A page
    /// of another title means the certificate was not presented as the screen assumes.
    pub title: &'static str,
}

/// The permanence notice's wrapper inside the sign-up form
/// (`crates/sigillr-web/templates/partials/permanence_notice.html`).
pub const NOTICE_BLOCK: &str = "form[data-publishes] div.rounded-md";

/// The one address-looking string allowed on screen: the refusal screen's input.
pub const REFUSED_USER_ID: &str = "someone@example.org";

const fn load(
    file: &'static str,
    page: &'static str,
    route: &'static str,
    persona: Persona,
    width: u32,
    title: &'static str,
) -> Screen {
    Screen {
        file,
        page,
        route,
        persona,
        width,
        scroll_to: None,
        crop: None,
        forms: false,
        action: Action::Load,
        title,
    }
}

/// The screens, sorted by persona then file. `forms` adds the two that submit a form.
pub fn screens(forms: bool) -> Vec<Screen> {
    use Persona::{Newcomer, None, Registered};
    let mut v = vec![
        load(
            "account-1280.png",
            "the account page",
            "/me",
            Registered,
            1280,
            "{user_id}",
        ),
        load(
            "account-390.png",
            "the account page",
            "/me",
            Registered,
            390,
            "{user_id}",
        ),
        load(
            "two-factor-1280.png",
            "two-factor, not set up",
            "/me/2fa",
            Registered,
            1280,
            "Two-factor",
        ),
        load(
            "passkeys-1280.png",
            "passkeys",
            "/me/passkeys",
            Registered,
            1280,
            "Passkeys",
        ),
        load(
            "signing-keys-1280.png",
            "signing keys",
            "/me/signing-keys",
            Registered,
            1280,
            "Signing keys",
        ),
        load(
            "sign-up-1280.png",
            "sign up",
            "/signup",
            Newcomer,
            1280,
            "Sign up",
        ),
        load(
            "sign-up-390.png",
            "sign up",
            "/signup",
            Newcomer,
            390,
            "Sign up",
        ),
        Screen {
            crop: Some(NOTICE_BLOCK),
            ..load(
                "permanence-notice-1280.png",
                "the permanence notice in the sign-up form",
                "/signup",
                Newcomer,
                1280,
                "Sign up",
            )
        },
        load(
            "claim-a-key-1280.png",
            "claiming a ticket",
            "/keys/claim",
            Newcomer,
            1280,
            "Claim a ticket",
        ),
        load(
            "recovery-1280.png",
            "recover an identity",
            "/recover",
            Newcomer,
            1280,
            "Recover an identity",
        ),
        load(
            "not-registered-1280.png",
            "a certificate that is not registered",
            "/me",
            Newcomer,
            1280,
            "Not registered",
        ),
        load(
            "not-registered-390.png",
            "a certificate that is not registered",
            "/me",
            Newcomer,
            390,
            "Not registered",
        ),
        load(
            "no-certificate-1280.png",
            "no certificate presented",
            "/me",
            None,
            1280,
            "No certificate",
        ),
    ];
    if forms {
        v.push(Screen {
            forms: true,
            action: Action::Submit {
                field: "user_id",
                value: REFUSED_USER_ID,
            },
            ..load(
                "sign-up-refused-1280.png",
                "a refusal",
                "/signup",
                Newcomer,
                1280,
                "",
            )
        });
        v.push(Screen {
            forms: true,
            action: Action::Click("button[type=submit]"),
            ..load(
                "add-key-ticket-1280.png",
                "a key ticket opened",
                "/me",
                Registered,
                1280,
                "Add a key",
            )
        });
    }
    v.sort_by(|a, b| (a.persona, a.file).cmp(&(b.persona, b.file)));
    v
}

/// The title a screen expects, with the user id filled in.
pub fn expected_title(s: &Screen, user_id: &str) -> String {
    s.title.replace("{user_id}", user_id)
}

/// The page's text and title must hold no email address (except the refusal's fixed input) and the
/// title must be the one the screen expects.
pub fn guard_page_text(s: &Screen, user_id: &str, title: &str, text: &str) -> Result<()> {
    let allowed = match s.action {
        Action::Submit { value, .. } => value,
        _ => "",
    };
    let want = expected_title(s, user_id);
    if !title.starts_with(&want) {
        bail!(
            "{}: the page title is {title:?}, expected {want:?}: the certificate was not presented as assumed",
            s.file
        );
    }
    let text = if allowed.is_empty() {
        text.to_string()
    } else {
        text.replace(allowed, "")
    };
    for token in text.split_whitespace().chain(title.split_whitespace()) {
        if let Some((local, domain)) = token.split_once('@')
            && !local.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
        {
            bail!("{}: the page shows an email address", s.file);
        }
    }
    Ok(())
}

/// Largest image the tool writes.
pub const MAX_BYTES: usize = 204_800;

/// The PNG's width equals the screen's and the file is small enough; returns the height.
pub fn guard_size(file: &str, png: &[u8], width: u32) -> Result<u32> {
    if png.len() > MAX_BYTES {
        bail!("{file}: the image is {} bytes, over {MAX_BYTES}", png.len());
    }
    if png.len() < 24 || &png[..8] != b"\x89PNG\r\n\x1a\n" {
        bail!("{file}: not a PNG");
    }
    let w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    if w != width {
        bail!("{file}: the image is {w} pixels wide, expected {width}");
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PNG header of the given size, padded to `len` bytes.
    fn fake_png(width: u32, height: u32, len: usize) -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        v.extend(width.to_be_bytes());
        v.extend(height.to_be_bytes());
        v.resize(len, 0);
        v
    }

    #[test]
    fn screens_table_lists_every_screen_once() {
        assert_eq!(screens(false).len(), 13);
        assert_eq!(screens(true).len(), 15);
        let all = screens(true);
        let mut files: Vec<_> = all.iter().map(|s| s.file).collect();
        files.sort();
        files.dedup();
        assert_eq!(files.len(), 15, "file names are unique");
        for s in &all {
            assert!(s.file.ends_with(&format!("-{}.png", s.width)), "{}", s.file);
            assert!(s.route.starts_with('/'), "{}", s.file);
        }
        assert_eq!(all.iter().filter(|s| s.forms).count(), 2);
    }

    #[test]
    fn permanence_notice_is_cropped_to_the_notice_block() {
        let all = screens(true);
        let notice = all
            .iter()
            .find(|s| s.file == "permanence-notice-1280.png")
            .unwrap();
        assert_eq!(notice.crop, Some(NOTICE_BLOCK));
        assert_eq!(notice.route, "/signup");
        // The sign-up page fits the viewport: without the crop the two images would be the same.
        let cropped: Vec<&str> = all
            .iter()
            .filter(|s| s.crop.is_some())
            .map(|s| s.file)
            .collect();
        assert_eq!(cropped, ["permanence-notice-1280.png"]);
    }

    #[test]
    fn form_screens_are_listed_when_forms_are_on() {
        let on: Vec<&str> = screens(true)
            .into_iter()
            .filter(|s| s.forms)
            .map(|s| s.file)
            .collect();
        assert_eq!(on, ["add-key-ticket-1280.png", "sign-up-refused-1280.png"]);
    }

    #[test]
    fn screens_table_sizes_are_1280_and_390() {
        for s in screens(true) {
            assert!(s.width == 1280 || s.width == 390, "{}", s.file);
            if s.width == 390 {
                assert!(
                    ["sign-up", "account", "not-registered"]
                        .iter()
                        .any(|p| s.file.starts_with(p)),
                    "{} is a phone-width screen",
                    s.file
                );
            }
        }
    }

    #[test]
    fn png_width_matches_the_requested_width() {
        assert_eq!(
            guard_size("a.png", &fake_png(1280, 800, 100), 1280).unwrap(),
            800
        );
        assert!(guard_size("a.png", &fake_png(1280, 800, 100), 390).is_err());
        assert!(guard_size("a.png", b"not a png at all, but long enough", 1280).is_err());
    }

    #[test]
    fn image_over_200_kilobytes_is_refused() {
        assert!(guard_size("a.png", &fake_png(1280, 800, 204_800), 1280).is_ok());
        assert!(guard_size("a.png", &fake_png(1280, 800, 204_801), 1280).is_err());
    }

    #[test]
    fn screens_table_has_no_real_identity() {
        for s in screens(true) {
            for text in [s.file, s.page, s.route, s.title] {
                assert!(!text.contains('@'), "{}: {text}", s.file);
            }
            if let Action::Submit { value, .. } = s.action {
                assert_eq!(value, REFUSED_USER_ID);
                assert_eq!(s.file, "sign-up-refused-1280.png");
            }
        }
        // The only identity a page can show is the quickstart's, passed in as the user id.
        assert!(
            screens(true)
                .iter()
                .filter(|s| s.title.contains("{user_id}"))
                .all(|s| s.persona == Persona::Registered)
        );
    }

    #[test]
    fn page_text_with_an_email_address_is_refused() {
        let all = screens(true);
        let account = all.iter().find(|s| s.file == "account-1280.png").unwrap();
        let refused = all
            .iter()
            .find(|s| s.file == "sign-up-refused-1280.png")
            .unwrap();
        assert!(
            guard_page_text(account, "shots-demo", "shots-demo · Sigillr", "Hello world").is_ok()
        );
        assert!(
            guard_page_text(
                account,
                "shots-demo",
                "shots-demo · Sigillr",
                "write to a@b.example now"
            )
            .is_err()
        );
        assert!(
            guard_page_text(
                account,
                "shots-demo",
                "shots-demo · Sigillr",
                "(someone@example.org)"
            )
            .is_err()
        );
        assert!(
            guard_page_text(refused, "shots-demo", "", "value someone@example.org shown").is_ok()
        );
        assert!(guard_page_text(refused, "shots-demo", "", "value a@b.example shown").is_err());
        // The wrong certificate shows another page.
        assert!(guard_page_text(account, "shots-demo", "Not registered · Sigillr", "x").is_err());
    }
}
