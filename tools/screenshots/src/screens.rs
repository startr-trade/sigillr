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
    /// The demonstration organisation's own login (`ORG_ID`).
    Org,
    /// An organisation admin with a profile and tags (`ADMIN_ID`).
    Admin,
    /// An organisation member who adds a NIP-05 name and has a key to revoke (`MEMBER_ID`).
    Member,
    /// An identity with an invitation waiting (`PENDING_ID`).
    Pending,
    /// An identity that disables itself (`LEAVER_ID`).
    Leaver,
    /// An identity that the park job has parked (`PARKEE_ID`).
    Parkee,
    /// The only admin of `SOLO_ORG_ID`, whose own login key the seed revoked (FTR-034).
    SoloAdmin,
    /// A member of `PARKED_ORG_ID`, which the seed parks (FTR-034).
    Stranded,
    /// A member of three organisations: one left, one removed (FTR-034).
    Multi,
    /// An admin of `BIG_ORG_ID` (FTR-034).
    BigAdmin,
    /// A member the seed removed from `ORG_ID` (FTR-034).
    Removed,
}

/// The demonstration identities `capture.sh` makes for the run: pseudonyms that exist only in the
/// run's own local registry.
pub const ORG_ID: &str = "shots-org";
pub const ADMIN_ID: &str = "shots-admin";
pub const MEMBER_ID: &str = "shots-member";
pub const PENDING_ID: &str = "shots-guest";
pub const LEAVER_ID: &str = "shots-leaver";
pub const PARKEE_ID: &str = "shots-parked";
/// FTR-034: the organisation whose only admin cannot go, and that admin.
pub const SOLO_ORG_ID: &str = "shots-solo-org";
pub const SOLO_ADMIN_ID: &str = "shots-solo";
/// FTR-034: the organisation the seed parks, and its member.
pub const PARKED_ORG_ID: &str = "shots-parked-org";
pub const STRANDED_ID: &str = "shots-stranded";
/// FTR-034: the person with memberships over time.
pub const MULTI_ID: &str = "shots-multi";
/// FTR-034: the large organisation with former members over three years, and its admin.
pub const BIG_ORG_ID: &str = "shots-big-org";
pub const BIG_ADMIN_ID: &str = "shots-big-admin";
/// FTR-034: the member removed from `ORG_ID`.
pub const REMOVED_ID: &str = "shots-removed";
/// A public Nostr key (the first BIP-340 test vector's), used for the NIP-05 screen.
pub const NOSTR_KEY: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";

impl Persona {
    /// Every persona, in the order the tool runs them.
    pub const ALL: [Persona; 14] = [
        Persona::Registered,
        Persona::Newcomer,
        Persona::None,
        Persona::Org,
        Persona::Admin,
        Persona::Member,
        Persona::Pending,
        Persona::Leaver,
        Persona::Parkee,
        Persona::SoloAdmin,
        Persona::Stranded,
        Persona::Multi,
        Persona::BigAdmin,
        Persona::Removed,
    ];

    /// The name `grid/persona.sh` takes.
    pub fn name(self) -> &'static str {
        match self {
            Persona::Registered => "registered",
            Persona::Newcomer => "newcomer",
            Persona::None => "none",
            Persona::Org => "org",
            Persona::Admin => "admin",
            Persona::Member => "member",
            Persona::Pending => "pending",
            Persona::Leaver => "leaver",
            Persona::Parkee => "parkee",
            Persona::SoloAdmin => "soloadmin",
            Persona::Stranded => "stranded",
            Persona::Multi => "multi",
            Persona::BigAdmin => "bigadmin",
            Persona::Removed => "removed",
        }
    }
}

/// Which host a screen is on: the certificate (login) host or the public host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Host {
    /// `SHOTS_BASE`: the login host, which asks for the client certificate.
    Login,
    /// `SHOTS_PUBLIC`: the public host (the home page and the lookup pages).
    Public,
}

/// The colour theme a screen is captured in. Each screen is captured in both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    Light,
    Dark,
}

impl Theme {
    /// Both themes, light first.
    pub const ALL: [Theme; 2] = [Theme::Light, Theme::Dark];

    /// The value the site's theme script keeps under `THEME_KEY`, and the manifest's `theme`.
    pub fn name(self) -> &'static str {
        match self {
            Theme::Light => "light",
            Theme::Dark => "dark",
        }
    }

    /// The image's file name: the screen's own for light, with `-dark` before `.png` for dark.
    pub fn file(self, file: &str) -> String {
        match self {
            Theme::Light => file.to_owned(),
            Theme::Dark => match file.strip_suffix(".png") {
                Some(stem) => format!("{stem}-dark.png"),
                None => format!("{file}-dark"),
            },
        }
    }
}

/// The browser storage key of the site's theme switch (`crates/sigillr-web/assets/theme.js`).
pub const THEME_KEY: &str = "sigillr-theme";

/// The width of the reflow pass: every screen, in both themes, must fit it without scrolling
/// sideways (WCAG 1.4.10).
pub const REFLOW_WIDTH: i64 = 320;

/// The page's `document.documentElement.scrollWidth` at `REFLOW_WIDTH` must not exceed it.
pub fn guard_reflow(file: &str, theme: Theme, scroll_width: i64) -> Result<()> {
    if scroll_width > REFLOW_WIDTH {
        bail!(
            "{file} ({}): the page is {scroll_width} pixels wide at a {REFLOW_WIDTH} pixel window: it scrolls sideways",
            theme.name()
        );
    }
    Ok(())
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
    /// Fill the element with id `field` and press the submit button of a form that has no
    /// acknowledgement box, then wait for the page to change (a preview, not a refusal).
    Paste {
        field: &'static str,
        value: &'static str,
    },
    /// Click the element and wait for the page to change.
    Click(&'static str),
    /// A screen shown once: the page is reached by the two-factor flow, taken once for both
    /// themes (the theme switch changes the theme without reloading, as a reload would lose it).
    Flow(Step),
}

/// The steps of the two-factor flow, in the order the tool runs them, after every other screen
/// of the identity (they change its state: set up, then replaced).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    /// The set-up screen: QR code and secret key.
    Setup,
    /// The recovery codes, after confirming the set-up with a code made from the secret.
    Codes,
    /// The renewal screen of a set-up identity.
    Renew,
    /// The identity disables itself on `/me/disable`; the page shown is the account page with
    /// its pending-disable banner.
    Disabled,
    /// A NIP-05 name is turned on at `/me/nostr`; the page shown is the saved form.
    NostrOn,
}

impl Action {
    /// The step of a flow screen.
    pub fn step(self) -> Option<Step> {
        match self {
            Action::Flow(step) => Some(step),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Screen {
    pub file: &'static str,
    /// The host the route is on.
    pub host: Host,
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
    /// A host whose `name@host` forms the page may show (a NIP-05 name looks like an address).
    pub allow_host: Option<&'static str>,
    /// What the page title must start with; `{user_id}` stands for the quickstart's user id. A page
    /// of another title means the certificate was not presented as the screen assumes.
    pub title: &'static str,
}

/// The screens DOC-008 adds for the pages of v0.2.2, by file name (each in both themes).
pub const RELEASE_SCREENS: &[&str] = &[
    "invite-codes-1280.png",
    "organisation-1280.png",
    "organisation-admin-1280.png",
    "invitations-1280.png",
    "directory-1280.png",
    "directory-combined-1280.png",
    "directory-map-1280.png",
    "profile-1280.png",
    "profile-retire-1280.png",
    "disable-1280.png",
    "disable-cancel-1280.png",
    "disable-pending-1280.png",
    "key-revoke-1280.png",
    "nostr-name-1280.png",
    "unpark-1280.png",
    // FTR-034
    "organisations-mine-1280.png",
    "organisation-leave-1280.png",
    "organisation-last-admin-1280.png",
    "account-org-ended-1280.png",
    "organisation-find-1280.png",
    "organisation-former-years-1280.png",
    "organisation-former-month-1280.png",
    "organisation-timeline-1280.png",
    "identity-memberships-1280.png",
    "organisation-batch-1280.png",
    "organisation-batch-preview-1280.png",
    "account-removed-1280.png",
];

/// The permanence notice's wrapper inside the sign-up form
/// (`crates/sigillr-web/templates/partials/permanence_notice.html`).
pub const NOTICE_BLOCK: &str = "form[data-publishes] [data-notice]";

/// FTR-034: the twelve members of `BIG_ORG_ID` the seed's `batch.csv` names, one per line.
pub const BATCH_IDS: &str = "shots-big-m01\nshots-big-m02\nshots-big-m03\nshots-big-m04\n\
shots-big-m05\nshots-big-m06\nshots-big-m07\nshots-big-m08\nshots-big-m09\nshots-big-m10\n\
shots-big-m11\nshots-big-m12";

/// `route` with `{year}` and `{month}` (two digits) set to the UTC month of `unix_secs`: the
/// drill-down screens show the month the seed made its spans in (FTR-034).
pub fn route_at(route: &str, unix_secs: u64) -> String {
    if !route.contains('{') {
        return route.to_owned();
    }
    // days since 1970-01-01 to a civil date (Howard Hinnant's algorithm)
    let z = i64::try_from(unix_secs / 86_400).unwrap_or(0) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    route
        .replace("{year}", &year.to_string())
        .replace("{month}", &format!("{month:02}"))
}

/// [`route_at`] for now.
pub fn route_now(route: &str) -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    route_at(route, secs)
}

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
        host: Host::Login,
        page,
        route,
        persona,
        width,
        scroll_to: None,
        crop: None,
        forms: false,
        action: Action::Load,
        allow_host: None,
        title,
    }
}

/// The screens, sorted by persona then file. `forms` adds the four that submit a form.
pub fn screens(forms: bool) -> Vec<Screen> {
    use Persona::{
        Admin, BigAdmin, Leaver, Member, Newcomer, None, Org, Parkee, Pending, Registered, Removed,
        SoloAdmin, Stranded,
    };
    let mut v = vec![
        Screen {
            host: Host::Public,
            ..load(
                "home-1280.png",
                "the home page",
                "/",
                None,
                1280,
                "Look up a key or an identity",
            )
        },
        Screen {
            host: Host::Public,
            ..load(
                "home-390.png",
                "the home page",
                "/",
                None,
                390,
                "Look up a key or an identity",
            )
        },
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
    // FTR-034: memberships over their life, the search, the drill-down and the batch removal.
    // Captured only in the release's single capture pass.
    let public = |s: Screen| Screen {
        host: Host::Public,
        ..s
    };
    v.extend([
        load(
            "organisations-mine-1280.png",
            "the organisations a person belongs to, with Leave",
            "/me/orgs",
            Member,
            1280,
            "Your organisations",
        ),
        load(
            "organisation-leave-1280.png",
            "leaving an organisation, with the permanence notice",
            "/me/orgs/shots-org/leave",
            Member,
            1280,
            "Leave shots-org",
        ),
        load(
            "account-org-ended-1280.png",
            "the account page naming an organisation that was parked",
            "/me",
            Stranded,
            1280,
            STRANDED_ID,
        ),
        public(load(
            "organisation-find-1280.png",
            "the member search, with current and former members",
            "/o/shots-org/find?q=sam",
            None,
            1280,
            "Find a member of shots-org",
        )),
        public(load(
            "organisation-former-years-1280.png",
            "former members by year: bars, counts and filters",
            "/o/shots-big-org/former",
            None,
            1280,
            "Former members of shots-big-org",
        )),
        public(load(
            "organisation-former-month-1280.png",
            "a month's former members, 50 a page",
            "/o/shots-big-org/former/{year}/{month}",
            None,
            1280,
            "Former members of shots-big-org in {year}-{month}",
        )),
        public(load(
            "organisation-timeline-1280.png",
            "an organisation's page: admins first, member since, the joined filter and the timeline",
            "/o/shots-big-org",
            None,
            1280,
            "Members of shots-big-org",
        )),
        public(load(
            "identity-memberships-1280.png",
            "a person's memberships over time, current ones open-ended",
            "/id/shots-multi",
            None,
            1280,
            MULTI_ID,
        )),
        load(
            "organisation-batch-1280.png",
            "the CSV upload form for removing many members",
            "/o/shots-big-org/admin/members/batch",
            BigAdmin,
            1280,
            "Remove many members of shots-big-org",
        ),
        load(
            "account-removed-1280.png",
            "the account page with the removal notice",
            "/me",
            Removed,
            1280,
            REMOVED_ID,
        ),
    ]);
    if forms {
        // FTR-034: the refusal when the only admin of an organisation without a valid key of
        // its own tries to leave (the leave form, submitted as the refusal screen is).
        v.push(Screen {
            forms: true,
            action: Action::Click("button[type=submit]"),
            ..load(
                "organisation-last-admin-1280.png",
                "the refusal when the only admin would leave an organisation without a valid key",
                "/me/orgs/shots-solo-org/leave",
                SoloAdmin,
                1280,
                "",
            )
        });
        // FTR-034: the preview of the seed's batch.csv. The tool cannot attach a file, so the
        // capture pass pastes the seed's ids into the form's paste box (`ids`).
        v.push(Screen {
            forms: true,
            action: Action::Paste {
                field: "batch-ids",
                value: BATCH_IDS,
            },
            ..load(
                "organisation-batch-preview-1280.png",
                "the preview listing who a batch removes, with Confirm",
                "/o/shots-big-org/admin/members/batch",
                BigAdmin,
                1280,
                "Preview: remove members of shots-big-org",
            )
        });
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
    // The screens of v0.2.2: organisations, directory, profile, disable, parked, key revoke, NIP-05.
    v.extend([
        load(
            "invite-codes-1280.png",
            "the codes for registering an organisation",
            "/me/org-codes",
            Registered,
            1280,
            "Codes for registering an organisation",
        ),
        Screen {
            host: Host::Public,
            ..load(
                "organisation-1280.png",
                "an organisation's public page, with its members",
                "/o/shots-org",
                None,
                1280,
                "Members of shots-org",
            )
        },
        Screen {
            // The invite form is above; the screen shows what it leads to.
            scroll_to: Some("h2.ui-h2.mt-8"),
            ..load(
                "organisation-admin-1280.png",
                "an organisation's admin page: invite form, pending invitations, members and roles",
                "/o/shots-org/admin",
                Org,
                1280,
                "Members of shots-org",
            )
        },
        load(
            "invitations-1280.png",
            "an invitation to join an organisation, with Accept and Decline",
            "/me/invites",
            Pending,
            1280,
            "Organisation invitations",
        ),
        Screen {
            host: Host::Public,
            ..load(
                "directory-1280.png",
                "the directory, listed by tag",
                "/directory",
                None,
                1280,
                "Directory",
            )
        },
        Screen {
            host: Host::Public,
            ..load(
                "directory-combined-1280.png",
                "a tag page with two tags selected, the chips and the narrowing tags with counts",
                "/tags/rust?also=geo%3Ade",
                None,
                1280,
                "Tag rust",
            )
        },
        Screen {
            host: Host::Public,
            ..load(
                "directory-map-1280.png",
                "the country map shaded in five steps, with its legend and table",
                "/directory/map",
                None,
                1280,
                "Country map",
            )
        },
        load(
            "profile-1280.png",
            "the profile page with a pseudonym and tags",
            "/me/profile",
            Admin,
            1280,
            "Your profile",
        ),
        load(
            "profile-retire-1280.png",
            "retiring the profile",
            "/me/profile/retire",
            Admin,
            1280,
            "Retire your profile",
        ),
        load(
            "disable-1280.png",
            "disabling the identity, with the cancellation window",
            "/me/disable",
            Leaver,
            1280,
            "Disable this identity",
        ),
        load(
            "disable-cancel-1280.png",
            "cancelling a pending disable with a code",
            "/disable/cancel",
            None,
            1280,
            "Cancel a disable",
        ),
        Screen {
            action: Action::Flow(Step::Disabled),
            ..load(
                "disable-pending-1280.png",
                "the account page with the pending-disable banner",
                "/me/disable",
                Leaver,
                1280,
                LEAVER_ID,
            )
        },
        Screen {
            action: Action::Click(r#"a[href$="/revoke"]"#),
            ..load(
                "key-revoke-1280.png",
                "the confirmation page for revoking a key",
                "/me",
                Member,
                1280,
                "Revoke a key",
            )
        },
        Screen {
            action: Action::Flow(Step::NostrOn),
            allow_host: Some("sigillr.localhost"),
            ..load(
                "nostr-name-1280.png",
                "the NIP-05 name turned on",
                "/me/nostr",
                Member,
                1280,
                "Nostr name",
            )
        },
        load(
            "unpark-1280.png",
            "restoring a parked identity",
            "/me/unpark",
            Parkee,
            1280,
            "Restore this identity",
        ),
    ]);
    v.extend([
        flow(
            "two-factor-setup-1280.png",
            "two-factor set-up, with its QR code and secret key",
            Step::Setup,
            "Set up two-factor",
        ),
        flow(
            "two-factor-codes-1280.png",
            "the recovery codes, shown once",
            Step::Codes,
            "Recovery codes",
        ),
        flow(
            "two-factor-renewal-1280.png",
            "replacing the second factor",
            Step::Renew,
            "Replace your second factor",
        ),
    ]);
    v.sort_by(|a, b| {
        (a.persona, a.action.step(), a.file).cmp(&(b.persona, b.action.step(), b.file))
    });
    v
}

/// A screen of the two-factor flow: from the two-factor page of the registered identity.
fn flow(file: &'static str, page: &'static str, step: Step, title: &'static str) -> Screen {
    Screen {
        action: Action::Flow(step),
        ..load(file, page, "/me/2fa", Persona::Registered, 1280, title)
    }
}

/// The title a screen expects, with the user id filled in.
pub fn expected_title(s: &Screen, user_id: &str) -> String {
    route_now(&s.title.replace("{user_id}", user_id))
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
    let mut text = if allowed.is_empty() {
        text.to_string()
    } else {
        text.replace(allowed, "")
    };
    if let Some(host) = s.allow_host {
        text = text.replace(&format!("@{host}"), "");
    }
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
        assert_eq!(screens(false).len(), 43);
        assert_eq!(screens(true).len(), 47);
        let all = screens(true);
        let mut files: Vec<_> = all.iter().map(|s| s.file).collect();
        files.sort();
        files.dedup();
        assert_eq!(files.len(), 47, "file names are unique");
        for s in &all {
            assert!(s.file.ends_with(&format!("-{}.png", s.width)), "{}", s.file);
            assert!(s.route.starts_with('/'), "{}", s.file);
        }
        assert_eq!(all.iter().filter(|s| s.forms).count(), 4);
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

    /// R-12 (FTR-027): the screens shown once are captured, each in both themes, last for the
    /// identity, in the order the flow runs.
    #[test]
    fn screens_shown_once_are_captured() {
        let all = screens(true);
        let flows: Vec<(&str, Step)> = all
            .iter()
            .filter_map(|s| s.action.step().map(|st| (s.file, st)))
            .collect();
        assert_eq!(
            flows,
            [
                ("two-factor-setup-1280.png", Step::Setup),
                ("two-factor-codes-1280.png", Step::Codes),
                ("two-factor-renewal-1280.png", Step::Renew),
                ("nostr-name-1280.png", Step::NostrOn),
                ("disable-pending-1280.png", Step::Disabled),
            ]
        );
        for persona in [Persona::Registered, Persona::Leaver, Persona::Member] {
            let mine: Vec<&Screen> = all.iter().filter(|s| s.persona == persona).collect();
            let first = mine.iter().position(|s| s.action.step().is_some()).unwrap();
            assert!(
                mine[first..].iter().all(|s| s.action.step().is_some()),
                "{persona:?}: the flow screens come last"
            );
        }
        let files: Vec<String> = flows
            .iter()
            .flat_map(|(f, _)| Theme::ALL.map(|t| t.file(f)))
            .collect();
        assert_eq!(files.len(), 10);
        assert!(files.contains(&"two-factor-codes-1280-dark.png".to_string()));
    }

    /// R-6 (DOC-008 T16): the screens of the release's new pages are captured; each is in both
    /// themes (every screen is) and the names are the ones the guide's pages show.
    #[test]
    fn screens_of_the_release_are_captured() {
        let all = screens(true);
        for file in RELEASE_SCREENS {
            assert!(all.iter().any(|s| s.file == *file), "{file} is captured");
            assert!(Theme::ALL.iter().all(|t| t.file(file).ends_with(".png")));
        }
        // The pages that need a state the run makes name a demonstration identity, never the
        // quickstart's own.
        for s in all.iter().filter(|s| RELEASE_SCREENS.contains(&s.file)) {
            assert!(!s.title.contains("{user_id}"), "{}", s.file);
        }
        // Only the NIP-05 screen may show an address-looking name, and only at the local host.
        let allowed: Vec<&str> = all
            .iter()
            .filter(|s| s.allow_host.is_some())
            .map(|s| s.file)
            .collect();
        assert_eq!(allowed, ["nostr-name-1280.png"]);
    }

    #[test]
    fn form_screens_are_listed_when_forms_are_on() {
        let on: Vec<&str> = screens(true)
            .into_iter()
            .filter(|s| s.forms)
            .map(|s| s.file)
            .collect();
        assert_eq!(
            on,
            [
                "add-key-ticket-1280.png",
                "sign-up-refused-1280.png",
                "organisation-last-admin-1280.png",
                "organisation-batch-preview-1280.png"
            ]
        );
    }

    #[test]
    fn screens_table_sizes_are_1280_and_390() {
        for s in screens(true) {
            assert!(s.width == 1280 || s.width == 390, "{}", s.file);
            if s.width == 390 {
                assert!(
                    ["sign-up", "account", "not-registered", "home"]
                        .iter()
                        .any(|p| s.file.starts_with(p)),
                    "{} is a phone-width screen",
                    s.file
                );
            }
        }
    }

    #[test]
    fn home_screens_are_on_the_public_host() {
        let all = screens(true);
        let public: Vec<&str> = all
            .iter()
            .filter(|s| s.host == Host::Public)
            .map(|s| s.file)
            .collect();
        assert_eq!(
            public,
            [
                "directory-1280.png",
                "directory-combined-1280.png",
                "directory-map-1280.png",
                "home-1280.png",
                "home-390.png",
                "identity-memberships-1280.png",
                "organisation-1280.png",
                "organisation-find-1280.png",
                "organisation-former-month-1280.png",
                "organisation-former-years-1280.png",
                "organisation-timeline-1280.png"
            ]
        );
        for s in all.iter().filter(|s| s.host == Host::Public) {
            assert_eq!(s.persona, Persona::None);
        }
        // every other screen is on the login host
        assert_eq!(all.iter().filter(|s| s.host == Host::Login).count(), 36);
    }

    #[test]
    fn dark_images_have_their_own_file_names() {
        assert_eq!(Theme::Light.file("account-1280.png"), "account-1280.png");
        assert_eq!(
            Theme::Dark.file("account-1280.png"),
            "account-1280-dark.png"
        );
        assert_eq!(Theme::ALL.map(Theme::name), ["light", "dark"]);
        let mut files: Vec<String> = screens(true)
            .iter()
            .flat_map(|s| Theme::ALL.map(|t| t.file(s.file)))
            .collect();
        let n = files.len();
        files.sort();
        files.dedup();
        assert_eq!(files.len(), n, "every file name once");
        assert_eq!(n, 94);
        assert_eq!(THEME_KEY, "sigillr-theme");
    }

    #[test]
    fn a_page_wider_than_320_pixels_fails_the_reflow_pass() {
        assert!(guard_reflow("a-1280.png", Theme::Light, 320).is_ok());
        assert!(guard_reflow("a-1280.png", Theme::Dark, 300).is_ok());
        assert!(guard_reflow("a-1280.png", Theme::Dark, 321).is_err());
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
    fn titles_take_the_run_month() {
        let t = route_at("in {year}-{month}", 1_772_582_400);
        assert_eq!(t, "in 2026-03");
    }

    #[test]
    fn month_routes_take_the_run_month() {
        // 2026-03-04T00:00:00Z and 2024-12-31T23:59:59Z
        assert_eq!(
            route_at("/o/shots-big-org/former/{year}/{month}", 1_772_582_400),
            "/o/shots-big-org/former/2026/03"
        );
        assert_eq!(route_at("/x/{year}/{month}", 1_735_689_599), "/x/2024/12");
        assert_eq!(route_at("/me", 0), "/me");
    }

    #[test]
    fn screens_table_has_no_real_identity() {
        for s in screens(true) {
            for text in [s.file, s.page, s.route, s.title] {
                assert!(!text.contains('@'), "{}: {text}", s.file);
            }
            if let Action::Paste { value, .. } = s.action {
                // FTR-034: only demonstration identities of the run's own registry
                assert_eq!(s.file, "organisation-batch-preview-1280.png");
                assert_eq!(value, BATCH_IDS);
                assert!(value.lines().all(|l| l.starts_with("shots-")), "{value}");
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
