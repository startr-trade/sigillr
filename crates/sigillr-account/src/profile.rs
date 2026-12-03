//! The public profile (FEAT-039): an optional pseudonym and tags, edited by their owner, and
//! the retire tombstone that blanks and freezes them. Every tag rule lives here: interests are
//! folded free text screened for email addresses and phone numbers, languages and countries
//! come from closed lists (`data/languages.txt`, `data/geography.txt`), and an interest that is
//! the name of a populated place (`data/places.txt`) is only kept once the person confirms it.
//!
//! Tags stay one `Vec<String>` in `identity.yaml`, encoded so no record field is added:
//! interests plain (folded), `lang:<ISO 639-1 code>`, `geo:<ISO 3166-1 alpha-2 code>`, sorted
//! by byte order and de-duplicated.

use std::sync::OnceLock;

use sha2::{Digest, Sha256};
use sigillr_model::names::{self, Reason, Refusal};
use sigillr_model::{
    Actor, AuditEvent, By, CommitId, Fingerprint, OpRecord, OpSeq, Pseudonym, Subject, UserId,
};
use sigillr_store::{Edit, Precondition, StoreError};
use time::OffsetDateTime;

use crate::login::LoggedIn;
use crate::notice::{NoticeAck, NoticeRequired};
use crate::publish::{PublishError, PublishTarget, publish};
use crate::{AccountDeps, blocking};

/// How many times `edit` and `retire` read and commit again when an op that changed nothing in
/// the profile moved the identity's head in between.
const ATTEMPTS: usize = 3;

pub use sigillr_index::profile::{PROFILE_EDIT, RETIRE};

/// At most this many interests.
pub const INTERESTS_MAX: usize = 10;
/// An interest has at most this many characters after folding.
pub const INTEREST_CHARS_MAX: usize = 32;
/// At most this many languages.
pub const LANGUAGES_MAX: usize = 8;
/// At most this many countries.
pub const COUNTRIES_MAX: usize = 5;

const GEOGRAPHY: &str = include_str!("../data/geography.txt");
const LANGUAGES: &str = include_str!("../data/languages.txt");
const PLACES: &str = include_str!("../data/places.txt");

const LANG: &str = "lang:";
const GEO: &str = "geo:";

/// A profile as the owner submits it, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The pseudonym; `None` when blank.
    pub pseudonym: Option<Pseudonym>,
    /// Folded interests.
    pub interests: Vec<String>,
    /// Lowercase ISO 639-1 codes.
    pub languages: Vec<String>,
    /// Countries.
    pub geography: Vec<GeoCode>,
}

/// An ISO 3166-1 alpha-2 country code, stored upper-case (`IN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GeoCode(pub [u8; 2]);

impl GeoCode {
    /// The code as text.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("??")
    }
}

impl std::fmt::Display for GeoCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether the profile is active or retired (derived from the ops).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileState {
    /// Editable.
    Active,
    /// Retired at `at`, for good.
    Retired {
        /// The `at` of the first `retire` op.
        at: OffsetDateTime,
    },
}

/// The profile at the registry's head, as the form is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentProfile {
    /// The pseudonym at head.
    pub pseudonym: Option<Pseudonym>,
    /// The tags at head, as stored.
    pub tags: Vec<String>,
    /// The identity's last op.
    pub seen: Option<OpSeq>,
    /// Active or retired.
    pub state: ProfileState,
    /// When the identity was registered (published), for the directory's listing date.
    pub created: time::OffsetDateTime,
}

/// Why a profile edit or retire was refused.
#[derive(Debug, thiserror::Error)]
pub enum ProfileError {
    /// The pseudonym breaks a rule of sign-up.
    #[error("{0}")]
    Pseudonym(Refusal),
    /// A tag holds an email address or a phone number.
    #[error("the {field} `{value}` is refused: {}", reason_text(.why))]
    Tag {
        /// `interest`.
        field: &'static str,
        /// The value refused.
        value: String,
        /// Why.
        why: Reason,
    },
    /// A place finer than a country.
    #[error("`{0}` is finer than a country: only a country can be named")]
    FineGeography(String),
    /// Not a country of the list.
    #[error("`{0}` is not a country of the list")]
    UnknownGeography(String),
    /// Not a language of the list.
    #[error("`{0}` is not a language of the list")]
    UnknownLanguage(String),
    /// Over a count limit: `interests`, `languages` or `countries`.
    #[error("too many {0}")]
    TooMany(&'static str),
    /// Over a length limit: `interest`.
    #[error("an {0} is longer than {INTEREST_CHARS_MAX} characters")]
    TooLong(&'static str),
    /// An interest with characters outside letters, digits, space and `-_.+#`.
    #[error("the interest `{0}` may hold only letters, digits, spaces and - _ . + #")]
    BadCharacters(String),
    /// Interests the edit adds that are names of places; kept only once confirmed.
    #[error("these tags are names of places: {}", .0.join(", "))]
    PlaceNames(Vec<String>),
    /// The profile is retired and cannot be changed.
    #[error("the profile is retired and cannot be changed")]
    Retired,
    /// The profile changed since the form was read.
    #[error("the profile changed meanwhile")]
    Conflict,
    /// The permanence notice must be acknowledged first.
    #[error("the permanence notice must be acknowledged first")]
    Notice(NoticeRequired),
    /// The identity cannot publish (unknown, without `identity.yaml`, or not usable).
    #[error("this identity cannot change its profile")]
    NotUsable,
    /// The registry failed.
    #[error("the registry failed: {0}")]
    Store(StoreError),
}

fn reason_text(r: &Reason) -> &'static str {
    match r {
        Reason::PhoneNumber => "it looks like a phone number",
        Reason::HiddenCharacters => "it holds hidden characters",
        _ => "it looks like an email address",
    }
}

fn list(text: &'static str) -> Vec<(&'static str, &'static str)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| l.split_once(' '))
        .collect()
}

/// The countries `(code, english name)`, in file order, for the form.
pub fn geography_list() -> &'static [(&'static str, &'static str)] {
    static L: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    L.get_or_init(|| list(GEOGRAPHY))
}

/// The languages `(code, english name)`, in file order, for the form.
pub fn language_list() -> &'static [(&'static str, &'static str)] {
    static L: OnceLock<Vec<(&'static str, &'static str)>> = OnceLock::new();
    L.get_or_init(|| list(LANGUAGES))
}

fn places() -> &'static [&'static str] {
    static L: OnceLock<Vec<&'static str>> = OnceLock::new();
    L.get_or_init(|| {
        PLACES
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect()
    })
}

/// A country code of `geography.txt`, case-insensitive. A subdivision (`IN-KA`), a postal code,
/// coordinates or other text with a digit is `FineGeography`; a three-digit region code (`419`)
/// or any other text (a city name) is `UnknownGeography`.
///
/// # Errors
/// `FineGeography` or `UnknownGeography`.
pub fn parse_geography(s: &str) -> Result<GeoCode, ProfileError> {
    let t = s.trim();
    let up = t.to_ascii_uppercase();
    if let Some((code, _)) = geography_list().iter().find(|(c, _)| *c == up) {
        let b = code.as_bytes();
        return Ok(GeoCode([b[0], b[1]]));
    }
    let region_code = t.len() == 3 && t.bytes().all(|b| b.is_ascii_digit());
    let finer = !region_code
        && (t.chars().any(|c| c.is_ascii_digit())
            || (t.len() > 3 && t.as_bytes()[2] == b'-' && t.is_ascii()));
    if finer {
        Err(ProfileError::FineGeography(t.to_owned()))
    } else {
        Err(ProfileError::UnknownGeography(t.to_owned()))
    }
}

/// A language code of `languages.txt`, lowercased.
///
/// # Errors
/// `UnknownLanguage`.
pub fn parse_language(s: &str) -> Result<String, ProfileError> {
    let t = s.trim().to_ascii_lowercase();
    if language_list().iter().any(|(c, _)| *c == t) {
        Ok(t)
    } else {
        Err(ProfileError::UnknownLanguage(s.trim().to_owned()))
    }
}

/// The interests among `tags` (stored encoding) whose whole folded text is a line of
/// `places.txt`.
pub fn place_name_tags(tags: &[String]) -> Vec<String> {
    let p = places();
    tags.iter()
        .filter(|t| !is_coded(t))
        .filter(|t| p.binary_search(&names::fold(t).as_str()).is_ok())
        .cloned()
        .collect()
}

fn is_coded(t: &str) -> bool {
    t.starts_with(LANG) || t.starts_with(GEO)
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix))
    .then(|| &s[prefix.len()..])
}

fn check_interest(raw: &str) -> Result<String, ProfileError> {
    let folded = names::fold(raw);
    if folded.chars().count() > INTEREST_CHARS_MAX {
        return Err(ProfileError::TooLong("interest"));
    }
    if !folded
        .chars()
        .all(|c| c.is_alphanumeric() || c == ' ' || "-_.+#".contains(c))
    {
        return Err(ProfileError::BadCharacters(raw.to_owned()));
    }
    names::screen_text(raw).map_err(|why| ProfileError::Tag {
        field: "interest",
        value: raw.to_owned(),
        why,
    })?;
    Ok(folded)
}

/// The tag rules, the one entry point (sign-up calls it too). Each entry is trimmed and a blank
/// one skipped; an entry starting with `lang:` or `geo:` (case-insensitive) is a language or
/// country code, any other an interest. Interests are folded, 1 to [`INTEREST_CHARS_MAX`]
/// characters of letters, digits, space and `-_.+#`, and screened for email addresses and phone
/// numbers. Returns the tags in the stored encoding, sorted and de-duplicated.
///
/// # Errors
/// Every error found, not the first.
pub fn check_tags(tags: &[String]) -> Result<Vec<String>, Vec<ProfileError>> {
    let mut errors = Vec::new();
    let mut interests = Vec::new();
    let mut languages = Vec::new();
    let mut countries = Vec::new();
    for raw in tags {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(code) = strip_prefix_ci(t, LANG) {
            match parse_language(code) {
                Ok(c) => languages.push(format!("{LANG}{c}")),
                Err(e) => errors.push(e),
            }
        } else if let Some(code) = strip_prefix_ci(t, GEO) {
            match parse_geography(code) {
                Ok(c) => countries.push(format!("{GEO}{c}")),
                Err(e) => errors.push(e),
            }
        } else {
            match check_interest(t) {
                Ok(i) => interests.push(i),
                Err(e) => errors.push(e),
            }
        }
    }
    for (v, max, name) in [
        (&mut interests, INTERESTS_MAX, "interests"),
        (&mut languages, LANGUAGES_MAX, "languages"),
        (&mut countries, COUNTRIES_MAX, "countries"),
    ] {
        v.sort();
        v.dedup();
        if v.len() > max {
            errors.push(ProfileError::TooMany(name));
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }
    let mut out: Vec<String> = interests
        .into_iter()
        .chain(languages)
        .chain(countries)
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

/// The form's fields: a blank pseudonym is `None`, any other goes through
/// `names::check_pseudonym` (no appeal allowance on this form); the three tag fields are
/// prefixed and passed to [`check_tags`].
///
/// # Errors
/// Every error found, not the first.
pub fn parse_profile(
    pseudonym: &str,
    interests: &[String],
    languages: &[String],
    geography: &[String],
) -> Result<Profile, Vec<ProfileError>> {
    let mut errors = Vec::new();
    let pseudonym = if pseudonym.trim().is_empty() {
        None
    } else {
        match names::check_pseudonym(pseudonym) {
            Ok(p) => Some(p),
            Err(r) => {
                errors.push(ProfileError::Pseudonym(r));
                None
            }
        }
    };
    let blank = |s: &&String| !s.trim().is_empty();
    let tags: Vec<String> = interests
        .iter()
        .filter(blank)
        .cloned()
        .chain(
            languages
                .iter()
                .filter(blank)
                .map(|l| format!("{LANG}{}", l.trim())),
        )
        .chain(
            geography
                .iter()
                .filter(blank)
                .map(|g| format!("{GEO}{}", g.trim())),
        )
        .collect();
    let tags = match check_tags(&tags) {
        Ok(t) => t,
        Err(mut e) => {
            errors.append(&mut e);
            Vec::new()
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let (interests, languages, geography) = split_tags(&tags);
    Ok(Profile {
        pseudonym,
        interests,
        languages,
        geography,
    })
}

/// The profile's tags in the stored encoding, sorted and de-duplicated.
pub fn tags_of(p: &Profile) -> Vec<String> {
    let mut out: Vec<String> = p
        .interests
        .iter()
        .cloned()
        .chain(p.languages.iter().map(|l| format!("{LANG}{l}")))
        .chain(p.geography.iter().map(|g| format!("{GEO}{g}")))
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The inverse of [`tags_of`], for the form: interests, languages, countries. A coded tag that
/// no longer parses is left out.
pub fn split_tags(tags: &[String]) -> (Vec<String>, Vec<String>, Vec<GeoCode>) {
    let mut interests = Vec::new();
    let mut languages = Vec::new();
    let mut geography = Vec::new();
    for t in tags {
        if let Some(l) = t.strip_prefix(LANG) {
            languages.push(l.to_owned());
        } else if let Some(g) = t.strip_prefix(GEO) {
            if let Ok(c) = parse_geography(g) {
                geography.push(c);
            }
        } else {
            interests.push(t.clone());
        }
    }
    (interests, languages, geography)
}

/// The profile state the ops leave: retired from the first `retire` op on.
pub fn profile_state(ops: &[OpRecord]) -> ProfileState {
    match sigillr_index::profile::retired_at(ops) {
        Some(at) => ProfileState::Retired { at },
        None => ProfileState::Active,
    }
}

/// Hex SHA-256 of the pseudonym (or "") and the tags, joined by "\n": what the form was read at.
pub fn basis(pseudonym: Option<&Pseudonym>, tags: &[String]) -> String {
    let mut h = Sha256::new();
    h.update(pseudonym.map_or("", Pseudonym::as_str).as_bytes());
    for t in tags {
        h.update(b"\n");
        h.update(t.as_bytes());
    }
    data_encoding::HEXLOWER.encode(&h.finalize())
}

/// Edit closure: requires `OpsHeadIs(seen)`; writes `identity.yaml` with the new pseudonym and
/// tags and one `profile_edit` op naming the changed fields. It always writes: `edit` has
/// already decided there is a change.
///
/// # Errors
/// `PreconditionFailed` on a stale read, `UnknownIdentity` without `identity.yaml`, or the
/// store's error.
pub fn plan_edit(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    new: &Profile,
    by_key: &Fingerprint,
) -> Result<(), StoreError> {
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut record = edit
        .identity()
        .cloned()
        .ok_or_else(|| StoreError::UnknownIdentity(edit.user_id().clone()))?;
    let tags = tags_of(new);
    let mut fields = Vec::new();
    if record.pseudonym != new.pseudonym {
        fields.push("pseudonym");
    }
    if record.tags != tags {
        fields.push("tags");
    }
    record.pseudonym = new.pseudonym.clone();
    record.tags = tags;
    edit.put_identity(record)?;
    edit.push_op(
        PROFILE_EDIT,
        By::User,
        Some(*by_key),
        sigillr_index::profile::edit_detail(&fields),
    )?;
    Ok(())
}

/// Edit closure: requires `OpsHeadIs(seen)`; blanks the pseudonym and tags
/// (`disable::blank_profile`) and pushes one `retire` op. Keys, status and the user_id are left
/// alone.
///
/// # Errors
/// As [`plan_edit`].
pub fn plan_retire(
    edit: &mut Edit<'_>,
    seen: Option<OpSeq>,
    by_key: &Fingerprint,
) -> Result<(), StoreError> {
    edit.require(&Precondition::OpsHeadIs(seen))?;
    let mut record = edit
        .identity()
        .cloned()
        .ok_or_else(|| StoreError::UnknownIdentity(edit.user_id().clone()))?;
    crate::disable::blank_profile(&mut record);
    edit.put_identity(record)?;
    edit.push_op(
        RETIRE,
        By::User,
        Some(*by_key),
        sigillr_model::Mapping::new(),
    )?;
    Ok(())
}

/// Reads `identity.yaml` and the ops at the registry's head (as `publish::ack_state` does).
///
/// # Errors
/// `NotUsable` for an identity without `identity.yaml` or whose status is not usable; `Store`
/// when the registry cannot be read.
pub async fn current(d: &AccountDeps, user: &UserId) -> Result<CurrentProfile, ProfileError> {
    let reader = d.reader.clone();
    let user = user.clone();
    let dir = blocking(move || {
        let snap = reader.snapshot(reader.head()?)?;
        snap.identity(&user)
    })
    .await
    .map_err(ProfileError::Store)?;
    let Some(dir) = dir else {
        return Err(ProfileError::NotUsable);
    };
    if !crate::guard::identity_usable(dir.identity.status) {
        return Err(ProfileError::NotUsable);
    }
    Ok(CurrentProfile {
        pseudonym: dir.identity.pseudonym.clone(),
        tags: dir.identity.tags.clone(),
        seen: dir.ops.last().map(|o| o.seq),
        state: profile_state(&dir.ops),
        created: dir.identity.created,
    })
}

fn publish_error(e: PublishError) -> Result<(), ProfileError> {
    match e {
        PublishError::NoticeRequired(n) => Err(ProfileError::Notice(n)),
        PublishError::NotPublished => Err(ProfileError::NotUsable),
        PublishError::Store(StoreError::PreconditionFailed(_)) => Ok(()),
        PublishError::Store(StoreError::UnknownIdentity(_)) => Err(ProfileError::NotUsable),
        PublishError::Store(other) => Err(ProfileError::Store(other)),
    }
}

/// Saves `new` as the profile of the logged-in identity: the profile must be active and still
/// the one the form was read at (`form_basis`, compared by content at the registry's head); an
/// unchanged profile writes nothing (`Ok(None)`); interests the edit adds that are place names
/// need `places_confirmed`. Then one commit through `publish` (the permanence notice). An op that
/// changed nothing in the profile moving the head in between is retried, at most
/// [`ATTEMPTS`] times in all.
///
/// # Errors
/// [`ProfileError`]; nothing is committed.
pub async fn edit(
    d: &AccountDeps,
    who: &LoggedIn,
    form_basis: &str,
    new: &Profile,
    places_confirmed: bool,
    ack: Option<&NoticeAck>,
) -> Result<Option<CommitId>, ProfileError> {
    let new_tags = tags_of(new);
    for _ in 0..ATTEMPTS {
        let cur = current(d, &who.user_id).await?;
        if matches!(cur.state, ProfileState::Retired { .. }) {
            return Err(ProfileError::Retired);
        }
        if basis(cur.pseudonym.as_ref(), &cur.tags) != form_basis {
            return Err(ProfileError::Conflict);
        }
        if cur.pseudonym == new.pseudonym && cur.tags == new_tags {
            return Ok(None);
        }
        if !places_confirmed {
            let added: Vec<String> = new
                .interests
                .iter()
                .filter(|i| !cur.tags.contains(i))
                .cloned()
                .collect();
            let places = place_name_tags(&added);
            if !places.is_empty() {
                return Err(ProfileError::PlaceNames(places));
            }
        }
        let mut fields = Vec::new();
        if cur.pseudonym != new.pseudonym {
            fields.push("pseudonym");
        }
        if cur.tags != new_tags {
            fields.push("tags");
        }
        let seen = cur.seen;
        let by_key = who.key_fingerprint;
        let profile = new.clone();
        match publish(
            d,
            PublishTarget::Existing(who.user_id.clone()),
            ack,
            move |e| plan_edit(e, seen, &profile, &by_key),
        )
        .await
        {
            Ok(c) => {
                audit(d, who, "profile.edited", c.commit, &fields);
                return Ok(Some(c.commit));
            }
            Err(e) => publish_error(e)?,
        }
    }
    Err(ProfileError::Conflict)
}

/// Retires the logged-in identity's profile: blanks its pseudonym and tags at the head and
/// freezes it for good, in one commit through `publish`; earlier values stay in history.
///
/// # Errors
/// [`ProfileError`]; `Retired` when it already is; nothing is committed.
pub async fn retire(
    d: &AccountDeps,
    who: &LoggedIn,
    form_basis: &str,
    ack: Option<&NoticeAck>,
) -> Result<CommitId, ProfileError> {
    for _ in 0..ATTEMPTS {
        let cur = current(d, &who.user_id).await?;
        if matches!(cur.state, ProfileState::Retired { .. }) {
            return Err(ProfileError::Retired);
        }
        if basis(cur.pseudonym.as_ref(), &cur.tags) != form_basis {
            return Err(ProfileError::Conflict);
        }
        let seen = cur.seen;
        let by_key = who.key_fingerprint;
        match publish(
            d,
            PublishTarget::Existing(who.user_id.clone()),
            ack,
            move |e| plan_retire(e, seen, &by_key),
        )
        .await
        {
            Ok(c) => {
                audit(d, who, "profile.retired", c.commit, &[]);
                return Ok(c.commit);
            }
            Err(e) => publish_error(e)?,
        }
    }
    Err(ProfileError::Conflict)
}

/// The audit event of a saved edit or a retire: the identity, the commit and the names of the
/// changed parts, never their values.
fn audit(d: &AccountDeps, who: &LoggedIn, kind: &'static str, commit: CommitId, fields: &[&str]) {
    let mut subjects = vec![Subject::User(who.user_id.clone()), Subject::Commit(commit)];
    if !fields.is_empty() {
        subjects.push(Subject::Other("fields", fields.join(",")));
    }
    d.audit.emit(AuditEvent {
        kind,
        at: d.clock.now(),
        actor: Actor::User(who.user_id.clone()),
        subjects,
        correlation_id: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn basis_differs_with_content() {
        let a = basis(None, &["rust".into()]);
        assert_eq!(a.len(), 64);
        assert_ne!(a, basis(None, &["rust".into(), "go".into()]));
        let p = Pseudonym::from_registry("Quiet Heron").unwrap();
        assert_ne!(a, basis(Some(&p), &["rust".into()]));
    }
}
