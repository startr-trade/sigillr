//! The user_id and pseudonym rules (FEAT-013): no user_id or pseudonym can carry an email
//! address or a phone number, in any disguise.
//!
//! The checks are a fixed pipeline of pure functions, and the first refusal wins, so the reason
//! is the most specific one:
//!
//! 1. hidden characters (control or Default_Ignorable) are refused outright;
//! 2. `n`: NFKC, lowercase, whitespace collapsed, decimal digits of every script mapped to ASCII;
//! 3. `s`: the UTS #39 confusable skeleton of `n`;
//! 4. a plain (or look-alike `@`) email address in `n`;
//! 5. a spelled-out email address (`at`, `dot`, `(at)`, `[dot]`, ...) in `n`;
//! 6. a known mail domain or TLD after an `at` or `dot` separator in `n`;
//! 7. steps 4 to 6 again on `s`, which reveals an email hidden by look-alike letters;
//! 8. a phone number in `n` or `s`;
//! 9. the field rules: the user_id grammar, length and reserved names, the pseudonym length.
//!
//! A refused value is never logged; only [`Reason::code`] may be counted.

mod email;
mod normalise;
mod phone;
mod tables;

use std::fmt;
use std::mem::discriminant;

use crate::id::IdError;
pub use crate::id::{Pseudonym, UserId};
pub use phone::PHONE_MIN_DIGITS;

/// The shortest user_id, in characters.
pub const USER_ID_MIN: usize = 3;
/// The longest user_id, in characters.
pub const USER_ID_MAX: usize = 32;
/// The longest pseudonym, in characters, after normalisation.
pub const PSEUDONYM_MAX: usize = 64;

/// The reserved user_ids, one per line, with `#` comments.
const RESERVED: &str = include_str!("reserved.txt");

/// Which value was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// The user_id.
    UserId,
    /// The pseudonym.
    Pseudonym,
}

/// Why a value was refused. [`Reason::code`] is the stable wire code.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The value is empty.
    Empty,
    /// The user_id is shorter than `min` characters.
    TooShort {
        /// The shortest allowed length.
        min: usize,
    },
    /// The value is longer than `max` characters.
    TooLong {
        /// The longest allowed length.
        max: usize,
    },
    /// The user_id breaks its grammar: `a`-`z`, `0`-`9` and single inner hyphens.
    Syntax,
    /// A zero-width, bidi, other default-ignorable or control character.
    HiddenCharacters,
    /// `name@domain`.
    PlainEmail,
    /// `＠`, `﹫` or another character that folds to `@`.
    LookalikeAt,
    /// `at` and `dot` written out: `at`/`dot`, `(at)`, `[at]`, `{at}`, `<at>`.
    SpelledOutEmail,
    /// An email address visible only after confusable folding.
    MixedScriptEmail,
    /// A known mail domain or TLD after an `at` or `dot` separator.
    MailDomain {
        /// The mail domain or TLD found (from the compiled-in lists, never the input).
        domain: String,
    },
    /// A phone-number pattern.
    PhoneNumber,
    /// A reserved user_id.
    Reserved,
}

impl Reason {
    /// The stable wire code of this reason.
    pub fn code(&self) -> &'static str {
        match self {
            Reason::Empty => "empty",
            Reason::TooShort { .. } => "too_short",
            Reason::TooLong { .. } => "too_long",
            Reason::Syntax => "syntax",
            Reason::HiddenCharacters => "hidden_characters",
            Reason::PlainEmail => "email_plain",
            Reason::LookalikeAt => "email_lookalike_at",
            Reason::SpelledOutEmail => "email_spelled_out",
            Reason::MixedScriptEmail => "email_mixed_script",
            Reason::MailDomain { .. } => "mail_domain",
            Reason::PhoneNumber => "phone_number",
            Reason::Reserved => "reserved",
        }
    }

    /// Whether this is one of the five email-like rules: a plain address, a lookalike `@`, a
    /// spelled-out address, a mixed-script address or a mail domain. The registry never holds an
    /// email-like value, so none of them can be overridden.
    pub fn is_email_like(&self) -> bool {
        matches!(
            self,
            Reason::PlainEmail
                | Reason::LookalikeAt
                | Reason::SpelledOutEmail
                | Reason::MixedScriptEmail
                | Reason::MailDomain { .. }
        )
    }

    /// Whether an upheld appeal may override this rule. Hidden characters, the user_id grammar
    /// and every email-like rule never can.
    pub fn is_allowable(&self) -> bool {
        !matches!(self, Reason::HiddenCharacters | Reason::Syntax) && !self.is_email_like()
    }
}

/// A refused user_id or pseudonym, with the reason. Its `Display` is one sentence that says why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// The value refused.
    pub field: Field,
    /// Why.
    pub reason: Reason,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = match self.field {
            Field::UserId => "A user_id",
            Field::Pseudonym => "A pseudonym",
        };
        match &self.reason {
            Reason::Empty => write!(f, "{a} can't be empty."),
            Reason::TooShort { min } => write!(f, "{a} must be at least {min} characters long."),
            Reason::TooLong { max } => write!(f, "{a} can be at most {max} characters long."),
            Reason::Syntax => write!(
                f,
                "{a} may use only the letters a to z, digits and single hyphens, and must start and end with a letter or digit."
            ),
            Reason::HiddenCharacters => write!(
                f,
                "{a} can't contain hidden characters, such as zero-width spaces or text-direction marks."
            ),
            Reason::PlainEmail => write!(f, "{a} can't contain an email address."),
            Reason::LookalikeAt => write!(
                f,
                "{a} can't contain an email address, even written with a look-alike \"@\"."
            ),
            Reason::SpelledOutEmail => write!(
                f,
                "{a} can't contain an email address, even written out with \"at\" and \"dot\"."
            ),
            Reason::MixedScriptEmail => write!(
                f,
                "{a} can't contain an email address, even written with look-alike letters from another script."
            ),
            Reason::MailDomain { domain } => write!(
                f,
                "{a} can't contain a mail domain (\"{domain}\") after \"at\", \"dot\" or a separator, because it reads as an email address."
            ),
            Reason::PhoneNumber => write!(f, "{a} can't contain a phone number."),
            Reason::Reserved => write!(f, "This user_id is reserved."),
        }
    }
}

impl std::error::Error for Refusal {}

/// Checks a user_id. Returns it in its stored form: NFKC, lowercase, trimmed.
pub fn check_user_id(input: &str) -> Result<UserId, Refusal> {
    user_id(input, None)
}

/// Checks a pseudonym. Returns it in its stored form: NFKC, trimmed, inner whitespace runs
/// collapsed to one space.
pub fn check_pseudonym(input: &str) -> Result<Pseudonym, Refusal> {
    pseudonym(input, None)
}

/// Runs only the email and phone steps (4 to 8) on free text, with no length or grammar rules.
///
/// Hidden characters are not refused here; they are removed before the detectors run, so they
/// cannot split an address.
pub fn screen_text(input: &str) -> Result<(), Reason> {
    let cleaned = normalise::without_hidden_characters(input);
    let n = normalise::detection_form(&normalise::stored_form(&cleaned));
    screen(input, &n, None)
}

/// The fold an upheld appeal's allowance is keyed on (FEAT-048): NFKC, whitespace runs collapsed
/// and the ends trimmed, then lowercase. The same value folds the same way at the appeal's
/// decision and at the later sign-up.
pub fn fold(input: &str) -> String {
    normalise::stored_form(input).to_lowercase()
}

/// [`check_user_id`] with every step except the one rule (`allowed`) an upheld appeal overrode.
/// `HiddenCharacters`, `Syntax` and the email-like rules are never skipped.
pub fn check_user_id_allowing(input: &str, allowed: &Reason) -> Result<UserId, Refusal> {
    user_id(input, Some(allowed))
}

/// [`check_pseudonym`] with every step except the one rule (`allowed`) an upheld appeal overrode.
/// `HiddenCharacters` and the email-like rules are never skipped.
pub fn check_pseudonym_allowing(input: &str, allowed: &Reason) -> Result<Pseudonym, Refusal> {
    pseudonym(input, Some(allowed))
}

fn user_id(input: &str, allowed: Option<&Reason>) -> Result<UserId, Refusal> {
    let refuse = |reason| Refusal {
        field: Field::UserId,
        reason,
    };
    if normalise::has_hidden_characters(input) {
        return Err(refuse(Reason::HiddenCharacters));
    }
    let stored = normalise::stored_form(input).to_lowercase();
    let n = normalise::detection_form(&stored);
    screen(input, &n, allowed).map_err(refuse)?;
    user_id_rules(&stored, allowed).map_err(refuse)?;
    UserId::from_checked(stored).map_err(|e| {
        refuse(match e {
            IdError::Empty => Reason::Empty,
            IdError::BadChar(_) => Reason::Syntax,
        })
    })
}

fn pseudonym(input: &str, allowed: Option<&Reason>) -> Result<Pseudonym, Refusal> {
    let refuse = |reason| Refusal {
        field: Field::Pseudonym,
        reason,
    };
    if normalise::has_hidden_characters(input) {
        return Err(refuse(Reason::HiddenCharacters));
    }
    let stored = normalise::stored_form(input);
    let n = normalise::detection_form(&stored);
    screen(input, &n, allowed).map_err(refuse)?;
    // An empty pseudonym cannot be stored (`Pseudonym::from_registry` refuses it), so it is
    // refused even when an appeal allowed `Empty`.
    if stored.is_empty() {
        return Err(refuse(Reason::Empty));
    }
    let mut gate = Gate::new(allowed);
    if stored.chars().count() > PSEUDONYM_MAX {
        gate.check(Some(Reason::TooLong { max: PSEUDONYM_MAX }))
            .map_err(refuse)?;
    }
    Ok(Pseudonym::from_checked(stored))
}

/// Step 9 for a user_id: length, grammar, reserved names.
fn user_id_rules(stored: &str, allowed: Option<&Reason>) -> Result<(), Reason> {
    let mut gate = Gate::new(allowed);
    let len = stored.chars().count();
    if len == 0 {
        gate.check(Some(Reason::Empty))?;
    } else if len < USER_ID_MIN {
        gate.check(Some(Reason::TooShort { min: USER_ID_MIN }))?;
    } else if len > USER_ID_MAX {
        gate.check(Some(Reason::TooLong { max: USER_ID_MAX }))?;
    }
    if !len_free_grammar(stored) {
        return Err(Reason::Syntax);
    }
    if is_reserved(stored) {
        gate.check(Some(Reason::Reserved))?;
    }
    Ok(())
}

/// The user_id grammar apart from its length: `[a-z0-9-]`, starting and ending with a letter or
/// digit, no `--`. (The designed regex `^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,31}$`, whose
/// length part is checked separately so the reason can say which limit failed.)
fn len_free_grammar(s: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    let (Some(first), Some(last)) = (s.chars().next(), s.chars().next_back()) else {
        // Empty: its reason is `Empty`, decided by the length rule.
        return true;
    };
    alnum(first) && alnum(last) && s.chars().all(|c| alnum(c) || c == '-') && !s.contains("--")
}

fn is_reserved(s: &str) -> bool {
    data_lines(RESERVED).any(|r| r == s)
}

/// The entries of a compiled-in data file: one per line, `#` comments and blank lines skipped.
fn data_lines(file: &'static str) -> impl Iterator<Item = &'static str> {
    file.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// Steps 4 to 8 on the detection form `n` (and its skeleton).
fn screen(input: &str, n: &str, allowed: Option<&Reason>) -> Result<(), Reason> {
    let mut gate = Gate::new(allowed);
    let tokens = email::tokenise(n, email::Form::Normalised);
    gate.check(email::plain(n, input))?;
    gate.check(email::spelled_out(&tokens))?;
    gate.check(email::mail_domain(&tokens, email::Form::Normalised))?;
    let s = normalise::skeleton_form(n);
    if !gate.found {
        let folded = email::tokenise(&s, email::Form::Skeleton);
        let hit = email::plain(&s, input).is_some()
            || email::spelled_out(&folded).is_some()
            || email::mail_domain(&folded, email::Form::Skeleton).is_some();
        if hit {
            gate.check(Some(Reason::MixedScriptEmail))?;
        }
    }
    if phone::has_phone_number(n) || phone::has_phone_number(&s) {
        gate.check(Some(Reason::PhoneNumber))?;
    }
    Ok(())
}

/// Lets through only the one reason an upheld appeal allowed, and remembers whether any
/// detector fired (step 7 runs only when steps 4 to 6 found nothing).
struct Gate<'a> {
    allowed: Option<&'a Reason>,
    found: bool,
}

impl<'a> Gate<'a> {
    fn new(allowed: Option<&'a Reason>) -> Self {
        Gate {
            allowed,
            found: false,
        }
    }

    fn check(&mut self, hit: Option<Reason>) -> Result<(), Reason> {
        let Some(reason) = hit else { return Ok(()) };
        self.found = true;
        match self.allowed {
            Some(a) if a.is_allowable() && discriminant(a) == discriminant(&reason) => Ok(()),
            _ => Err(reason),
        }
    }
}

#[cfg(test)]
mod fold_tests {
    use super::fold;

    #[test]
    fn fold_is_nfkc_then_lowercase() {
        // Fullwidth letters fold to ASCII under NFKC, then lowercase.
        assert_eq!(fold("ＡＬＩＣＥ"), "alice");
        assert_eq!(fold("Alice-At-Example"), "alice-at-example");
        // Whitespace runs collapse and the ends are trimmed, as in the stored form.
        assert_eq!(fold("  Jane   Doe "), "jane doe");
        // The same value typed two ways folds the same.
        assert_eq!(fold("ﬁne"), fold("FINE"));
    }
}
