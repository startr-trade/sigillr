//! Steps 4 to 7: the email detectors.
//!
//! Each detector reads one form of the value: `n` (normalised) or `s` (its confusable skeleton).
//! On `s`, the keywords and the mail-domain and TLD lists are compared in their skeleton form too,
//! so a look-alike letter can't hide `gmail` or `at`.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

use super::{Reason, data_lines, normalise};

/// Mail-provider labels, one per line, with `#` comments.
const MAIL_DOMAINS: &str = include_str!("mail_domains.txt");
/// IANA's TLD list, lowercased, without `xn--` entries.
const TLDS: &str = include_str!("tlds.txt");
/// Mail-domain labels at least this long are distinctive: they also match inside one word.
const DISTINCTIVE_MIN: usize = 5;

/// Step 4: any `@` with a word on each side, ignoring spaces.
static PLAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[\p{L}\p{N}._%+\-]+\s*@\s*[\p{L}\p{N}\-]+")
        .expect("the plain-email regex is valid")
});

static NORMALISED: LazyLock<Lists> = LazyLock::new(|| Lists::new(str::to_owned));
static SKELETON: LazyLock<Lists> = LazyLock::new(|| Lists::new(normalise::skeleton_form));

/// Which form a text is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    /// `n`: NFKC, lowercase.
    Normalised,
    /// `s`: the confusable skeleton of `n`.
    Skeleton,
}

impl Form {
    fn lists(self) -> &'static Lists {
        match self {
            Form::Normalised => &NORMALISED,
            Form::Skeleton => &SKELETON,
        }
    }
}

/// The keywords and lists, keyed by their form (identity or skeleton), valued by the entry as
/// listed.
struct Lists {
    at: String,
    dot: String,
    mail_domains: HashMap<String, &'static str>,
    tlds: HashMap<String, &'static str>,
    /// The distinctive mail domains (`DISTINCTIVE_MIN` or more characters), in list order.
    distinctive: Vec<(String, &'static str)>,
}

impl Lists {
    fn new(fold: fn(&str) -> String) -> Lists {
        let mut mail_domains = HashMap::new();
        let mut distinctive = Vec::new();
        for md in data_lines(MAIL_DOMAINS) {
            let key = fold(md);
            if md.len() >= DISTINCTIVE_MIN {
                distinctive.push((key.clone(), md));
            }
            mail_domains.entry(key).or_insert(md);
        }
        let mut tlds = HashMap::new();
        for tld in data_lines(TLDS) {
            tlds.entry(fold(tld)).or_insert(tld);
        }
        Lists {
            at: fold("at"),
            dot: fold("dot"),
            mail_domains,
            tlds,
            distinctive,
        }
    }

    fn keyword(&self, word: String) -> Token {
        if word == self.at {
            Token::At
        } else if word == self.dot {
            Token::Dot
        } else {
            Token::Word(word)
        }
    }

    /// Rule 6d: inside one word, `at` then a distinctive mail domain, or a distinctive mail
    /// domain then an optional `dot` and a TLD that ends the word.
    fn inside_word(&self, w: &str) -> Option<&'static str> {
        for (key, md) in &self.distinctive {
            if w.len() < key.len() {
                continue;
            }
            for (p, _) in w.match_indices(key.as_str()) {
                if w[..p].ends_with(self.at.as_str()) {
                    return Some(*md);
                }
                let rest = &w[p + key.len()..];
                let after_dot = rest.strip_prefix(self.dot.as_str()).unwrap_or(rest);
                if self.tlds.contains_key(rest) || self.tlds.contains_key(after_dot) {
                    return Some(*md);
                }
            }
        }
        None
    }
}

/// A token of the spelled-out and mail-domain rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Token {
    /// A run of letters and digits other than the keywords.
    Word(String),
    /// `at`, `(at)`, `[at]`, `{at}` or `<at>`.
    At,
    /// `dot`, `(dot)`, `[dot]`, `{dot}`, `<dot>`, or a `.` with no space on either side.
    Dot,
    /// Any other kept character: `@`, a `.` next to a space, a bracket that holds no keyword.
    Other,
}

/// Splits `text` (in `form`) into tokens. Every run of characters other than letters, digits
/// and `@ ( ) [ ] { } < > .` is a separator (one space).
pub(super) fn tokenise(text: &str, form: Form) -> Vec<Token> {
    let lists = form.lists();
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    // Whether a separator came right before position `i` (the start counts as one).
    let mut spaced = true;
    while i < cs.len() {
        let c = cs[i];
        if !kept(c) {
            while i < cs.len() && !kept(cs[i]) {
                i += 1;
            }
            spaced = true;
            continue;
        }
        if c.is_alphanumeric() {
            let start = i;
            while i < cs.len() && cs[i].is_alphanumeric() {
                i += 1;
            }
            out.push(lists.keyword(cs[start..i].iter().collect()));
        } else if c == '.' {
            let tight = !spaced && cs.get(i + 1).is_some_and(|n| n.is_alphanumeric());
            out.push(if tight { Token::Dot } else { Token::Other });
            i += 1;
        } else if let Some((word, end)) = closing(c).and_then(|close| bracketed(&cs, i + 1, close))
        {
            match lists.keyword(word) {
                Token::Word(_) => {
                    out.push(Token::Other);
                    i += 1;
                }
                keyword => {
                    out.push(keyword);
                    i = end;
                }
            }
        } else {
            out.push(Token::Other);
            i += 1;
        }
        spaced = false;
    }
    out
}

fn kept(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '@' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '.')
}

fn closing(open: char) -> Option<char> {
    match open {
        '(' => Some(')'),
        '[' => Some(']'),
        '{' => Some('}'),
        '<' => Some('>'),
        _ => None,
    }
}

/// From just after an opening bracket: optional separators, a word, optional separators and the
/// closing bracket. Returns the word and the position after the closing bracket.
fn bracketed(cs: &[char], mut i: usize, close: char) -> Option<(String, usize)> {
    while i < cs.len() && !kept(cs[i]) {
        i += 1;
    }
    let start = i;
    while i < cs.len() && cs[i].is_alphanumeric() {
        i += 1;
    }
    if i == start {
        return None;
    }
    let word: String = cs[start..i].iter().collect();
    while i < cs.len() && !kept(cs[i]) {
        i += 1;
    }
    (cs.get(i) == Some(&close)).then_some((word, i + 1))
}

/// Step 4 on `text`. `LookalikeAt` when the raw input has no ASCII `@` (so the `@` came from
/// folding `＠`, `﹫` or similar), otherwise `PlainEmail`.
pub(super) fn plain(text: &str, input: &str) -> Option<Reason> {
    if !PLAIN.is_match(text) {
        return None;
    }
    Some(if input.contains('@') {
        Reason::PlainEmail
    } else {
        Reason::LookalikeAt
    })
}

/// Step 5: `word AT word (DOT word)+`.
pub(super) fn spelled_out(tokens: &[Token]) -> Option<Reason> {
    let hit = tokens.windows(5).any(|w| {
        matches!(
            w,
            [
                Token::Word(_),
                Token::At,
                Token::Word(_),
                Token::Dot,
                Token::Word(_)
            ]
        )
    });
    hit.then_some(Reason::SpelledOutEmail)
}

/// Step 6: a known mail domain or TLD after a separator, rules (a) to (d) in order.
pub(super) fn mail_domain(tokens: &[Token], form: Form) -> Option<Reason> {
    let l = form.lists();
    let found = |d: &&'static str| {
        Some(Reason::MailDomain {
            domain: (*d).to_owned(),
        })
    };
    let word = |k: usize| match tokens.get(k) {
        Some(Token::Word(w)) => Some(w.as_str()),
        _ => None,
    };
    let is = |k: usize, t: &Token| tokens.get(k) == Some(t);

    // (a) AT md
    for i in 0..tokens.len() {
        if is(i, &Token::At)
            && let Some(md) = word(i + 1).and_then(|w| l.mail_domains.get(w))
        {
            return found(md);
        }
    }
    // (b) md, then DOT or a single separator, then a TLD
    for i in 0..tokens.len() {
        let Some(md) = word(i).and_then(|w| l.mail_domains.get(w)) else {
            continue;
        };
        let tld = if is(i + 1, &Token::Dot) {
            word(i + 2)
        } else {
            word(i + 1)
        };
        if tld.is_some_and(|t| l.tlds.contains_key(t)) {
            return found(md);
        }
    }
    // (c) word DOT tld
    for i in 0..tokens.len() {
        if word(i).is_some()
            && is(i + 1, &Token::Dot)
            && let Some(tld) = word(i + 2).and_then(|t| l.tlds.get(t))
        {
            return found(tld);
        }
    }
    // (d) inside one word
    for i in 0..tokens.len() {
        if let Some(md) = word(i).and_then(|w| l.inside_word(w)) {
            return found(&md);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenises_brackets_and_tight_dots() {
        use Token::*;
        let w = |s: &str| Word(s.to_owned());
        assert_eq!(
            tokenise("alice ( at )example[dot]com", Form::Normalised),
            vec![w("alice"), At, w("example"), Dot, w("com")]
        );
        assert_eq!(
            tokenise("mr. smith", Form::Normalised),
            vec![w("mr"), Other, w("smith")]
        );
        assert_eq!(
            tokenise("example.in", Form::Normalised),
            vec![w("example"), Dot, w("in")]
        );
        assert_eq!(
            tokenise("(atlas)", Form::Normalised),
            vec![Other, w("atlas"), Other]
        );
    }
}
