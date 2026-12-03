//! FTR-035: the kinds of folded tag and the thresholds below which a count is not shown.
//!
//! An identity's tags are stored folded: interests plain, languages `lang:<iso639-1>`, countries
//! `geo:<iso3166-1 alpha-2>`. Every count shown and every combination listed by the directory
//! passes through `aggregate_min` and `combo_min`, so the thresholds live in this one place.

/// What a folded tag names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TagKind {
    /// An interest: any tag without a known prefix.
    Interest,
    /// A language, `lang:xx`.
    Language,
    /// A country, `geo:XX`.
    Country,
}

/// The fewest identities an interest count may show.
pub const INTEREST_MIN: u64 = 3;
/// The fewest identities a language or country count may show.
pub const PLACE_MIN: u64 = 10;

/// `lang:` is a language, `geo:` a country, anything else an interest. Takes a folded tag.
pub fn tag_kind(folded: &str) -> TagKind {
    if folded.starts_with("lang:") {
        TagKind::Language
    } else if folded.starts_with("geo:") {
        TagKind::Country
    } else {
        TagKind::Interest
    }
}

/// 3 for an interest, 10 for a language or country tag.
pub fn aggregate_min(folded: &str) -> u64 {
    match tag_kind(folded) {
        TagKind::Interest => INTEREST_MIN,
        TagKind::Language | TagKind::Country => PLACE_MIN,
    }
}

/// The largest `aggregate_min` of `tags` (3 for none).
pub fn combo_min(tags: &[String]) -> u64 {
    tags.iter()
        .map(|t| aggregate_min(t))
        .max()
        .unwrap_or(INTEREST_MIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_min_is_3_and_10_for_country_and_language_tags() {
        assert_eq!(aggregate_min("rust"), 3);
        assert_eq!(aggregate_min("lang:de"), 10);
        assert_eq!(aggregate_min("geo:de"), 10);
        assert_eq!(tag_kind("rust"), TagKind::Interest);
        assert_eq!(tag_kind("lang:de"), TagKind::Language);
        assert_eq!(tag_kind("geo:de"), TagKind::Country);
        let s = |v: &[&str]| v.iter().map(|t| (*t).to_owned()).collect::<Vec<_>>();
        assert_eq!(combo_min(&[]), 3);
        assert_eq!(combo_min(&s(&["rust", "go"])), 3);
        assert_eq!(combo_min(&s(&["rust", "geo:de"])), 10);
        assert_eq!(combo_min(&s(&["lang:de", "geo:de", "rust"])), 10);
    }
}
