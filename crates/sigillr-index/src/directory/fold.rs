//! FEAT-047: how tags and pseudonyms are folded for the directory. Pure functions, public so
//! the API and the pages fold a browse key the same way the projection does.

use unicode_normalization::UnicodeNormalization;

/// The most search terms kept from one text.
const MAX_TERMS: usize = 8;
/// The most characters kept of one search term.
const MAX_TERM_CHARS: usize = 64;

/// The browse key of a tag: NFKC, then lower case, trimmed, each run of whitespace becoming
/// one `-`. Idempotent.
pub fn fold_tag(raw: &str) -> String {
    let lower = raw.nfkc().collect::<String>().to_lowercase();
    lower.split_whitespace().collect::<Vec<_>>().join("-")
}

/// The search terms of a text: NFKD with the combining marks U+0300..=U+036F dropped, lower
/// case, split on every character that is not alphanumeric, empty parts dropped, each term cut
/// to 64 characters, at most 8 terms. `"José Núñez"` gives `["jose", "nunez"]`.
pub fn fold_search_terms(raw: &str) -> Vec<String> {
    let stripped: String = raw
        .nfkd()
        .filter(|c| !('\u{0300}'..='\u{036f}').contains(c))
        .collect::<String>()
        .to_lowercase();
    stripped
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .take(MAX_TERMS)
        .map(|t| t.chars().take(MAX_TERM_CHARS).collect())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fold_tag_idempotent_and_nfkc() {
        assert_eq!(fold_tag("Rust"), "rust");
        assert_eq!(
            fold_tag("  Open   Source\tSoftware "),
            "open-source-software"
        );
        // NFKC: full-width letters and the ligature fold to their plain forms.
        assert_eq!(fold_tag("ＲＵＳＴ"), "rust");
        assert_eq!(fold_tag("ﬁsh"), "fish");
        // Characters a tag may hold stay as they are.
        assert_eq!(fold_tag("C#"), "c#");
        assert_eq!(fold_tag("geo:IN"), "geo:in");
        assert_eq!(fold_tag("LANG:en"), "lang:en");
        assert_eq!(fold_tag("c++"), "c++");
        assert_eq!(fold_tag(""), "");
        assert_eq!(fold_tag("   "), "");
        for raw in [
            "Rust",
            "  Open   Source ",
            "ＲＵＳＴ",
            "ﬁsh",
            "C#",
            "geo:IN",
            "İstanbul",
            "Straße",
            "ΣΊΣΥΦΟΣ",
            "Ǆemal",
            "x\u{3000}y",
            "café",
            "cafe\u{301}",
        ] {
            let once = fold_tag(raw);
            assert_eq!(fold_tag(&once), once, "not idempotent for {raw:?}");
        }
        // Composed and decomposed spellings fold alike.
        assert_eq!(fold_tag("café"), fold_tag("cafe\u{301}"));
    }

    #[test]
    fn fold_search_terms_accents_and_split() {
        assert_eq!(fold_search_terms("José Núñez"), vec!["jose", "nunez"]);
        assert_eq!(fold_search_terms("JOSE nunez"), vec!["jose", "nunez"]);
        assert_eq!(
            fold_search_terms("night-owl_rust.dev"),
            vec!["night", "owl", "rust", "dev"]
        );
        assert_eq!(fold_search_terms("100% sure"), vec!["100", "sure"]);
        assert_eq!(fold_search_terms("  ,, -- "), Vec::<String>::new());
        assert_eq!(fold_search_terms(""), Vec::<String>::new());
        // Non-Latin letters are kept.
        assert_eq!(fold_search_terms("Иван 山田"), vec!["иван", "山田"]);
        // At most 8 terms, each cut to 64 characters.
        let many = "a b c d e f g h i j";
        assert_eq!(fold_search_terms(many).len(), 8);
        let long = "x".repeat(100);
        assert_eq!(fold_search_terms(&long), vec!["x".repeat(64)]);
    }
}
