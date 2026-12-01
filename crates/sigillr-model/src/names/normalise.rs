//! Steps 1 to 3 of the names rules: hidden characters, the normalised form and the skeleton.

use unicode_normalization::UnicodeNormalization;

use super::tables;

/// Step 1: a control character or a Default_Ignorable_Code_Point anywhere in the input.
pub(super) fn has_hidden_characters(input: &str) -> bool {
    input
        .chars()
        .any(|c| c.is_control() || tables::is_default_ignorable(c))
}

/// NFKC, then whitespace runs collapsed to one space and the ends trimmed.
///
/// This is the stored form of a pseudonym; a user_id is stored lowercased as well.
pub(super) fn stored_form(input: &str) -> String {
    let nfkc: String = input.nfkc().collect();
    collapse_whitespace(&nfkc)
}

/// Step 2: `n`, the form the detectors read. The stored form lowercased, with the decimal
/// digits of every script mapped to ASCII `0`-`9`.
pub(super) fn detection_form(stored: &str) -> String {
    stored
        .to_lowercase()
        .chars()
        .map(|c| tables::ascii_digit(c).unwrap_or(c))
        .collect()
}

/// Step 3: `s`, the UTS #39 confusable skeleton of `n`, NFKC-normalised and lowercased.
pub(super) fn skeleton_form(n: &str) -> String {
    let skeleton: String = unicode_security::skeleton(n).collect();
    let nfkc: String = skeleton.nfkc().collect();
    nfkc.to_lowercase()
}

/// Removes every hidden character. Used only by `screen_text`, which refuses nothing for them
/// but must not let them split an address the detectors would otherwise see.
pub(super) fn without_hidden_characters(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|&c| !tables::is_default_ignorable(c))
        .collect()
}

fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for word in s.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_form_is_nfkc_trimmed_and_collapsed() {
        assert_eq!(stored_form("  Ａlice \u{3000}  Smith "), "Alice Smith");
    }

    #[test]
    fn detection_form_lowercases_and_maps_digits() {
        assert_eq!(detection_form("Agent ९८७"), "agent 987");
    }

    #[test]
    fn skeleton_folds_cyrillic_lookalikes() {
        // Cyrillic о and а.
        assert_eq!(skeleton_form("jоhn"), skeleton_form("john"));
        assert_eq!(skeleton_form("gmаil"), skeleton_form("gmail"));
    }
}
