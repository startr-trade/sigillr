//! Step 8: phone numbers.

/// The fewest digits a phone-number run holds: the shortest subscriber number in common
/// national plans (E.164 local numbers). Changing it is a design change.
pub const PHONE_MIN_DIGITS: usize = 7;

/// The separators allowed between two consecutive digits, at most one at a time.
const SEPARATORS: &[char] = &[
    ' ', '.', '-', '(', ')', '/', '\u{2010}', '\u{2011}', '\u{2013}', '\u{2014}',
];

/// A run, optionally starting with `+`, of at least [`PHONE_MIN_DIGITS`] ASCII digits with at
/// most one separator between consecutive digits. `text` already has every script's decimal
/// digits mapped to ASCII (step 2).
pub(super) fn has_phone_number(text: &str) -> bool {
    let mut digits = 0;
    let mut separated = false;
    for c in text.chars() {
        if c.is_ascii_digit() {
            digits += 1;
            separated = false;
            if digits >= PHONE_MIN_DIGITS {
                return true;
            }
        } else if digits > 0 && !separated && SEPARATORS.contains(&c) {
            separated = true;
        } else {
            digits = 0;
            separated = false;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_digits_across_single_separators() {
        assert!(has_phone_number("555-1234"));
        assert!(!has_phone_number("555--1234"));
        assert!(!has_phone_number("agent 007"));
        assert!(has_phone_number("+44 20 7946 0958"));
    }
}
