//! FEAT-013: the user_id and pseudonym rules, through the public API of `sigillr_model::names`.

use proptest::prelude::*;
use sigillr_model::names::{
    Field, Reason, Refusal, check_pseudonym, check_pseudonym_allowing, check_user_id,
    check_user_id_allowing, screen_text,
};

const MAIL_DOMAINS: &str = include_str!("../src/names/mail_domains.txt");
const TLDS: &str = include_str!("../src/names/tlds.txt");
const RESERVED: &str = include_str!("../src/names/reserved.txt");

fn user_id_reason(input: &str) -> Option<Reason> {
    check_user_id(input).err().map(|r| {
        assert_eq!(r.field, Field::UserId);
        r.reason
    })
}

fn pseudonym_reason(input: &str) -> Option<Reason> {
    check_pseudonym(input).err().map(|r| {
        assert_eq!(r.field, Field::Pseudonym);
        r.reason
    })
}

fn assert_pseudonym(input: &str, want: Reason) {
    assert_eq!(pseudonym_reason(input), Some(want), "pseudonym {input:?}");
}

fn assert_both(input: &str, want: Reason) {
    assert_eq!(
        user_id_reason(input),
        Some(want.clone()),
        "user_id {input:?}"
    );
    assert_pseudonym(input, want);
}

fn assert_email_family(input: &str) {
    for (field, reason) in [
        ("user_id", user_id_reason(input)),
        ("pseudonym", pseudonym_reason(input)),
    ] {
        let code = reason.as_ref().map(Reason::code).unwrap_or("accepted");
        assert!(code.starts_with("email_"), "{field} {input:?} gave {code}");
    }
}

fn entries(file: &str) -> Vec<&str> {
    file.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

// --- T1: hidden characters, normalisation, field rules, data files ---

#[test]
fn refuses_zero_width_and_mixed_script() {
    // R-1
    assert_both("alice\u{200B}@example.com", Reason::HiddenCharacters);
    assert_both("ali\u{2060}ce", Reason::HiddenCharacters);
    assert_both("ali\u{202E}ce", Reason::HiddenCharacters);
    assert_both("alice\u{FEFF}", Reason::HiddenCharacters);
    // Cyrillic о and а: an email visible after confusable folding (or plain, where `@` shows).
    assert_email_family("jоhn@gmаil.com");
    assert_email_family("jоhn аt gmаil dоt cоm");
    assert_eq!(
        pseudonym_reason("jоhn аt gmаil dоt cоm"),
        Some(Reason::MixedScriptEmail)
    );
}

#[test]
fn data_files_are_well_formed() {
    for (name, file) in [
        ("mail_domains.txt", MAIL_DOMAINS),
        ("tlds.txt", TLDS),
        ("reserved.txt", RESERVED),
    ] {
        let list = entries(file);
        assert!(!list.is_empty(), "{name} is empty");
        for e in &list {
            assert!(
                e.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{name}: {e:?} is not lowercase ASCII"
            );
        }
        for w in list.windows(2) {
            assert!(
                w[0] < w[1],
                "{name}: {:?} then {:?} (unsorted or duplicate)",
                w[0],
                w[1]
            );
        }
    }
    assert!(
        TLDS.lines()
            .any(|l| l.starts_with("# ") && l.contains("Version"))
    );
    assert!(entries(TLDS).iter().all(|t| !t.starts_with("xn--")));
    assert!(entries(TLDS).contains(&"com"));
    assert!(entries(MAIL_DOMAINS).contains(&"gmail"));
    assert!(entries(RESERVED).contains(&"sigillr"));
}

#[test]
fn accepts_ordinary_names() {
    let pseudonyms = [
        // Latin
        "Alice Smith",
        "Jean-Luc Picard",
        "María José",
        "Zoë Kravitz",
        "Søren Kierkegaard",
        "Ada Lovelace",
        "Grace Hopper",
        "Captain Nemo",
        "Night Owl",
        "Café Noir",
        "O'Brien",
        "R2-D2",
        "Room 101",
        "Ngozi Okonjo",
        // Cyrillic
        "Иван Петров",
        "Наталья",
        "Пётр Ильич",
        // Greek
        "Σωκράτης",
        // Devanagari
        "राम शर्मा",
        "प्रिया",
        "एजेंट ००७",
        // CJK and Hangul
        "山田太郎",
        "李小龙",
        "김민준",
        "王芳",
        // Arabic
        "محمد علي",
        "فاطمة",
        "نور",
        // Hebrew and Thai
        "דוד",
        "สมชาย",
    ];
    assert_eq!(pseudonyms.len(), 30);
    for p in pseudonyms {
        assert_eq!(pseudonym_reason(p), None, "pseudonym {p:?}");
    }
    let stored = check_pseudonym("  Alice \u{3000}  Smith ").unwrap();
    assert_eq!(stored.as_str(), "Alice Smith");

    for u in [
        "alice",
        "rust-dev",
        "agent-007",
        "r2d2",
        "night-owl",
        "ivan42",
    ] {
        assert_eq!(user_id_reason(u), None, "user_id {u:?}");
    }
    assert_eq!(check_user_id(" ALICE ").unwrap().as_str(), "alice");
}

#[test]
fn field_rules_refuse_with_the_right_reason() {
    assert_eq!(user_id_reason(""), Some(Reason::Empty));
    assert_eq!(user_id_reason("ab"), Some(Reason::TooShort { min: 3 }));
    assert_eq!(
        user_id_reason(&"a".repeat(33)),
        Some(Reason::TooLong { max: 32 })
    );
    assert_eq!(user_id_reason(&"a".repeat(32)), None);
    for bad in ["-alice", "alice-", "al--ice", "al_ice", "al ice", "ålice"] {
        assert_eq!(user_id_reason(bad), Some(Reason::Syntax), "{bad:?}");
    }
    assert_eq!(user_id_reason("sigillr"), Some(Reason::Reserved));
    assert_eq!(user_id_reason("Well-Known"), Some(Reason::Reserved));
    assert_eq!(pseudonym_reason("   "), Some(Reason::Empty));
    assert_eq!(
        pseudonym_reason(&"x".repeat(65)),
        Some(Reason::TooLong { max: 64 })
    );
    assert_eq!(pseudonym_reason(&"x".repeat(64)), None);
}

#[test]
fn refusal_says_why_with_a_stable_code() {
    let r = check_pseudonym("alice at example dot com").unwrap_err();
    assert_eq!(r.reason.code(), "email_spelled_out");
    assert_eq!(
        r.to_string(),
        "A pseudonym can't contain an email address, even written out with \"at\" and \"dot\"."
    );
    let r: Refusal = check_user_id("ab").unwrap_err();
    assert_eq!(r.reason.code(), "too_short");
    assert!(r.to_string().starts_with("A user_id "));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(10_000))]

    #[test]
    fn check_is_total(s in any::<String>()) {
        let _ = check_user_id(&s);
        let _ = check_pseudonym(&s);
        let _ = screen_text(&s);
        let _ = check_user_id_allowing(&s, &Reason::PhoneNumber);
        let _ = check_pseudonym_allowing(&s, &Reason::PlainEmail);
    }
}
