//! FEAT-013: the user_id and pseudonym rules, through the public API of `sigillr_model::names`.

use proptest::prelude::*;
use sigillr_model::names::{
    Field, Reason, Refusal, check_pseudonym, check_pseudonym_allowing, check_user_id,
    check_user_id_allowing, screen_text,
};

const MAIL_DOMAINS: &str = include_str!("../../src/names/mail_domains.txt");
const TLDS: &str = include_str!("../../src/names/tlds.txt");
const RESERVED: &str = include_str!("../../src/names/reserved.txt");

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

// --- T2: email detectors ---

#[test]
fn refuses_plain_email() {
    // R-1. These are the examples docs/guide/choosing-a-user-id.md shows.
    for input in ["alice@example.com", "a.b+c@sub.example.co.uk", "me @ home"] {
        assert_both(input, Reason::PlainEmail);
    }
}

#[test]
fn refuses_spelled_out_at_dot() {
    // R-1
    for input in [
        "alice at example dot com",
        "alice(at)example(dot)com",
        "alice[at]example[dot]com",
        "alice {at} example {dot} com",
        "alice <at> example <dot> com",
        "alice at example.com",
    ] {
        assert_pseudonym(input, Reason::SpelledOutEmail);
    }
    assert_both("alice-at-example-dot-com", Reason::SpelledOutEmail);
}

#[test]
fn refuses_fullwidth_and_lookalike_at_after_nfkc() {
    // R-1
    assert_both("alice＠example.com", Reason::LookalikeAt);
    assert_both("alice﹫example.com", Reason::LookalikeAt);
    assert_both("ａｌｉｃｅ@ｅｘａｍｐｌｅ.ｃｏｍ", Reason::PlainEmail);
}

#[test]
fn refuses_mail_domain_after_separator() {
    // R-1
    let gmail = || Reason::MailDomain {
        domain: "gmail".to_owned(),
    };
    assert_both("alice at gmail", gmail());
    assert_both("gmail-com", gmail());
    assert_pseudonym(
        "example.in",
        Reason::MailDomain {
            domain: "in".to_owned(),
        },
    );
    assert_eq!(user_id_reason("johnatgmail"), Some(gmail()));
    assert_both("gmaildotcom", gmail());
    assert_both("johngmailcom", gmail());
    // Not refused: no false positive on ordinary words next to "at" or "dot".
    for input in ["Dot Matrix", "Atlas", "Mr. Smith", "at-home", "rust-dev"] {
        assert_eq!(pseudonym_reason(input), None, "pseudonym {input:?}");
    }
    for input in ["atlas", "at-home", "rust-dev"] {
        assert_eq!(user_id_reason(input), None, "user_id {input:?}");
    }
}

// --- T3: phone numbers ---

#[test]
fn refuses_phone_number_patterns() {
    // R-2
    for input in [
        "+91 98765 43210",
        "(555) 123-4567",
        "555.123.4567",
        "user5551234567",
        "５５５１２３４５６７",
        "९८७६५४३२१०",
    ] {
        assert_pseudonym(input, Reason::PhoneNumber);
    }
    assert_eq!(user_id_reason("user5551234567"), Some(Reason::PhoneNumber));
    assert_eq!(user_id_reason("555-123-4567"), Some(Reason::PhoneNumber));
    for input in ["agent-007", "2026", "r2d2"] {
        assert_eq!(user_id_reason(input), None, "user_id {input:?}");
        assert_eq!(pseudonym_reason(input), None, "pseudonym {input:?}");
    }
}

// --- T7: free text and upheld appeals ---

#[test]
fn screen_text_refuses_contact_details() {
    // R-1, R-2 on free text: no length or grammar rules.
    assert_eq!(
        screen_text("write to alice@example.com please"),
        Err(Reason::PlainEmail)
    );
    assert_eq!(
        screen_text("Please mail alice at example dot com"),
        Err(Reason::SpelledOutEmail)
    );
    assert_eq!(
        screen_text("call me on +1 555 123 4567"),
        Err(Reason::PhoneNumber)
    );
    // A hidden character can't split an address in free text.
    assert_eq!(
        screen_text("a\u{200B}lice@example.com"),
        Err(Reason::PlainEmail)
    );
    assert_eq!(
        screen_text("This name is my real name and I want it back."),
        Ok(())
    );
    assert_eq!(screen_text(&"x".repeat(500)), Ok(()));
    assert_eq!(screen_text(""), Ok(()));
}

#[test]
fn allowing_skips_only_the_named_rule() {
    // The allowed rule is skipped.
    assert_eq!(
        check_user_id_allowing("555-123-4567", &Reason::PhoneNumber)
            .unwrap()
            .as_str(),
        "555-123-4567"
    );
    assert_eq!(
        check_user_id_allowing("sigillr", &Reason::Reserved)
            .unwrap()
            .as_str(),
        "sigillr"
    );
    // Every other rule still runs.
    assert_eq!(
        check_user_id_allowing("gmail-com", &Reason::PhoneNumber)
            .unwrap_err()
            .reason
            .code(),
        "mail_domain"
    );
    assert_eq!(
        check_pseudonym_allowing("alice@example.com", &Reason::PhoneNumber)
            .unwrap_err()
            .reason,
        Reason::PlainEmail
    );
    assert_eq!(
        check_user_id_allowing("sigillr", &Reason::PhoneNumber)
            .unwrap_err()
            .reason,
        Reason::Reserved
    );
    // Hidden characters and the user_id grammar are never allowable.
    assert_eq!(
        check_pseudonym_allowing("ali\u{200B}ce", &Reason::HiddenCharacters)
            .unwrap_err()
            .reason,
        Reason::HiddenCharacters
    );
    assert_eq!(
        check_user_id_allowing("al_ice", &Reason::Syntax)
            .unwrap_err()
            .reason,
        Reason::Syntax
    );
    // An ordinary name passes whatever is allowed.
    assert!(check_pseudonym_allowing("Alice Smith", &Reason::PlainEmail).is_ok());
}

fn email_like_reasons() -> Vec<Reason> {
    vec![
        Reason::PlainEmail,
        Reason::LookalikeAt,
        Reason::SpelledOutEmail,
        Reason::MixedScriptEmail,
        Reason::MailDomain {
            domain: "gmail.com".to_owned(),
        },
    ]
}

#[test]
fn email_like_reasons_are_never_allowable() {
    // DEF-038 R-1.
    for r in email_like_reasons() {
        assert!(r.is_email_like(), "{}", r.code());
        assert!(!r.is_allowable(), "{}", r.code());
    }
    for r in [Reason::PhoneNumber, Reason::Reserved] {
        assert!(!r.is_email_like(), "{}", r.code());
        assert!(r.is_allowable(), "{}", r.code());
    }
    for r in [Reason::Syntax, Reason::HiddenCharacters] {
        assert!(!r.is_allowable(), "{}", r.code());
    }
}

#[test]
fn allowance_never_skips_email_like_rule() {
    // DEF-038 R-1: naming the email-like rule an allowance would skip changes nothing.
    for r in email_like_reasons() {
        assert!(
            check_user_id_allowing("johnatgmail", &r).is_err(),
            "{}",
            r.code()
        );
        assert!(
            check_pseudonym_allowing("alice@example.com", &r).is_err(),
            "{}",
            r.code()
        );
    }
    // The refusal is the very rule an appeal would have named.
    assert_eq!(
        check_user_id_allowing(
            "johnatgmail",
            &Reason::MailDomain {
                domain: String::new()
            }
        )
        .unwrap_err()
        .reason
        .code(),
        "mail_domain"
    );
}
