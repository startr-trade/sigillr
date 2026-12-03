//! FEAT-039: the profile's tag rules, its closed lists and the place-name list. Ordinary tests,
//! no database.

use sigillr_account::profile::{
    GeoCode, ProfileError, check_tags, geography_list, parse_geography, parse_language,
    parse_profile, place_name_tags, split_tags, tags_of,
};
use sigillr_model::names;

const PLACES: &str = include_str!("../../data/places.txt");
const GEOGRAPHY: &str = include_str!("../../data/geography.txt");

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

/// R-5 supporting: the place-name list is sorted, unique, folded and names its source.
#[test]
fn places_list_is_sorted_folded_and_sourced() {
    let header: Vec<&str> = PLACES.lines().filter(|l| l.starts_with('#')).collect();
    let text = header.join("\n");
    assert!(text.contains("GeoNames"), "the header names the source");
    assert!(text.contains("cities15000"), "the header names the file");
    assert!(text.contains("CC BY 4.0"), "the header names the licence");
    assert!(text.contains("SHA-256"), "the header gives the hash");
    assert!(text.contains("Downloaded: "), "the header gives the date");
    let lines: Vec<&str> = PLACES.lines().filter(|l| !l.starts_with('#')).collect();
    assert!(lines.len() > 20_000, "{} names", lines.len());
    for w in lines.windows(2) {
        assert!(
            w[0].as_bytes() < w[1].as_bytes(),
            "not sorted or not unique: {:?} {:?}",
            w[0],
            w[1]
        );
    }
    for l in &lines {
        assert!(!l.is_empty());
        assert_eq!(names::fold(l), *l, "not folded: {l:?}");
    }
    for p in ["london", "bengaluru", "tokyo"] {
        assert!(lines.binary_search(&p).is_ok(), "{p} missing");
    }
    let notice = include_str!("../../data/PLACES-NOTICE.txt");
    assert!(notice.contains("GeoNames") && notice.contains("CC BY 4.0"));
}

/// R-2: nothing but an ISO 3166-1 country code is a geography tag.
#[test]
fn fine_geography_tag_refused() {
    for v in [
        "Bengaluru",
        "560001",
        "12.97,77.59",
        "IN-KA",
        "Koramangala",
        "419",
    ] {
        assert!(parse_geography(v).is_err(), "{v} accepted");
        assert!(
            check_tags(&[format!("geo:{v}")]).is_err(),
            "geo:{v} accepted"
        );
    }
    assert!(matches!(
        parse_geography("IN-KA"),
        Err(ProfileError::FineGeography(_))
    ));
    assert!(matches!(
        parse_geography("560001"),
        Err(ProfileError::FineGeography(_))
    ));
    assert!(matches!(
        parse_geography("419"),
        Err(ProfileError::UnknownGeography(_))
    ));
    assert!(matches!(
        parse_geography("Bengaluru"),
        Err(ProfileError::UnknownGeography(_))
    ));
    assert_eq!(parse_geography("IN").unwrap(), GeoCode(*b"IN"));
    assert_eq!(parse_geography("in").unwrap(), GeoCode(*b"IN"));
}

/// R-2 supporting: the country list is the 249 ISO 3166-1 alpha-2 codes, nothing else.
#[test]
fn geography_list_has_every_iso_country() {
    let codes: Vec<&str> = GEOGRAPHY
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split(' ').next().unwrap())
        .collect();
    let mut distinct = codes.clone();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!(distinct.len(), 249);
    assert_eq!(codes.len(), 249);
    for c in &codes {
        assert!(
            c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()),
            "{c}"
        );
        assert!(parse_geography(c).is_ok(), "{c}");
        assert!(!c.bytes().any(|b| b.is_ascii_digit()));
    }
    for c in ["IN", "DE", "US", "BR", "JP"] {
        assert!(codes.contains(&c), "{c} missing");
    }
    assert_eq!(geography_list().len(), 249);
}

/// R-1 supporting: languages come from the closed ISO 639-1 list.
#[test]
fn language_tag_validation() {
    assert_eq!(parse_language("en").unwrap(), "en");
    assert_eq!(parse_language("HI").unwrap(), "hi");
    for v in ["xx", "eng", "english", "en-GB"] {
        assert!(
            matches!(parse_language(v), Err(ProfileError::UnknownLanguage(_))),
            "{v} accepted"
        );
    }
}

/// R-5 supporting: only an interest whose whole text is a place name matches.
#[test]
fn place_name_tags_matches_whole_tag_only() {
    let tags = s(&["london", "london rust meetup", "rust", "geo:IN", "lang:en"]);
    assert_eq!(place_name_tags(&tags), ["london"]);
    assert!(place_name_tags(&s(&["rust"])).is_empty());
}

/// R-1 supporting: tags are encoded, sorted and de-duplicated.
#[test]
fn check_tags_sorts_dedups_and_encodes() {
    let got = check_tags(&s(&["Rust", "lang:EN", "geo:in", "rust"])).unwrap();
    assert_eq!(got, ["geo:IN", "lang:en", "rust"]);
    let p = parse_profile("", &s(&["Rust"]), &s(&["EN"]), &s(&["in"])).unwrap();
    assert_eq!(tags_of(&p), got);
    let (i, l, g) = split_tags(&got);
    assert_eq!((i, l, g), (s(&["rust"]), s(&["en"]), vec![GeoCode(*b"IN")]));
}

/// R-1 supporting: every error is reported, not the first.
#[test]
fn parse_profile_collects_every_error() {
    let errors = parse_profile(
        "alice@example.com",
        &s(&["+1 415 555 0100", "x".repeat(40).as_str(), "a/b"]),
        &s(&["xx"]),
        &s(&["IN-KA"]),
    )
    .unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| matches!(e, ProfileError::Pseudonym(_)))
    );
    assert!(errors.iter().any(|e| matches!(e, ProfileError::Tag { .. })));
    assert!(errors.iter().any(|e| matches!(e, ProfileError::TooLong(_))));
    assert!(
        errors
            .iter()
            .any(|e| matches!(e, ProfileError::BadCharacters(_)))
    );
    assert!(
        errors
            .iter()
            .any(|e| matches!(e, ProfileError::UnknownLanguage(_)))
    );
    assert!(
        errors
            .iter()
            .any(|e| matches!(e, ProfileError::FineGeography(_)))
    );
    let many: Vec<String> = (0..11).map(|n| format!("topic{n}")).collect();
    let errors = parse_profile("", &many, &[], &[]).unwrap_err();
    assert!(matches!(errors[..], [ProfileError::TooMany("interests")]));
    let p = parse_profile("  ", &[], &[], &[]).unwrap();
    assert_eq!(p.pseudonym, None);
}

fn registered() -> (
    sigillr_testkit::TempRegistry,
    sigillr_model::UserId,
    sigillr_model::Fingerprint,
) {
    use sigillr_model::{Kind, Pseudonym, UserId};
    use sigillr_store::Register;
    use sigillr_testkit::keys::{Alg, new_key};
    let tr = sigillr_testkit::TempRegistry::new();
    let now = time::OffsetDateTime::now_utc();
    let key = new_key(Alg::P256, now);
    let fp = key.fingerprint;
    let user = UserId::from_registry("alice").expect("user id");
    tr.registry()
        .register(
            Register {
                user_id: user.clone(),
                kind: Kind::Person,
                pseudonym: Some(Pseudonym::from_registry("Quiet Heron").expect("pseudonym")),
                tags: s(&["geo:IN", "lang:en", "rust"]),
                key,
                notice_version: None,
                binding_until: None,
            },
            now,
        )
        .expect("register");
    (tr, user, fp)
}

fn head_dir(
    tr: &sigillr_testkit::TempRegistry,
    user: &sigillr_model::UserId,
) -> sigillr_store::IdentityDir {
    let r = tr.registry().reader();
    r.snapshot(r.head().expect("head"))
        .expect("snapshot")
        .identity(user)
        .expect("read")
        .expect("identity")
}

/// R-3 supporting: retiring blanks the pseudonym and tags and touches nothing else.
#[test]
fn plan_retire_blanks_profile_only() {
    let (tr, user, fp) = registered();
    let before = head_dir(&tr, &user);
    let seen = before.ops.last().map(|o| o.seq);
    tr.registry()
        .commit(&user, time::OffsetDateTime::now_utc(), |e| {
            sigillr_account::profile::plan_retire(e, seen, &fp)
        })
        .expect("retire");
    let after = head_dir(&tr, &user);
    assert_eq!(after.identity.pseudonym, None);
    assert!(after.identity.tags.is_empty());
    assert_eq!(after.identity.status, before.identity.status);
    assert_eq!(after.keys, before.keys);
    assert_eq!(after.ops.len(), before.ops.len() + 1);
    assert_eq!(
        after.ops.last().map(|o| &o.op),
        Some(&sigillr_account::profile::RETIRE)
    );
    assert!(matches!(
        sigillr_account::profile::profile_state(&after.ops),
        sigillr_account::profile::ProfileState::Retired { .. }
    ));
    // A stale read is refused.
    let err = tr
        .registry()
        .commit(&user, time::OffsetDateTime::now_utc(), |e| {
            sigillr_account::profile::plan_retire(e, seen, &fp)
        })
        .expect_err("stale");
    assert!(matches!(
        err,
        sigillr_store::StoreError::PreconditionFailed(_)
    ));
}

/// R-3 supporting: retire and the disable completion blank the profile the same way.
#[test]
fn blank_matches_in_retire_and_disable() {
    let (tr, user, fp) = registered();
    let mut blanked = head_dir(&tr, &user).identity;
    sigillr_account::disable::blank_profile(&mut blanked);
    let seen = head_dir(&tr, &user).ops.last().map(|o| o.seq);
    tr.registry()
        .commit(&user, time::OffsetDateTime::now_utc(), |e| {
            sigillr_account::profile::plan_retire(e, seen, &fp)
        })
        .expect("retire");
    let retired = head_dir(&tr, &user).identity;
    assert_eq!(
        (retired.pseudonym, retired.tags),
        (blanked.pseudonym, blanked.tags)
    );
}
