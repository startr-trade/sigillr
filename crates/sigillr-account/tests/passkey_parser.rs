//! Property tests on the passkey answer's phase-1 parse (FTR-010 §8): it is total, and an `Ok`
//! holds every mandatory part. The Design's peak-allocation bound needs a counting global
//! allocator, which the workspace's `forbid(unsafe_code)` rules out here; it waits on the
//! coordinator's answer.
//!
//! Proptest runs 2 000 cases per property; `PROPTEST_CASES` overrides it in the full tier.

use std::sync::OnceLock;

use data_encoding::BASE64URL_NOPAD;
use proptest::prelude::*;
use sigillr_account::webauthn::{ParsedAssertion, ParsedRegistration};
use sigillr_testkit::webauthn::SoftAuthenticator;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2000)
}

/// Valid answers from the software authenticator: (registration, assertion) pairs.
fn samples() -> &'static [String] {
    static S: OnceLock<Vec<String>> = OnceLock::new();
    S.get_or_init(|| {
        let create = r#"{"rp":{"id":"example.org","name":"Sigillr"},"challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#;
        let get = r#"{"rpId":"example.org","challenge":"BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc"}"#;
        let mut out = Vec::new();
        for mut a in [
            SoftAuthenticator::new_es256(),
            SoftAuthenticator::new_ed25519().with_counter(3),
        ] {
            out.push(a.create(create));
            out.push(a.get(get, &[9; 32]));
        }
        out
    })
}

#[derive(Debug, Clone)]
enum Edit {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, u8),
}

fn edited(base: &str, edits: &[Edit]) -> Vec<u8> {
    let mut b = base.as_bytes().to_vec();
    for e in edits {
        match *e {
            Edit::Flip(i, x) if !b.is_empty() => {
                let i = i % b.len();
                b[i] ^= x | 1;
            }
            Edit::Truncate(n) => b.truncate(n % (b.len() + 1)),
            Edit::Insert(i, x) => {
                let i = i % (b.len() + 1);
                b.insert(i, x);
            }
            Edit::Flip(..) => {}
        }
    }
    b
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Edit::Flip(i, x)),
        any::<usize>().prop_map(Edit::Truncate),
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Edit::Insert(i, x)),
    ]
}

/// Inputs: arbitrary bytes up to 32 KiB, or a valid answer with flips, truncations and
/// insertions.
pub fn input() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..32_768),
        (0..4usize, proptest::collection::vec(edit(), 0..6))
            .prop_map(|(i, e)| edited(&samples()[i], &e)),
    ]
}

fn field(v: &serde_json::Value, name: &str) -> Vec<u8> {
    BASE64URL_NOPAD
        .decode(
            v["response"][name]
                .as_str()
                .expect("a string member")
                .as_bytes(),
        )
        .expect("base64url")
}

/// One input through both parsers: never a panic, and an `Ok` that holds every mandatory part
/// exactly as sent.
fn check_parse(bytes: &[u8]) {
    if let Ok(p) = ParsedAssertion::parse(bytes) {
        let v: serde_json::Value = serde_json::from_slice(bytes).expect("Ok means JSON");
        assert_eq!(p.client_data_json(), field(&v, "clientDataJSON").as_slice());
        assert_eq!(p.authenticator_data(), field(&v, "authenticatorData"));
        assert_eq!(p.signature(), field(&v, "signature").as_slice());
    }
    if let Ok(p) = ParsedRegistration::parse(bytes) {
        let v: serde_json::Value = serde_json::from_slice(bytes).expect("Ok means JSON");
        assert_eq!(p.client_data_json(), field(&v, "clientDataJSON").as_slice());
    }
}

#[test]
fn samples_parse() {
    for (i, s) in samples().iter().enumerate() {
        if i % 2 == 0 {
            ParsedRegistration::parse(s.as_bytes()).expect("a valid registration");
        } else {
            ParsedAssertion::parse(s.as_bytes()).expect("a valid assertion");
        }
        check_parse(s.as_bytes());
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn parse_is_total_and_bounded(bytes in input()) {
        check_parse(&bytes);
    }
}
