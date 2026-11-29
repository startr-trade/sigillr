//! Property tests on the passkey answer's phase-1 parse (FTR-010 §8): it is total, its
//! allocation is bounded by the input, and an `Ok` holds every mandatory part. This binary
//! installs a counting global allocator that records each thread's peak live bytes.
//!
//! Proptest runs 2 000 cases per property; `PROPTEST_CASES` overrides it in the full tier.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::OnceLock;

use data_encoding::BASE64URL_NOPAD;
use proptest::prelude::*;
use sigillr_account::webauthn::{ParsedAssertion, ParsedRegistration};
use sigillr_testkit::webauthn::SoftAuthenticator;

struct Counting;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

fn add(n: usize) {
    let _ = LIVE.try_with(|l| {
        let v = l.get() + n;
        l.set(v);
        let _ = PEAK.try_with(|p| p.set(p.get().max(v)));
    });
}

fn sub(n: usize) {
    let _ = LIVE.try_with(|l| l.set(l.get().saturating_sub(n)));
}

// SAFETY: every call is forwarded to the system allocator unchanged; the counters only observe.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        add(layout.size());
        // SAFETY: the caller's layout contract is passed on as is.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        sub(layout.size());
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        add(new_size);
        sub(layout.size());
        // SAFETY: as above.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

/// The peak live bytes above the starting point while `f` runs on this thread.
fn peak_of<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let base = LIVE.with(Cell::get);
    PEAK.with(|p| p.set(base));
    let out = f();
    (out, PEAK.with(Cell::get) - base)
}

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
        .decode(v["response"][name].as_str().expect("a string member").as_bytes())
        .expect("base64url")
}

/// One input through both parsers: never a panic, bounded peak allocation, and an `Ok` that
/// holds every mandatory part exactly as sent.
fn check_parse(bytes: &[u8]) {
    let bound = 4 * bytes.len() + 64 * 1024;
    let (a, peak) = peak_of(|| ParsedAssertion::parse(bytes));
    assert!(peak <= bound, "assertion parse peaked at {peak} bytes for {} input bytes", bytes.len());
    if let Ok(p) = a {
        let v: serde_json::Value = serde_json::from_slice(bytes).expect("Ok means JSON");
        assert_eq!(p.client_data_json(), field(&v, "clientDataJSON").as_slice());
        assert_eq!(p.authenticator_data(), field(&v, "authenticatorData"));
        assert_eq!(p.signature(), field(&v, "signature").as_slice());
    }
    let (r, peak) = peak_of(|| ParsedRegistration::parse(bytes));
    assert!(peak <= bound, "registration parse peaked at {peak} bytes for {} input bytes", bytes.len());
    if let Ok(p) = r {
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
