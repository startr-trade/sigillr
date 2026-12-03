//! FTR-012: the committed public root bundle (`crates/sigillr-pki/public-roots/`) matches its
//! `SOURCE`, is recent, and ships with its licence text.

use sha2::{Digest, Sha256};
use sigillr_archtest::{read, repo_root};
use std::collections::BTreeMap;

const DIR: &str = "crates/sigillr-pki/public-roots";

/// The counts and hash of the committed bundle. A regenerated bundle that changes any of them
/// fails here until they are updated in the same reviewed commit (`make public-roots`).
const PINNED: &[(&str, &str)] = &[
    ("rows", "167"),
    ("rows-not-web-or-email", "2"),
    ("rows-web-or-email", "165"),
    ("roots", "161"),
    ("excluded-distrust-after", "3"),
    ("excluded-applied-constraints", "1"),
    ("excluded-expired", "0"),
    ("excluded-duplicate", "0"),
    (
        "bundle-sha256",
        "b12176935518f2924aff75638c0981dc6be8105a7a138b1c6382ad37bc16e296",
    ),
];

fn source() -> BTreeMap<String, String> {
    read(&format!("{DIR}/SOURCE"))
        .lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// R-1 and R-5 supporting. The bundle's SHA-256 and block count are those `SOURCE` records, the
/// counts are the pinned ones, there are 100 to 300 roots, and the file is at most 512 KiB.
#[test]
fn public_roots_bundle_matches_source() {
    let bytes = std::fs::read(repo_root().join(DIR).join("public-roots.pem")).expect("bundle");
    let src = source();
    let get = |k: &str| {
        src.get(k)
            .unwrap_or_else(|| panic!("SOURCE lacks `{k}:`"))
            .clone()
    };
    assert_eq!(
        hex(&Sha256::digest(&bytes)),
        get("bundle-sha256"),
        "public-roots.pem does not match SOURCE's bundle-sha256"
    );
    let blocks = String::from_utf8_lossy(&bytes)
        .matches("-----BEGIN CERTIFICATE-----")
        .count();
    let roots: usize = get("roots").parse().expect("roots: is a number");
    assert_eq!(blocks, roots, "certificate blocks vs SOURCE roots:");
    assert!(
        (100..=300).contains(&roots),
        "{roots} roots is outside 100..=300"
    );
    assert!(
        bytes.len() <= 512 * 1024,
        "bundle is {} bytes, over 512 KiB",
        bytes.len()
    );
    let read_rows: usize = get("rows-web-or-email").parse().expect("number");
    let dropped: usize = [
        "excluded-distrust-after",
        "excluded-applied-constraints",
        "excluded-expired",
        "excluded-duplicate",
    ]
    .iter()
    .map(|k| get(k).parse::<usize>().expect("number"))
    .sum();
    assert_eq!(read_rows, roots + dropped, "kept plus dropped rows");
    for (k, v) in PINNED {
        assert_eq!(&get(k), v, "SOURCE `{k}:` differs from the pinned value");
    }
    assert!(get("licence").starts_with("CDLA-Permissive-2.0"));
    assert_eq!(get("generator"), "scripts/public-roots.sh");
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_date(s: &str) -> Option<i64> {
    let date = s.trim().get(..10)?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then(|| days_from_civil(y, m, d))
}

/// Longest age of the committed bundle, in days: a release ships one fresher than four months.
const MAX_BUNDLE_AGE_DAYS: i64 = 120;

/// R-1 supporting. `fetched:` is at most 120 days before today.
#[test]
fn public_roots_bundle_is_recent() {
    let fetched = source()
        .get("fetched")
        .and_then(|d| parse_date(d))
        .expect("SOURCE has a fetched: date");
    let today = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs() as i64
        / 86_400;
    assert!(
        today - fetched <= MAX_BUNDLE_AGE_DAYS,
        "the public root bundle is {} days old (limit {MAX_BUNDLE_AGE_DAYS}): run `make public-roots` and commit it",
        today - fetched
    );
}

/// R-1 supporting. The CDLA-Permissive-2.0 text ships beside the bundle: in both release archives
/// and in the image, with `SOURCE`.
#[test]
fn public_roots_licence_ships() {
    let licence = read(&format!("{DIR}/LICENSE-CDLA-Permissive-2.0"));
    assert!(
        licence
            .trim_start_matches(['#', ' '])
            .starts_with("Community Data License Agreement - Permissive - Version 2.0"),
        "the licence file is not the CDLA-Permissive-2.0 text"
    );
    let release = read(".github/workflows/release.yml");
    let copies = release
        .lines()
        .filter(|l| l.contains("public-roots/LICENSE-CDLA-Permissive-2.0"))
        .count();
    assert!(
        copies >= 2,
        "both release archive steps copy the licence ({copies} found)"
    );
    let dockerfile = read("Dockerfile");
    let copy = dockerfile
        .lines()
        .find(|l| l.starts_with("COPY") && l.contains("LICENSE-CDLA-Permissive-2.0"))
        .expect("the Dockerfile copies the bundle's licence");
    assert!(
        copy.contains("public-roots/SOURCE"),
        "the Dockerfile copies SOURCE with it"
    );
}

/// FEAT-039 R-5 supporting. The place-name list's attribution (CC BY 4.0) ships where the list
/// ships, as the public roots' licence does: in both release archives, in the image, and the
/// image smoke test checks it is there.
#[test]
fn places_notice_ships() {
    const NOTICE: &str = "crates/sigillr-account/data/PLACES-NOTICE.txt";
    let notice = read(NOTICE);
    assert!(
        notice.contains("GeoNames") && notice.contains("CC BY 4.0"),
        "{NOTICE} does not name the source and the licence"
    );
    let release = read(".github/workflows/release.yml");
    let copies = release.lines().filter(|l| l.contains(NOTICE)).count();
    assert!(
        copies >= 2,
        "both release archive steps copy the place-name notice ({copies} found)"
    );
    let dockerfile = read("Dockerfile");
    assert!(
        dockerfile.lines().any(|l| l.starts_with("COPY")
            && l.contains(NOTICE)
            && l.contains("/usr/share/doc/sigillr/")),
        "the Dockerfile copies the place-name notice into /usr/share/doc/sigillr/"
    );
    assert!(
        read("scripts/image-smoke.sh").contains("/usr/share/doc/sigillr/places/PLACES-NOTICE.txt"),
        "the image smoke test checks the place-name notice"
    );
}
