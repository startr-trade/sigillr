//! The start-up CPU check follows the graviola it was read from (FTR-023 R-7).

use sigillr_archtest::{lock_file, read, read_path};

/// R-7: the `graviola` version in `Cargo.lock` equals `GRAVIOLA_CHECKED` in the pki crate's `cpu`
/// module, so a graviola upgrade fails here until the feature lists are read again.
#[test]
fn cpu_feature_list_follows_graviola_version() {
    let lock = read_path(&lock_file());
    let mut versions = Vec::new();
    let mut lines = lock.lines();
    while let Some(line) = lines.next() {
        if line.trim() == "name = \"graviola\"" {
            let v = lines.next().expect("a version line after the name");
            let v = v
                .trim()
                .strip_prefix("version = \"")
                .and_then(|v| v.strip_suffix('"'))
                .expect("version = \"…\"");
            versions.push(v.to_string());
        }
    }
    assert_eq!(
        versions.len(),
        1,
        "one graviola in Cargo.lock: {versions:?}"
    );

    let cpu = read("crates/sigillr-pki/src/cpu.rs");
    let checked = cpu
        .lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("pub const GRAVIOLA_CHECKED: &str = \"")
        })
        .and_then(|v| v.strip_suffix("\";"))
        .expect("GRAVIOLA_CHECKED in cpu.rs");
    assert_eq!(
        checked, versions[0],
        "graviola is {} in Cargo.lock but cpu.rs was read from {checked}: read \
         verify_cpu_features of the new version, update required() and GRAVIOLA_CHECKED",
        versions[0]
    );
}
