//! MNT-012: the benchmark set file `deploy/measure/bench-set.txt` names every bench of the
//! workspace with the budget its header states, and the scripts that run the set keep their rules.

use sigillr_archtest::{read, repo_root};
use std::collections::BTreeSet;

/// One row of the set file.
struct Row {
    crate_: String,
    bench: String,
    direction: String,
    limit: String,
    unit: String,
}

fn rows() -> Vec<Row> {
    read("deploy/measure/bench-set.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .skip(1) // the header line
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            assert_eq!(f.len(), 11, "a set row has 11 fields: {l}");
            Row {
                crate_: f[0].into(),
                bench: f[1].into(),
                direction: f[6].into(),
                limit: f[7].into(),
                unit: f[8].into(),
            }
        })
        .collect()
}

/// `(crate, bench)` of every `crates/*/benches/*.rs` file.
fn bench_files() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    for c in std::fs::read_dir(repo_root().join("crates")).expect("crates") {
        let c = c.expect("entry").path();
        let Ok(dir) = std::fs::read_dir(c.join("benches")) else {
            continue;
        };
        for b in dir {
            let b = b.expect("entry").path();
            if b.extension().is_some_and(|x| x == "rs") {
                out.insert((
                    c.file_name().unwrap().to_string_lossy().into_owned(),
                    b.file_stem().unwrap().to_string_lossy().into_owned(),
                ));
            }
        }
    }
    out
}

/// The leading comment block of a bench file (the header the budget is stated in).
fn header(crate_: &str, bench: &str) -> String {
    read(&format!("crates/{crate_}/benches/{bench}.rs"))
        .lines()
        .take(40)
        .filter(|l| l.starts_with("//"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Every `crates/*/benches/*.rs` file is named in the set file, and every row names a file.
#[test]
fn bench_set_names_every_bench_target() {
    let files = bench_files();
    assert!(!files.is_empty(), "no bench files found");
    let named: BTreeSet<(String, String)> =
        rows().into_iter().map(|r| (r.crate_, r.bench)).collect();
    for f in &files {
        assert!(
            named.contains(f),
            "bench {}/{} has no row in deploy/measure/bench-set.txt",
            f.0,
            f.1
        );
    }
    for n in &named {
        assert!(
            files.contains(n),
            "the set file names {}/{}, which is not a bench file",
            n.0,
            n.1
        );
    }
}

/// `(value in the base unit, base)` of a number and unit; base is `s`, `B`, `per_s` or none.
fn to_base(n: f64, unit: &str) -> Option<(f64, &'static str)> {
    Some(match unit {
        "ns" => (n * 1e-9, "s"),
        "µs" | "us" | "microsecond" | "microseconds" => (n * 1e-6, "s"),
        "ms" => (n * 1e-3, "s"),
        "s" | "second" | "seconds" => (n, "s"),
        "min" | "minute" | "minutes" => (n * 60.0, "s"),
        "KiB" => (n * 1024.0, "B"),
        "MiB" => (n * 1048576.0, "B"),
        "GiB" => (n * 1073741824.0, "B"),
        "bytes" => (n, "B"),
        _ => return None,
    })
}

/// Every number-and-unit pair of a header, in the base unit.
fn quantities(text: &str) -> Vec<(f64, &'static str)> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() && (i == 0 || !chars[i - 1].is_alphanumeric()) {
            let mut j = i;
            while j < chars.len()
                && (chars[j].is_ascii_digit() || chars[j] == '.' || chars[j] == ',')
            {
                j += 1;
            }
            let num: String = chars[i..j]
                .iter()
                .filter(|c| **c != ',')
                .collect::<String>()
                .trim_end_matches('.')
                .to_string();
            let mut k = j;
            while k < chars.len() && (chars[k] == ' ' || chars[k] == '\u{202f}') {
                k += 1;
            }
            let mut u = String::new();
            while k < chars.len() && (chars[k].is_alphabetic() || chars[k] == 'µ') {
                u.push(chars[k]);
                k += 1;
            }
            if let (Ok(n), Some(q)) = (num.parse::<f64>(), to_base(num.parse().unwrap_or(0.0), &u))
            {
                let _ = n;
                out.push(q);
            }
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

/// A rate budget (`per_s`): the number is followed by a rate word.
fn has_rate(text: &str, n: f64) -> bool {
    let want = format!("{n}");
    text.match_indices(&want).any(|(i, _)| {
        let after = &text[i + want.len()..];
        let after: String = after.chars().take(40).collect();
        after.contains("per second") || after.contains("/s") || after.contains("a second")
    })
}

/// Every judged row's `limit` and `unit` appear in its bench's header comment, so a changed budget
/// in a bench fails until the set file is changed too.
#[test]
fn bench_set_budgets_match_the_bench_sources() {
    assert!(!rows().is_empty(), "the set file has no rows");
    for r in rows() {
        match r.direction.as_str() {
            "record" => {
                assert_eq!(
                    r.limit, "-",
                    "{}/{}: a record row has no limit",
                    r.crate_, r.bench
                );
                continue;
            }
            "le" | "ge" => {}
            d => panic!("{}/{}: direction {d}", r.crate_, r.bench),
        }
        let text = header(&r.crate_, &r.bench);
        let limit: f64 = r.limit.parse().unwrap_or_else(|_| {
            panic!(
                "{}/{}: limit `{}` is not a number",
                r.crate_, r.bench, r.limit
            )
        });
        let found = if r.unit == "per_s" {
            has_rate(&text, limit)
        } else {
            let (want, base) = to_base(limit, &r.unit).unwrap_or_else(|| panic!("unit {}", r.unit));
            quantities(&text)
                .iter()
                .any(|(v, b)| *b == base && (v - want).abs() <= want * 1e-9)
        };
        assert!(
            found,
            "{}/{}: the header does not state {} {}",
            r.crate_, r.bench, r.limit, r.unit
        );
    }
}
