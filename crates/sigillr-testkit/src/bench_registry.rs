//! The bench registry (FTR-025): a registry filled once with `n` identities and packed with the
//! service's own packer, so a benchmark measures a registry the size it names without filling
//! it each run.
//!
//! `fill(dir, n)` writes `dir/registry.git`, a fresh service key at `dir/service_ed25519` and
//! `dir/bench-registry.json` (`{"identities": n, "head": "<id>"}`); `open(dir)` opens it again.

use std::path::Path;
use std::time::Duration;

use sigillr_store::{PackPolicy, Registry, RegistryConfig};
use time::OffsetDateTime;

use crate::{TEST_HOST, TEST_ORIGIN, fixtures, write_ed25519_key};

/// The file that records what a bench registry holds.
pub const BENCH_REGISTRY_FILE: &str = "bench-registry.json";

/// What a bench registry holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchRegistry {
    /// Identities registered.
    pub identities: u64,
    /// The head commit after the fill.
    pub head: String,
}

impl BenchRegistry {
    /// The configuration of the bench registry in `dir`: packing with no grace and no minimum
    /// age, and no packing pass started by commits.
    pub fn config(dir: &Path) -> RegistryConfig {
        RegistryConfig {
            path: dir.join("registry.git"),
            signing_key: dir.join("service_ed25519"),
            extra_signers: None,
            origin: TEST_ORIGIN.to_owned(),
            committer_host: TEST_HOST.to_owned(),
            gc_every: 0,
            pack: PackPolicy {
                grace: Duration::ZERO,
                merge_min_age: Duration::ZERO,
                ..PackPolicy::default()
            },
        }
    }

    /// Creates `dir/registry.git` with a fresh service key, registers `n` identities, packs until
    /// a pass leaves no loose object and merges nothing, and records the result in
    /// `dir/bench-registry.json`. Panics on any failure (a test and bench helper).
    pub fn fill(dir: &Path, n: usize) -> BenchRegistry {
        BenchRegistry::fill_with(dir, n, PackPolicy::default().merge_max_objects, true)
    }

    /// The merge cap the `pack` bench fills with, so that one pass at the shipped cap
    /// (500,000) has packs to merge: an eighth of the registry's objects (18 per identity),
    /// between 1,000 and 100,000. At 10^6 identities that is 100,000: about 180 packs of equal
    /// size, within the object store's slots.
    pub fn merge_cap_for(n: usize) -> u64 {
        (n as u64 * 18 / 8).clamp(1_000, 100_000)
    }

    /// As [`BenchRegistry::fill`], packing with `merge_cap` as the merge cap and with or without
    /// deltas; for the benchmarks and the measurement fills only. The identities are registered
    /// in equal chunks of about `merge_cap` objects (18 per identity), each packed into one pack
    /// at once, so no two packs merge during the fill and a later pass at the shipped cap finds
    /// packs of equal size to merge. The registry opened afterwards packs with the shipped
    /// defaults.
    pub fn fill_with(dir: &Path, n: usize, merge_cap: u64, deltas: bool) -> BenchRegistry {
        std::fs::create_dir_all(dir).expect("create the bench directory");
        let mut cfg = BenchRegistry::config(dir);
        cfg.pack.merge_max_objects = merge_cap;
        cfg.pack.batch_objects = usize::MAX;
        cfg.pack.deltas = deltas;
        write_ed25519_key(&cfg.signing_key);
        Registry::init(&cfg).expect("Registry::init");
        let reg = Registry::open(&cfg).expect("Registry::open");
        let now = OffsetDateTime::from_unix_timestamp(1_795_000_000).expect("time");
        let per_chunk = usize::try_from(merge_cap / 18).unwrap_or(usize::MAX).max(1);
        let chunks = n.div_ceil(per_chunk).max(1);
        let size = n.div_ceil(chunks);
        let mut next = 1;
        while next <= n {
            let last = (next + size - 1).min(n);
            for i in next..=last {
                reg.register(fixtures::register_request(i, now), now)
                    .expect("register");
            }
            next = last + 1;
            loop {
                let r = reg.housekeep().expect("packing pass");
                if r.loose == 0 && r.merged == 0 {
                    break;
                }
            }
        }
        let head = reg.reader().head().expect("head").to_string();
        let meta = serde_json::json!({
            "identities": n,
            "head": head,
            "merge_cap": merge_cap,
            "deltas": deltas,
        });
        std::fs::write(dir.join(BENCH_REGISTRY_FILE), meta.to_string())
            .expect("write the bench registry record");
        BenchRegistry {
            identities: n as u64,
            head,
        }
    }

    /// Opens the bench registry in `dir`.
    pub fn open(dir: &Path) -> Registry {
        Registry::open(&BenchRegistry::config(dir)).expect("open the bench registry")
    }

    /// What `dir/bench-registry.json` records.
    pub fn recorded(dir: &Path) -> BenchRegistry {
        let text = std::fs::read_to_string(dir.join(BENCH_REGISTRY_FILE))
            .expect("read the bench registry record");
        let v: serde_json::Value = serde_json::from_str(&text).expect("a JSON record");
        BenchRegistry {
            identities: v["identities"].as_u64().expect("identities"),
            head: v["head"].as_str().expect("head").to_owned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loose object files under `objects/<2hex>/`.
    fn loose(repo: &Path) -> usize {
        std::fs::read_dir(repo.join("objects"))
            .expect("objects")
            .map(|e| e.expect("entry"))
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.len() == 2 && n.bytes().all(|b| b.is_ascii_hexdigit())
            })
            .map(|e| std::fs::read_dir(e.path()).expect("bucket").count())
            .sum()
    }

    /// FTR-025 R-5: a filled bench registry reopens at the head it recorded, with no loose
    /// object left.
    #[test]
    fn bench_registry_reopens() {
        let dir = tempfile::tempdir().expect("tempdir");
        let filled = BenchRegistry::fill(dir.path(), 20);
        assert_eq!(BenchRegistry::recorded(dir.path()), filled);
        assert_eq!(filled.identities, 20);
        let reg = BenchRegistry::open(dir.path());
        assert_eq!(reg.reader().head().expect("head").to_string(), filled.head);
        assert_eq!(loose(&BenchRegistry::config(dir.path()).path), 0);
        reg.reader()
            .rehash_all(reg.head())
            .expect("every object reads");
    }
}
