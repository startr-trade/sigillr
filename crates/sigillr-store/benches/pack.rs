//! Registry packing cost by registry size (FTR-025): one-shot measurements, each printing one
//! `bench <name> n=<identities> …` line that `scripts/measure-cluster.sh` reads.
//!
//! - `pack_merge_at_size`: on a packed registry, one packing pass at the shipped merge cap
//!   (500,000) merges the oldest packs once; prints `objects` merged, `seconds` and
//!   `peak_rss_growth_mib` (from `VmHWM` before and after). Budget: 500,000 objects in at most
//!   5 minutes and 256 MiB above the process (sizing row F-22).
//! - `pack_space_at_size`: passes until one merges nothing; prints `objects_bytes`,
//!   `bytes_per_identity`, `packs`, `deltas` and `full`. Budget: the registry's objects within
//!   4 GiB at 10^6 identities (sizing row F-21).
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `1000`). Each size is filled
//! with `BenchRegistry::fill_with` at the merge cap `BenchRegistry::merge_cap_for(n)`, so the
//! merge has packs to take. `SIGILLR_BENCH_REGISTRY=<dir>` measures a registry made by
//! `fill_registry` (with the same cap) instead, once, at the size it records; the measurement
//! changes that registry. `SIGILLR_BENCH_PLAIN=1` packs without deltas.

use std::path::Path;
use std::time::Instant;

use sigillr_store::{PackPolicy, Registry};
use sigillr_testkit::BenchRegistry;

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![1000])
}

/// The bench registry in `dir`, opened to pack with the shipped defaults (deltas off when
/// `plain`).
fn open(dir: &Path, plain: bool) -> Registry {
    let mut cfg = BenchRegistry::config(dir);
    cfg.pack.deltas = !plain;
    Registry::open(&cfg).expect("open the bench registry")
}

/// The packs in `objects/pack` of `repo`: (name, objects).
fn packs(repo: &Path) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(repo.join("objects/pack")).expect("pack dir") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "idx") && p.with_extension("pack").is_file() {
            let index = gix_pack::index::File::at(&p, gix::hash::Kind::Sha1).expect("index");
            let name = p.file_name().expect("name").to_string_lossy().into_owned();
            out.push((name, u64::from(index.num_objects())));
        }
    }
    out
}

/// Entries of every pack of `repo` stored as offset deltas, and in full.
fn delta_counts(repo: &Path) -> (u64, u64) {
    let (mut deltas, mut full) = (0, 0);
    for (name, _) in packs(repo) {
        let idx = repo.join("objects/pack").join(name);
        let index = gix_pack::index::File::at(&idx, gix::hash::Kind::Sha1).expect("index");
        let data = gix_pack::data::File::at(idx.with_extension("pack"), gix::hash::Kind::Sha1)
            .expect("pack");
        for e in index.iter() {
            match data.entry(e.pack_offset).expect("entry").header {
                gix_pack::data::entry::Header::OfsDelta { .. }
                | gix_pack::data::entry::Header::RefDelta { .. } => deltas += 1,
                _ => full += 1,
            }
        }
    }
    (deltas, full)
}

/// Bytes of the files under `p`.
fn bytes_under(p: &Path) -> u64 {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return 0;
    };
    if !meta.is_dir() {
        return meta.len();
    }
    std::fs::read_dir(p)
        .map(|it| it.flatten().map(|e| bytes_under(&e.path())).sum())
        .unwrap_or(0)
}

/// This process's peak resident memory, in KiB (`VmHWM`); 0 where it is not reported.
fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

/// One pass at the shipped merge cap; fails loudly if it merged fewer objects than the cap
/// allows (or than half the registry, below it).
fn pack_merge_at_size(reg: &Registry, repo: &Path, n: u64) {
    let before = packs(repo);
    let total: u64 = before.iter().map(|(_, o)| o).sum();
    // reset the peak to the current resident size where the kernel allows it
    let _ = std::fs::write("/proc/self/clear_refs", "5");
    let hwm = peak_rss_kib();
    let started = Instant::now();
    let r = reg.housekeep().expect("merging pass");
    let seconds = started.elapsed().as_secs_f64();
    let growth_mib = peak_rss_kib().saturating_sub(hwm) as f64 / 1024.0;
    let after: Vec<String> = packs(repo).into_iter().map(|(name, _)| name).collect();
    let merged: u64 = before
        .iter()
        .filter(|(name, _)| !after.contains(name))
        .map(|(_, o)| o)
        .sum();
    let cap = PackPolicy::default().merge_max_objects;
    let want = (cap * 4 / 5).min(total / 2);
    assert!(
        r.merged >= 2 && merged >= want,
        "pack_merge_at_size n={n}: the pass merged {} packs, {merged} of {total} objects \
         (wanted at least {want}): fill with BenchRegistry::merge_cap_for(n) so there are packs \
         to merge ({r:?})",
        r.merged
    );
    println!(
        "bench pack_merge_at_size n={n} objects={merged} seconds={seconds:.3} \
         peak_rss_growth_mib={growth_mib:.1} packs_merged={}",
        r.merged
    );
}

/// Passes until one merges nothing, then the space the objects take.
fn pack_space_at_size(reg: &Registry, repo: &Path, n: u64, plain: bool) {
    for _ in 0..100 {
        let r = reg.housekeep().expect("pass");
        if r.merged == 0 && r.loose == 0 {
            break;
        }
    }
    let objects_bytes = bytes_under(&repo.join("objects"));
    let (deltas, full) = delta_counts(repo);
    println!(
        "bench pack_space_at_size n={n} objects_bytes={objects_bytes} bytes_per_identity={:.0} \
         packs={} deltas={deltas} full={full} plain={}",
        objects_bytes as f64 / n.max(1) as f64,
        packs(repo).len(),
        u8::from(plain)
    );
}

fn main() {
    let plain = std::env::var("SIGILLR_BENCH_PLAIN").is_ok_and(|v| v == "1");
    if let Some(dir) = std::env::var("SIGILLR_BENCH_REGISTRY")
        .ok()
        .filter(|d| !d.is_empty())
    {
        let dir = Path::new(&dir);
        let n = BenchRegistry::recorded(dir).identities;
        let reg = open(dir, plain);
        let repo = BenchRegistry::config(dir).path;
        pack_merge_at_size(&reg, &repo, n);
        pack_space_at_size(&reg, &repo, n, plain);
        return;
    }
    for n in sizes() {
        let tmp = tempfile::tempdir().expect("tempdir");
        BenchRegistry::fill_with(tmp.path(), n, BenchRegistry::merge_cap_for(n), !plain);
        let reg = open(tmp.path(), plain);
        let repo = BenchRegistry::config(tmp.path()).path;
        pack_merge_at_size(&reg, &repo, n as u64);
        pack_space_at_size(&reg, &repo, n as u64, plain);
    }
}
