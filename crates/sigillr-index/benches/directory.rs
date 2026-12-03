//! The directory queries against PostgreSQL 17 (FEAT-047). Needs a
//! `SIGILLR_TEST_DATABASE_URL` server or a container through `sigillr-testkit::pg::TestDb`;
//! compile it under `heavy`, run it outside it with `nice -n 19` and a `timeout`.
//!
//! - `directory_page/by_tag`, `directory_page/search_one`, `directory_page/search_four`: one page
//!   of 50 (budget: p95 <= 100 ms at 10^6 identities with 3 tags each). `search_four` is the
//!   worst case the 2-character rule allows: four two-character terms.
//! - `directory_page/top_tags`: the 50 most used tags (budget: p95 <= 20 ms).
//!
//! - `directory_page/*_probation` (FTR-031): the same reads with a cutoff, one identity in ten
//!   younger than it (budget: p95 within 1.25 times the figure without it, `top_tags` within 2
//!   times).
//!
//! Sizes come from `SIGILLR_BENCH_SIZES` (comma-separated, default `100,1000`).
//!
//! FTR-035 (written, measured once at the release's consolidation, not per item; budgets on the
//! directory bench's 10^6 identities with 3 tags each, ARM): the group `directory_combined`,
//! sized by `SIGILLR_FACET_BENCH_SIZES` (default `10000,50000,100000`), with every identity
//! carrying `common`, one of 500 interests and one of 12 countries:
//!
//! - `tag_cloud_bench`: the 200 top tags the landing page reads (p95 <= 20 ms, with the cutoff
//!   within 2 times that figure).
//! - `by_tags_bench`: a page of 50 for two tags (p95 <= 100 ms).
//! - `facets_bench`: the facets of one tag that holds every identity, at the scan limit
//!   (p95 <= 250 ms at 50,000; the largest size that stays within it sets
//!   `SIGILLR_DIRECTORY_FACET_SCAN_MAX`).
//! - `country_counts_bench`: the countries with 10 or more identities (p95 <= 20 ms).

use std::hint::black_box;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use secrecy::SecretString;
use sigillr_index::{Index, IndexConfig};
use sigillr_model::Pseudonym;
use sigillr_testkit::TempRegistry;
use sigillr_testkit::fixtures::register_request;
use sigillr_testkit::pg::TestDb;
use time::OffsetDateTime;

const WORDS: [&str; 12] = [
    "ada", "jose", "night", "owl", "rust", "maria", "grace", "lin", "kumar", "zoe", "sam", "ola",
];

fn sizes() -> Vec<usize> {
    std::env::var("SIGILLR_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![100, 1000])
}

fn directory_page(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("directory_page");
    group.sample_size(20);
    let cutoff = Some(now - time::Duration::days(7));
    for n in sizes() {
        let tr = TempRegistry::new();
        let reg = tr.registry();
        for i in 1..=n {
            // One identity in ten is young: created now, the rest 30 days ago.
            let created = if i % 10 == 0 {
                now
            } else {
                now - time::Duration::days(30)
            };
            let mut req = register_request(i, created);
            let p = format!(
                "{} {} {i}",
                WORDS[i % WORDS.len()],
                WORDS[(i / WORDS.len()) % WORDS.len()]
            );
            req.pseudonym = Some(Pseudonym::from_registry(&p).expect("pseudonym"));
            req.tags = (0..3)
                .map(|t| format!("tag{}", (i * 7 + t) % 500))
                .collect();
            reg.register(req, created).expect("register");
        }
        let db = TestDb::new();
        let ix = rt
            .block_on(Index::connect(IndexConfig::new(
                SecretString::from(db.url().to_owned()),
                db.tls(),
            )))
            .expect("connect");
        rt.block_on(ix.ensure(reg.reader(), reg.head()))
            .expect("ensure");
        group.bench_with_input(BenchmarkId::new("by_tag", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_by_tag(black_box("tag7"), None, None, 50, None))
                    .expect("by_tag")
            })
        });
        group.bench_with_input(BenchmarkId::new("search_one", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_search(black_box("jo"), None, None, 50, None))
                    .expect("search")
            })
        });
        group.bench_with_input(BenchmarkId::new("search_four", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_search(black_box("ad jo ni ow"), None, None, 50, None))
                    .expect("search")
            })
        });
        group.bench_with_input(BenchmarkId::new("top_tags", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_top_tags(black_box(50), None))
                    .expect("top")
            })
        });
        group.bench_with_input(BenchmarkId::new("by_tag_probation", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_by_tag(black_box("tag7"), None, None, 50, cutoff))
                    .expect("by_tag")
            })
        });
        group.bench_with_input(BenchmarkId::new("search_probation", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_search(black_box("jo"), None, None, 50, cutoff))
                    .expect("search")
            })
        });
        group.bench_with_input(BenchmarkId::new("top_tags_probation", n), &n, |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_top_tags(black_box(50), cutoff))
                    .expect("top")
            })
        });
    }
    group.finish();
}

fn facet_sizes() -> Vec<usize> {
    std::env::var("SIGILLR_FACET_BENCH_SIZES")
        .ok()
        .map(|s| s.split(',').filter_map(|n| n.trim().parse().ok()).collect())
        .filter(|v: &Vec<usize>| !v.is_empty())
        .unwrap_or_else(|| vec![10_000, 50_000, 100_000])
}

type Group<'a> = criterion::BenchmarkGroup<'a, criterion::measurement::WallTime>;

/// FTR-035: the 200 top tags, without and with the probation cutoff.
fn tag_cloud_bench(g: &mut Group<'_>, rt: &tokio::runtime::Runtime, ix: &Index, n: usize) {
    let cutoff = Some(OffsetDateTime::now_utc() - time::Duration::days(7));
    g.bench_with_input(BenchmarkId::new("tag_cloud", n), &n, |b, _| {
        b.iter(|| {
            rt.block_on(ix.directory_top_tags(black_box(200), None))
                .expect("top")
        })
    });
    g.bench_with_input(BenchmarkId::new("tag_cloud_probation", n), &n, |b, _| {
        b.iter(|| {
            rt.block_on(ix.directory_top_tags(black_box(200), cutoff))
                .expect("top")
        })
    });
}

/// FTR-035: a page of 50 of two tags (the broad one drives nothing: the narrow one does).
fn by_tags_bench(g: &mut Group<'_>, rt: &tokio::runtime::Runtime, ix: &Index, n: usize) {
    let tags = vec!["common".to_owned(), "tag7".to_owned()];
    g.bench_with_input(BenchmarkId::new("by_tags", n), &n, |b, _| {
        b.iter(|| {
            rt.block_on(ix.directory_by_tags(black_box(&tags), None, None, 50, None))
                .expect("by_tags")
        })
    });
}

/// FTR-035: the facets of the tag every identity carries, at the scan limit.
fn facets_bench(g: &mut Group<'_>, rt: &tokio::runtime::Runtime, ix: &Index, n: usize) {
    let tags = vec!["common".to_owned()];
    g.bench_with_input(BenchmarkId::new("facets", n), &n, |b, _| {
        b.iter(|| {
            let f = rt
                .block_on(ix.directory_facets(black_box(&tags), None, u32::MAX))
                .expect("facets");
            assert!(!f.too_broad);
            f
        })
    });
}

/// FTR-035: the countries with 10 or more identities, without and with the cutoff.
fn country_counts_bench(g: &mut Group<'_>, rt: &tokio::runtime::Runtime, ix: &Index, n: usize) {
    let cutoff = Some(OffsetDateTime::now_utc() - time::Duration::days(7));
    g.bench_with_input(BenchmarkId::new("country_counts", n), &n, |b, _| {
        b.iter(|| {
            rt.block_on(ix.directory_country_counts(black_box(None)))
                .expect("countries")
        })
    });
    g.bench_with_input(
        BenchmarkId::new("country_counts_probation", n),
        &n,
        |b, _| {
            b.iter(|| {
                rt.block_on(ix.directory_country_counts(black_box(cutoff)))
                    .expect("countries")
            })
        },
    );
}

fn directory_combined(c: &mut Criterion) {
    let now = OffsetDateTime::now_utc();
    let rt = tokio::runtime::Runtime::new().expect("a tokio runtime");
    let _in_rt = rt.enter();
    let mut group = c.benchmark_group("directory_combined");
    group.sample_size(20);
    for n in facet_sizes() {
        let tr = TempRegistry::new();
        let reg = tr.registry();
        for i in 1..=n {
            // One identity in ten is young: created now, the rest 30 days ago.
            let created = if i % 10 == 0 {
                now
            } else {
                now - time::Duration::days(30)
            };
            let mut req = register_request(i, created);
            req.tags = vec![
                "common".to_owned(),
                format!("tag{}", i % 500),
                format!("geo:c{}", i % 12),
            ];
            reg.register(req, created).expect("register");
        }
        let db = TestDb::new();
        let ix = rt
            .block_on(Index::connect(IndexConfig::new(
                SecretString::from(db.url().to_owned()),
                db.tls(),
            )))
            .expect("connect");
        rt.block_on(ix.ensure(reg.reader(), reg.head()))
            .expect("ensure");
        tag_cloud_bench(&mut group, &rt, &ix, n);
        by_tags_bench(&mut group, &rt, &ix, n);
        facets_bench(&mut group, &rt, &ix, n);
        country_counts_bench(&mut group, &rt, &ix, n);
    }
    group.finish();
}

criterion_group!(benches, directory_page, directory_combined);
criterion_main!(benches);
