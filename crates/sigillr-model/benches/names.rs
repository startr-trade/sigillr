//! FEAT-013: the cost of one names check (placeholder budget: 50 µs p95 on a 64-character input).

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_model::names::{check_pseudonym, check_user_id};

fn names(c: &mut Criterion) {
    // 64 characters, mixed scripts, words next to "at" and "dot", digits: every detector runs.
    let pseudonym = "Ada Lovelace at home, dot matrix ९८७ Иван Петров 山田 R2-D2 Atlas 2026";
    let pseudonym: String = pseudonym.chars().cycle().take(64).collect();
    assert_eq!(pseudonym.chars().count(), 64);
    c.bench_function("check_pseudonym_64", |b| {
        b.iter(|| check_pseudonym(black_box(&pseudonym)))
    });
    c.bench_function("check_user_id_32", |b| {
        b.iter(|| check_user_id(black_box("night-owl-rust-dev-agent-007-r2d")))
    });
}

criterion_group!(benches, names);
criterion_main!(benches);
