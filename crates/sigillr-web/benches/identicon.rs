//! FEAT-047: the cost of one generated icon (budget: the icon route p95 <= 5 ms; pure CPU).

use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_web::identicon::identicon_svg;

fn identicon(c: &mut Criterion) {
    c.bench_function("identicon_svg_32", |b| {
        b.iter(|| identicon_svg(black_box("night-owl-rust-dev-agent-007-r2d")))
    });
}

criterion_group!(benches, identicon);
criterion_main!(benches);
