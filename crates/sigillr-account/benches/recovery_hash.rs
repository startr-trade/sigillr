//! Recovery-code hash cost (FEAT-032, B-064): one Argon2id verify of a recovery code, the cost a
//! recovery-code check pays (budget: p95 <= 100 ms on the production node class).
//!
//! The parameters come from `SIGILLR_ARGON2_M_KIB`, `SIGILLR_ARGON2_T` and `SIGILLR_ARGON2_P`
//! (defaults 19456, 2, 1, the OWASP minimum), so a sweep of memory costs picks the largest whose
//! verify stays within the budget. `generate_ten` measures enrolment's 10 hashes (one thread).
//!
//! Compile under `heavy`, run outside it on the production node class:
//! `nice -n 19 timeout 30m cargo bench -p sigillr-account --bench recovery_hash`.

use std::hint::black_box;

use argon2::Argon2;
use argon2::password_hash::{PasswordHash, PasswordVerifier as _};
use criterion::{Criterion, criterion_group, criterion_main};
use sigillr_account::second_factor::{RecoveryHashParams, generate_recovery_codes_with};

fn env_u32(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn params() -> RecoveryHashParams {
    let d = RecoveryHashParams::default();
    RecoveryHashParams {
        m_kib: env_u32("SIGILLR_ARGON2_M_KIB", d.m_kib),
        t: env_u32("SIGILLR_ARGON2_T", d.t),
        p: env_u32("SIGILLR_ARGON2_P", d.p),
    }
}

/// The 15 random characters a stored hash covers: the code without its hyphens and slot digit.
fn body(code: &str) -> String {
    code.chars().filter(|c| *c != '-').skip(1).collect()
}

fn verify_one(c: &mut Criterion) {
    let p = params();
    let (codes, rows) = generate_recovery_codes_with(&p);
    let phc = rows[0].1.clone();
    let body = body(&codes[0]);
    let mut group = c.benchmark_group("recovery_hash");
    group.sample_size(20);
    group.bench_function(format!("verify_m{}_t{}_p{}", p.m_kib, p.t, p.p), |b| {
        b.iter(|| {
            let hash = PasswordHash::new(&phc).expect("a PHC string");
            black_box(Argon2::default().verify_password(body.as_bytes(), &hash)).expect("verifies");
        });
    });
    group.finish();
}

fn generate_ten(c: &mut Criterion) {
    let p = params();
    let mut group = c.benchmark_group("recovery_hash");
    group.sample_size(10);
    group.bench_function("generate_ten", |b| {
        b.iter(|| black_box(generate_recovery_codes_with(&p)));
    });
    group.finish();
}

criterion_group!(benches, verify_one, generate_ten);
criterion_main!(benches);
